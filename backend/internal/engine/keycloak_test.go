package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testSecret = "sup3r-s3cret-pa$$word"

// kcServer is a fake Keycloak that exercises both the password grant and the
// authorization-code (form-login) fallback, driven by knobs the test sets.
type kcServer struct {
	disablePasswordGrant bool
	authFailure          bool
}

func (k *kcServer) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token_endpoint":"` + base + `/protocol/openid-connect/token",` +
			`"authorization_endpoint":"` + base + `/protocol/openid-connect/auth"}`))
	})
	mux.HandleFunc("/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		// Secret hygiene guard: the password must never be echoed back.
		switch r.Form.Get("grant_type") {
		case "password":
			if k.disablePasswordGrant {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Client not allowed for direct access grants"}`))
				return
			}
			if k.authFailure || r.Form.Get("password") != testSecret {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid user credentials"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok-pw","expires_in":300,"token_type":"Bearer"}`))
		case "authorization_code":
			_, _ = w.Write([]byte(`{"access_token":"tok-code","expires_in":300,"token_type":"Bearer"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/protocol/openid-connect/auth", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><form action="` + "http://" + r.Host + `/login-actions/authenticate?session=1" method="post">` +
			`<input name="username"><input name="password"></form></body></html>`))
	})
	mux.HandleFunc("/login-actions/authenticate", func(w http.ResponseWriter, r *http.Request) {
		// Redirect back to the registered redirect_uri (the issuer origin) with a code.
		http.Redirect(w, r, "http://"+r.Host+"/?code=auth-code-123&state=sentinel", http.StatusFound)
	})
	return mux
}

func newKC(t *testing.T, k *kcServer) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(k.handler(t))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchToken_PasswordGrant(t *testing.T) {
	srv := newKC(t, &kcServer{})
	cfg := kcConfig{Issuer: srv.URL, ClientID: "sentinel", Username: "alice"}

	tok, exp, err := fetchToken(context.Background(), srv.Client(), cfg, testSecret)
	if err != nil {
		t.Fatalf("fetchToken: %v", err)
	}
	if tok != "tok-pw" {
		t.Errorf("token = %q, want tok-pw", tok)
	}
	if exp != 300 {
		t.Errorf("expiresIn = %d, want 300", exp)
	}
}

func TestFetchToken_AuthFailureRedacted(t *testing.T) {
	srv := newKC(t, &kcServer{authFailure: true})
	cfg := kcConfig{Issuer: srv.URL, ClientID: "sentinel", Username: "alice"}

	_, _, err := fetchToken(context.Background(), srv.Client(), cfg, testSecret)
	if err == nil {
		t.Fatal("expected an auth error")
	}
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("error = %q, want it to name the keycloak error", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("SECRET LEAK: error message contains the password: %q", err)
	}
}

func TestFetchToken_FormLoginFallback(t *testing.T) {
	srv := newKC(t, &kcServer{disablePasswordGrant: true})
	cfg := kcConfig{Issuer: srv.URL, ClientID: "sentinel", Username: "alice"}

	tok, _, err := fetchToken(context.Background(), srv.Client(), cfg, testSecret)
	if err != nil {
		t.Fatalf("fetchToken (fallback): %v", err)
	}
	if tok != "tok-code" {
		t.Errorf("token = %q, want tok-code (from authorization_code exchange)", tok)
	}
}

func TestIsGrantDisabled(t *testing.T) {
	cases := []struct {
		te   tokenError
		want bool
	}{
		{tokenError{Error: "unauthorized_client"}, true},
		{tokenError{Error: "invalid_grant", ErrorDescription: "Direct access grants are disabled"}, true},
		{tokenError{Error: "invalid_grant", ErrorDescription: "Invalid user credentials"}, false},
	}
	for _, c := range cases {
		if got := isGrantDisabled(c.te); got != c.want {
			t.Errorf("isGrantDisabled(%+v) = %v, want %v", c.te, got, c.want)
		}
	}
}

func TestWithBearer_DoesNotMutateInput(t *testing.T) {
	in := map[string]string{"X-Probe": "yes"}
	out := withBearer(in, "tok-123")
	if out["Authorization"] != "Bearer tok-123" {
		t.Errorf("Authorization = %q", out["Authorization"])
	}
	if _, ok := in["Authorization"]; ok {
		t.Fatal("withBearer mutated the input headers map")
	}
	if out["X-Probe"] != "yes" {
		t.Errorf("existing header lost: %q", out["X-Probe"])
	}
}

func TestLoginFormAction(t *testing.T) {
	html := `<form id="kc-form" action="https://kc/login-actions/authenticate?a=1&amp;b=2" method="post">`
	got := loginFormAction(html)
	if got != "https://kc/login-actions/authenticate?a=1&b=2" {
		t.Errorf("loginFormAction = %q", got)
	}
	if loginFormAction("<div>no form here</div>") != "" {
		t.Error("expected empty action when no form is present")
	}
}
