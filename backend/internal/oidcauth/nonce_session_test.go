package oidcauth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateClaims_NonceMustEchoTheAuthorizationRequest(t *testing.T) {
	now := time.Now()
	base := Claims{Issuer: "https://i", Audience: audSlice{"c"}, Expiry: now.Add(time.Hour).Unix()}
	opts := verifyOptions{expectedIssuer: "https://i", expectedAudience: "c", expectedNonce: "n-123"}
	good := base
	good.Nonce = "n-123"
	if err := validateClaims(&good, opts); err != nil {
		t.Fatalf("matching nonce rejected: %v", err)
	}
	missing := base
	if err := validateClaims(&missing, opts); err == nil {
		t.Fatal("a token without the nonce must be rejected when one was sent")
	}
	wrong := base
	wrong.Nonce = "other"
	if err := validateClaims(&wrong, opts); err == nil {
		t.Fatal("a token with a different nonce must be rejected")
	}
	opts.expectedNonce = ""
	if err := validateClaims(&missing, opts); err != nil {
		t.Fatalf("flows that sent no nonce (refresh) must not require one: %v", err)
	}
}

func TestAuthorizeRedirectURL_CarriesTheNonce(t *testing.T) {
	p := &provider{cfg: Config{ClientID: "c"}, authorizeURL: "https://kc.example.com/auth"}
	u, _ := url.Parse(p.authorizeRedirectURL("https://app/cb", "s", "ch", "nonce-xyz", ""))
	if u.Query().Get("nonce") != "nonce-xyz" {
		t.Fatalf("nonce missing: %s", u)
	}
}

// Login: the nonce in the authorization URL equals the one sealed in the
// handshake cookie, so the callback can verify the ID token against it.
func TestLogin_NonceIsInTheRedirectAndTheHandshakeCookie(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"authorization_endpoint": "http://idp/auth", "token_endpoint": "http://idp/token", "jwks_uri": "http://idp/jwks", "issuer": "http://idp",
		})
	}))
	defer idp.Close()
	cfg := enabledCfg()
	cfg.InternalIssuer = idp.URL
	cfg.Issuer = idp.URL
	h := New(cfg).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/auth/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	nonce, state := loc.Query().Get("nonce"), loc.Query().Get("state")
	if len(nonce) < 16 || state == "" {
		t.Fatalf("authorization URL lacks a nonce: %s", loc)
	}
	r := httptest.NewRequest("GET", "/x", nil)
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(c)
	}
	hs, err := readStateCookie(r, cfg, state)
	if err != nil || hs.Nonce != nonce {
		t.Fatalf("handshake nonce = %q (%v), want %q", hs.Nonce, err, nonce)
	}
}

// The session cookie carries identity and roles: it must be sealed, not just
// signed, so the browser cannot read them; legacy HMAC cookies are refused.
func TestSessionCookie_IsSealedNotReadable(t *testing.T) {
	s := &Session{Subject: "user-1-subject", Email: "alice@example.com", Roles: []string{"oidc-admin"}, Expiry: time.Now().Add(time.Hour).Unix()}
	v, err := encodeSession(s, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v, "v2.") {
		t.Fatalf("cookie format = %q", v[:5])
	}
	for _, leak := range []string{"user-1-subject", "alice@example.com", "oidc-admin"} {
		raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(v, "v2."))
		if strings.Contains(v, leak) || strings.Contains(string(raw), leak) {
			t.Fatalf("cookie exposes %q", leak)
		}
	}
	got, err := decodeSession(v, testSecret)
	if err != nil || got.Subject != "user-1-subject" || got.Roles[0] != "oidc-admin" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := decodeSession(v[:len(v)-2]+"AA", testSecret); err == nil {
		t.Fatal("tampered cookie accepted")
	}
	if _, err := decodeSession(v, []byte("another-secret-another-secret-123")); err == nil {
		t.Fatal("cookie opened with a different key")
	}
	payload, _ := json.Marshal(s)
	legacy := base64.RawURLEncoding.EncodeToString(payload) + ".AAAA"
	if _, err := decodeSession(legacy, testSecret); err == nil {
		t.Fatal("a legacy HMAC cookie must be refused (one re-login)")
	}
}

// A token response without expires_in must not freeze the roles for the life
// of the ID token (hours): the access token counts as already expired, so the
// next request renews the session through the refresh grant.
func TestSessionFromTokens_MissingExpiresInIsTreatedAsExpired(t *testing.T) {
	c := &Claims{Subject: "u", Expiry: time.Now().Add(10 * time.Hour).Unix()}
	s := sessionFromTokens(c, enabledCfg(), &tokenResponse{RefreshToken: "r", RefreshExpiresIn: 3600})
	if !s.NeedsRefresh(time.Now()) {
		t.Fatalf("AccessExpiry = %d (in %v): a missing expires_in must force a refresh now", s.AccessExpiry, time.Until(time.Unix(s.AccessExpiry, 0)))
	}
	if !s.Valid(time.Now()) {
		t.Fatal("the session itself stays valid until the refresh decides")
	}
}
