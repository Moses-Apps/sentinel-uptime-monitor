package handler

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
)

type nxResolver struct{}

func (nxResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// testGuard never touches the network: names do not resolve.
func testGuard() *ssrf.Guard { return ssrf.New(ssrf.Config{Resolver: nxResolver{}}) }

func TestNormalizeEndpointInput_RefusesInternalTargets(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
		"http://moses-backend:8080/api", "http://keycloak.moses.svc.cluster.local/", "http://10.96.0.1/",
		"https://[::1]/", "http://metadata.google.internal/", "http://2130706433/", "http://example.com:5432/",
	}
	for _, u := range blocked {
		_, code, ok := normalizeEndpointInput(testGuard(), endpointInput{Name: "n", URL: u})
		if ok || code != "url_target_not_allowed" {
			t.Errorf("%s: ok=%v code=%q, want url_target_not_allowed", u, ok, code)
		}
	}
	for _, u := range []string{"ftp://example.com/", "file:///etc/passwd", "https://user:pw@example.com/", "not a url"} {
		_, code, ok := normalizeEndpointInput(testGuard(), endpointInput{Name: "n", URL: u})
		if ok || code != "url_must_be_http" {
			t.Errorf("%s: ok=%v code=%q, want url_must_be_http", u, ok, code)
		}
	}
}

func TestNormalizeEndpointInput_IntervalFloorAndHeaderLimits(t *testing.T) {
	ok := func(in endpointInput) (string, bool) {
		in.Name, in.URL = "n", "https://example.com"
		_, code, good := normalizeEndpointInput(testGuard(), in)
		return code, good
	}
	if code, good := ok(endpointInput{IntervalSeconds: intPtr(29)}); good || code != "invalid_interval" {
		t.Errorf("interval 29: %v %q", good, code)
	}
	if _, good := ok(endpointInput{IntervalSeconds: intPtr(30)}); !good {
		t.Error("interval 30 must be accepted")
	}
	many := map[string]string{}
	for i := 0; i < 21; i++ {
		many["X-H-"+strings.Repeat("a", i+1)] = "v"
	}
	bad := []map[string]string{
		many,
		{"Host": "evil"}, {"host": "evil"}, {"Content-Length": "1"}, {"Transfer-Encoding": "chunked"}, {"Connection": "close"},
		{"X-A\r\nX-B": "v"}, {"X-A": "v\r\nX-B: w"}, {"": "v"}, {"X A": "v"}, {"X-A": strings.Repeat("v", 2049)},
	}
	for i, h := range bad {
		if code, good := ok(endpointInput{RequestHeaders: h}); good || code != "invalid_headers" {
			t.Errorf("case %d: good=%v code=%q, want invalid_headers", i, good, code)
		}
	}
	if _, good := ok(endpointInput{RequestHeaders: map[string]string{"Authorization": "Bearer x", "X-Api-Key": "k"}}); !good {
		t.Error("ordinary headers must be accepted")
	}
}

func TestNormalizeCredentialInput_IssuerPolicy(t *testing.T) {
	base := credentialInput{KeycloakClientID: "c", Username: "u", Password: "p"}
	cases := map[string]string{
		"http://kc.example.com/realms/x": "issuer_must_be_https", // the password travels to this URL
		"https://127.0.0.1/realms/x":     "issuer_target_not_allowed",
		"https://keycloak/realms/x":      "issuer_target_not_allowed",
		"https://kc.svc.cluster.local/":  "issuer_target_not_allowed",
		"https://169.254.169.254/":       "issuer_target_not_allowed",
		"https://u:p@kc.example.com/":    "issuer_must_be_http",
		"gopher://kc.example.com/":       "issuer_must_be_http",
	}
	for issuer, want := range cases {
		in := base
		in.KeycloakIssuer = issuer
		if _, code, ok := normalizeCredentialInput(testGuard(), in); ok || code != want {
			t.Errorf("%s: ok=%v code=%q, want %q", issuer, ok, code, want)
		}
	}
	in := base
	in.KeycloakIssuer = "https://kc.example.com/realms/x"
	if _, code, ok := normalizeCredentialInput(testGuard(), in); !ok {
		t.Errorf("valid issuer refused: %q", code)
	}
}

func TestDesignInput_Validate_WebhookAndProviderTargets(t *testing.T) {
	mk := func(channel, target string) designInput {
		return designInput{Name: "n", Channel: channel, Target: json.RawMessage(target)}
	}
	bad := []designInput{
		mk("webhook", `{"url":"http://169.254.169.254/x"}`),
		mk("webhook", `{"url":"http://moses-backend:8080/api/v1/tenants"}`),
		mk("webhook", `{"url":"https://127.0.0.1/hook"}`),
		mk("webhook", `{"url":"ftp://example.com/"}`),
		mk("email", `{"address":"a@b.c","provider_url":"http://10.0.0.5/send"}`),
		mk("webhook", `{"url":"https://example.com/x","headers":{"Host":"evil"}}`),
	}
	for i, in := range bad {
		if _, _, _, _, _, code := in.validate(testGuard()); code != "target_not_allowed" && code != "invalid_target" {
			t.Errorf("case %d: code = %q, want target_not_allowed or invalid_target", i, code)
		}
	}
	good := mk("webhook", `{"url":"https://hooks.example.com/services/T000/B000/XXXX"}`)
	if _, _, _, _, _, code := good.validate(testGuard()); code != "" {
		t.Errorf("valid webhook refused: %q", code)
	}
}

func TestEndpointJSON_NeverCarriesHeaderValues(t *testing.T) {
	e := Endpoint{ID: "1", RequestHeaders: map[string]string{"X-Api-Key": "key-123456", "Authorization": "Bearer tok-abcdef"}}
	b, _ := json.Marshal(e)
	for _, leak := range []string{"key-123456", "tok-abcdef"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("response leaks a stored header value: %s", b)
		}
	}
	if !strings.Contains(string(b), "X-Api-Key") {
		t.Fatalf("header NAMES must stay visible so the form can list them: %s", b)
	}
}

func TestMergeHeaders_MaskedValueKeepsStoredSecret(t *testing.T) {
	stored := map[string]string{"X-Api-Key": "key-123456", "X-Old": "gone"}
	in := map[string]string{"X-Api-Key": secretMask, "X-New": "fresh"}
	got := mergeHeaders(in, stored)
	if got["X-Api-Key"] != "key-123456" || got["X-New"] != "fresh" {
		t.Fatalf("merge = %v", got)
	}
	if _, ok := got["X-Old"]; ok {
		t.Fatal("a header removed by the user must be dropped")
	}
	if got := mergeHeaders(map[string]string{"X-Unknown": secretMask}, stored); got["X-Unknown"] == secretMask {
		t.Fatal("the mask itself must never be stored as a value")
	}
}

func TestNotificationDesignJSON_MasksWebhookURLAndHeaders(t *testing.T) {
	d := NotificationDesign{ID: "1", Target: json.RawMessage(`{"url":"https://hooks.slack.test/services/T000/B000/SECRETTOKEN","headers":{"X-Token":"hdr-secret"},"address":"a@b.c"}`)}
	b, _ := json.Marshal(d)
	for _, leak := range []string{"SECRETTOKEN", "hdr-secret", "/services/"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("design response leaks %q: %s", leak, b)
		}
	}
	if !strings.Contains(string(b), "hooks.slack.test") || !strings.Contains(string(b), "a@b.c") {
		t.Fatalf("host and recipient should remain visible: %s", b)
	}
}

func TestMergeTarget_MaskedURLAndHeaderKeepStoredValues(t *testing.T) {
	stored := []byte(`{"url":"https://hooks.slack.test/services/T000/B000/SECRETTOKEN","headers":{"X-Token":"hdr-secret"}}`)
	in := []byte(maskedFor(stored))
	got, _ := mergeTarget(in, stored)
	var m map[string]any
	_ = json.Unmarshal(got, &m)
	if m["url"] != "https://hooks.slack.test/services/T000/B000/SECRETTOKEN" {
		t.Fatalf("masked url not restored: %v", m)
	}
	if m["headers"].(map[string]any)["X-Token"] != "hdr-secret" {
		t.Fatalf("masked header not restored: %v", m)
	}
	// A genuinely new URL replaces the stored one.
	got, _ = mergeTarget([]byte(`{"url":"https://other.example.com/h"}`), stored)
	_ = json.Unmarshal(got, &m)
	if m["url"] != "https://other.example.com/h" {
		t.Fatalf("new url not applied: %v", m)
	}
}

func maskedFor(stored []byte) string { return string(maskTarget(stored)) }

func req(source string, roles ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("{}"))
	r.SetPathValue("id", "abc")
	return r.WithContext(oidcauth.ContextWithIdentity(r.Context(), oidcauth.Identity{
		Authenticated: true, Subject: "u1", Source: source, Roles: roles,
	}))
}

func TestWriteRoutes_RefuseAgentAndHeaderTrustCallers(t *testing.T) {
	h := NewEndpointsHandler(nil, nil)
	c := NewCredentialsHandler(nil, nil)
	n := NewNotificationsHandler(nil)
	calls := map[string]http.HandlerFunc{
		"endpoint create": h.Create, "endpoint update": h.Update, "endpoint delete": h.Delete, "run check": h.RunCheck,
		"cred set": c.Set, "cred delete": c.Delete,
		"design create": n.Create, "design update": n.Update, "design delete": n.Delete, "simulate": n.Simulate,
	}
	for _, src := range []string{"moses-headers", "interapp", ""} {
		for name, fn := range calls {
			rec := httptest.NewRecorder()
			fn(rec, req(src))
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "agent_forbidden") {
				t.Errorf("%s via source %q: %d %s, want 403 agent_forbidden", name, src, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestWriteRoutes_OptionalRoleRequirement(t *testing.T) {
	t.Setenv("SENTINEL_WRITE_ROLE", "oidc-admin")
	rec := httptest.NewRecorder()
	NewEndpointsHandler(nil, nil).Delete(rec, req("session", "oidc-member"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "role_required") {
		t.Fatalf("member without the role: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEndpointCreate_EnforcesTenantEndpointCap(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	t.Setenv("SENTINEL_MAX_ENDPOINTS", "3")
	db, script := newScriptDB(t,
		queryResult{query: `SELECT EXISTS(SELECT 1 FROM profiles WHERE id = $1 AND tenant_id = $2)`,
			args: []driver.Value{"abc", "tenant-1"}, columns: []string{"exists"}, rows: [][]driver.Value{{true}}},
		queryResult{query: endpointCountQuery, args: []driver.Value{"tenant-1"}, columns: []string{"count"}, rows: [][]driver.Value{{int64(3)}}},
	)
	defer db.Close()
	body := `{"name":"n","url":"https://example.com"}`
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
	r.SetPathValue("id", "abc")
	r = r.WithContext(oidcauth.ContextWithIdentity(r.Context(), oidcauth.Identity{Authenticated: true, Subject: "u", Source: "session", Roles: []string{"oidc-admin"}}))
	h := NewEndpointsHandler(db, nil)
	h.guard = testGuard()
	rec := httptest.NewRecorder()
	h.Create(rec, r)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "endpoint_limit_reached") {
		t.Fatalf("%d %s, want 409 endpoint_limit_reached", rec.Code, rec.Body.String())
	}
	if len(script.results) != 0 {
		t.Fatalf("%d scripted queries unused", len(script.results))
	}
}
