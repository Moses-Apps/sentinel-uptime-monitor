package oidcauth

import "testing"

// The platform mints a fresh client id on every dev-track redeploy. Cookie
// names derived from it churn, the old cookies (Path=/) are never evicted and
// eventually overflow the edge's header limit. When the platform supplies a
// stable namespace the name must not depend on the client id.
func TestCookieNames_StableAcrossClientIDsWhenNamespaceSet(t *testing.T) {
	a := Config{ClientID: "client-a", CookieNamespace: "chart-1/dev"}
	b := Config{ClientID: "client-b", CookieNamespace: "chart-1/dev"}
	if a.sessionCookieName() != b.sessionCookieName() {
		t.Fatalf("session cookie name churns with the client id: %q vs %q", a.sessionCookieName(), b.sessionCookieName())
	}
	if a.sessionCookieName() == (Config{ClientID: "client-a"}).sessionCookieName() {
		t.Fatal("namespace must change the derived name relative to the client-id fallback")
	}
}

func TestCookieNames_FallBackToClientIDWithoutNamespace(t *testing.T) {
	a := Config{ClientID: "client-a"}
	b := Config{ClientID: "client-b"}
	if a.sessionCookieName() == b.sessionCookieName() {
		t.Fatal("without a namespace the name must stay derived from the client id")
	}
}

func TestConfigFromEnv_ReadsCookieNamespace(t *testing.T) {
	t.Setenv(EnvCookieNamespace, " chart-1/dev ")
	if got := ConfigFromEnv().CookieNamespace; got != "chart-1/dev" {
		t.Fatalf("CookieNamespace = %q", got)
	}
}
