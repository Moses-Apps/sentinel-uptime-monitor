package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// buildMux must mount /health at the canonical root regardless of
// base path (the K8s probe bypasses the ingress).
func TestBuildMux_HealthCanonical(t *testing.T) {
	mux := buildMux("/apps/t/s", false, nil, nil, nil, nil)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))
	if rec.Code != 200 {
		t.Errorf("canonical /health status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "sentinel-uptime-monitor") {
		t.Errorf("/health body = %q", rec.Body.String())
	}
}

// /health is also reachable under the base-path alias.
func TestBuildMux_HealthBasePathAlias(t *testing.T) {
	mux := buildMux("/apps/t/s", false, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/health", nil))
	if rec.Code != 200 {
		t.Errorf("base-path /health status = %d, want 200", rec.Code)
	}
}

// The OpenAPI spec is served at the canonical root for platform
// discovery.
func TestBuildMux_OpenAPICanonical(t *testing.T) {
	mux := buildMux("", false, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/openapi.json", nil))
	if rec.Code != 200 {
		t.Errorf("/api/openapi.json status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "openapi") {
		t.Errorf("openapi.json body missing 'openapi' key")
	}
}

// public-info is served under MOSES_BASE_PATH and reports the OIDC flag.
func TestBuildMux_PublicInfo(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/api/v1/public-info", nil))
	if rec.Code != 200 {
		t.Errorf("public-info status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"oidc_enabled":true`) {
		t.Errorf("public-info body = %q, want oidc_enabled true", rec.Body.String())
	}
}

// The role-gated admin-area route is registered under MOSES_BASE_PATH.
// Reaching it with no Identity in context (as if OIDC were disabled and
// the route un-gated) must 403 — AdminArea independently enforces the
// app role, it does not trust the middleware alone.
func TestBuildMux_AdminAreaRegistered(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/api/v1/admin-area", nil))
	if rec.Code != 403 {
		t.Errorf("admin-area (no roles) status = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "oidc-admin") {
		t.Errorf("admin-area 403 body should name the required role, got %q", rec.Body.String())
	}
}

// The Sentinel status route is registered under MOSES_BASE_PATH and gates
// on the authenticated identity: with no Identity in context it returns 401
// (before any DB access), proving the route exists and is auth-gated.
func TestBuildMux_StatusRequiresAuth(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/api/v1/status", nil))
	if rec.Code != 401 {
		t.Errorf("status (no identity) = %d, want 401", rec.Code)
	}
}

// The endpoints-create route is now the real Lane B handler: it is registered
// and PROTECTED, so an unauthenticated caller is rejected with 401 before any
// DB access (no longer a 501 stub).
func TestBuildMux_EndpointsCreateProtected(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/apps/t/s/api/v1/profiles/abc/endpoints", nil))
	if rec.Code != 401 {
		t.Errorf("endpoints create (no identity) status = %d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "unauthenticated") {
		t.Errorf("body = %q, want unauthenticated", rec.Body.String())
	}
}

// Lane C is implemented: the notifications list route is registered and, like
// every /api/v1 route, requires an authenticated identity (401 without one).
func TestBuildMux_NotificationsRequiresAuth(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/api/v1/profiles/abc/notifications", nil))
	if rec.Code != 401 {
		t.Errorf("notifications list (no identity) = %d, want 401", rec.Code)
	}
}

// The in-app notification feed route is registered and requires auth.
func TestBuildMux_NotificationFeedRequiresAuth(t *testing.T) {
	mux := buildMux("/apps/t/s", true, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/apps/t/s/api/v1/notifications", nil))
	if rec.Code != 401 {
		t.Errorf("notification feed (no identity) = %d, want 401", rec.Code)
	}
}
