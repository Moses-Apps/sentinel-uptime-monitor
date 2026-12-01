package main

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/handler"
	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

// Every state-changing route must have a documented authorization decision.
// The route list is read from the router itself (buildMuxWithRoutes), so a new
// route without a decision fails this test.
//
//	writer  needs a signed-in PERSON holding the write role (SENTINEL_WRITE_ROLE,
//	        default oidc-admin); agents and members get 403
//	admin   additionally needs the oidc-admin app role (platform actions)
//	open    deliberately open to any signed-in caller, with the reason
var routeDecisions = map[string]string{
	"POST /api/v1/profiles":                             "writer",
	"PUT /api/v1/profiles/{id}":                         "writer",
	"DELETE /api/v1/profiles/{id}":                      "writer", // cascades to monitors, checks, outages, designs
	"POST /api/v1/profiles/{id}/select":                 "writer", // is_selected is tenant-shared state: it drives everyone's traffic light
	"POST /api/v1/profiles/{id}/endpoints":              "writer",
	"PUT /api/v1/endpoints/{id}":                        "writer",
	"DELETE /api/v1/endpoints/{id}":                     "writer",
	"POST /api/v1/endpoints/{id}/check":                 "writer", // outbound probe
	"PUT /api/v1/endpoints/{id}/credentials":            "writer",
	"DELETE /api/v1/endpoints/{id}/credentials":         "writer",
	"POST /api/v1/profiles/{id}/notifications":          "writer",
	"PUT /api/v1/notification-designs/{id}":             "writer",
	"DELETE /api/v1/notification-designs/{id}":          "writer",
	"POST /api/v1/profiles/{id}/notifications/simulate": "writer", // real outbound delivery
	"POST /api/v1/notifications/{id}/read":              "writer", // the feed is tenant-shared
	"POST /api/v1/profiles/{id}/actions":                "writer",
	"PUT /api/v1/actions/{id}":                          "writer",
	"DELETE /api/v1/actions/{id}":                       "writer",
	"POST /api/v1/profiles/{id}/actions/simulate":       "writer",
	"POST /api/v1/actions/{id}/approve":                 "admin",
	"POST /api/v1/actions/{id}/unapprove":               "admin",
	"POST /api/v1/profiles/{id}/notifications/preview":  "open", // renders a template, no state, no outbound request
	"/api/v1/me":          "open", // read-only identity projection
	"/api/v1/public-info": "open", // read-only public metadata
	"/api/v1/admin-area":  "open", // read-only demo, role-gated by its handler
	"/api/v1/entries":     "open", // template demo: each person's own notes
}

// session returns a handler wrapper that injects an identity.
func asIdentity(next http.Handler, id oidcauth.Identity) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(oidcauth.ContextWithIdentity(r.Context(), id)))
	})
}

// call runs the request and reports the status; a panic means the request got
// past authorization into a handler that needs a database (the test has none).
func call(h http.Handler, method, path string) (code int) {
	defer func() {
		if recover() != nil {
			code = -1
		}
	}()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader("{}")))
	return rec.Code
}

func TestEveryStateChangingRouteHasAnAuthorizationDecision(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	_, patterns := buildMuxWithRoutes("", false, handler.NewEntriesHandler(nil), nil, nil, nil)
	if len(patterns) < 30 {
		t.Fatalf("only %d routes recorded", len(patterns))
	}
	seen := map[string]bool{}
	var undecided []string
	for _, p := range patterns {
		method, path, ok := strings.Cut(p, " ")
		if !ok {
			path, method = p, "ANY"
		}
		if method == "GET" || method == "HEAD" || path == "/health" || strings.Contains(path, "openapi") || path == "/api/spec" || path == "/api/" {
			continue
		}
		key := p
		if method == "ANY" {
			key = path
		}
		seen[key] = true
		if _, ok := routeDecisions[key]; !ok {
			undecided = append(undecided, p)
		}
	}
	sort.Strings(undecided)
	if len(undecided) > 0 {
		t.Errorf("state-changing routes without an authorization decision:\n  %s", strings.Join(undecided, "\n  "))
	}
	for k := range routeDecisions {
		if !seen[k] {
			t.Errorf("decision table lists %q but the router has no such route", k)
		}
	}
}

func TestRouteDecisionsAreEnforced(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	t.Setenv("SENTINEL_WRITE_ROLE", "oidc-admin")
	mux, _ := buildMuxWithRoutes("", false, handler.NewEntriesHandler(nil), nil, nil, nil)
	member := asIdentity(mux, oidcauth.Identity{Authenticated: true, Subject: "m", Source: "session", Roles: []string{"oidc-member"}})
	admin := asIdentity(mux, oidcauth.Identity{Authenticated: true, Subject: "a", Source: "session", Roles: []string{"oidc-admin"}})
	agent := asIdentity(mux, oidcauth.Identity{Authenticated: true, Subject: "x", Source: "moses-headers", Roles: []string{"oidc-admin"}})
	for key, decision := range routeDecisions {
		if decision == "open" {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		path = strings.NewReplacer("{id}", "abc").Replace(path)
		if code := call(member, method, path); code != http.StatusForbidden {
			t.Errorf("%s: member got %d, want 403", key, code)
		}
		if code := call(agent, method, path); code != http.StatusForbidden {
			t.Errorf("%s: agent with a granted role got %d, want 403", key, code)
		}
		if code := call(admin, method, path); code == http.StatusForbidden || code == http.StatusUnauthorized {
			t.Errorf("%s: admin got %d, want to pass authorization", key, code)
		}
	}
}
