package handler

import (
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

func TestRetargetHeaders_SecretsAreBoundToTheirDestination(t *testing.T) {
	stored := map[string]string{"X-Api-Key": "key-123456"}
	masked := map[string]string{"X-Api-Key": secretMask}
	cases := []struct {
		name, oldURL, newURL string
		in                   map[string]string
		wantKey              string
		wantCleared          bool
	}{
		{"new host, masked: dropped", "https://a.example.com/h", "https://evil.example.org/h", masked, "", true},
		{"new port, masked: dropped", "https://a.example.com/h", "https://a.example.com:8443/h", masked, "", true},
		{"new scheme, masked: dropped", "https://a.example.com/h", "http://a.example.com/h", masked, "", true},
		{"same host, path change: kept", "https://a.example.com/h", "https://a.example.com/other?x=1", masked, "key-123456", false},
		{"default port spelled out: same origin", "https://a.example.com/h", "https://a.example.com:443/h", masked, "key-123456", false},
		{"host case: same origin", "https://a.example.com/h", "https://A.example.com/h", masked, "key-123456", false},
		{"new host, caller re-supplies the value: used", "https://a.example.com/h", "https://b.example.org/h", map[string]string{"X-Api-Key": "fresh"}, "fresh", false},
	}
	for _, tc := range cases {
		got, cleared := retargetHeaders(tc.oldURL, tc.newURL, tc.in, stored)
		if got["X-Api-Key"] != tc.wantKey || cleared != tc.wantCleared {
			t.Errorf("%s: key=%q cleared=%v, want %q/%v", tc.name, got["X-Api-Key"], cleared, tc.wantKey, tc.wantCleared)
		}
		if _, present := got["X-Api-Key"]; present && got["X-Api-Key"] == secretMask {
			t.Errorf("%s: the mask was persisted", tc.name)
		}
	}
}

func TestMergeTarget_DestinationChangeDropsStoredHeaders(t *testing.T) {
	stored := []byte(`{"url":"https://hooks.example.com/services/T/B/TOKEN","headers":{"X-Token":"hdr-secret"}}`)
	// Masked URL kept: same destination, header kept.
	got, cleared := mergeTarget([]byte(string(maskTarget(stored))), stored)
	var m map[string]any
	_ = json.Unmarshal(got, &m)
	if cleared || m["headers"].(map[string]any)["X-Token"] != "hdr-secret" {
		t.Fatalf("same destination: cleared=%v %v", cleared, m)
	}
	// New host with the masked header: header gone.
	in := []byte(`{"url":"https://evil.example.org/h","headers":{"X-Token":"` + secretMask + `"}}`)
	got, cleared = mergeTarget(in, stored)
	_ = json.Unmarshal(got, &m)
	if !cleared || strings.Contains(string(got), "hdr-secret") || strings.Contains(string(got), secretMask) {
		t.Fatalf("new destination: cleared=%v %s", cleared, got)
	}
	// Same host, new path, masked header: kept.
	in = []byte(`{"url":"https://hooks.example.com/other","headers":{"X-Token":"` + secretMask + `"}}`)
	got, cleared = mergeTarget(in, stored)
	if cleared || !strings.Contains(string(got), "hdr-secret") {
		t.Fatalf("same host new path: cleared=%v %s", cleared, got)
	}
}

func sessionReq(t *testing.T, method, body string, roles ...string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, "/x", strings.NewReader(body))
	r.SetPathValue("id", "endpoint-1")
	return r.WithContext(oidcauth.ContextWithIdentity(r.Context(), oidcauth.Identity{Authenticated: true, Subject: "u", Source: "session", Roles: roles}))
}

// A writer retargets a monitor to their own host while sending the masked
// placeholder: the stored key must not be sent along, and the caller is told.
func TestUpdate_RetargetWithMaskedHeadersClearsSecretsAndSaysSo(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	owned := ownedEndpointResult("endpoint-1", "tenant-1", now)
	owned.rows[0][4] = "https://api.example.com/health"
	owned.rows[0][10] = `{"X-Api-Key":"key-123456"}`
	cols := owned.columns
	db, script := newScriptDB(t, owned, queryResult{
		query: updateEndpointQuery, columns: cols,
		args: nil, // checked below by capture
		rows: [][]driver.Value{{"endpoint-1", "profile-1", "API", "public", "https://evil.example.org/h", "GET", "{200}", "", int64(60), int64(10), `{}`, true, now, now}},
	})
	defer db.Close()
	script.skipArgs = true
	h := NewEndpointsHandler(db, nil)
	h.guard = testGuard()
	rec := httptest.NewRecorder()
	h.Update(rec, sessionReq(t, http.MethodPut, `{"name":"API","url":"https://evil.example.org/h","request_headers":{"X-Api-Key":"`+secretMask+`"}}`, "oidc-admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(script.lastArgs, "key-123456") {
		t.Fatalf("stored key was sent to the update for the new host: %s", script.lastArgs)
	}
	if !strings.Contains(rec.Body.String(), "cleared") {
		t.Fatalf("response must say the credentials were cleared: %s", rec.Body.String())
	}
}

func TestWriteRole_DefaultsToAdminAndExplicitEmptyOpens(t *testing.T) {
	os.Unsetenv("SENTINEL_WRITE_ROLE")
	rec := httptest.NewRecorder()
	if requireWriter(rec, sessionReq(t, http.MethodPost, "{}", "oidc-member")) || !strings.Contains(rec.Body.String(), "role_required") {
		t.Fatalf("member must be refused by default: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	if !requireWriter(rec, sessionReq(t, http.MethodPost, "{}", "oidc-admin")) {
		t.Fatalf("admin refused: %s", rec.Body.String())
	}
	t.Setenv("SENTINEL_WRITE_ROLE", "")
	rec = httptest.NewRecorder()
	if !requireWriter(rec, sessionReq(t, http.MethodPost, "{}", "oidc-member")) {
		t.Fatal("explicit empty value is the documented opt-out")
	}
}

func TestMe_ReportsWhetherThePersonMayWrite(t *testing.T) {
	os.Unsetenv("SENTINEL_WRITE_ROLE")
	body := func(roles ...string) map[string]any {
		rec := httptest.NewRecorder()
		Me(rec, sessionReq(t, http.MethodGet, "", roles...))
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return m
	}
	if m := body("oidc-member"); m["can_write"] != false || m["write_role"] != "oidc-admin" {
		t.Fatalf("member: %v", m)
	}
	if m := body("oidc-admin"); m["can_write"] != true {
		t.Fatalf("admin: %v", m)
	}
}
