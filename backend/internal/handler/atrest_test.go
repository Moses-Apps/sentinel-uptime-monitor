package handler

import (
	"bytes"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/cred"
)

func atRestCipher(t *testing.T) *cred.Cipher {
	t.Helper()
	c, err := cred.NewCipher(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const createBody = `{"name":"API","url":"https://api.example.com/health","request_headers":{"X-Api-Key":"key-123456"}}`

func profileAndCount(cnt int64) []queryResult {
	return []queryResult{
		{columns: []string{"exists"}, rows: [][]driver.Value{{true}}},
		{columns: []string{"count"}, rows: [][]driver.Value{{cnt}}},
	}
}

func insertedRow(now time.Time) queryResult {
	return queryResult{columns: []string{"id", "profile_id", "name", "kind", "url", "method", "expected_status_codes", "expected_body_regex", "interval_seconds", "timeout_seconds", "request_headers", "is_enabled", "created_at", "updated_at"},
		rows: [][]driver.Value{{"e1", "profile-1", "API", "public", "https://api.example.com/health", "GET", "{200}", "", int64(60), int64(10), `{}`, true, now, now}}}
}

func TestCreate_HeaderValuesAreSealedBeforeTheyReachTheDatabase(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	now := time.Now()
	db, script := newScriptDB(t, append(profileAndCount(0), insertedRow(now))...)
	defer db.Close()
	script.skipArgs = true
	h := NewEndpointsHandler(db, nil).WithCipher(atRestCipher(t))
	h.guard = testGuard()
	rec := httptest.NewRecorder()
	h.Create(rec, sessionReq(t, http.MethodPost, createBody, "oidc-admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	all := strings.Join(script.allArgs, "\n")
	if strings.Contains(all, "key-123456") || !strings.Contains(all, "enc:v1:") {
		t.Fatalf("plaintext header value reached the database: %s", all)
	}
}

func TestCreate_WithoutKeyRefusesToStoreSecretsAndSaysSo(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	db, _ := newScriptDB(t, profileAndCount(0)...)
	defer db.Close()
	h := NewEndpointsHandler(db, nil)
	h.guard = testGuard()
	rec := httptest.NewRecorder()
	h.Create(rec, sessionReq(t, http.MethodPost, createBody, "oidc-admin"))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "encryption_unavailable") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// No secrets, no key needed.
	db2, _ := newScriptDB(t, append(profileAndCount(0), insertedRow(time.Now()))...)
	defer db2.Close()
	h2 := NewEndpointsHandler(db2, nil)
	h2.guard = testGuard()
	rec = httptest.NewRecorder()
	h2.Create(rec, sessionReq(t, http.MethodPost, `{"name":"API","url":"https://api.example.com/health"}`, "oidc-admin"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("a monitor without secrets needs no key: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDesignCreate_WebhookURLAndHeadersAreSealed_AndRefusedWithoutKey(t *testing.T) {
	body := `{"name":"n","channel":"webhook","target":{"url":"https://hooks.example.com/services/T/B/TOKEN","headers":{"X-Token":"hdr-secret"}}}`
	designRow := queryResult{columns: []string{"id", "profile_id", "name", "channel", "subject_template", "body_template", "trigger_on", "target", "is_enabled", "created_at", "updated_at"},
		rows: [][]driver.Value{{"d1", "p1", "n", "webhook", "", "", "both", []byte(`{}`), true, time.Now(), time.Now()}}}
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	db, script := newScriptDB(t, queryResult{columns: []string{"name"}, rows: [][]driver.Value{{"profile"}}}, designRow)
	defer db.Close()
	script.skipArgs = true
	h := NewNotificationsHandler(db).WithCipher(atRestCipher(t))
	h.guard = testGuard()
	rec := httptest.NewRecorder()
	h.Create(rec, sessionReq(t, http.MethodPost, body, "oidc-admin"))
	all := strings.Join(script.allArgs, "\n")
	if rec.Code != http.StatusCreated || strings.Contains(all, "TOKEN") || strings.Contains(all, "hdr-secret") || !strings.Contains(all, "enc:v1:") {
		t.Fatalf("%d %s | args: %s", rec.Code, rec.Body.String(), all)
	}
	db2, _ := newScriptDB(t, queryResult{columns: []string{"name"}, rows: [][]driver.Value{{"profile"}}})
	defer db2.Close()
	h2 := NewNotificationsHandler(db2)
	h2.guard = testGuard()
	rec = httptest.NewRecorder()
	h2.Create(rec, sessionReq(t, http.MethodPost, body, "oidc-admin"))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "encryption_unavailable") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
