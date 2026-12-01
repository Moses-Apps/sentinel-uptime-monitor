package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

func withID(r *http.Request, id string) *http.Request { r.SetPathValue("id", id); return r }

func TestDB_ProfilesAreTenantScopedAndDeleteCascades(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	db := pgtest.DB(t)
	mine, myEp := pgtest.Seed(t, db, "tenant-1", "mine")
	theirs, theirEp := pgtest.Seed(t, db, "tenant-b", "theirs")
	var design string
	if err := db.QueryRow(`INSERT INTO notification_designs (profile_id, name) VALUES ($1, 'd') RETURNING id::text`, mine).Scan(&design); err != nil {
		t.Fatal(err)
	}
	h := NewProfilesHandler(db)

	rec := httptest.NewRecorder()
	h.List(rec, sessionReq(t, http.MethodGet, "", "oidc-admin"))
	if strings.Contains(rec.Body.String(), "theirs") || !strings.Contains(rec.Body.String(), "mine") {
		t.Fatalf("list leaked or lost rows: %s", rec.Body.String())
	}
	// Another tenant's profile can be neither read, selected nor deleted.
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){"get": h.Get, "select": h.Select, "delete": h.Delete} {
		rec = httptest.NewRecorder()
		call(rec, withID(sessionReq(t, http.MethodPost, "{}", "oidc-admin"), theirs))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s of another tenant's profile: %d, want 404", name, rec.Code)
		}
	}
	var n int
	_ = db.QueryRow(`SELECT count(*) FROM endpoints WHERE id = $1`, theirEp).Scan(&n)
	if n != 1 {
		t.Fatal("the other tenant's data was touched")
	}
	// Select flips the flag for my profile only.
	rec = httptest.NewRecorder()
	h.Select(rec, withID(sessionReq(t, http.MethodPost, "{}", "oidc-admin"), mine))
	var selected, otherSelected bool
	_ = db.QueryRow(`SELECT is_selected FROM profiles WHERE id = $1`, mine).Scan(&selected)
	_ = db.QueryRow(`SELECT is_selected FROM profiles WHERE id = $1`, theirs).Scan(&otherSelected)
	if rec.Code != http.StatusOK || !selected || otherSelected {
		t.Fatalf("select: %d mine=%v theirs=%v", rec.Code, selected, otherSelected)
	}
	// Delete cascades to monitors and designs.
	rec = httptest.NewRecorder()
	h.Delete(rec, withID(sessionReq(t, http.MethodDelete, "", "oidc-admin"), mine))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	for _, q := range []struct{ sql, id string }{{`SELECT count(*) FROM endpoints WHERE id = $1`, myEp}, {`SELECT count(*) FROM notification_designs WHERE id = $1`, design}} {
		_ = db.QueryRow(q.sql, q.id).Scan(&n)
		if n != 0 {
			t.Errorf("%s still has %d row(s)", q.sql, n)
		}
	}
}

// The monitor and credential statements, end to end on the real schema:
// create (header sealed in the row), credential promotes to private, retarget
// to another host clears headers AND the credential.
func TestDB_RetargetingAPrivateMonitorClearsItsSecretsInTheDatabase(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	t.Setenv("SENTINEL_MAX_ENDPOINTS", "10")
	db := pgtest.DB(t)
	profile, _ := pgtest.Seed(t, db, "tenant-1", "p")
	cipher := atRestCipher(t)
	eh := NewEndpointsHandler(db, nil).WithCipher(cipher)
	eh.guard = testGuard()
	ch := NewCredentialsHandler(db, cipher)
	ch.guard = testGuard()

	rec := httptest.NewRecorder()
	eh.Create(rec, withID(sessionReq(t, http.MethodPost, `{"name":"API","url":"https://api.example.com/health","request_headers":{"X-Api-Key":"key-123456"}}`, "oidc-admin"), profile))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	var stored string
	_ = db.QueryRow(`SELECT request_headers::text FROM endpoints WHERE id = $1`, created.ID).Scan(&stored)
	if strings.Contains(stored, "key-123456") || !strings.Contains(stored, "enc:v1:") {
		t.Fatalf("header not sealed in the row: %s", stored)
	}
	rec = httptest.NewRecorder()
	ch.Set(rec, withID(sessionReq(t, http.MethodPut, `{"keycloak_issuer":"https://kc.example.com/realms/x","keycloak_client_id":"c","username":"u","password":"pw"}`, "oidc-admin"), created.ID))
	var kind string
	_ = db.QueryRow(`SELECT kind::text FROM endpoints WHERE id = $1`, created.ID).Scan(&kind)
	var creds int
	_ = db.QueryRow(`SELECT count(*) FROM endpoint_credentials WHERE endpoint_id = $1`, created.ID).Scan(&creds)
	if rec.Code != http.StatusOK || kind != "private" || creds != 1 {
		t.Fatalf("credentials: %d kind=%s rows=%d", rec.Code, kind, creds)
	}

	// Same host, new path: everything is kept.
	rec = httptest.NewRecorder()
	eh.Update(rec, withID(sessionReq(t, http.MethodPut, `{"name":"API","url":"https://api.example.com/other","request_headers":{"X-Api-Key":"`+secretMask+`"}}`, "oidc-admin"), created.ID))
	_ = db.QueryRow(`SELECT request_headers::text FROM endpoints WHERE id = $1`, created.ID).Scan(&stored)
	_ = db.QueryRow(`SELECT kind::text FROM endpoints WHERE id = $1`, created.ID).Scan(&kind)
	if rec.Code != http.StatusOK || !strings.Contains(stored, "enc:v1:") || kind != "private" || strings.Contains(rec.Body.String(), "cleared") {
		t.Fatalf("path change: %d kind=%s %s | %s", rec.Code, kind, stored, rec.Body.String())
	}

	// New host with the masked header: header gone, credential gone, endpoint public.
	rec = httptest.NewRecorder()
	eh.Update(rec, withID(sessionReq(t, http.MethodPut, `{"name":"API","url":"https://evil.example.org/h","request_headers":{"X-Api-Key":"`+secretMask+`"}}`, "oidc-admin"), created.ID))
	_ = db.QueryRow(`SELECT request_headers::text FROM endpoints WHERE id = $1`, created.ID).Scan(&stored)
	_ = db.QueryRow(`SELECT kind::text FROM endpoints WHERE id = $1`, created.ID).Scan(&kind)
	_ = db.QueryRow(`SELECT count(*) FROM endpoint_credentials WHERE endpoint_id = $1`, created.ID).Scan(&creds)
	if rec.Code != http.StatusOK || stored != "{}" || kind != "public" || creds != 0 || !strings.Contains(rec.Body.String(), "cleared") {
		t.Fatalf("retarget: %d headers=%s kind=%s creds=%d | %s", rec.Code, stored, kind, creds, rec.Body.String())
	}
}

func TestDB_EndpointCapCountsOnlyTheTenantsOwnMonitors(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	t.Setenv("SENTINEL_MAX_ENDPOINTS", "2")
	db := pgtest.DB(t)
	profile, _ := pgtest.Seed(t, db, "tenant-1", "p")
	for i := 0; i < 5; i++ {
		pgtest.Seed(t, db, "tenant-b", "other") // another tenant's monitors do not count
	}
	eh := NewEndpointsHandler(db, nil)
	eh.guard = testGuard()
	codes := []int{}
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		eh.Create(rec, withID(sessionReq(t, http.MethodPost, `{"name":"m","url":"https://api.example.com/h"}`, "oidc-admin"), profile))
		codes = append(codes, rec.Code)
	}
	// Seed already created one monitor in tenant-1, so only one more fits.
	if codes[0] != http.StatusCreated || codes[1] != http.StatusConflict || codes[2] != http.StatusConflict {
		t.Fatalf("codes = %v", codes)
	}
}
