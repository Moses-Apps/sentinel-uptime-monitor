package handler

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

func intPtr(n int) *int    { return &n }
func boolPtr(b bool) *bool { return &b }

func TestNormalizeEndpointInput(t *testing.T) {
	t.Run("defaults applied", func(t *testing.T) {
		v, code, ok := normalizeEndpointInput(testGuard(), endpointInput{Name: "API", URL: "https://example.com"})
		if !ok {
			t.Fatalf("expected ok, got code %q", code)
		}
		if v.method != "GET" {
			t.Errorf("method = %q, want GET", v.method)
		}
		if v.codesLiteral != "{200}" {
			t.Errorf("codes = %q, want {200}", v.codesLiteral)
		}
		if v.interval != defaultIntervalSeconds || v.timeout != defaultTimeoutSeconds {
			t.Errorf("interval/timeout = %d/%d, want %d/%d", v.interval, v.timeout, defaultIntervalSeconds, defaultTimeoutSeconds)
		}
		if !v.isEnabled {
			t.Errorf("isEnabled = false, want true (default)")
		}
		if v.bodyRegex != nil {
			t.Errorf("bodyRegex = %v, want nil", v.bodyRegex)
		}
		if v.headersJSON != "{}" {
			t.Errorf("headersJSON = %q, want {}", v.headersJSON)
		}
	})

	cases := []struct {
		name string
		in   endpointInput
		code string
	}{
		{"missing name", endpointInput{URL: "https://x.example.com"}, "name_required"},
		{"missing url", endpointInput{Name: "n"}, "url_required"},
		{"non-http url", endpointInput{Name: "n", URL: "ftp://x"}, "url_must_be_http"},
		{"bad method", endpointInput{Name: "n", URL: "https://x.example.com", Method: "FETCH"}, "invalid_method"},
		{"bad status code", endpointInput{Name: "n", URL: "https://x.example.com", ExpectedStatusCodes: []int{99}}, "invalid_status_code"},
		{"bad regex", endpointInput{Name: "n", URL: "https://x.example.com", ExpectedBodyRegex: "(unclosed"}, "invalid_body_regex"},
		{"interval too low", endpointInput{Name: "n", URL: "https://x.example.com", IntervalSeconds: intPtr(1)}, "invalid_interval"},
		{"timeout too high", endpointInput{Name: "n", URL: "https://x.example.com", TimeoutSeconds: intPtr(999)}, "invalid_timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, code, ok := normalizeEndpointInput(testGuard(), tc.in)
			if ok {
				t.Fatalf("expected failure, got ok")
			}
			if code != tc.code {
				t.Errorf("code = %q, want %q", code, tc.code)
			}
		})
	}

	t.Run("valid full input", func(t *testing.T) {
		v, _, ok := normalizeEndpointInput(testGuard(), endpointInput{
			Name: "API", URL: "http://svc.example.com/health", Method: "post",
			ExpectedStatusCodes: []int{200, 204}, ExpectedBodyRegex: "ok",
			IntervalSeconds: intPtr(30), TimeoutSeconds: intPtr(5),
			RequestHeaders: map[string]string{"Authorization": "Bearer x"},
			IsEnabled:      boolPtr(false),
		})
		if !ok {
			t.Fatal("expected ok")
		}
		if v.method != "POST" {
			t.Errorf("method = %q, want POST (upper-cased)", v.method)
		}
		if v.codesLiteral != "{200,204}" {
			t.Errorf("codes = %q, want {200,204}", v.codesLiteral)
		}
		if v.isEnabled {
			t.Errorf("isEnabled = true, want false")
		}
	})
}

func TestPGIntArrayRoundTrip(t *testing.T) {
	cases := [][]int{{200}, {200, 201, 204}, {}, {500, 502, 503}}
	for _, in := range cases {
		lit := intsToPGArray(in)
		got := parsePGIntArray(lit)
		if len(in) == 0 {
			if len(got) != 0 {
				t.Errorf("empty round-trip got %v", got)
			}
			continue
		}
		if !reflect.DeepEqual(got, in) {
			t.Errorf("round-trip %v -> %q -> %v", in, lit, got)
		}
	}
}

const ownedEndpointQuery = `SELECT e.id, e.profile_id, e.name, e.kind, e.url, e.method,
	e.expected_status_codes::text, coalesce(e.expected_body_regex, ''),
	e.interval_seconds, e.timeout_seconds, e.request_headers::text,
	e.is_enabled, e.created_at, e.updated_at
		   FROM endpoints e
		   JOIN profiles p ON p.id = e.profile_id
		  WHERE e.id = $1 AND p.tenant_id = $2`

func authenticatedEndpointRequest(t *testing.T, method, target, endpointID string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	r.SetPathValue("id", endpointID)
	return r.WithContext(oidcauth.ContextWithIdentity(r.Context(), oidcauth.Identity{
		Authenticated: true,
		Subject:       "user-1",
		Source:        "session",
		Roles:         []string{"oidc-admin"},
	}))
}

type queryResult struct {
	query   string
	args    []driver.Value
	columns []string
	rows    [][]driver.Value
}

type queryScript struct {
	t        *testing.T
	results  []queryResult
	skipArgs bool   // do not compare args (captured in lastArgs instead)
	lastArgs string // fmt of the args of the last query
	allArgs  []string
}

func (s *queryScript) pop(query string, args []driver.NamedValue) (driver.Rows, error) {
	s.t.Helper()
	if len(s.results) == 0 {
		return nil, errors.New("unexpected query: " + query)
	}
	want := s.results[0]
	s.results = s.results[1:]
	if want.query != "" && strings.Join(strings.Fields(query), " ") != strings.Join(strings.Fields(want.query), " ") {
		s.t.Errorf("query mismatch:\n got: %s\nwant: %s", query, want.query)
		return nil, errors.New("query mismatch")
	}
	gotArgs := make([]driver.Value, len(args))
	for i := range args {
		gotArgs[i] = args[i].Value
	}
	printable := make([]any, len(gotArgs))
	for i, a := range gotArgs {
		if b, ok := a.([]byte); ok {
			a = string(b)
		}
		printable[i] = a
	}
	s.lastArgs = fmt.Sprint(printable...)
	s.allArgs = append(s.allArgs, s.lastArgs)
	if !s.skipArgs && want.query != "" && !reflect.DeepEqual(gotArgs, want.args) {
		s.t.Errorf("query args = %#v, want %#v", gotArgs, want.args)
		return nil, errors.New("argument mismatch")
	}
	return &scriptRows{columns: want.columns, rows: want.rows}, nil
}

type scriptConnector struct{ script *queryScript }

func (c scriptConnector) Connect(context.Context) (driver.Conn, error) {
	return scriptConn{c.script}, nil
}
func (c scriptConnector) Driver() driver.Driver { return scriptDriver{} }

type scriptDriver struct{}

func (scriptDriver) Open(string) (driver.Conn, error) { return nil, errors.New("use connector") }

type scriptConn struct{ script *queryScript }

func (scriptConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("prepare unsupported") }
func (scriptConn) Close() error                        { return nil }
func (scriptConn) Begin() (driver.Tx, error)           { return nil, errors.New("transactions unsupported") }
func (c scriptConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.script.pop(query, args)
}

type scriptRows struct {
	columns []string
	rows    [][]driver.Value
	index   int
}

func (r *scriptRows) Columns() []string { return r.columns }
func (r *scriptRows) Close() error      { return nil }
func (r *scriptRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}

func newScriptDB(t *testing.T, results ...queryResult) (*sql.DB, *queryScript) {
	t.Helper()
	script := &queryScript{t: t, results: results}
	return sql.OpenDB(scriptConnector{script}), script
}

func ownedEndpointResult(endpointID, tenantID string, now time.Time) queryResult {
	columns := []string{"id", "profile_id", "name", "kind", "url", "method",
		"expected_status_codes", "expected_body_regex", "interval_seconds", "timeout_seconds",
		"request_headers", "is_enabled", "created_at", "updated_at"}
	return queryResult{query: ownedEndpointQuery, args: []driver.Value{endpointID, tenantID}, columns: columns,
		rows: [][]driver.Value{{endpointID, "profile-1", "API", "public", "https://example.com", "GET",
			"{200}", "", int64(60), int64(10), `{}`, true, now, now}}}
}

func TestChecksRetrievesHistoryAfterQualifiedOwnershipQuery(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	now := time.Date(2026, 7, 2, 20, 0, 0, 0, time.UTC)
	db, script := newScriptDB(t,
		ownedEndpointResult("endpoint-1", "tenant-1", now),
		queryResult{query: `SELECT c.id, c.endpoint_id, c.checked_at, c.status::text, c.status_code, c.latency_ms, coalesce(c.error, '')
			   FROM checks c WHERE c.endpoint_id = $1
			  ORDER BY c.checked_at DESC LIMIT $2`, args: []driver.Value{"endpoint-1", int64(25)},
			columns: []string{"id", "endpoint_id", "checked_at", "status", "status_code", "latency_ms", "error"},
			rows:    [][]driver.Value{{"check-1", "endpoint-1", now, "up", int64(200), int64(12), ""}}},
	)
	defer db.Close()

	rec := httptest.NewRecorder()
	NewEndpointsHandler(db, nil).Checks(rec, authenticatedEndpointRequest(t, http.MethodGet,
		"/api/v1/endpoints/endpoint-1/checks?limit=25", "endpoint-1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	if len(script.results) != 0 {
		t.Fatalf("%d expected queries were not executed", len(script.results))
	}
}

type stubCheckRunner struct {
	calledWith string
}

func (s *stubCheckRunner) CheckNow(_ context.Context, endpointID string) (CheckResult, error) {
	s.calledWith = endpointID
	return CheckResult{Status: "up", StatusCode: 200, LatencyMS: 8}, nil
}

func TestRunCheckCreatesAndReturnsManualCheckAfterQualifiedOwnershipQuery(t *testing.T) {
	t.Setenv("MOSES_TENANT_ID", "tenant-1")
	now := time.Date(2026, 7, 2, 20, 0, 0, 0, time.UTC)
	db, script := newScriptDB(t,
		ownedEndpointResult("endpoint-1", "tenant-1", now),
		queryResult{query: `SELECT c.id, c.endpoint_id, c.checked_at, c.status::text, c.status_code, c.latency_ms, coalesce(c.error, '')
		   FROM checks c WHERE c.endpoint_id = $1
		  ORDER BY c.checked_at DESC LIMIT 1`, args: []driver.Value{"endpoint-1"},
			columns: []string{"id", "endpoint_id", "checked_at", "status", "status_code", "latency_ms", "error"},
			rows:    [][]driver.Value{{"check-2", "endpoint-1", now, "up", int64(200), int64(8), ""}}},
	)
	defer db.Close()

	runner := &stubCheckRunner{}
	rec := httptest.NewRecorder()
	NewEndpointsHandler(db, runner).RunCheck(rec, authenticatedEndpointRequest(t, http.MethodPost,
		"/api/v1/endpoints/endpoint-1/check", "endpoint-1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body = %s", rec.Code, rec.Body.String())
	}
	if runner.calledWith != "endpoint-1" {
		t.Errorf("CheckNow endpoint = %q, want endpoint-1", runner.calledWith)
	}
	if len(script.results) != 0 {
		t.Fatalf("%d expected queries were not executed", len(script.results))
	}
}
