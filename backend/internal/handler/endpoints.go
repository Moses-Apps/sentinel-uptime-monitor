package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/cred"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
)

// CheckRunner triggers an immediate probe of a single endpoint and records the
// result, reconciling outage state exactly like a scheduled probe. It is
// implemented by the monitoring engine's *engine.Scheduler and injected so the
// handler package stays free of an engine import. A nil CheckRunner disables
// the manual "check now" route (it returns 503 instead of panicking).
type CheckRunner interface {
	CheckNow(ctx context.Context, endpointID string) (CheckResult, error)
}

// ErrCheckTooSoon is returned by a CheckRunner that rate-limits manual checks.
var ErrCheckTooSoon = errors.New("manual check too soon")

// CheckResult is the minimal, engine-agnostic outcome of a manual probe that
// RunCheck echoes back to the caller. It mirrors engine.Result's exported
// fields without importing the engine package.
type CheckResult struct {
	Status     string
	StatusCode int
	LatencyMS  int
	Error      string
}

// EndpointsHandler serves the PUBLIC-endpoint CRUD (altitude 3) and the
// append-only check series that Lane B's monitoring engine produces. Every
// row is reached through its profile, so it inherits the profile's tenant_id
// scoping — every authenticated user in the tenant (and the tenant-acting
// agent) can see and mutate endpoints under any profile in the shared space.
type EndpointsHandler struct {
	db      *sql.DB
	checker CheckRunner // nil ⇒ manual "check now" route is disabled (503)
	guard   *ssrf.Guard // outbound target policy applied on save
	cipher  *cred.Cipher
}

// WithCipher sets the key used to seal request-header values at rest.
func (h *EndpointsHandler) WithCipher(c *cred.Cipher) *EndpointsHandler { h.cipher = c; return h }

// NewEndpointsHandler builds an EndpointsHandler. checker backs the manual
// "check now" route; pass nil to disable it (e.g. in tests).
func NewEndpointsHandler(db *sql.DB, checker CheckRunner) *EndpointsHandler {
	return &EndpointsHandler{db: db, checker: checker, guard: ssrf.NewFromEnv()}
}

// Endpoint is the wire shape of a monitored endpoint.
type Endpoint struct {
	ID                  string            `json:"id"`
	ProfileID           string            `json:"profile_id"`
	Name                string            `json:"name"`
	Kind                string            `json:"kind"`
	URL                 string            `json:"url"`
	Method              string            `json:"method"`
	ExpectedStatusCodes []int             `json:"expected_status_codes"`
	ExpectedBodyRegex   string            `json:"expected_body_regex"`
	IntervalSeconds     int               `json:"interval_seconds"`
	TimeoutSeconds      int               `json:"timeout_seconds"`
	RequestHeaders      map[string]string `json:"request_headers"`
	IsEnabled           bool              `json:"is_enabled"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
	// Notice is set on an update that cleared stored secrets.
	Notice string `json:"notice,omitempty"`
}

// MarshalJSON hides request-header VALUES (API keys, bearer tokens): only the
// names are returned. See secrets.go.
func (e Endpoint) MarshalJSON() ([]byte, error) {
	type plain Endpoint
	p := plain(e)
	p.RequestHeaders = maskHeaders(e.RequestHeaders)
	return json.Marshal(p)
}

// Check is the wire shape of a single probe result (a `checks` row).
type Check struct {
	ID         string    `json:"id"`
	EndpointID string    `json:"endpoint_id"`
	CheckedAt  time.Time `json:"checked_at"`
	Status     string    `json:"status"`
	StatusCode *int      `json:"status_code"`
	LatencyMS  *int      `json:"latency_ms"`
	Error      string    `json:"error"`
}

type endpointInput struct {
	Name                string            `json:"name"`
	URL                 string            `json:"url"`
	Method              string            `json:"method"`
	ExpectedStatusCodes []int             `json:"expected_status_codes"`
	ExpectedBodyRegex   string            `json:"expected_body_regex"`
	IntervalSeconds     *int              `json:"interval_seconds"`
	TimeoutSeconds      *int              `json:"timeout_seconds"`
	RequestHeaders      map[string]string `json:"request_headers"`
	IsEnabled           *bool             `json:"is_enabled"`
}

const (
	defaultIntervalSeconds = 60
	defaultTimeoutSeconds  = 10
	minIntervalSeconds     = 30 // matches the scheduler floor (engine.minInterval)
	maxIntervalSeconds     = 86400
	minTimeoutSeconds      = 1
	maxTimeoutSeconds      = 120
)

var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
	http.MethodOptions: true,
}

const endpointCols = `id, profile_id, name, kind, url, method,
	expected_status_codes::text, coalesce(expected_body_regex, ''),
	interval_seconds, timeout_seconds, request_headers::text,
	is_enabled, created_at, updated_at`

const qualifiedEndpointCols = `e.id, e.profile_id, e.name, e.kind, e.url, e.method,
	e.expected_status_codes::text, coalesce(e.expected_body_regex, ''),
	e.interval_seconds, e.timeout_seconds, e.request_headers::text,
	e.is_enabled, e.created_at, e.updated_at`

// scanEndpoint scans the endpointCols projection into an Endpoint.
func scanEndpoint(s interface {
	Scan(dest ...any) error
}) (Endpoint, error) {
	var (
		e          Endpoint
		codesText  string
		bodyRegex  string
		headersTxt string
	)
	if err := s.Scan(&e.ID, &e.ProfileID, &e.Name, &e.Kind, &e.URL, &e.Method,
		&codesText, &bodyRegex, &e.IntervalSeconds, &e.TimeoutSeconds,
		&headersTxt, &e.IsEnabled, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return Endpoint{}, err
	}
	e.ExpectedStatusCodes = parsePGIntArray(codesText)
	e.ExpectedBodyRegex = bodyRegex
	e.RequestHeaders = parseJSONStringMap(headersTxt)
	if e.RequestHeaders == nil {
		e.RequestHeaders = map[string]string{}
	}
	return e, nil
}

// List returns the endpoints of a profile owned by the caller.
func (h *EndpointsHandler) List(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	profileID := r.PathValue("id")
	if !h.profileInTenant(r, profileID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT `+endpointCols+` FROM endpoints WHERE profile_id = $1 ORDER BY created_at DESC`,
		profileID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []Endpoint{}
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, out)
}

// Create inserts a new PUBLIC endpoint under a profile owned by the caller.
func (h *EndpointsHandler) Create(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	profileID := r.PathValue("id")
	if !h.profileInTenant(r, profileID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in endpointInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	v, code, ok := normalizeEndpointInput(h.guard, in)
	if !ok {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	if !h.sealHeaders(w, &v, in.RequestHeaders) {
		return
	}
	if err := h.guard.ValidateURLResolving(r.Context(), v.url); err != nil {
		writeError(w, http.StatusBadRequest, "url_target_not_allowed")
		return
	}
	var count int
	if err := h.db.QueryRowContext(r.Context(), endpointCountQuery, config.SelfTenantID()).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	if count >= maxEndpoints() {
		writeError(w, http.StatusConflict, "endpoint_limit_reached")
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`INSERT INTO endpoints
		   (profile_id, name, kind, url, method, expected_status_codes,
		    expected_body_regex, interval_seconds, timeout_seconds,
		    request_headers, is_enabled)
		 VALUES ($1, $2, 'public', $3, $4, $5::int[], $6, $7, $8, $9::jsonb, $10)
		 RETURNING `+endpointCols,
		profileID, v.name, v.url, v.method, v.codesLiteral, v.bodyRegex,
		v.interval, v.timeout, v.headersJSON, v.isEnabled)
	e, err := scanEndpoint(row)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "insert_failed")
		return
	}
	writeJSON(w, http.StatusCreated, e)
}

// Get returns a single endpoint owned (via its profile) by the caller.
func (h *EndpointsHandler) Get(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	e, err := h.fetchOwned(r, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// Update mutates an endpoint owned (via its profile) by the caller.
func (h *EndpointsHandler) Update(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, err := h.fetchOwned(r, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	var in endpointInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	// The API never returns stored header values; a masked value in the
	// submitted map means "keep the stored one".
	// Secrets are bound to their destination: a new scheme/host/port drops the
	// stored header values, and a private monitor loses its credentials.
	newURL := strings.TrimSpace(in.URL)
	storedHeaders, oerr := cred.OpenMap(h.cipher, existing.RequestHeaders)
	if oerr != nil {
		writeError(w, http.StatusServiceUnavailable, "encryption_unavailable")
		return
	}
	var cleared bool
	in.RequestHeaders, cleared = retargetHeaders(existing.URL, newURL, in.RequestHeaders, storedHeaders)
	kind := existing.Kind
	if kind == "private" && !ssrf.SameOrigin(existing.URL, newURL) {
		if err := h.db.QueryRowContext(r.Context(),
			`DELETE FROM endpoint_credentials WHERE endpoint_id = $1 RETURNING id`, id).Scan(new(string)); err != nil && !errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusInternalServerError, "update_failed")
			return
		}
		kind, cleared = "public", true
	}
	v, code, ok := normalizeEndpointInput(h.guard, in)
	if !ok {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	if !h.sealHeaders(w, &v, in.RequestHeaders) {
		return
	}
	if err := h.guard.ValidateURLResolving(r.Context(), v.url); err != nil {
		writeError(w, http.StatusBadRequest, "url_target_not_allowed")
		return
	}

	row := h.db.QueryRowContext(r.Context(), updateEndpointQuery,
		id, v.name, v.url, v.method, v.codesLiteral, v.bodyRegex,
		v.interval, v.timeout, v.headersJSON, v.isEnabled, kind)
	e, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	if cleared {
		e.Notice = clearedNotice
	}
	writeJSON(w, http.StatusOK, e)
}

// sealHeaders replaces the DB-bound header JSON with its encrypted form. With
// no key and at least one header value the request is refused: secrets are
// never stored in plaintext.
func (h *EndpointsHandler) sealHeaders(w http.ResponseWriter, v *normalizedEndpoint, headers map[string]string) bool {
	sealed, err := cred.SealMap(h.cipher, headers)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "encryption_unavailable")
		return false
	}
	b, err := json.Marshal(sealed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_headers")
		return false
	}
	v.headersJSON = string(b)
	return true
}

// Delete removes an endpoint (cascading to its checks + outages).
func (h *EndpointsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`DELETE FROM endpoints e
		  USING profiles p
		  WHERE e.profile_id = p.id
		    AND p.tenant_id = $1 AND e.id = $2`,
		config.SelfTenantID(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Checks returns the probe history for an endpoint owned by the caller,
// newest first. Optional query params: `since` (RFC3339 timestamp) bounds the
// window; `limit` (default 200, max 1000) caps the row count for sparklines.
func (h *EndpointsHandler) Checks(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, err := h.fetchOwned(r, id); errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}

	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
			if limit > 1000 {
				limit = 1000
			}
		}
	}

	var (
		rows *sql.Rows
		err  error
	)
	if sinceStr := r.URL.Query().Get("since"); sinceStr != "" {
		since, perr := time.Parse(time.RFC3339, sinceStr)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid_since")
			return
		}
		rows, err = h.db.QueryContext(r.Context(),
			`SELECT c.id, c.endpoint_id, c.checked_at, c.status::text, c.status_code, c.latency_ms, coalesce(c.error, '')
			   FROM checks c WHERE c.endpoint_id = $1 AND c.checked_at >= $2
			  ORDER BY c.checked_at DESC LIMIT $3`,
			id, since, limit)
	} else {
		rows, err = h.db.QueryContext(r.Context(),
			`SELECT c.id, c.endpoint_id, c.checked_at, c.status::text, c.status_code, c.latency_ms, coalesce(c.error, '')
			   FROM checks c WHERE c.endpoint_id = $1
			  ORDER BY c.checked_at DESC LIMIT $2`,
			id, limit)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []Check{}
	for rows.Next() {
		var c Check
		if err := rows.Scan(&c.ID, &c.EndpointID, &c.CheckedAt, &c.Status,
			&c.StatusCode, &c.LatencyMS, &c.Error); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_failed")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// RunCheck triggers an immediate probe of an endpoint owned by the caller,
// records the result through the monitoring engine (so it appears in the
// subsequent GET .../checks history and updates the outage/traffic-light
// state), and returns the freshly recorded check. The frontend "check now"
// button POSTs here. It NEVER 404s for an existing endpoint.
func (h *EndpointsHandler) RunCheck(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, err := h.fetchOwned(r, id); errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}

	if h.checker == nil {
		// No engine wired (e.g. tests / degraded boot): fail clearly rather
		// than panicking on a nil interface.
		writeError(w, http.StatusServiceUnavailable, "check_unavailable")
		return
	}
	if _, err := h.checker.CheckNow(r.Context(), id); err != nil {
		if errors.Is(err, ErrCheckTooSoon) {
			w.Header().Set("Retry-After", "10")
			writeError(w, http.StatusTooManyRequests, "check_too_soon")
			return
		}
		writeError(w, http.StatusInternalServerError, "check_failed")
		return
	}

	// Echo the just-recorded check (newest row for this endpoint). A concurrent
	// scheduled probe could in theory beat ours to "newest", but either row is a
	// valid, freshly recorded check — the manual trigger's contract is "a check
	// ran and is now in the history", which holds regardless.
	row := h.db.QueryRowContext(r.Context(),
		`SELECT c.id, c.endpoint_id, c.checked_at, c.status::text, c.status_code, c.latency_ms, coalesce(c.error, '')
		   FROM checks c WHERE c.endpoint_id = $1
		  ORDER BY c.checked_at DESC LIMIT 1`, id)
	var c Check
	if err := row.Scan(&c.ID, &c.EndpointID, &c.CheckedAt, &c.Status,
		&c.StatusCode, &c.LatencyMS, &c.Error); err != nil {
		// The probe ran and persisted; we just couldn't read it back. Still a
		// success from the caller's perspective.
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "recorded"})
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// maxEndpoints is the per-deployment cap on monitors (SENTINEL_MAX_ENDPOINTS,
// default 100): with the 30 s interval floor it bounds the outbound request
// rate of the whole app.
func maxEndpoints() int {
	if n, err := strconv.Atoi(os.Getenv("SENTINEL_MAX_ENDPOINTS")); err == nil && n > 0 {
		return n
	}
	return 100
}

const updateEndpointQuery = `UPDATE endpoints
		    SET name = $2, url = $3, method = $4, expected_status_codes = $5::int[],
		        expected_body_regex = $6, interval_seconds = $7, timeout_seconds = $8,
		        request_headers = $9::jsonb, is_enabled = $10, kind = $11, updated_at = now()
		  WHERE id = $1
		 RETURNING ` + endpointCols

// endpointCountQuery counts a tenant's monitors for the per-tenant cap.
const endpointCountQuery = `SELECT count(*) FROM endpoints e JOIN profiles p ON p.id = e.profile_id WHERE p.tenant_id = $1`

// profileInTenant reports whether the given profile exists in the shared
// tenant space.
func (h *EndpointsHandler) profileInTenant(r *http.Request, profileID string) bool {
	var exists bool
	err := h.db.QueryRowContext(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM profiles WHERE id = $1 AND tenant_id = $2)`,
		profileID, config.SelfTenantID()).Scan(&exists)
	return err == nil && exists
}

// fetchOwned loads an endpoint that belongs to a profile in the shared tenant
// space.
func (h *EndpointsHandler) fetchOwned(r *http.Request, id string) (Endpoint, error) {
	row := h.db.QueryRowContext(r.Context(),
		`SELECT `+qualifiedEndpointCols+`
		   FROM endpoints e
		   JOIN profiles p ON p.id = e.profile_id
		  WHERE e.id = $1 AND p.tenant_id = $2`,
		id, config.SelfTenantID())
	return scanEndpoint(row)
}

// normalizedEndpoint is the validated, DB-ready form of an endpointInput.
type normalizedEndpoint struct {
	name         string
	url          string
	method       string
	codesLiteral string // Postgres int[] literal, e.g. "{200,201}"
	bodyRegex    any    // string or nil
	interval     int
	timeout      int
	headersJSON  string // JSON object literal for ::jsonb
	isEnabled    bool
}

// normalizeEndpointInput validates and defaults an endpointInput. On failure
// it returns the error code and ok=false.
func normalizeEndpointInput(g *ssrf.Guard, in endpointInput) (normalizedEndpoint, string, bool) {
	var v normalizedEndpoint

	v.name = strings.TrimSpace(in.Name)
	if v.name == "" {
		return v, "name_required", false
	}
	v.url = strings.TrimSpace(in.URL)
	if v.url == "" {
		return v, "url_required", false
	}
	if err := g.ValidateURL(v.url); err != nil {
		if errors.Is(err, ssrf.ErrBlocked) {
			return v, "url_target_not_allowed", false
		}
		return v, "url_must_be_http", false
	}

	v.method = strings.ToUpper(strings.TrimSpace(in.Method))
	if v.method == "" {
		v.method = http.MethodGet
	}
	if !allowedMethods[v.method] {
		return v, "invalid_method", false
	}

	codes := in.ExpectedStatusCodes
	if len(codes) == 0 {
		codes = []int{200}
	}
	for _, c := range codes {
		if c < 100 || c > 599 {
			return v, "invalid_status_code", false
		}
	}
	v.codesLiteral = intsToPGArray(codes)

	if regex := strings.TrimSpace(in.ExpectedBodyRegex); regex != "" {
		if _, err := regexp.Compile(regex); err != nil {
			return v, "invalid_body_regex", false
		}
		v.bodyRegex = regex
	} else {
		v.bodyRegex = nil
	}

	v.interval = defaultIntervalSeconds
	if in.IntervalSeconds != nil {
		v.interval = *in.IntervalSeconds
	}
	if v.interval < minIntervalSeconds || v.interval > maxIntervalSeconds {
		return v, "invalid_interval", false
	}

	v.timeout = defaultTimeoutSeconds
	if in.TimeoutSeconds != nil {
		v.timeout = *in.TimeoutSeconds
	}
	if v.timeout < minTimeoutSeconds || v.timeout > maxTimeoutSeconds {
		return v, "invalid_timeout", false
	}

	headers := in.RequestHeaders
	if headers == nil {
		headers = map[string]string{}
	}
	if !validHeaders(headers) {
		return v, "invalid_headers", false
	}
	hj, err := json.Marshal(headers)
	if err != nil {
		return v, "invalid_headers", false
	}
	v.headersJSON = string(hj)

	v.isEnabled = true
	if in.IsEnabled != nil {
		v.isEnabled = *in.IsEnabled
	}
	return v, "", true
}

// intsToPGArray renders a slice as a Postgres array literal: {200,201}.
func intsToPGArray(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// parsePGIntArray parses a Postgres int-array text literal "{200,201}".
func parsePGIntArray(s string) []int {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	out := []int{}
	if s == "" {
		return out
	}
	for _, part := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// parseJSONStringMap parses a JSON object of string→string (request_headers).
func parseJSONStringMap(s string) map[string]string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}
