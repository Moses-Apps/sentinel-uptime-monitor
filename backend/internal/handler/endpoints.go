package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
)

// EndpointsHandler serves the PUBLIC-endpoint CRUD (altitude 3) and the
// append-only check series that Lane B's monitoring engine produces. Every
// row is reached through its profile, so it inherits the profile's
// tenant_id + owner_user_id scoping — a caller can only see or mutate
// endpoints under a profile they own.
type EndpointsHandler struct {
	db *sql.DB
}

// NewEndpointsHandler builds an EndpointsHandler.
func NewEndpointsHandler(db *sql.DB) *EndpointsHandler {
	return &EndpointsHandler{db: db}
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
	minIntervalSeconds     = 5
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
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileID := r.PathValue("id")
	if !h.ownsProfile(r, sub, profileID) {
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
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileID := r.PathValue("id")
	if !h.ownsProfile(r, sub, profileID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in endpointInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	v, code, ok := normalizeEndpointInput(in)
	if !ok {
		writeError(w, http.StatusBadRequest, code)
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
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	e, err := h.fetchOwned(r, sub, r.PathValue("id"))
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
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := h.fetchOwned(r, sub, id); errors.Is(err, sql.ErrNoRows) {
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
	v, code, ok := normalizeEndpointInput(in)
	if !ok {
		writeError(w, http.StatusBadRequest, code)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`UPDATE endpoints
		    SET name = $2, url = $3, method = $4, expected_status_codes = $5::int[],
		        expected_body_regex = $6, interval_seconds = $7, timeout_seconds = $8,
		        request_headers = $9::jsonb, is_enabled = $10, updated_at = now()
		  WHERE id = $1
		 RETURNING `+endpointCols,
		id, v.name, v.url, v.method, v.codesLiteral, v.bodyRegex,
		v.interval, v.timeout, v.headersJSON, v.isEnabled)
	e, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// Delete removes an endpoint (cascading to its checks + outages).
func (h *EndpointsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`DELETE FROM endpoints e
		  USING profiles p
		  WHERE e.profile_id = p.id
		    AND p.tenant_id = $1 AND p.owner_user_id = $2 AND e.id = $3`,
		config.SelfTenantID(), sub, r.PathValue("id"))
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
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := h.fetchOwned(r, sub, id); errors.Is(err, sql.ErrNoRows) {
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
			`SELECT id, endpoint_id, checked_at, status, status_code, latency_ms, coalesce(error, '')
			   FROM checks WHERE endpoint_id = $1 AND checked_at >= $2
			  ORDER BY checked_at DESC LIMIT $3`,
			id, since, limit)
	} else {
		rows, err = h.db.QueryContext(r.Context(),
			`SELECT id, endpoint_id, checked_at, status, status_code, latency_ms, coalesce(error, '')
			   FROM checks WHERE endpoint_id = $1
			  ORDER BY checked_at DESC LIMIT $2`,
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
	writeJSON(w, http.StatusOK, out)
}

// ownsProfile reports whether the caller owns the given profile.
func (h *EndpointsHandler) ownsProfile(r *http.Request, sub, profileID string) bool {
	var exists bool
	err := h.db.QueryRowContext(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM profiles WHERE id = $1 AND tenant_id = $2 AND owner_user_id = $3)`,
		profileID, config.SelfTenantID(), sub).Scan(&exists)
	return err == nil && exists
}

// fetchOwned loads an endpoint only if the caller owns its profile.
func (h *EndpointsHandler) fetchOwned(r *http.Request, sub, id string) (Endpoint, error) {
	row := h.db.QueryRowContext(r.Context(),
		`SELECT `+endpointCols+`
		   FROM endpoints e
		   JOIN profiles p ON p.id = e.profile_id
		  WHERE e.id = $1 AND p.tenant_id = $2 AND p.owner_user_id = $3`,
		id, config.SelfTenantID(), sub)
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
func normalizeEndpointInput(in endpointInput) (normalizedEndpoint, string, bool) {
	var v normalizedEndpoint

	v.name = strings.TrimSpace(in.Name)
	if v.name == "" {
		return v, "name_required", false
	}
	v.url = strings.TrimSpace(in.URL)
	if v.url == "" {
		return v, "url_required", false
	}
	if !strings.HasPrefix(v.url, "http://") && !strings.HasPrefix(v.url, "https://") {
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
