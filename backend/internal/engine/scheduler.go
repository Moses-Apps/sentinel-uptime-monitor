package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/cred"
	"github.com/moses-platform/fullstack-oidc/internal/notify"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

const (
	// tickInterval is how often the control loop wakes to look for due
	// endpoints. It bounds scheduling granularity, NOT probe frequency — each
	// endpoint is still probed on its own interval_seconds.
	tickInterval = 1 * time.Second
	// maxConcurrentProbes bounds in-flight HTTP probes so a large fleet (or a
	// batch of slow endpoints) can't exhaust sockets/goroutines.
	maxConcurrentProbes = 16
	// minInterval is the floor applied to a (mis)configured interval_seconds so
	// a zero/negative value never busy-loops.
	// 30 s keeps one monitor from being used as a request flood and bounds the
	// fleet's outbound rate; the API enforces the same floor on save.
	minInterval = 30 * time.Second
	// tokenSkew is subtracted from a token's expires_in before caching it, so a
	// token is refreshed slightly early rather than used a beat after it lapses.
	tokenSkew = 30 * time.Second
)

// Scheduler probes every enabled endpoint on its own interval and persists the
// results. It is non-blocking (the control loop dispatches to a bounded worker
// pool), de-duplicates in-flight probes per endpoint, and is resilient to
// restarts: open outages live in the database, so an outage that was open
// before a restart keeps its original started_at and continues to age.
type Scheduler struct {
	db       *sql.DB
	client   *http.Client
	cipher   *cred.Cipher // opens private-endpoint passwords; nil ⇒ no encryption key
	guard    *ssrf.Guard
	now      func() time.Time
	notifier transitionSink // nil = transitions are not notified

	hosts *hostLimiter // per-target-host concurrency cap
	gate  *checkGate   // manual "check now" rate limit per endpoint

	sem      chan struct{}
	mu       sync.Mutex
	nextDue  map[string]time.Time // endpoint id → earliest next probe time
	inFlight map[string]bool      // endpoint id → probe currently running
}

// NewScheduler builds a Scheduler over db. The HTTP client has no global
// timeout — each probe applies its own per-endpoint timeout via context — but
// caps redirects and idle connections so it behaves well against many hosts.
//
// cipher decrypts private-endpoint credentials at probe time; pass nil when no
// SENTINEL_CRED_KEY is configured (dev) — private endpoints then report DOWN
// with a clear "credential encryption unavailable" reason instead of crashing.
func NewScheduler(db *sql.DB, cipher *cred.Cipher) *Scheduler {
	return NewSchedulerWithGuard(db, cipher, ssrf.NewFromEnv())
}

// NewSchedulerWithGuard is NewScheduler with an explicit outbound policy. The
// client refuses non-public targets at connect time, validates every redirect
// hop and ignores proxy environment variables (see package ssrf).
func NewSchedulerWithGuard(db *sql.DB, cipher *cred.Cipher, guard *ssrf.Guard) *Scheduler {
	return &Scheduler{
		db:       db,
		cipher:   cipher,
		guard:    guard,
		client:   guard.Client(),
		hosts:    newHostLimiter(maxProbesPerHost),
		gate:     newCheckGate(minManualCheckGap),
		now:      time.Now,
		sem:      make(chan struct{}, maxConcurrentProbes),
		nextDue:  make(map[string]time.Time),
		inFlight: make(map[string]bool),
	}
}

// Start launches the control loop in its own goroutine and returns. The loop
// stops when ctx is cancelled. Call once at boot.
func (s *Scheduler) Start(ctx context.Context) {
	s.reconcile(ctx)
	go s.run(ctx)
}

// reconcile logs the open-outage state inherited from before this process
// started. The outages table is the durable source of truth, so there is
// nothing to repair — but surfacing the count makes restart behaviour visible
// and confirms the engine picked up where it left off.
func (s *Scheduler) reconcile(ctx context.Context) {
	var open int
	if err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM outages WHERE is_open`).Scan(&open); err != nil {
		log.Printf("engine: reconcile failed: %v", err)
		return
	}
	log.Printf("engine: reconciled %d open outage(s) from previous run", open)
}

func (s *Scheduler) run(ctx context.Context) {
	log.Println("engine: scheduler started")
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Println("engine: scheduler stopped")
			return
		case <-ticker.C:
			s.dispatchDue(ctx)
		}
	}
}

// dispatchDue loads enabled endpoints and starts a probe for each one whose
// next-due time has passed and which is not already being probed.
func (s *Scheduler) dispatchDue(ctx context.Context) {
	specs, err := s.loadEnabled(ctx)
	if err != nil {
		log.Printf("engine: load endpoints failed: %v", err)
		return
	}
	now := s.now()

	// Forget bookkeeping for endpoints that no longer exist / are disabled.
	live := make(map[string]bool, len(specs))
	for i := range specs {
		live[specs[i].spec.ID] = true
	}
	s.mu.Lock()
	for id := range s.nextDue {
		if !live[id] {
			delete(s.nextDue, id)
		}
	}
	s.mu.Unlock()

	for i := range specs {
		es := specs[i]
		s.mu.Lock()
		due, seen := s.nextDue[es.spec.ID]
		busy := s.inFlight[es.spec.ID]
		if busy || (seen && now.Before(due)) {
			s.mu.Unlock()
			continue
		}
		host := hostOf(es.spec.URL)
		if !s.hosts.acquire(host) {
			// Target host is at its concurrency cap: try again next tick.
			s.mu.Unlock()
			continue
		}
		s.inFlight[es.spec.ID] = true
		s.nextDue[es.spec.ID] = now.Add(es.interval)
		s.mu.Unlock()

		go func() {
			defer s.hosts.release(host)
			s.runProbe(ctx, es)
		}()
	}
}

// runProbe acquires a worker slot, probes, persists, and clears the in-flight
// flag. It is launched as its own goroutine so the control loop never blocks.
//
// A PRIVATE endpoint is authenticated first: a Keycloak token is resolved (from
// cache or freshly minted) and attached as `Authorization: Bearer`. An auth
// failure short-circuits to a DOWN Result with a non-secret reason, persisted
// through the exact same checks/outages path as a public probe — so the
// traffic light and notifications treat it identically.
func (s *Scheduler) runProbe(ctx context.Context, es endpointSpec) {
	spec := es.spec
	defer func() {
		s.mu.Lock()
		delete(s.inFlight, spec.ID)
		s.mu.Unlock()
	}()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return
	}

	var res Result
	if es.secretErr != nil {
		if perr := s.persist(ctx, spec.ID, secretFailure()); perr != nil {
			log.Printf("engine: persist check for endpoint %s failed: %v", spec.ID, perr)
		}
		return
	}
	if es.auth != nil {
		token, err := s.ensureToken(ctx, es.auth)
		if err != nil {
			// Authentication failed: record DOWN with a clear, non-secret reason.
			res = Result{Status: status.Down, Error: "authentication failed: " + err.Error()}
			if perr := s.persist(ctx, spec.ID, res); perr != nil {
				log.Printf("engine: persist check for endpoint %s failed: %v", spec.ID, perr)
			}
			return
		}
		spec.RequestHeaders = withBearer(spec.RequestHeaders, token)
	}

	res = s.guardedProbe(ctx, spec)
	if err := s.persist(ctx, spec.ID, res); err != nil {
		log.Printf("engine: persist check for endpoint %s failed: %v", spec.ID, err)
	}
}

// guardedProbe validates the stored URL against the current outbound policy
// (rows saved before a policy tightening are refused too) and then probes it
// through the guarded client.
func (s *Scheduler) guardedProbe(ctx context.Context, spec Spec) Result {
	if err := s.guard.ValidateURL(spec.URL); err != nil {
		return Decide(spec, 0, nil, ssrf.ErrBlocked)
	}
	return probe(ctx, s.client, spec, s.now)
}

// hostOf returns the lower-cased host of a URL ("" when unparseable).
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// withBearer returns a copy of headers with an Authorization: Bearer header
// added. It copies rather than mutates so the shared spec map is never altered,
// and never logs the token.
func withBearer(headers map[string]string, token string) map[string]string {
	out := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		out[k] = v
	}
	out["Authorization"] = "Bearer " + token
	return out
}

// privateAuth is the resolved credential context for one private endpoint.
type privateAuth struct {
	credID     string
	issuer     string
	clientID   string
	username   string
	ciphertext []byte
	nonce      []byte
}

// endpointSpec couples a probe Spec with its scheduling interval and, for
// private endpoints, the credential context needed to authenticate.
type endpointSpec struct {
	spec      Spec
	interval  time.Duration
	auth      *privateAuth // nil for public endpoints
	secretErr error        // stored header secrets could not be opened
}

// openSpec decrypts the stored request-header values of a spec.
func (s *Scheduler) openSpec(es *endpointSpec) {
	opened, err := cred.OpenMap(s.cipher, es.spec.RequestHeaders)
	if err != nil {
		es.secretErr = errors.New("credential encryption unavailable")
		es.spec.RequestHeaders = nil // never use (or leak) sealed values
		return
	}
	es.spec.RequestHeaders = opened
}

// secretFailure is the DOWN result for an endpoint whose stored header
// secrets cannot be opened (no key / wrong key).
func secretFailure() Result {
	return Result{Status: status.Down, Error: "credential encryption unavailable"}
}

// ErrEndpointNotFound is returned by CheckNow/loadOne when no endpoint with the
// requested id exists.
var ErrEndpointNotFound = errors.New("endpoint not found")

// ErrCheckTooSoon is returned by CheckNow when the endpoint was manually
// checked less than minManualCheckGap ago.
var ErrCheckTooSoon = errors.New("manual check too soon")

// specCols is the endpoint+credential projection shared by loadEnabled (many
// rows) and loadOne (one row). expected_status_codes (INTEGER[]) and
// request_headers (JSONB) are read as text and parsed in Go to stay free of
// array/json driver dependencies; a private endpoint's credential columns are
// LEFT-JOINed and parsed into endpointSpec.auth.
const specCols = `e.id, e.url, e.method, e.expected_status_codes::text,
	coalesce(e.expected_body_regex, ''), e.interval_seconds,
	e.timeout_seconds, e.request_headers::text, e.kind,
	c.id, coalesce(c.keycloak_issuer, ''), coalesce(c.keycloak_client_id, ''),
	coalesce(c.username, ''), c.secret_ciphertext, c.secret_nonce`

// scanSpecRow scans the specCols projection into an endpointSpec. It accepts
// both *sql.Rows and *sql.Row so loadEnabled and loadOne share one decoder.
func scanSpecRow(sc interface{ Scan(dest ...any) error }) (endpointSpec, error) {
	var (
		id, url, method, codesText, bodyRegex, headersText, kind string
		intervalSec, timeoutSec                                  int
		credID                                                   sql.NullString
		issuer, clientID, username                               string
		ciphertext, nonce                                        []byte
	)
	if err := sc.Scan(&id, &url, &method, &codesText, &bodyRegex,
		&intervalSec, &timeoutSec, &headersText, &kind,
		&credID, &issuer, &clientID, &username, &ciphertext, &nonce); err != nil {
		return endpointSpec{}, err
	}
	interval := time.Duration(intervalSec) * time.Second
	if interval < minInterval {
		interval = minInterval
	}
	es := endpointSpec{
		spec: Spec{
			ID:                  id,
			URL:                 url,
			Method:              method,
			ExpectedStatusCodes: parseIntArray(codesText),
			ExpectedBodyRegex:   bodyRegex,
			TimeoutSeconds:      timeoutSec,
			RequestHeaders:      parseHeaders(headersText),
		},
		interval: interval,
	}
	if kind == "private" && credID.Valid {
		es.auth = &privateAuth{
			credID:     credID.String,
			issuer:     issuer,
			clientID:   clientID,
			username:   username,
			ciphertext: ciphertext,
			nonce:      nonce,
		}
	} else if kind == "private" {
		// Private endpoint without a credentials row: synthesise an empty
		// auth so the probe reports a clear "credentials not configured"
		// DOWN rather than silently treating it as public.
		es.auth = &privateAuth{}
	}
	return es, nil
}

// loadEnabled reads every enabled endpoint across all profiles (the deploy is
// pinned to one tenant), PUBLIC and PRIVATE alike.
func (s *Scheduler) loadEnabled(ctx context.Context) ([]endpointSpec, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+specCols+`
		   FROM endpoints e
		   LEFT JOIN endpoint_credentials c ON c.endpoint_id = e.id
		  WHERE e.is_enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []endpointSpec
	for rows.Next() {
		es, err := scanSpecRow(rows)
		if err != nil {
			return nil, err
		}
		s.openSpec(&es)
		out = append(out, es)
	}
	return out, rows.Err()
}

// loadOne reads a single endpoint (regardless of its is_enabled flag) so a
// manual "check now" works even on a paused endpoint. Returns ErrEndpointNotFound
// when no row matches.
func (s *Scheduler) loadOne(ctx context.Context, endpointID string) (endpointSpec, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+specCols+`
		   FROM endpoints e
		   LEFT JOIN endpoint_credentials c ON c.endpoint_id = e.id
		  WHERE e.id = $1`, endpointID)
	es, err := scanSpecRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return endpointSpec{}, ErrEndpointNotFound
	}
	if err == nil {
		s.openSpec(&es)
	}
	return es, err
}

// CheckNow runs an immediate probe for one endpoint, persists the result
// (recording a `checks` row and reconciling outage state exactly like a
// scheduled probe), and returns the Result. It backs the manual "check now"
// API. A private endpoint is authenticated first; an auth failure is recorded
// as a DOWN check with a non-secret reason, mirroring runProbe. It returns
// ErrEndpointNotFound when the endpoint does not exist.
func (s *Scheduler) CheckNow(ctx context.Context, endpointID string) (Result, error) {
	if !s.gate.allow(endpointID, s.now()) {
		return Result{}, ErrCheckTooSoon
	}
	es, err := s.loadOne(ctx, endpointID)
	if err != nil {
		return Result{}, err
	}
	spec := es.spec
	if es.secretErr != nil {
		res := secretFailure()
		if perr := s.persist(ctx, spec.ID, res); perr != nil {
			return Result{}, perr
		}
		return res, nil
	}

	if es.auth != nil {
		token, terr := s.ensureToken(ctx, es.auth)
		if terr != nil {
			res := Result{Status: status.Down, Error: "authentication failed: " + terr.Error()}
			if perr := s.persist(ctx, spec.ID, res); perr != nil {
				return Result{}, perr
			}
			return res, nil
		}
		spec.RequestHeaders = withBearer(spec.RequestHeaders, token)
	}

	res := s.guardedProbe(ctx, spec)
	if err := s.persist(ctx, spec.ID, res); err != nil {
		return Result{}, err
	}
	return res, nil
}

// tokenCacheEntry is the JSON persisted in endpoint_credentials.token_cache. It
// holds the bearer token and the instant after which it must be re-minted.
type tokenCacheEntry struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// ensureToken returns a valid bearer token for a private endpoint: a cached one
// if still fresh, otherwise a freshly minted one (which it caches). All errors
// are safe to persist — they never contain the password or the token.
func (s *Scheduler) ensureToken(ctx context.Context, a *privateAuth) (string, error) {
	if a == nil || a.issuer == "" || a.clientID == "" || a.username == "" || len(a.ciphertext) == 0 {
		return "", errors.New("credentials not configured")
	}
	// Same outbound policy as any monitor target, re-checked on every login so
	// rows predating the policy cannot reach internal addresses.
	if err := s.guard.ValidateURL(a.issuer); err != nil {
		return "", ssrf.ErrBlocked
	}
	if s.cipher == nil {
		return "", errors.New("credential encryption unavailable")
	}

	if tok := s.readCachedToken(ctx, a.credID); tok != "" {
		return tok, nil
	}

	password, err := s.cipher.Decrypt(a.ciphertext, a.nonce)
	if err != nil {
		return "", errors.New("stored credential could not be decrypted")
	}
	token, expiresIn, err := fetchToken(ctx, s.client, kcConfig{
		Issuer:   a.issuer,
		ClientID: a.clientID,
		Username: a.username,
	}, string(password))
	// Best-effort scrub of the plaintext password from memory after use.
	for i := range password {
		password[i] = 0
	}
	if err != nil {
		return "", err
	}
	s.storeToken(ctx, a.credID, token, expiresIn)
	return token, nil
}

// readCachedToken returns the cached token for a credential if it exists and is
// not within tokenSkew of expiry; otherwise "". The token is never logged.
func (s *Scheduler) readCachedToken(ctx context.Context, credID string) string {
	var cacheText sql.NullString
	if err := s.db.QueryRowContext(ctx,
		`SELECT token_cache::text FROM endpoint_credentials WHERE id = $1`,
		credID).Scan(&cacheText); err != nil || !cacheText.Valid {
		return ""
	}
	var entry tokenCacheEntry
	if err := json.Unmarshal([]byte(cacheText.String), &entry); err != nil {
		return ""
	}
	if entry.AccessToken == "" || !s.now().Before(entry.ExpiresAt) {
		return ""
	}
	return entry.AccessToken
}

// storeToken caches a freshly minted token, expiring it tokenSkew before its
// real lifetime so a probe never uses a token a beat after it lapses. A cache
// write failure is logged (without the token) but never fails the probe.
func (s *Scheduler) storeToken(ctx context.Context, credID, token string, expiresIn int) {
	lifetime := time.Duration(expiresIn) * time.Second
	if lifetime <= tokenSkew {
		// Very short-lived (or unspecified) token: cache for half its life.
		lifetime = lifetime / 2
	} else {
		lifetime -= tokenSkew
	}
	entry := tokenCacheEntry{AccessToken: token, ExpiresAt: s.now().Add(lifetime)}
	blob, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE endpoint_credentials SET token_cache = $2::jsonb, updated_at = now() WHERE id = $1`,
		credID, string(blob)); err != nil {
		log.Printf("engine: cache token for credential %s failed: %v", credID, err)
	}
}

// persist records the check and reconciles outage state in a single
// transaction: a DOWN result opens an outage if none is open; an UP result
// closes the open outage if one exists. The partial unique index
// uq_outages_one_open guarantees at most one open outage per endpoint.
func (s *Scheduler) persist(ctx context.Context, endpointID string, res Result) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var statusCode, latency any
	if res.StatusCode > 0 {
		statusCode = res.StatusCode
	}
	latency = res.LatencyMS
	var errText any
	if res.Error != "" {
		errText = res.Error
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO checks (endpoint_id, status, status_code, latency_ms, error)
		 VALUES ($1, $2, $3, $4, $5)`,
		endpointID, string(res.Status), statusCode, latency, errText); err != nil {
		return err
	}

	// A transition is reported only when the statement really opened/closed an
	// outage (RETURNING yields a row), never for a repeated probe result.
	var ev *transitionEvent
	if res.Status == status.Down {
		// Open a new outage only if none is currently open for this endpoint.
		var outageID string
		err := tx.QueryRowContext(ctx,
			`INSERT INTO outages (endpoint_id, started_at, is_open)
			 SELECT $1, now(), TRUE
			  WHERE NOT EXISTS (
			        SELECT 1 FROM outages WHERE endpoint_id = $1 AND is_open)
			 ON CONFLICT (endpoint_id) WHERE is_open DO NOTHING
			 RETURNING id`,
			endpointID).Scan(&outageID)
		switch {
		case err == nil:
			ev = &transitionEvent{EndpointID: endpointID, OutageID: outageID, Kind: notify.Down}
		case errors.Is(err, sql.ErrNoRows):
		default:
			return err
		}
	} else {
		// Recovery: close the open outage if one exists.
		var outageID string
		var secs float64
		err := tx.QueryRowContext(ctx,
			`UPDATE outages SET ended_at = now(), is_open = FALSE
			  WHERE endpoint_id = $1 AND is_open
			 RETURNING id, extract(epoch FROM (now() - started_at))::float8`,
			endpointID).Scan(&outageID, &secs)
		switch {
		case err == nil:
			ev = &transitionEvent{EndpointID: endpointID, OutageID: outageID, Kind: notify.Up, Duration: time.Duration(secs * float64(time.Second))}
		case errors.Is(err, sql.ErrNoRows):
		default:
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Only after the commit, and never blocking the probe goroutine.
	if ev != nil && s.notifier != nil {
		ev.CheckedAt = s.now()
		s.notifier.Enqueue(*ev)
	}
	return nil
}

// parseIntArray parses a Postgres int-array text literal like "{200,201}".
func parseIntArray(s string) []int {
	s = trimBraces(s)
	if s == "" {
		return nil
	}
	var out []int
	for _, part := range splitComma(s) {
		n := 0
		neg := false
		valid := false
		for i := 0; i < len(part); i++ {
			c := part[i]
			if i == 0 && c == '-' {
				neg = true
				continue
			}
			if c < '0' || c > '9' {
				valid = false
				break
			}
			n = n*10 + int(c-'0')
			valid = true
		}
		if valid {
			if neg {
				n = -n
			}
			out = append(out, n)
		}
	}
	return out
}

// parseHeaders parses the JSONB request_headers map; on any error it returns
// an empty map so a malformed value never aborts a probe.
func parseHeaders(s string) map[string]string {
	if s == "" || s == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

func trimBraces(s string) string {
	if len(s) >= 2 && s[0] == '{' && s[len(s)-1] == '}' {
		return s[1 : len(s)-1]
	}
	return s
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
