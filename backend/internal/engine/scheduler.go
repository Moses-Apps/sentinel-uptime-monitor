package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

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
	minInterval = 5 * time.Second
)

// Scheduler probes every enabled endpoint on its own interval and persists the
// results. It is non-blocking (the control loop dispatches to a bounded worker
// pool), de-duplicates in-flight probes per endpoint, and is resilient to
// restarts: open outages live in the database, so an outage that was open
// before a restart keeps its original started_at and continues to age.
type Scheduler struct {
	db     *sql.DB
	client *http.Client
	now    func() time.Time

	sem      chan struct{}
	mu       sync.Mutex
	nextDue  map[string]time.Time // endpoint id → earliest next probe time
	inFlight map[string]bool      // endpoint id → probe currently running
}

// NewScheduler builds a Scheduler over db. The HTTP client has no global
// timeout — each probe applies its own per-endpoint timeout via context — but
// caps redirects and idle connections so it behaves well against many hosts.
func NewScheduler(db *sql.DB) *Scheduler {
	return &Scheduler{
		db: db,
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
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
		s.inFlight[es.spec.ID] = true
		s.nextDue[es.spec.ID] = now.Add(es.interval)
		s.mu.Unlock()

		go s.runProbe(ctx, es.spec)
	}
}

// runProbe acquires a worker slot, probes, persists, and clears the in-flight
// flag. It is launched as its own goroutine so the control loop never blocks.
func (s *Scheduler) runProbe(ctx context.Context, spec Spec) {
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

	res := probe(ctx, s.client, spec, s.now)
	if err := s.persist(ctx, spec.ID, res); err != nil {
		log.Printf("engine: persist check for endpoint %s failed: %v", spec.ID, err)
	}
}

// endpointSpec couples a probe Spec with its scheduling interval.
type endpointSpec struct {
	spec     Spec
	interval time.Duration
}

// loadEnabled reads every enabled endpoint across all profiles (the deploy is
// pinned to one tenant). expected_status_codes (INTEGER[]) and request_headers
// (JSONB) are read as text and parsed here to stay free of array/json driver
// dependencies.
func (s *Scheduler) loadEnabled(ctx context.Context) ([]endpointSpec, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, url, method, expected_status_codes::text, coalesce(expected_body_regex, ''),
		        interval_seconds, timeout_seconds, request_headers::text
		   FROM endpoints
		  WHERE is_enabled AND kind = 'public'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []endpointSpec
	for rows.Next() {
		var (
			id, url, method, codesText, bodyRegex, headersText string
			intervalSec, timeoutSec                            int
		)
		if err := rows.Scan(&id, &url, &method, &codesText, &bodyRegex,
			&intervalSec, &timeoutSec, &headersText); err != nil {
			return nil, err
		}
		interval := time.Duration(intervalSec) * time.Second
		if interval < minInterval {
			interval = minInterval
		}
		out = append(out, endpointSpec{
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
		})
	}
	return out, rows.Err()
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

	if res.Status == status.Down {
		// Open a new outage only if none is currently open for this endpoint.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outages (endpoint_id, started_at, is_open)
			 SELECT $1, now(), TRUE
			  WHERE NOT EXISTS (
			        SELECT 1 FROM outages WHERE endpoint_id = $1 AND is_open)`,
			endpointID); err != nil {
			return err
		}
	} else {
		// Recovery: close the open outage if one exists.
		if _, err := tx.ExecContext(ctx,
			`UPDATE outages SET ended_at = now(), is_open = FALSE
			  WHERE endpoint_id = $1 AND is_open`,
			endpointID); err != nil {
			return err
		}
	}
	return tx.Commit()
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
