package engine

// Outage transitions -> notifications.
//
// The engine opens an outage when an endpoint goes from up to down and closes
// it on recovery (persist). Exactly those two moments are transitions; every
// other probe result is not. persist reports a transition only when the SQL
// really opened/closed an outage, which makes it restart-safe: the outage is in
// PostgreSQL, so a process that boots while an endpoint is already DOWN opens
// nothing and notifies nothing, while a failure that began during downtime is
// the first thing the first probe after boot opens and notifies, once. The
// delivery ledger (notification_deliveries, UNIQUE design+outage+transition)
// is a second guard against duplicates.
//
// Delivery never runs on the probe goroutine: transitions go through a bounded
// queue to a few workers, each dispatch has a deadline, a full queue drops the
// event with a visible in-app notice instead of blocking, and a failed delivery
// is recorded (notification_deliveries.status = failed) and surfaced in the
// in-app feed. There is no retry: the ledger makes a re-delivery of the same
// outage transition a no-op by design.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/notify"
)

type endpointInfo struct{ Name, URL, ProfileID, TenantID string }

type transitionEvent struct {
	EndpointID, OutageID string
	Kind                 notify.Kind
	Duration             time.Duration
	CheckedAt            time.Time
}

type transitionSink interface{ Enqueue(ev transitionEvent) bool }

type notifierConfig struct {
	Dispatcher notify.Dispatcher
	Describe   func(ctx context.Context, endpointID string) (endpointInfo, error)
	// OnProblem surfaces a dropped, suppressed or failed notification.
	OnProblem  func(ctx context.Context, ev transitionEvent, reason string)
	Queue      int
	Workers    int
	Timeout    time.Duration // per dispatch
	FlapMax    int           // max notifications per endpoint per FlapWindow
	FlapWindow time.Duration
	Now        func() time.Time
}

// Notifier is the bounded, asynchronous bridge from the probe loop to the
// notification dispatcher.
type Notifier struct {
	cfg notifierConfig
	q   chan transitionEvent

	mu    sync.Mutex
	times map[string][]time.Time // endpoint -> accepted notification times
	noted map[string]bool        // endpoint -> flapping notice already raised
}

func newNotifier(cfg notifierConfig) *Notifier {
	if cfg.Queue <= 0 {
		cfg.Queue = 256
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnProblem == nil {
		cfg.OnProblem = func(_ context.Context, ev transitionEvent, reason string) {
			log.Printf("engine: notification for endpoint %s: %s", ev.EndpointID, reason)
		}
	}
	return &Notifier{cfg: cfg, q: make(chan transitionEvent, cfg.Queue), times: map[string][]time.Time{}, noted: map[string]bool{}}
}

// Start launches the workers; they stop when ctx is cancelled.
func (n *Notifier) Start(ctx context.Context) {
	for i := 0; i < n.cfg.Workers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-n.q:
					n.deliver(ctx, ev)
				}
			}
		}()
	}
}

// Enqueue never blocks. It returns false when the event was suppressed (an
// endpoint notifying too often) or dropped (queue full); both are surfaced.
func (n *Notifier) Enqueue(ev transitionEvent) bool {
	if n.flapping(ev) {
		return false
	}
	select {
	case n.q <- ev:
		return true
	default:
		n.cfg.OnProblem(context.Background(), ev, "dropped: notification queue full")
		return false
	}
}

// flapping applies the per-endpoint cap. The first suppressed event raises one
// notice; further ones are silent until the window frees up.
func (n *Notifier) flapping(ev transitionEvent) bool {
	if n.cfg.FlapMax <= 0 {
		return false
	}
	// A recovery is always delivered, even while the endpoint is paused: the
	// last message people see must not be a stale "down". It counts toward the
	// cap but is never suppressed, and it ends the paused notice state.
	now := n.cfg.Now()
	if ev.Kind == notify.Up {
		n.mu.Lock()
		n.times[ev.EndpointID] = append(n.times[ev.EndpointID], now)
		delete(n.noted, ev.EndpointID)
		n.mu.Unlock()
		return false
	}
	n.mu.Lock()
	kept := n.times[ev.EndpointID][:0:0]
	for _, t := range n.times[ev.EndpointID] {
		if now.Sub(t) < n.cfg.FlapWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= n.cfg.FlapMax {
		n.times[ev.EndpointID] = kept
		raise := !n.noted[ev.EndpointID]
		n.noted[ev.EndpointID] = true
		n.mu.Unlock()
		if raise {
			n.cfg.OnProblem(context.Background(), ev, fmt.Sprintf("paused: flapping (more than %d notifications within %s); further notifications for this endpoint are skipped until it settles", n.cfg.FlapMax, n.cfg.FlapWindow))
		}
		return true
	}
	n.times[ev.EndpointID] = append(kept, now)
	delete(n.noted, ev.EndpointID)
	n.mu.Unlock()
	return false
}

func (n *Notifier) deliver(parent context.Context, ev transitionEvent) {
	ctx, cancel := context.WithTimeout(parent, n.cfg.Timeout)
	defer cancel()
	info, err := n.cfg.Describe(ctx, ev.EndpointID)
	if err != nil {
		n.cfg.OnProblem(ctx, ev, "endpoint lookup failed")
		return
	}
	err = n.cfg.Dispatcher.OnTransition(ctx, notify.Transition{
		OutageID:     ev.OutageID,
		ProfileID:    info.ProfileID,
		Kind:         ev.Kind,
		EndpointName: info.Name,
		EndpointURL:  info.URL,
		Duration:     ev.Duration,
		CheckedAt:    ev.CheckedAt,
	})
	if err != nil {
		n.cfg.OnProblem(ctx, ev, "delivery failed: "+err.Error())
	}
}

// NewNotifier builds the production notifier over the database and dispatcher.
// SENTINEL_NOTIFY_MAX_PER_HOUR (default 6) caps notifications per endpoint.
func NewNotifier(db *sql.DB, d notify.Dispatcher) *Notifier {
	max := 6
	if v, err := strconv.Atoi(os.Getenv("SENTINEL_NOTIFY_MAX_PER_HOUR")); err == nil && v > 0 {
		max = v
	}
	describe := func(ctx context.Context, id string) (endpointInfo, error) {
		var i endpointInfo
		err := db.QueryRowContext(ctx,
			`SELECT e.name, e.url, e.profile_id, p.tenant_id
			   FROM endpoints e JOIN profiles p ON p.id = e.profile_id WHERE e.id = $1`, id).
			Scan(&i.Name, &i.URL, &i.ProfileID, &i.TenantID)
		return i, err
	}
	return newNotifier(notifierConfig{
		Dispatcher: d, Describe: describe, FlapMax: max, FlapWindow: time.Hour,
		OnProblem: func(ctx context.Context, ev transitionEvent, reason string) {
			log.Printf("engine: notification for endpoint %s: %s", ev.EndpointID, reason)
			info, err := describe(ctx, ev.EndpointID)
			if err != nil {
				return
			}
			// Visible to people: an in-app feed row in the endpoint's profile.
			if _, err := db.ExecContext(ctx,
				`INSERT INTO in_app_notifications (tenant_id, profile_id, endpoint_name, transition, subject, body)
				 VALUES ($1, $2, $3, $4, $5, $6)`,
				info.TenantID, info.ProfileID, info.Name, string(ev.Kind),
				"Notification not delivered: "+info.Name, reason); err != nil {
				log.Printf("engine: could not record the notification problem: %v", err)
			}
		},
	})
}

// SetNotifier attaches the transition sink; call before Start.
func (s *Scheduler) SetNotifier(n transitionSink) { s.notifier = n }
