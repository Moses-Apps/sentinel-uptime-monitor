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

	mu sync.Mutex
	ep map[string]*flapState
}

// flapState is the per-endpoint pause bookkeeping.
type flapState struct {
	stamps     []time.Time     // message slots in use (a delivered outage reserves two)
	delivered  map[string]bool // outage ids whose DOWN message was delivered (their UP is owed)
	last       transitionEvent // the latest state seen, delivered or not
	summaryDue bool            // something was withheld: say the current state once the window frees up
	noted      bool            // the pause notice was raised for this window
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
	return &Notifier{cfg: cfg, q: make(chan transitionEvent, cfg.Queue), ep: map[string]*flapState{}}
}

// Start launches the workers (and the ticker that releases pause summaries);
// they stop when ctx is cancelled.
func (n *Notifier) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n.Tick()
			}
		}
	}()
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

// flapping applies the per-endpoint cap and reports whether ev is withheld.
//
// FlapMax counts MESSAGES per FlapWindow. A DOWN is delivered only if it fits
// together with the UP it will owe (two slots); its UP is then always
// delivered. An UP whose DOWN was not delivered is never sent (it would be a
// recovery nobody was told about); a withheld event marks the endpoint so ONE
// summary of the current state follows when the window frees up (Tick), and
// the pause notice is raised once per window.
func (n *Notifier) flapping(ev transitionEvent) bool {
	if n.cfg.FlapMax <= 0 {
		return false
	}
	now := n.cfg.Now()
	n.mu.Lock()
	st := n.state(ev.EndpointID)
	n.prune(st, now)
	st.last = ev
	if ev.Kind == notify.Up {
		if st.delivered[ev.OutageID] {
			delete(st.delivered, ev.OutageID)
			n.mu.Unlock()
			return false
		}
		st.summaryDue = true // an unannounced recovery: the summary will state the current state
		n.mu.Unlock()
		return true
	}
	if len(st.stamps)+2 <= n.cfg.FlapMax {
		st.stamps = append(st.stamps, now, now)
		st.delivered[ev.OutageID] = true
		st.noted = false
		n.mu.Unlock()
		return false
	}
	st.summaryDue = true
	raise := !st.noted
	st.noted = true
	n.mu.Unlock()
	if raise {
		n.cfg.OnProblem(context.Background(), ev, fmt.Sprintf("paused: flapping (more than %d notifications within %s); further notifications for this endpoint are withheld and one summary of its current state follows when the pause ends", n.cfg.FlapMax, n.cfg.FlapWindow))
	}
	return true
}

func (n *Notifier) state(id string) *flapState {
	st := n.ep[id]
	if st == nil {
		st = &flapState{delivered: map[string]bool{}}
		n.ep[id] = st
	}
	return st
}

func (n *Notifier) prune(st *flapState, now time.Time) {
	kept := st.stamps[:0:0]
	for _, t := range st.stamps {
		if now.Sub(t) < n.cfg.FlapWindow {
			kept = append(kept, t)
		}
	}
	st.stamps = kept
}

// Tick releases the summary owed after a pause: once the window has freed
// enough slots, ONE event stating the endpoint's current state is delivered
// (an open outage is announced as DOWN and its recovery will follow; a
// recovered endpoint as UP), so nobody keeps believing a recovered target is
// still down or an outage that began during the pause stays unknown.
func (n *Notifier) Tick() {
	if n.cfg.FlapMax <= 0 {
		return
	}
	now := n.cfg.Now()
	var send []transitionEvent
	n.mu.Lock()
	for _, st := range n.ep {
		if !st.summaryDue {
			continue
		}
		n.prune(st, now)
		if len(st.stamps)+2 > n.cfg.FlapMax {
			continue // still paused
		}
		ev := st.last
		if ev.Kind == notify.Down {
			st.stamps = append(st.stamps, now, now)
			st.delivered[ev.OutageID] = true
		} else {
			st.stamps = append(st.stamps, now)
		}
		st.summaryDue = false
		st.noted = false
		send = append(send, ev)
	}
	n.mu.Unlock()
	for _, ev := range send {
		select {
		case n.q <- ev:
		default:
			n.cfg.OnProblem(context.Background(), ev, "dropped: notification queue full")
		}
	}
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
// SENTINEL_NOTIFY_MAX_PER_HOUR (default 10) caps notification MESSAGES per endpoint per hour.
func NewNotifier(db *sql.DB, d notify.Dispatcher) *Notifier {
	max := 10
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
