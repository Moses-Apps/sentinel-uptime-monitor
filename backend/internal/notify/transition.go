package notify

import (
	"context"
	"net/url"
	"strings"
	"time"
)

// Kind is the direction of an endpoint transition. It mirrors the
// notification_trigger / action_trigger enums ('down' | 'up').
type Kind string

const (
	// Down means the endpoint just went from up to down (an outage opened).
	Down Kind = "down"
	// Up means the endpoint just recovered (an outage closed).
	Up Kind = "up"
)

// Matches reports whether a design's trigger_on value ("down" | "up" | "both")
// fires for this transition.
func (k Kind) Matches(triggerOn string) bool {
	return triggerOn == "both" || triggerOn == string(k)
}

// Transition is the contract Lane B's monitoring engine hands to Lane C on
// every endpoint up/down transition. It is intentionally self-contained —
// the dispatcher needs no further lookups against the checks/outages tables.
//
// OutageID is the dedupe key: the dispatcher records one delivery per
// (design, outage, transition), so re-delivering the same transition (e.g. a
// flapping endpoint re-firing, or an at-least-once event bus) is a no-op.
type Transition struct {
	// OutageID identifies the outage this transition belongs to. For a "down"
	// it is the freshly-opened outage; for an "up" it is the outage being
	// closed. It is the idempotency key — REQUIRED.
	OutageID string
	// ProfileID scopes which profile's notification designs are evaluated.
	ProfileID string
	// Kind is the transition direction.
	Kind Kind
	// EndpointName / EndpointURL describe the endpoint, for template vars.
	EndpointName string
	EndpointURL  string
	// Duration is how long the outage lasted (meaningful on an "up"; zero on a
	// fresh "down").
	Duration time.Duration
	// CheckedAt is the timestamp of the probe that produced the transition.
	CheckedAt time.Time
}

// vars projects a Transition onto the template variable set.
func (t Transition) vars(profileName string) Vars {
	checkedAt := t.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = time.Now()
	}
	return Vars{
		EndpointName:   t.EndpointName,
		EndpointURL:    publicURL(t.EndpointURL),
		Status:         string(t.Kind),
		OutageDuration: FormatDuration(t.Duration),
		ProfileName:    profileName,
		CheckedAt:      checkedAt.UTC().Format(time.RFC3339),
	}
}

// Dispatcher is the hook Lane B invokes after persisting an outage open/close.
// Lane B depends only on this interface, so the lanes integrate without a
// build-time coupling: until the real dispatcher is wired, a NopDispatcher
// satisfies the contract and does nothing.
type Dispatcher interface {
	OnTransition(ctx context.Context, t Transition) error
}

// NopDispatcher is the no-op fallback. It is the safe default when Lane C is
// not yet wired (or notifications are globally disabled): every transition is
// accepted and ignored.
type NopDispatcher struct{}

// OnTransition implements Dispatcher by doing nothing.
func (NopDispatcher) OnTransition(context.Context, Transition) error { return nil }

// publicURL reduces a monitor URL to scheme://host[:port]/path: the query
// string (tokens), fragment and userinfo never leave the app in a webhook body,
// a mail payload or a platform-action prompt. Unparseable input yields "".
func publicURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
