// Package status computes the Overview traffic light — altitude 1 of the
// product. It aggregates the open outages across every endpoint in the
// selected profiles into ONE round light, and is the single source of truth
// for the rule so the API and any downstream lane agree.
package status

import "time"

// Light is the aggregated Overview signal.
type Light string

const (
	// Green — every monitored endpoint is up (no open outage).
	Green Light = "green"
	// Yellow — at least one active outage, none older than the red threshold.
	Yellow Light = "yellow"
	// Red — at least one active outage that has been open >= RedThreshold.
	Red Light = "red"
)

// RedThreshold is the age at/after which an open outage escalates to red.
const RedThreshold = 5 * time.Minute

// CheckStatus is the verdict of a single probe, mirroring the `check_status`
// Postgres enum (`up` / `down`).
type CheckStatus string

const (
	// Up — the probe met the expected status code (and body, if configured).
	Up CheckStatus = "up"
	// Down — the probe failed: wrong status, body mismatch, timeout, or
	// transport error.
	Down CheckStatus = "down"
)

// OpenOutage is the minimal projection of an open outage needed to compute
// the light: when it started. (A closed outage never affects the light.)
type OpenOutage struct {
	StartedAt time.Time
}

// Aggregate returns the traffic light for a set of currently-open outages,
// evaluated at `now`:
//
//   - GREEN  — no open outages.
//   - YELLOW — open outages exist, all younger than RedThreshold.
//   - RED    — at least one open outage has lasted >= RedThreshold.
//
// The function is total and side-effect-free: an empty slice is GREEN, which
// is exactly the intentional empty state (nothing selected / nothing down).
func Aggregate(open []OpenOutage, now time.Time) Light {
	if len(open) == 0 {
		return Green
	}
	light := Yellow
	for _, o := range open {
		if now.Sub(o.StartedAt) >= RedThreshold {
			return Red
		}
	}
	return light
}

// severity ranks a Light so the worst can be selected. Higher is more severe.
func severity(l Light) int {
	switch l {
	case Red:
		return 2
	case Yellow:
		return 1
	default:
		return 0
	}
}

// Worst returns the most severe Light among its arguments — the rollup used to
// combine per-endpoint lights into a profile severity, and per-profile
// severities into the overall Overview light. It is the second half of the
// single-source-of-truth rule: Aggregate decides one group from its open
// outages; Worst combines already-decided groups. An empty argument list is
// GREEN (the intentional empty state).
//
//	Worst()                    == Green
//	Worst(Green, Green)        == Green
//	Worst(Green, Yellow)       == Yellow
//	Worst(Yellow, Red, Green)  == Red
func Worst(lights ...Light) Light {
	out := Green
	for _, l := range lights {
		if severity(l) > severity(out) {
			out = l
		}
	}
	return out
}
