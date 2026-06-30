// Package notify implements Lane C of Sentinel: the custom notification
// designer (per-channel message templates) and the delivery dispatcher that
// renders and sends them when an endpoint transitions up or down.
//
// The package is split into three concerns:
//
//   - render.go      — the safe, whitelist-only template rendering engine and
//     the documented variable set.
//   - transition.go  — the transition-hook contract Lane B calls, plus a
//     no-op fallback so this lane builds independently.
//   - dispatcher.go  — the DB-backed dispatcher: match enabled designs, render,
//     deliver per channel, and dedupe per outage transition.
package notify

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Variable names supported by the template engine. This is the authoritative
// list — it MUST stay in sync with the variable set documented in the README.
const (
	VarEndpointName   = "endpoint.name"
	VarEndpointURL    = "endpoint.url"
	VarStatus         = "status"
	VarOutageDuration = "outage.duration"
	VarProfileName    = "profile.name"
	VarCheckedAt      = "checked_at"
)

// KnownVariables is the ordered, documented set of template variables a design
// author may interpolate. Exposed so the preview endpoint can advertise them
// to the UI.
var KnownVariables = []string{
	VarEndpointName,
	VarEndpointURL,
	VarStatus,
	VarOutageDuration,
	VarProfileName,
	VarCheckedAt,
}

// Vars is the concrete substitution set for a single render. Each field maps
// to exactly one entry in KnownVariables.
type Vars struct {
	EndpointName   string
	EndpointURL    string
	Status         string
	OutageDuration string
	ProfileName    string
	CheckedAt      string
}

func (v Vars) asMap() map[string]string {
	return map[string]string{
		VarEndpointName:   v.EndpointName,
		VarEndpointURL:    v.EndpointURL,
		VarStatus:         v.Status,
		VarOutageDuration: v.OutageDuration,
		VarProfileName:    v.ProfileName,
		VarCheckedAt:      v.CheckedAt,
	}
}

// placeholderRe matches a single {{ var.name }} placeholder. Only dotted
// alphanumeric/underscore identifiers are recognised — there is deliberately
// no expression syntax, no function calls, and no conditionals, so a template
// can never execute code or reach data outside the whitelist.
var placeholderRe = regexp.MustCompile(`{{\s*([a-zA-Z0-9_.]+)\s*}}`)

// Render interpolates the known variables in tmpl. Recognised placeholders are
// replaced with their value; any unrecognised placeholder is replaced with the
// empty string (it is never echoed back verbatim, so a typo can't leak the
// raw template into a delivered message). Plain text passes through untouched.
func Render(tmpl string, v Vars) string {
	m := v.asMap()
	return placeholderRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		key := strings.TrimSpace(match[2 : len(match)-2])
		if val, ok := m[key]; ok {
			return val
		}
		return ""
	})
}

// SampleVars returns a representative variable set for the live preview when
// the caller supplies no real transition data, so the designer UI can show a
// rendered example immediately.
func SampleVars() Vars {
	return Vars{
		EndpointName:   "API Gateway",
		EndpointURL:    "https://api.example.com/health",
		Status:         "down",
		OutageDuration: "4m12s",
		ProfileName:    "Production",
		CheckedAt:      "2026-06-30T12:00:00Z",
	}
}

// FormatDuration renders an outage duration compactly (e.g. "4m12s", "1h03m").
// Durations are floored to whole seconds; sub-second and negative inputs render
// as "0s".
func FormatDuration(d time.Duration) string {
	if d < time.Second {
		return "0s"
	}
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	s := int((d % time.Minute) / time.Second)
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}
