package handler

import (
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

// sourceSession is the oidcauth Identity.Source of a signed-in person's
// browser session. Every other source (the workspace-tool proxy / header
// trust, inter-app tokens) is an agent or a sibling app.
const sourceSession = "session"

// defaultWriteRole is the app role (declared in moses-app.config.json
// access.roles) that may create or change anything that makes outbound
// requests. Writes fail closed: SENTINEL_WRITE_ROLE unset means this role;
// an explicitly EMPTY value opens writes to every signed-in tenant member
// (not recommended).
const defaultWriteRole = "oidc-admin"

func writeRole() string {
	v, ok := os.LookupEnv("SENTINEL_WRITE_ROLE")
	if !ok {
		return defaultWriteRole
	}
	return strings.TrimSpace(v)
}

// canWrite reports whether the identity may use write routes.
func canWrite(id oidcauth.Identity) bool {
	if !id.Authenticated || id.Subject == "" || id.Source != sourceSession {
		return false
	}
	role := writeRole()
	return role == "" || id.HasRole(role)
}

// requireWriter guards every route that creates, changes or triggers an
// OUTBOUND request target (monitors, private-endpoint credentials,
// notification designs and their simulation).
//
// An agent that can create a monitor has an SSRF probe and a place to
// exfiltrate through; therefore these routes accept a signed-in PERSON's
// session only. Agent and inter-app callers are refused even if a tenant
// admin granted them a role (a role grant is not consent to open outbound
// connections). The routes are also not published as App Tools (openapi.json).
//
// The write role (see writeRole) is required in addition.
func requireWriter(w http.ResponseWriter, r *http.Request) bool {
	id := oidcauth.IdentityFrom(r.Context())
	if !id.Authenticated || id.Subject == "" {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return false
	}
	if id.Source != sourceSession {
		writeError(w, http.StatusForbidden, "agent_forbidden")
		return false
	}
	if role := writeRole(); role != "" && !id.HasRole(role) {
		writeError(w, http.StatusForbidden, "role_required")
		return false
	}
	return true
}

// rateLimiter is a small per-key sliding-window limiter (in process).
type rateLimiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	now    func() time.Time
	hits   map[string][]time.Time
}

func newRateLimiter(n int, window time.Duration, now func() time.Time) *rateLimiter {
	return &rateLimiter{n: n, window: window, now: now, hits: map[string][]time.Time{}}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	kept := l.hits[key][:0:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.n {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

// simulateLimiter is the default budget for the simulate routes: they send
// real webhooks and platform-action calls, so a person gets 6 per minute.
func simulateLimiter() *rateLimiter { return newRateLimiter(6, time.Minute, time.Now) }

// allowSimulate applies l to the calling person; on refusal it answers 429.
func allowSimulate(w http.ResponseWriter, r *http.Request, l *rateLimiter) bool {
	if l == nil || l.allow(oidcauth.IdentityFrom(r.Context()).Subject) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusTooManyRequests, "rate_limited")
	return false
}
