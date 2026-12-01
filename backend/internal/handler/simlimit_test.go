package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRateLimiter_AllowsBurstThenRefusesUntilTheWindowPasses(t *testing.T) {
	clock := time.Unix(1000, 0)
	l := newRateLimiter(3, time.Minute, func() time.Time { return clock })
	for i := 0; i < 3; i++ {
		if !l.allow("u1") {
			t.Fatalf("call %d refused inside the burst", i)
		}
	}
	if l.allow("u1") {
		t.Fatal("4th call inside the window must be refused")
	}
	if !l.allow("u2") {
		t.Fatal("another caller has its own budget")
	}
	clock = clock.Add(61 * time.Second)
	if !l.allow("u1") {
		t.Fatal("budget returns after the window")
	}
}

// Simulate sends real webhooks: it is rate limited per person (429 + Retry-After).
func TestSimulate_IsRateLimited(t *testing.T) {
	for name, call := range map[string]func(*rateLimiter) http.HandlerFunc{
		"notifications": func(l *rateLimiter) http.HandlerFunc {
			h := NewNotificationsHandler(nil)
			h.sim = l
			return h.Simulate
		},
		"actions": func(l *rateLimiter) http.HandlerFunc {
			h := NewActionsHandler(nil)
			h.sim = l
			return h.Simulate
		},
	} {
		l := newRateLimiter(0, time.Minute, time.Now) // no budget: refused before any database use
		rec := httptest.NewRecorder()
		call(l)(rec, sessionReq(t, http.MethodPost, `{"transition":"down"}`, "oidc-admin"))
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate_limited") || rec.Header().Get("Retry-After") == "" {
			t.Errorf("%s: %d %s %v", name, rec.Code, rec.Body.String(), rec.Header())
		}
	}
}
