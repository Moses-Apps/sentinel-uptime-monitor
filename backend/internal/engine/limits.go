package engine

import (
	"sync"
	"time"
)

// maxProbesPerHost bounds concurrent in-flight probes against ONE target
// host, so a user cannot turn the monitor into a flood against a third party
// by creating many monitors for the same host.
const maxProbesPerHost = 2

// hostLimiter is a counting semaphore per target host.
type hostLimiter struct {
	mu  sync.Mutex
	max int
	n   map[string]int
}

func newHostLimiter(max int) *hostLimiter { return &hostLimiter{max: max, n: map[string]int{}} }

// acquire reserves a slot for host; false means the host is at its cap.
func (l *hostLimiter) acquire(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[host] >= l.max {
		return false
	}
	l.n[host]++
	return true
}

func (l *hostLimiter) release(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[host] <= 1 {
		delete(l.n, host)
		return
	}
	l.n[host]--
}

// minManualCheckGap is the shortest interval between two manual "check now"
// probes of the same endpoint.
const minManualCheckGap = 10 * time.Second

// checkGate rate-limits manual checks per endpoint.
type checkGate struct {
	mu   sync.Mutex
	min  time.Duration
	last map[string]time.Time
}

func newCheckGate(min time.Duration) *checkGate {
	return &checkGate{min: min, last: map[string]time.Time{}}
}

func (g *checkGate) allow(id string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t, ok := g.last[id]; ok && now.Sub(t) < g.min {
		return false
	}
	g.last[id] = now
	if len(g.last) > 10000 { // bound memory: drop entries older than the gap
		for k, t := range g.last {
			if now.Sub(t) >= g.min {
				delete(g.last, k)
			}
		}
	}
	return true
}
