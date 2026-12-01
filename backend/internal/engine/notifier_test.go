package engine

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/notify"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

// ---- fake dispatcher -------------------------------------------------

type fakeDispatcher struct {
	mu    sync.Mutex
	got   []notify.Transition
	err   error
	block chan struct{} // when set, OnTransition waits for it (or ctx)
	done  chan struct{}
	dl    []bool
}

func newFake() *fakeDispatcher { return &fakeDispatcher{done: make(chan struct{}, 64)} }

func (f *fakeDispatcher) OnTransition(ctx context.Context, t notify.Transition) error {
	_, hasDeadline := ctx.Deadline()
	f.mu.Lock()
	f.dl = append(f.dl, hasDeadline)
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	f.got = append(f.got, t)
	f.mu.Unlock()
	f.done <- struct{}{}
	return f.err
}

func (f *fakeDispatcher) wait(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-f.done:
		case <-time.After(5 * time.Second): // safety net only
			t.Fatalf("dispatcher was not called %d time(s)", n)
		}
	}
}

func describeOK(_ context.Context, id string) (endpointInfo, error) {
	return endpointInfo{Name: "API " + id, URL: "https://api.example.com", ProfileID: "profile-1", TenantID: "tenant-1"}, nil
}

type problems struct {
	mu sync.Mutex
	l  []string
}

func (p *problems) add(_ context.Context, _ transitionEvent, reason string) {
	p.mu.Lock()
	p.l = append(p.l, reason)
	p.mu.Unlock()
}

func startNotifier(t *testing.T, cfg notifierConfig) *Notifier {
	t.Helper()
	n := newNotifier(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n.Start(ctx)
	return n
}

func ev(id string, k notify.Kind) transitionEvent {
	return transitionEvent{EndpointID: id, OutageID: "o-" + id, Kind: k, CheckedAt: time.Unix(1000, 0)}
}

func TestNotifier_DeliversATransitionOnceWithTheEndpointDetails(t *testing.T) {
	f := newFake()
	n := startNotifier(t, notifierConfig{Dispatcher: f, Describe: describeOK, Queue: 8, Workers: 1, Timeout: time.Minute})
	e := ev("e1", notify.Down)
	if !n.Enqueue(e) {
		t.Fatal("enqueue refused")
	}
	f.wait(t, 1)
	got := f.got[0]
	if got.Kind != notify.Down || got.OutageID != "o-e1" || got.ProfileID != "profile-1" || got.EndpointName != "API e1" || got.EndpointURL != "https://api.example.com" {
		t.Fatalf("transition = %+v", got)
	}
	if !f.dl[0] {
		t.Fatal("every dispatch must carry a deadline so a slow webhook cannot hang a worker")
	}
}

func TestNotifier_EnqueueNeverBlocksAndOverflowIsVisible(t *testing.T) {
	f := newFake()
	f.block = make(chan struct{})
	p := &problems{}
	n := startNotifier(t, notifierConfig{Dispatcher: f, Describe: describeOK, OnProblem: p.add, Queue: 1, Workers: 1, Timeout: time.Minute})
	accepted := 0
	for i := 0; i < 5; i++ { // 1 in the worker, 1 queued, the rest must be dropped immediately
		if n.Enqueue(ev("e"+string(rune('a'+i)), notify.Down)) {
			accepted++
		}
	}
	if accepted > 2 || accepted < 1 {
		t.Fatalf("accepted %d, want the bounded queue to refuse the overflow", accepted)
	}
	p.mu.Lock()
	dropped := len(p.l)
	p.mu.Unlock()
	if dropped != 5-accepted || !strings.Contains(p.l[0], "queue full") {
		t.Fatalf("dropped=%d reasons=%v: every drop must be surfaced", dropped, p.l)
	}
	close(f.block)
}

func TestNotifier_FailureIsRecordedOnceAndNotRetried(t *testing.T) {
	f := newFake()
	f.err = errors.New("1 notification delivery failed")
	p := &problems{}
	n := startNotifier(t, notifierConfig{Dispatcher: f, Describe: describeOK, OnProblem: p.add, Queue: 8, Workers: 1, Timeout: time.Minute})
	n.Enqueue(ev("e1", notify.Down))
	f.wait(t, 1)
	// give the worker a chance to report; the problem hook runs after OnTransition returns
	deadline := time.After(5 * time.Second)
	for {
		p.mu.Lock()
		n := len(p.l)
		p.mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("failure was not surfaced")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if len(f.got) != 1 {
		t.Fatalf("dispatched %d times, want exactly once (the dedupe ledger makes a retry a no-op)", len(f.got))
	}
}

func TestNotifier_FlapGuardPausesAnEndpointThatNotifiesTooOften(t *testing.T) {
	f := newFake()
	p := &problems{}
	clock := time.Unix(10_000, 0)
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	n := startNotifier(t, notifierConfig{Dispatcher: f, Describe: describeOK, OnProblem: p.add, Queue: 64, Workers: 1, Timeout: time.Minute, FlapMax: 4, FlapWindow: time.Hour, Now: now})
	for i := 0; i < 4; i++ {
		kind := notify.Down
		if i%2 == 1 {
			kind = notify.Up
		}
		e := ev("flappy", kind)
		e.OutageID = "o-" + string(rune('a'+i))
		n.Enqueue(e)
	}
	f.wait(t, 4)
	n.Enqueue(ev("flappy", notify.Down)) // 5th inside the window: suppressed, with ONE notice
	n.Enqueue(ev("flappy", notify.Down)) // still suppressed, no second notice
	n.Enqueue(ev("flappy", notify.Up))   // the recovery is ALWAYS delivered, even while paused
	n.Enqueue(ev("steady", notify.Down)) // other endpoints are unaffected
	f.wait(t, 2)
	if len(f.got) != 6 || f.got[4].Kind != notify.Up || f.got[4].EndpointName != "API flappy" || f.got[5].EndpointName != "API steady" {
		t.Fatalf("got %d transitions: %+v", len(f.got), f.got)
	}
	p.mu.Lock()
	notices := len(p.l)
	p.mu.Unlock()
	if notices != 1 || !strings.Contains(p.l[0], "flapping") {
		t.Fatalf("notices = %v, want exactly one flapping notice", p.l)
	}
	mu.Lock()
	clock = clock.Add(2 * time.Hour)
	mu.Unlock()
	n.Enqueue(ev("flappy", notify.Down))
	f.wait(t, 1)
}

// ---- persist emits transitions (fake SQL with the outage semantics) ---

type fakeDB struct {
	mu     sync.Mutex
	open   bool
	seq    int
	checks int
}

func (d *fakeDB) sql(t *testing.T) *sql.DB {
	t.Helper()
	return sql.OpenDB(fakeConnector{d})
}

type fakeConnector struct{ d *fakeDB }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return fakeConn{c.d}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return nil }

type fakeConn struct{ d *fakeDB }

func (fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (fakeConn) Close() error                        { return nil }
func (c fakeConn) Begin() (driver.Tx, error)         { return fakeTx{}, nil }
func (c fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeTx{}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

func (c fakeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(q, "INSERT INTO checks") {
		c.d.mu.Lock()
		c.d.checks++
		c.d.mu.Unlock()
		return driver.RowsAffected(1), nil
	}
	return nil, errors.New("unexpected exec: " + q)
}

func (c fakeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	switch {
	case strings.Contains(q, "INSERT INTO outages"):
		if c.d.open {
			return &fakeRows{cols: []string{"id"}}, nil
		}
		c.d.open = true
		c.d.seq++
		return &fakeRows{cols: []string{"id"}, rows: [][]driver.Value{{"outage-" + string(rune('0'+c.d.seq))}}}, nil
	case strings.Contains(q, "UPDATE outages"):
		if !c.d.open {
			return &fakeRows{cols: []string{"id", "secs"}}, nil
		}
		c.d.open = false
		return &fakeRows{cols: []string{"id", "secs"}, rows: [][]driver.Value{{"outage-" + string(rune('0'+c.d.seq)), float64(125)}}}, nil
	}
	return nil, errors.New("unexpected query: " + q)
}

type fakeRows struct {
	cols []string
	rows [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

type recorder struct {
	mu  sync.Mutex
	evs []transitionEvent
}

func (r *recorder) Enqueue(ev transitionEvent) bool {
	r.mu.Lock()
	r.evs = append(r.evs, ev)
	r.mu.Unlock()
	return true
}

func schedulerOn(t *testing.T, d *fakeDB, rec *recorder) *Scheduler {
	t.Helper()
	s := &Scheduler{db: d.sql(t), now: func() time.Time { return time.Unix(2000, 0) }}
	s.notifier = rec
	return s
}

func TestPersist_NotifiesExactlyOncePerTransition(t *testing.T) {
	d := &fakeDB{}
	rec := &recorder{}
	s := schedulerOn(t, d, rec)
	ctx := context.Background()
	down := Result{Status: status.Down, Error: "timeout"}
	up := Result{Status: status.Up, StatusCode: 200}
	steps := []struct {
		res  Result
		want []notify.Kind
	}{
		{up, nil},                          // healthy: nothing
		{down, []notify.Kind{notify.Down}}, // UP -> DOWN: once
		{down, nil},                        // still DOWN: no repeat
		{down, nil},
		{up, []notify.Kind{notify.Up}}, // DOWN -> UP: recovery once
		{up, nil},
		{down, []notify.Kind{notify.Down}}, // a new outage notifies again
	}
	var seen []notify.Kind
	for i, st := range steps {
		before := len(rec.evs)
		if err := s.persist(ctx, "e1", st.res); err != nil {
			t.Fatal(err)
		}
		for _, e := range rec.evs[before:] {
			seen = append(seen, e.Kind)
		}
		if got := len(rec.evs) - before; got != len(st.want) {
			t.Fatalf("step %d: %d events, want %d", i, got, len(st.want))
		}
	}
	if rec.evs[1].OutageID != "outage-1" || rec.evs[1].Duration != 125*time.Second || rec.evs[0].OutageID != "outage-1" {
		t.Fatalf("recovery must reference the outage it closes with its duration: %+v", rec.evs)
	}
	_ = seen
}

// Restart safety: the outage lives in the database. A process that boots while
// the endpoint is already DOWN opens nothing and notifies nothing; a failure
// that began while the app was down is noticed on the first probe, once.
func TestPersist_RestartDoesNotRenotifyAndLateFailureNotifiesOnce(t *testing.T) {
	d := &fakeDB{open: true, seq: 7} // outage opened before the restart
	rec := &recorder{}
	s := schedulerOn(t, d, rec) // "new process"
	for i := 0; i < 3; i++ {
		_ = s.persist(context.Background(), "e1", Result{Status: status.Down})
	}
	if len(rec.evs) != 0 {
		t.Fatalf("already-DOWN monitor re-notified after restart: %+v", rec.evs)
	}
	d2 := &fakeDB{} // healthy in the DB, but down now: first probe after boot
	rec2 := &recorder{}
	s2 := schedulerOn(t, d2, rec2)
	_ = s2.persist(context.Background(), "e1", Result{Status: status.Down})
	_ = s2.persist(context.Background(), "e1", Result{Status: status.Down})
	if len(rec2.evs) != 1 || rec2.evs[0].Kind != notify.Down {
		t.Fatalf("events = %+v, want exactly one DOWN", rec2.evs)
	}
}
