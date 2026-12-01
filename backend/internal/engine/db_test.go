package engine

import (
	"context"
	"database/sql"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/notify"
	"github.com/moses-platform/fullstack-oidc/internal/pgtest"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

func dbScheduler(db *sql.DB, rec *recorder) *Scheduler {
	s := &Scheduler{db: db, now: time.Now}
	if rec != nil {
		s.notifier = rec
	}
	return s
}

func count(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// raced runs f in n goroutines released together.
func raced(n int, f func(i int) error) []error {
	start := make(chan struct{})
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = f(i)
		}(i)
	}
	close(start)
	wg.Wait()
	return errs
}

var down = Result{Status: status.Down, Error: "timeout"}
var up = Result{Status: status.Up, StatusCode: 200, LatencyMS: 12}

// The exactly-once claim behind notifications: two writers that both see "no
// open outage" must open ONE outage; the loser must neither error nor notify.
func TestDB_TwoConcurrentWritersOpenOneOutageAndNotifyOnce(t *testing.T) {
	db := pgtest.DB(t)
	for round := 0; round < 20; round++ {
		_, ep := pgtest.Seed(t, db, "tenant-a", "p")
		rec := &recorder{}
		s := dbScheduler(db, rec)
		for i, err := range raced(2, func(int) error { return s.persist(context.Background(), ep, down) }) {
			if err != nil {
				t.Fatalf("round %d writer %d failed instead of losing quietly: %v", round, i, err)
			}
		}
		if n := count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1 AND is_open`, ep); n != 1 {
			t.Fatalf("round %d: %d open outages", round, n)
		}
		if len(rec.evs) != 1 || rec.evs[0].Kind != notify.Down {
			t.Fatalf("round %d: events = %+v, want exactly one DOWN", round, rec.evs)
		}
		if n := count(t, db, `SELECT count(*) FROM checks WHERE endpoint_id = $1`, ep); n != 2 {
			t.Fatalf("round %d: %d check rows, want both probes recorded", round, n)
		}
	}
}

func TestDB_TwoConcurrentRecoveriesCloseOnceAndNotifyOnce(t *testing.T) {
	db := pgtest.DB(t)
	for round := 0; round < 20; round++ {
		_, ep := pgtest.Seed(t, db, "tenant-a", "p")
		if err := dbScheduler(db, nil).persist(context.Background(), ep, down); err != nil {
			t.Fatal(err)
		}
		rec := &recorder{}
		s := dbScheduler(db, rec)
		for i, err := range raced(2, func(int) error { return s.persist(context.Background(), ep, up) }) {
			if err != nil {
				t.Fatalf("round %d writer %d: %v", round, i, err)
			}
		}
		if len(rec.evs) != 1 || rec.evs[0].Kind != notify.Up || rec.evs[0].Duration < 0 {
			t.Fatalf("round %d: events = %+v, want exactly one UP", round, rec.evs)
		}
		if n := count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1 AND NOT is_open AND ended_at IS NOT NULL`, ep); n != 1 {
			t.Fatalf("round %d: %d closed outages", round, n)
		}
	}
}

func TestDB_RestartWhileDownOpensNothingNew(t *testing.T) {
	db := pgtest.DB(t)
	_, ep := pgtest.Seed(t, db, "tenant-a", "p")
	if err := dbScheduler(db, nil).persist(context.Background(), ep, down); err != nil {
		t.Fatal(err)
	}
	var startedBefore time.Time
	_ = db.QueryRow(`SELECT started_at FROM outages WHERE endpoint_id = $1`, ep).Scan(&startedBefore)
	rec := &recorder{}
	reborn := dbScheduler(db, rec) // a new process on the same database
	for i := 0; i < 3; i++ {
		if err := reborn.persist(context.Background(), ep, down); err != nil {
			t.Fatal(err)
		}
	}
	var startedAfter time.Time
	_ = db.QueryRow(`SELECT started_at FROM outages WHERE endpoint_id = $1`, ep).Scan(&startedAfter)
	if len(rec.evs) != 0 || !startedBefore.Equal(startedAfter) || count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1`, ep) != 1 {
		t.Fatalf("events=%+v started %v -> %v", rec.evs, startedBefore, startedAfter)
	}
}

func TestDB_FlappingCreatesDistinctOutagesAndAlternatingEvents(t *testing.T) {
	db := pgtest.DB(t)
	_, ep := pgtest.Seed(t, db, "tenant-a", "p")
	rec := &recorder{}
	s := dbScheduler(db, rec)
	for i := 0; i < 3; i++ {
		for _, r := range []Result{down, down, up, up} {
			if err := s.persist(context.Background(), ep, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(rec.evs) != 6 {
		t.Fatalf("%d events, want 3 DOWN + 3 UP", len(rec.evs))
	}
	ids := map[string]bool{}
	for i, e := range rec.evs {
		want := notify.Down
		if i%2 == 1 {
			want = notify.Up
		}
		if e.Kind != want {
			t.Fatalf("event %d = %s, want %s", i, e.Kind, want)
		}
		if e.Kind == notify.Down {
			ids[e.OutageID] = true
		}
	}
	if len(ids) != 3 || rec.evs[1].OutageID != rec.evs[0].OutageID {
		t.Fatalf("each flap is its own outage, and the recovery names the outage it closes: %+v", rec.evs)
	}
}

// Each statement acts on its own endpoint only, whatever the tenant.
func TestDB_StatementsAreScopedToTheirEndpoint(t *testing.T) {
	db := pgtest.DB(t)
	_, a := pgtest.Seed(t, db, "tenant-a", "a")
	_, b := pgtest.Seed(t, db, "tenant-b", "b")
	s := dbScheduler(db, &recorder{})
	for _, r := range []Result{down} {
		if err := s.persist(context.Background(), a, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.persist(context.Background(), b, down); err != nil {
		t.Fatal(err)
	}
	if err := s.persist(context.Background(), a, up); err != nil {
		t.Fatal(err)
	}
	if count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1 AND is_open`, b) != 1 || count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1 AND is_open`, a) != 0 {
		t.Fatal("recovering A must not touch B's open outage")
	}
	if count(t, db, `SELECT count(*) FROM checks WHERE endpoint_id = $1`, a) != 2 || count(t, db, `SELECT count(*) FROM checks WHERE endpoint_id = $1`, b) != 1 {
		t.Fatal("check rows landed on the wrong endpoint")
	}
}

// The scheduler's own queries (never executed before) against the real schema.
func TestDB_SchedulerLoadsSpecsFromTheRealSchema(t *testing.T) {
	db := pgtest.DB(t)
	_, ep := pgtest.Seed(t, db, "tenant-a", "p")
	if _, err := db.Exec(`UPDATE endpoints SET expected_status_codes = '{200,204}', request_headers = '{"X-Api-Key":"k"}'::jsonb, interval_seconds = 5 WHERE id = $1`, ep); err != nil {
		t.Fatal(err)
	}
	s := dbScheduler(db, nil)
	specs, err := s.loadEnabled(context.Background())
	if err != nil || len(specs) != 1 {
		t.Fatalf("%v %d", err, len(specs))
	}
	sp := specs[0]
	if sp.spec.ID != ep || len(sp.spec.ExpectedStatusCodes) != 2 || sp.spec.RequestHeaders["X-Api-Key"] != "k" || sp.interval != minInterval {
		t.Fatalf("%+v", sp)
	}
	one, err := s.loadOne(context.Background(), ep)
	if err != nil || one.spec.URL != "https://api.example.com/health" {
		t.Fatalf("%v %+v", err, one)
	}
	if _, err := s.loadOne(context.Background(), "00000000-0000-0000-0000-000000000000"); err != ErrEndpointNotFound {
		t.Fatalf("unknown endpoint: %v", err)
	}
}

// The notifier's own SQL: it resolves the tenant from the profile and writes
// an in-app notice into THAT tenant's profile only.
func TestDB_NotifierResolvesTenantAndWritesTheNoticeInScope(t *testing.T) {
	db := pgtest.DB(t)
	pa, a := pgtest.Seed(t, db, "tenant-a", "alpha")
	_, _ = pgtest.Seed(t, db, "tenant-b", "beta")
	n := NewNotifier(db, notify.NopDispatcher{})
	n.cfg.OnProblem(context.Background(), transitionEvent{EndpointID: a, OutageID: "x", Kind: notify.Down}, "delivery failed: boom")
	var tenant, profile, name, transition, subject string
	if err := db.QueryRow(`SELECT tenant_id, profile_id::text, endpoint_name, transition::text, subject FROM in_app_notifications`).Scan(&tenant, &profile, &name, &transition, &subject); err != nil {
		t.Fatalf("notice not recorded: %v", err)
	}
	if tenant != "tenant-a" || profile != pa || name != "alpha API" || transition != "down" || subject == "" {
		t.Fatalf("%s %s %s %s %q", tenant, profile, name, transition, subject)
	}
	if count(t, db, `SELECT count(*) FROM in_app_notifications WHERE tenant_id = 'tenant-b'`) != 0 {
		t.Fatal("a notice leaked into another tenant")
	}
	info, err := n.cfg.Describe(context.Background(), a)
	if err != nil || info.TenantID != "tenant-a" || info.ProfileID != pa {
		t.Fatalf("%+v %v", info, err)
	}
}

func TestDB_ProfileDeleteCascadesToEverythingItOwns(t *testing.T) {
	db := pgtest.DB(t)
	p, ep := pgtest.Seed(t, db, "tenant-a", "p")
	other, otherEp := pgtest.Seed(t, db, "tenant-a", "keep")
	s := dbScheduler(db, nil)
	_ = s.persist(context.Background(), ep, down)
	_ = s.persist(context.Background(), otherEp, down)
	var design string
	if err := db.QueryRow(`INSERT INTO notification_designs (profile_id, name) VALUES ($1, 'd') RETURNING id::text`, p).Scan(&design); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notification_deliveries (design_id, outage_id, transition, channel) SELECT $1, id, 'down', 'in_app' FROM outages WHERE endpoint_id = $2`, design, ep); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO in_app_notifications (tenant_id, profile_id, transition, subject) VALUES ('tenant-a', $1, 'down', 's')`, p); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM profiles WHERE id = $1`, p); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`SELECT count(*) FROM endpoints WHERE id = '` + ep + `'`,
		`SELECT count(*) FROM checks WHERE endpoint_id = '` + ep + `'`,
		`SELECT count(*) FROM outages WHERE endpoint_id = '` + ep + `'`,
		`SELECT count(*) FROM notification_designs WHERE profile_id = '` + p + `'`,
		`SELECT count(*) FROM notification_deliveries WHERE design_id = '` + design + `'`,
		`SELECT count(*) FROM in_app_notifications WHERE profile_id = '` + p + `'`,
	} {
		if n := count(t, db, q); n != 0 {
			t.Errorf("%s = %d, want 0 after the profile was deleted", q, n)
		}
	}
	if count(t, db, `SELECT count(*) FROM outages WHERE endpoint_id = $1`, otherEp) != 1 || count(t, db, `SELECT count(*) FROM profiles WHERE id = $1`, other) != 1 {
		t.Fatal("the cascade removed another profile's data")
	}
}
