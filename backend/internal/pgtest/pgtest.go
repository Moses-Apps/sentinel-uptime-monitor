// Package pgtest gives tests a real PostgreSQL with the app's real migrations.
//
// Selection (first match wins):
//
//  1. TEST_DATABASE_URL: use that server, but ONLY if the database name marks it
//     as a test database (ends in _test, or starts with test_ / sentinel_test);
//     anything else makes the tests fail with the rule. Each test works in its
//     own uniquely named schema, dropped afterwards; nothing else is touched.
//  2. A throwaway `docker run` of the image the chart uses (postgres:17-alpine,
//     helm/templates/postgresql.yaml default), published on a random loopback
//     port, named sentinel-pgtest-<pid>-<n> and removed afterwards (--rm plus an
//     explicit stop in Main).
//  3. Neither is available: tests skip with the reason, so CI without Docker
//     still passes.
//
// Use: func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) } and pgtest.DB(t).
package pgtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/database"
)

// Image is the PostgreSQL image the Helm chart ships by default.
const Image = "postgres:17-alpine"

var (
	once      sync.Once
	dsn       string
	startErr  error
	container string
	refused   error // TEST_DATABASE_URL does not name a test database
)

// Main runs the package's tests and removes the container afterwards.
func Main(m *testing.M) int {
	code := m.Run()
	if container != "" {
		_ = exec.Command("docker", "rm", "-f", container).Run()
	}
	return code
}

func start() {
	if v := os.Getenv("TEST_DATABASE_URL"); v != "" {
		if err := checkTestDatabase(v); err != nil {
			refused = err
			return
		}
		dsn = v
		return
	}
	if _, err := exec.LookPath("docker"); err != nil {
		startErr = fmt.Errorf("no TEST_DATABASE_URL and no docker binary")
		return
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		startErr = fmt.Errorf("no TEST_DATABASE_URL and the docker daemon is not reachable")
		return
	}
	name := fmt.Sprintf("sentinel-pgtest-%d", os.Getpid())
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD=test", "-e", "POSTGRES_USER=test", "-e", "POSTGRES_DB=sentinel",
		"-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data", Image).CombinedOutput()
	if err != nil {
		startErr = fmt.Errorf("docker run %s: %v: %s", Image, err, strings.TrimSpace(string(out)))
		return
	}
	container = name
	portOut, err := exec.Command("docker", "port", name, "5432/tcp").Output()
	if err != nil {
		startErr = fmt.Errorf("docker port: %v", err)
		return
	}
	hostPort := strings.TrimSpace(strings.Split(string(portOut), "\n")[0])
	hostPort = hostPort[strings.LastIndex(hostPort, ":")+1:]
	dsn = fmt.Sprintf("postgres://test:test@127.0.0.1:%s/sentinel?sslmode=disable", hostPort)
	// Wait until the server accepts connections (the image restarts once during init).
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		db, err := sql.Open("pgx", dsn)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err = db.PingContext(ctx)
			cancel()
			db.Close()
			if err == nil {
				// Two consecutive successes: past the init restart.
				time.Sleep(500 * time.Millisecond)
				db2, _ := sql.Open("pgx", dsn)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				err = db2.PingContext(ctx)
				cancel()
				db2.Close()
				if err == nil {
					return
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	startErr = fmt.Errorf("postgres in %s did not become ready", name)
}

// DB returns a connection to a private, uniquely named schema of the test
// database with every real migration applied (the app's own database.Migrate),
// or skips the test. The schema is dropped when the test ends; nothing else in
// the database is touched.
func DB(t *testing.T) *sql.DB {
	t.Helper()
	once.Do(start)
	if refused != nil {
		t.Fatalf("refusing to run: %v", refused)
	}
	if startErr != nil {
		t.Skipf("real-database tests skipped: %v", startErr)
	}
	schema := newSchemaName()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	db, err := sql.Open("pgx", withSearchPath(dsn, schema))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(16)
	t.Cleanup(func() {
		db.Close()
		_, _ = admin.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`)
		admin.Close()
	})
	if err := database.Migrate(db); err != nil {
		t.Fatalf("apply the real migrations: %v", err)
	}
	return db
}

// Seed inserts one tenant's profile with one enabled public endpoint and
// returns their ids. Names are fixed so tests can assert on them.
func Seed(t *testing.T, db *sql.DB, tenant, name string) (profileID, endpointID string) {
	t.Helper()
	if err := db.QueryRow(`INSERT INTO profiles (tenant_id, name) VALUES ($1, $2) RETURNING id::text`, tenant, name).Scan(&profileID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO endpoints (profile_id, name, url) VALUES ($1, $2, 'https://api.example.com/health') RETURNING id::text`, profileID, name+" API").Scan(&endpointID); err != nil {
		t.Fatal(err)
	}
	return profileID, endpointID
}

// checkTestDatabase refuses a TEST_DATABASE_URL whose database name does not
// clearly mark a test database: the name must end in "_test" or start with
// "test_" or "sentinel_test". The harness creates and drops its own uniquely
// named schemas, but a mistyped URL must still never reach a real database.
func checkTestDatabase(raw string) error {
	rule := "TEST_DATABASE_URL must be a postgres:// URL whose database name ends in \"_test\" or starts with \"test_\" or \"sentinel_test\" (the harness only runs against databases marked as test databases)"
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return errors.New(rule + "; the value is not a postgres:// URL")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if strings.HasSuffix(name, "_test") || strings.HasPrefix(name, "test_") || strings.HasPrefix(name, "sentinel_test") {
		return nil
	}
	return fmt.Errorf("%s; database %q is not marked as a test database", rule, name)
}

var schemaSeq atomic.Int64

// newSchemaName returns a schema name unique to this process and call.
func newSchemaName() string {
	return fmt.Sprintf("sentinel_t_%d_%d", os.Getpid(), schemaSeq.Add(1))
}

// withSearchPath returns dsn with search_path pinned to schema.
func withSearchPath(dsn, schema string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
