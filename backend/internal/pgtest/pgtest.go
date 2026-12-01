// Package pgtest gives tests a real PostgreSQL with the app's real migrations.
//
// Selection (first match wins):
//
//  1. TEST_DATABASE_URL: use that server (a throwaway database; every test
//     resets the schema it uses). Nothing is started or removed.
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
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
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

// DB returns a connection to a freshly reset database with every real
// migration applied (the app's own database.Migrate), or skips the test.
func DB(t *testing.T) *sql.DB {
	t.Helper()
	once.Do(start)
	if startErr != nil {
		t.Skipf("real-database tests skipped: %v", startErr)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(16)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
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
