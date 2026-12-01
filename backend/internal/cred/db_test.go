package cred

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// The startup migration against the real schema: plaintext rows get sealed,
// sealed and empty rows are left alone, and a second run changes nothing.
func TestDB_MigrateStoredSecretsSealsOnceAndIsIdempotent(t *testing.T) {
	db := pgtest.DB(t)
	c := testCipher(t)
	profile, plain := pgtest.Seed(t, db, "tenant-a", "plain")
	_, alreadySealed := pgtest.Seed(t, db, "tenant-a", "sealed")
	_, empty := pgtest.Seed(t, db, "tenant-b", "empty")
	sealedVal := mustSeal(t, c, "already")
	mustExec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`UPDATE endpoints SET request_headers = '{"X-Api-Key":"key-123456","X-Two":"two"}'::jsonb WHERE id = $1`, plain)
	mustExec(`UPDATE endpoints SET request_headers = jsonb_build_object('X-Api-Key', $2::text) WHERE id = $1`, alreadySealed, sealedVal)
	mustExec(`INSERT INTO notification_designs (profile_id, name, channel, target) VALUES ($1, 'hook', 'webhook', '{"url":"https://hooks.example.com/T/B/TOKEN","headers":{"X-Token":"hdr-secret"}}'::jsonb)`, profile)
	mustExec(`INSERT INTO notification_designs (profile_id, name, channel, target) VALUES ($1, 'mail', 'email', '{"address":"a@b.c"}'::jsonb)`, profile)

	snapshot := func() string {
		var out []string
		for _, q := range []string{
			`SELECT coalesce(string_agg(request_headers::text, '|' ORDER BY id), '') FROM endpoints`,
			`SELECT coalesce(string_agg(target::text, '|' ORDER BY name), '') FROM notification_designs`,
		} {
			var s string
			if err := db.QueryRow(q).Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, "##")
	}

	if err := MigrateStoredSecrets(context.Background(), db, c); err != nil {
		t.Fatal(err)
	}
	first := snapshot()
	for _, leak := range []string{"key-123456", `"two"`, "TOKEN", "hdr-secret", "hooks.example.com"} {
		if strings.Contains(first, leak) {
			t.Fatalf("plaintext %q survived the migration:\n%s", leak, first)
		}
	}
	if !strings.Contains(first, "a@b.c") || !strings.Contains(first, sealedVal) {
		t.Fatalf("untouched parts changed:\n%s", first)
	}
	// Round trip through the database: what was stored opens back.
	var raw string
	_ = db.QueryRow(`SELECT request_headers::text FROM endpoints WHERE id = $1`, plain).Scan(&raw)
	if !strings.Contains(raw, sealedPrefix) {
		t.Fatalf("headers not sealed: %s", raw)
	}
	var target string
	_ = db.QueryRow(`SELECT target::text FROM notification_designs WHERE name = 'hook'`).Scan(&target)
	opened, err := OpenTarget(c, []byte(target))
	if err != nil || !strings.Contains(string(opened), "https://hooks.example.com/T/B/TOKEN") {
		t.Fatalf("target does not open back: %s %v", opened, err)
	}
	// Second run: byte-identical (nothing re-sealed with a new nonce).
	if err := MigrateStoredSecrets(context.Background(), db, c); err != nil {
		t.Fatal(err)
	}
	if second := snapshot(); second != first {
		t.Fatalf("a second run changed rows:\n%s\n!=\n%s", first, second)
	}
	var e string
	_ = db.QueryRow(`SELECT request_headers::text FROM endpoints WHERE id = $1`, empty).Scan(&e)
	if e != "{}" {
		t.Fatalf("empty headers touched: %s", e)
	}
	// No key: nothing is touched, nothing fails.
	if err := MigrateStoredSecrets(context.Background(), db, nil); err != nil {
		t.Fatal(err)
	}
}
