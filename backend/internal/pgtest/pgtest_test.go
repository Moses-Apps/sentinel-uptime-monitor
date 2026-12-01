package pgtest

import (
	"strings"
	"testing"
)

// TEST_DATABASE_URL must never point the harness at a real database.
func TestCheckTestDatabase_RefusesAnythingNotMarkedAsATestDatabase(t *testing.T) {
	refused := []string{
		"postgres://u:p@db.internal:5432/appdb?sslmode=disable",
		"postgres://u:p@localhost/sentinel",
		"postgresql://u:p@localhost/production",
		"postgres://u:p@localhost/",
		"postgres://u:p@localhost",
		"postgres://u:p@localhost/mytest",      // "test" inside a word is not a marker
		"postgres://u:p@localhost/test",        // too vague: could be anything
		"postgres://u:p@localhost/appdb_tests", // suffix must be exactly _test
		"host=localhost dbname=appdb",
		"not a url",
		"",
	}
	for _, dsn := range refused {
		err := checkTestDatabase(dsn)
		if err == nil {
			t.Errorf("%q was accepted", dsn)
			continue
		}
		if !strings.Contains(err.Error(), "_test") || !strings.Contains(err.Error(), "TEST_DATABASE_URL") {
			t.Errorf("the refusal must name the rule, got: %v", err)
		}
		if strings.Contains(err.Error(), "u:p") || strings.Contains(err.Error(), ":p@") {
			t.Errorf("the refusal leaks credentials: %v", err)
		}
	}
	for _, dsn := range []string{
		"postgres://u:p@localhost:5432/appdb_test?sslmode=disable",
		"postgres://u:p@localhost/test_sentinel",
		"postgres://u:p@localhost/sentinel_test",
		"postgresql://u:p@db/sentinel_test_ci",
	} {
		if err := checkTestDatabase(dsn); err != nil {
			t.Errorf("%q refused: %v", dsn, err)
		}
	}
}

func TestSchemaNamesAreUniquePerCall(t *testing.T) {
	a, b := newSchemaName(), newSchemaName()
	if a == b || !strings.HasPrefix(a, "sentinel_t_") {
		t.Fatalf("%q %q", a, b)
	}
}
