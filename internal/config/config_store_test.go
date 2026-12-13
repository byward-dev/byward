package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const dsnFile = "/run/secrets/postgres-dsn"

// pgDSN is a connection string with a password, as an operator writes it.
const pgDSN = "postgres://byward:4f6b0c3a-9d2e-4e57-8a51-0c1d2e3f4a5b@db.example:5432/byward?sslmode=verify-full"

// loadDSN loads base plus env, with dsnFile holding pgDSN.
func loadDSN(t *testing.T, args []string, env ...string) (*Config, error) {
	t.Helper()
	files := func(p string) ([]byte, error) {
		if p == dsnFile {
			return []byte(pgDSN + "\n"), nil
		}
		return baseFiles(p)
	}
	c, _, err := Load(args, append(append([]string{}, base...), env...), files)
	return c, err
}

// The SQLite store is the default; the DSN file selects PostgreSQL, without its trailing newline,
// and no setting shows the DSN.
func TestTheDSNFileSelectsPostgreSQLAndIsNeverShown(t *testing.T) {
	c, err := load(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.StorePostgresDSN != "" {
		t.Fatalf("PostgreSQL selected without a DSN: %q", c.StorePostgresDSN)
	}
	c, err = loadDSN(t, nil, "BYWARD_STORE_POSTGRES_DSN_FILE="+dsnFile)
	if err != nil {
		t.Fatal(err)
	}
	if c.StorePostgresDSN != pgDSN {
		t.Fatalf("DSN %q, want the file's content without its newline", c.StorePostgresDSN)
	}
	for _, v := range c.Values.Effective() {
		if strings.Contains(v.Display(), "4f6b0c3a") || strings.Contains(v.Display(), "db.example") {
			t.Fatalf("%s shows the DSN: %s", v.Setting.Env(), v.Display())
		}
	}
}

// One store only, with no SQLite setting it would ignore, and PostgreSQL never with a stdio
// upstream; each refusal names the settings.
func TestThePostgreSQLStoreRefusesSQLiteSettingsOrAStdioUpstream(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{"with a state directory", nil, []string{"BYWARD_STORE_DIR=/var/lib/byward/state"}, "BYWARD_STORE_DIR"},
		{"with a counter file", nil, []string{"BYWARD_STORE_COUNTER_FILE=/var/lib/byward/store-writes"}, "BYWARD_STORE_COUNTER_FILE"},
		{"with a stdio upstream", []string{"--", "node", "server.js"}, []string{"BYWARD_UPSTREAM_URL="}, "stdio upstream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadDSN(t, tc.args, append([]string{"BYWARD_STORE_POSTGRES_DSN_FILE=" + dsnFile}, tc.env...)...)
			if err == nil || !strings.Contains(err.Error(), "BYWARD_STORE_POSTGRES_DSN_FILE") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal naming BYWARD_STORE_POSTGRES_DSN_FILE and %s", err, tc.want)
			}
		})
	}
}

// Development mode lists the PostgreSQL relaxation only when PostgreSQL is selected.
func TestDevelopmentModeListsThePlaintextPostgreSQLRelaxationOnlyForPostgreSQL(t *testing.T) {
	const relaxed = "the PostgreSQL store accepts a connection without verify-full TLS"
	dsn := "BYWARD_STORE_POSTGRES_DSN_FILE=" + dsnFile
	for _, tc := range []struct {
		name string
		args []string
		env  []string
		want bool
	}{
		{"PostgreSQL in development mode", []string{"--dev"}, []string{dsn}, true},
		{"SQLite in development mode", []string{"--dev"}, nil, false},
		{"PostgreSQL outside development mode", nil, []string{dsn}, false}, // so a production start never logs it (#355)
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := loadDSN(t, tc.args, tc.env...)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(c.Relaxations, relaxed); got != tc.want {
				t.Fatalf("relaxations %q; want %q listed: %v", c.Relaxations, relaxed, tc.want)
			}
		})
	}
}

// The shared rate-limit count waits 200ms by default, takes 10ms to 2s, and is refused outside that
// range and beside the SQLite store, which shares nothing (#902).
func TestTheRateLimitStoreTimeoutTakesItsBoundsBesidePostgreSQLOnly(t *testing.T) {
	dsn := "BYWARD_STORE_POSTGRES_DSN_FILE=" + dsnFile
	for _, tc := range []struct {
		name string
		env  []string
		want time.Duration
		err  string
	}{
		{"default", []string{dsn}, 200 * time.Millisecond, ""},
		{"lower bound", []string{dsn, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=10ms"}, 10 * time.Millisecond, ""},
		{"upper bound", []string{dsn, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=2s"}, 2 * time.Second, ""},
		{"below the range", []string{dsn, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=9ms"}, 0, "a duration from 10ms to 2s"},
		{"above the range", []string{dsn, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=2001ms"}, 0, "a duration from 10ms to 2s"},
		{"zero", []string{dsn, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=0s"}, 0, "a duration from 10ms to 2s"},
		{"beside SQLite", []string{"BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=500ms"}, 0, "BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT set without BYWARD_STORE_POSTGRES_DSN_FILE: only the PostgreSQL store reads them"},
		{"beside SQLite at its default", []string{"BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT=200ms"}, 0, "only the PostgreSQL store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := loadDSN(t, nil, tc.env...)
			switch {
			case tc.err != "":
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one containing %q", err, tc.err)
				}
			case err != nil:
				t.Fatal(err)
			case c.RateLimitStoreTimeout != tc.want:
				t.Fatalf("timeout %v, want %v", c.RateLimitStoreTimeout, tc.want)
			}
		})
	}
}
