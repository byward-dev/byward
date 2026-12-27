package postgres

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

const dsnBase = "host=db.example port=5432 user=byward dbname=byward "

// DSNs that are less than verify-full, each for its own reason.
var weakDSNs = []struct {
	name, dsn string
	env       map[string]string
}{
	{"no sslmode is pgx's prefer", dsnBase, nil},
	{"prefer from the environment", dsnBase, map[string]string{"PGSSLMODE": "prefer"}},
	{"disable", dsnBase + "sslmode=disable", nil},
	{"allow", dsnBase + "sslmode=allow", nil},
	{"prefer", dsnBase + "sslmode=prefer", nil},
	{"require", dsnBase + "sslmode=require", nil},
	{"require with a root CA acts as verify-ca", dsnBase + "sslmode=require sslrootcert=" + caPlaceholder, nil},
	{"verify-ca", dsnBase + "sslmode=verify-ca sslrootcert=" + caPlaceholder, nil},
	{"direct negotiation turns prefer into require", dsnBase + "sslmode=prefer sslnegotiation=direct", nil},
	{"a Unix socket gets no TLS", "host=/var/run/postgresql user=byward sslmode=verify-full", nil},
	{"a Unix socket among TCP hosts", "host=db.example,/var/run/postgresql user=byward sslmode=verify-full", nil},
}

// caPlaceholder stands for a CA file a test writes; withCA puts its path in.
const caPlaceholder = "{ca}"

func withCA(dsn, ca string) string { return strings.ReplaceAll(dsn, caPlaceholder, ca) }

// D4 of #227: only verify-full is accepted, judged on what pgx parsed, so neither an environment
// variable nor a missing sslmode (pgx's default is prefer) can weaken it.
func TestOnlyVerifyFullIsAccepted(t *testing.T) {
	ca := writeCA(t)
	for _, tc := range []struct {
		name, dsn string
		env       map[string]string
	}{
		{"verify-full", dsnBase + "sslmode=verify-full", nil},
		{"verify-full with a root CA", dsnBase + "sslmode=verify-full sslrootcert=" + caPlaceholder, nil},
		{"verify-full as a URL", "postgres://byward@db.example/byward?sslmode=verify-full", nil},
		{"sslrootcert=system forces verify-full", dsnBase + "sslmode=require sslrootcert=system", nil},
		{"verify-full on every host", "host=a.example,b.example user=byward sslmode=verify-full", nil},
		{"verify-full from the environment", dsnBase, map[string]string{"PGSSLMODE": "verify-full"}},
		{"direct negotiation with verify-full", dsnBase + "sslmode=verify-full sslnegotiation=direct", nil},
	} {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			setEnv(t, tc.env)
			if _, err := parseDSN(withCA(tc.dsn, ca), false); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
	for _, tc := range weakDSNs {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			setEnv(t, tc.env)
			if _, err := parseDSN(withCA(tc.dsn, ca), false); err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") {
				t.Fatalf("err = %v, want the verify-full refusal", err)
			}
		})
	}
}

// Development mode lifts the verify-full rule, for every weaker DSN.
func TestDevelopmentModeAcceptsEveryWeakerDSN(t *testing.T) {
	ca := writeCA(t)
	for _, tc := range weakDSNs {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, tc.env)
			if _, err := parseDSN(withCA(tc.dsn, ca), true); err != nil {
				t.Fatalf("refused in development mode: %v", err)
			}
		})
	}
}

// The pool pings a connection idle for over a second within 2 s, so a silent one is given up in
// time for the call to try another (#1180); a DSN's own non-zero pool_ping_timeout wins, and a
// negative one means none. Through the real DSN parsing; 2 s as a literal.
func TestThePoolsPingTimeoutIsTwoSecondsUnlessTheDSNGivesOne(t *testing.T) {
	for dsn, want := range map[string]time.Duration{
		dsnBase + "sslmode=disable":                       2 * time.Second,
		dsnBase + "sslmode=disable pool_ping_timeout=3s":  3 * time.Second,
		dsnBase + "sslmode=disable pool_ping_timeout=0":   2 * time.Second, // pgx's "none" reads as unset
		dsnBase + "sslmode=disable pool_ping_timeout=-1s": -time.Second,    // none, as an operator asks for it
	} {
		cfg, err := parseDSN(dsn, true)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PingTimeout != want {
			t.Errorf("%q: ping timeout %v, want %v", dsn, cfg.PingTimeout, want)
		}
	}
}

// Open applies the rule before connecting: a plaintext DSN outside development mode fails at once,
// without a server to connect to.
func TestOpenRefusesPlaintextOutsideDevelopmentMode(t *testing.T) {
	pgtest.ClearEnv(t)
	_, err := Open(context.Background(), Options{DSN: "host=127.0.0.1 port=1 user=byward sslmode=disable"})
	if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") {
		t.Fatalf("err = %v, want the verify-full refusal", err)
	}
}

// A DSN that does not parse is never quoted, whatever the error pgx wraps; a file error keeps its
// path, which helps and holds no secret.
func TestADSNThatDoesNotParseIsNotQuoted(t *testing.T) {
	const secret = "0b6e1f6c-5d0e-4a51-9a59-2f7f6b0f7c3e"
	for _, tc := range []struct{ name, dsn string }{
		{"an invalid port", "postgres://byward:" + secret + "@db.example:port/byward"},
		{"an unescaped slash in the password", "postgres://byward:pass/" + secret + "@db.example:5432/byward"},
		{"an unescaped at sign in the user", "postgres://byward@" + secret + ":x@db.example/byward"},
		{"a bad URL escape", "postgres://byward:" + secret + "@db.example/byward?%zz=1"},
		{"an unterminated quote", "host=db.example password='" + secret},
		{"a bad pool setting", "host=db.example password=" + secret + " pool_max_conns=many"},
		{"a bad connection setting", "host=db.example password=" + secret + " connect_timeout=never"},
		{"an unknown sslmode", "host=db.example password=" + secret + " sslmode=sometimes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pgtest.ClearEnv(t)
			_, err := parseDSN(tc.dsn, false)
			if err == nil || !strings.Contains(err.Error(), "does not parse") {
				t.Fatalf("err = %v, want the parse refusal", err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "db.example") {
				t.Fatalf("the error quotes the DSN: %v", err)
			}
		})
	}
	t.Run("a missing CA file is named", func(t *testing.T) {
		pgtest.ClearEnv(t)
		missing := filepath.Join(t.TempDir(), "no-ca.pem")
		_, err := parseDSN("host=db.example password="+secret+" sslmode=verify-full sslrootcert="+missing, false)
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), missing) || strings.Contains(err.Error(), secret) {
			t.Fatalf("err = %v, want the missing file named and no password", err)
		}
	})
}

// setEnv clears the PG* variables, then sets env.
func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	pgtest.ClearEnv(t)
	for k, v := range env {
		t.Setenv(k, v)
	}
}

// writeCA writes a CA certificate for sslrootcert and returns its path.
func writeCA(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, testcert.Root(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The startup log's TLS mode follows the parsed DSN: verify-full, unverified for require, off for
// plaintext (the last two in development mode only).
func TestTheTLSModeNamesHowTheConnectionIsProtected(t *testing.T) {
	for _, tc := range []struct{ sslmode, want string }{
		{"verify-full", "verify-full"}, {"require", "unverified"}, {"disable", "off"},
	} {
		t.Run(tc.sslmode, func(t *testing.T) {
			pgtest.ClearEnv(t)
			cfg, err := parseDSN("host=db.example user=byward sslmode="+tc.sslmode, true)
			if err != nil {
				t.Fatal(err)
			}
			if got := tlsMode(&cfg.ConnConfig.Config); got != tc.want {
				t.Fatalf("tlsMode = %q, want %q", got, tc.want)
			}
		})
	}
}

// describe names the database for the startup log, the operator commands' success lines and their
// refusals: host, port, database and TLS, never the password (L152).
func TestDescribeNamesTheDatabaseNeverThePassword(t *testing.T) {
	pgtest.ClearEnv(t)
	cfg, err := parseDSN("postgres://byward:s3cret-pw@db.example:6543/byw?sslmode=verify-full", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := describe(cfg.ConnConfig); got != "host=db.example port=6543 dbname=byw tls=verify-full" || strings.Contains(got, "s3cret") {
		t.Fatalf("describe = %q; want host, port, database and TLS, never the password", got)
	}
}
