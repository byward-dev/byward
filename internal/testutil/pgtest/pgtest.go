// Package pgtest is PostgreSQL support for tests. ClearEnv keeps the host's PostgreSQL environment
// out of any test. Start runs a container per pinned image, with TLS on and a certificate from a CA
// made for the test, so tests connect with sslmode=verify-full as production must (#227), and
// StartPooler a PgBouncer in front of one (#1121); it needs
// Docker and runs only when BYWARD_POSTGRES=1 (Require, `mise run test:postgres`). A test that calls
// Require or Start, directly or through a helper, must be in that task's -run, or the unit suite fails
// (TestThePostgresLaneRunsEveryTestThatNeedsPostgreSQL); the lane fails when one skips (#1196).
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// ClearEnv unsets the PG* variables pgx reads from the process, points its password and service
// files at files that do not exist, and gives the test an empty home directory, whose .postgresql
// directory pgx reads a root certificate and a client certificate and key from, for the rest of the
// test. So the developer's environment cannot change what a test dials or how a DSN parses (#509).
// It also sets DOCKER_CONFIG to the real ~/.docker, unless it is set and not empty, so the docker
// CLI that Server.Exec runs keeps the host's context under the empty home. A test sets what it
// needs afterwards. It uses t.Setenv, so the test cannot run in parallel.
func ClearEnv(t testing.TB) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PG") {
			t.Setenv(name, "")    // restored when the test ends
			_ = os.Unsetenv(name) // pgx keeps an empty PGSSLCERTMODE and refuses it, so unset, not empty
		}
	}
	t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("PGSERVICEFILE", filepath.Join(t.TempDir(), "none"))
	if os.Getenv("DOCKER_CONFIG") == "" { // Server.Exec's docker CLI finds its context under HOME
		if home, err := os.UserHomeDir(); err == nil {
			t.Setenv("DOCKER_CONFIG", filepath.Join(home, ".docker"))
		}
	}
	t.Setenv("HOME", t.TempDir())
}

// ClearEnvKeepDefaults is ClearEnv with the password and service files back at their defaults under
// the empty home, where a test that checks how the driver finds them writes them (#851).
func ClearEnvKeepDefaults(t testing.TB) {
	t.Helper()
	ClearEnv(t)
	t.Setenv("PGPASSFILE", "") // the driver takes an empty variable as unset
	t.Setenv("PGSERVICEFILE", "")
}

// Images are the versions the store is tested on: the oldest it claims (15) and the newest, pinned
// by digest. Dependabot does not see Go values: keep each at least 14 days old by Docker Hub's
// last-updated date when updating (ADR-0024 §5). 15.18: 2026-08-05; 18.4: 2026-08-06.
var Images = []struct{ Name, Image string }{
	{"15", "postgres:15.18@sha256:6eb0add3b77c081df18aa518ce43df58fdcc40f2e6d868a6fd08038dc7acd425"},
	{"18", "postgres:18.4@sha256:a02db8cac496f15b094798a38254f14d6e00741f709360e5e00bb6668ea31636"},
}

// startup bounds the image pull, initdb and the first connection.
const startup = 3 * time.Minute

// Label marks every container Start runs, so an operator can list them, leftovers included:
// docker ps --filter label=dev.byward.test=pgtest. Nothing removes containers by it: a running
// test's container is its own.
const Label = "dev.byward.test=pgtest"

// lifetime is how long a container runs at most. It ends one whose test binary was killed before its
// cleanups ran (a -timeout panic, kill -9, a crashed runner), and is longer than any test timeout
// (test:integration's 11 minutes); the container is started with --rm, so it is then removed too.
const lifetime = time.Hour

// Server is one PostgreSQL container. Its certificate names 127.0.0.1 only.
type Server struct {
	Host, Port, Password string
	CAFile               string        // the CA that signed the server's certificate, for sslrootcert
	Admin                *pgxpool.Pool // the postgres database, for creating and dropping test databases
	container            string
}

// Require skips unless BYWARD_POSTGRES=1, and fails when it is set without Docker.
func Require(t testing.TB) {
	t.Helper()
	if os.Getenv("BYWARD_POSTGRES") != "1" {
		t.Skip("set BYWARD_POSTGRES=1 to run the PostgreSQL tests (needs Docker)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("BYWARD_POSTGRES=1 but docker is not available: %v", err)
	}
}

// Start runs image with TLS on and returns once it accepts a verify-full connection. The container
// is removed when the test ends, and ends on its own after lifetime if the test never does (#1056).
func Start(t testing.TB, image string) *Server {
	t.Helper()
	return start(t, image, lifetime)
}

// start is Start with the container's lifetime: GNU timeout (coreutils, in the pinned images) runs
// the entrypoint and sends PostgreSQL SIGINT, its fast shutdown, at the end, and SIGKILL a minute
// later if it is still running.
func start(t testing.TB, image string, lifetime time.Duration) *Server {
	t.Helper()
	dir := t.TempDir()
	// The container's root reads the files and copies them for the postgres user: world-readable
	// test data, including a key made for this test only.
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: test certificates the container reads
		t.Fatal(err)
	}
	b := testcert.Issue(t, testcert.Options{Hosts: []string{"127.0.0.1"}, Leaf: testcert.Valid(time.Now(), 1)})
	for name, data := range map[string][]byte{"ca.pem": b.RootPEM, "server.crt": b.Cert, "server.key": b.Key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil { //nolint:gosec // G306: read by the container
			t.Fatal(err)
		}
	}
	s := &Server{Host: "127.0.0.1", Password: randomHex(t), CAFile: filepath.Join(dir, "ca.pem"), container: "byward-postgres-" + randomHex(t)}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", s.container).Run() }) //nolint:gosec // G204: our own container name
	// PostgreSQL refuses a key readable by others: the entrypoint copies it with mode 0600 for the
	// postgres user before starting the server. Docker picks the host port.
	setup := "install -d -o postgres -m 0700 /run/byward-tls && " +
		"install -o postgres -m 0600 /tls/server.crt /tls/server.key /run/byward-tls/ && " +
		fmt.Sprintf("exec timeout -s INT -k 60 %d ", int(lifetime.Seconds())) +
		"docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/byward-tls/server.crt " +
		"-c ssl_key_file=/run/byward-tls/server.key -c fsync=off"
	run := exec.Command("docker", "run", "-d", "--rm", "--label", Label, "--name", s.container, "-p", "127.0.0.1::5432", //nolint:gosec // G204: a pinned image and our own arguments
		"-e", "POSTGRES_PASSWORD="+s.Password, "-v", dir+":/tls:ro", "--tmpfs", "/var/lib/postgresql",
		"--entrypoint", "sh", image, "-c", setup)
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run %s: %v\n%s", image, err, out)
	}
	s.Port = publishedPort(t, s.container, "5432")

	ctx, cancel := context.WithTimeout(context.Background(), startup)
	defer cancel()
	// During initdb the entrypoint's temporary server listens on its Unix socket only, so the first
	// TCP connection that works is the final server's.
	for {
		cfg, err := pgxpool.ParseConfig(s.DSN("postgres"))
		if err != nil {
			t.Fatal(err)
		}
		if s.Admin, err = pgxpool.NewWithConfig(ctx, cfg); err == nil {
			if err = s.Admin.Ping(ctx); err == nil {
				t.Cleanup(s.Admin.Close)
				return s
			}
			s.Admin.Close()
		}
		select {
		case <-ctx.Done():
			logs, _ := exec.Command("docker", "logs", "--tail", "60", s.container).CombinedOutput() //nolint:gosec // G204: our own container name
			t.Fatalf("PostgreSQL did not accept a connection within %s: %v\n%s", startup, err, logs)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// publishedPort returns the host port docker publishes the container's port on: the first line of
// docker port, such as 127.0.0.1:55001.
func publishedPort(t testing.TB, container, port string) string {
	t.Helper()
	published, err := exec.Command("docker", "port", container, port+"/tcp").Output() //nolint:gosec // G204: our own container name
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	_, p, err := net.SplitHostPort(strings.TrimSpace(strings.Split(string(published), "\n")[0]))
	if err != nil {
		t.Fatalf("docker port %q: %v", published, err)
	}
	return p
}

// DSN is a verify-full URL for database db.
func (s *Server) DSN(db string) string {
	return (&url.URL{Scheme: "postgres", User: url.UserPassword("postgres", s.Password), Host: net.JoinHostPort(s.Host, s.Port),
		Path: "/" + db, RawQuery: url.Values{"sslmode": {"verify-full"}, "sslrootcert": {s.CAFile}}.Encode()}).String()
}

// PgBouncer is the pooler StartPooler runs, pinned by digest and kept at least 14 days old as Images
// are. v1.26.1-p0: 2026-10-19.
const PgBouncer = "edoburu/pgbouncer:v1.26.1-p0@sha256:488422e38cff912895d0d65d8963fcd306e6ac589a724398b6eb8e294e94d624"

// Pooler is a PgBouncer container in front of a Server. It speaks plaintext, to the client and to
// the server, so a store opens through it only with AllowPlaintext.
type Pooler struct {
	Host, Port, password string
}

// StartPooler runs PgBouncer in front of s in pool mode mode (transaction or session) and returns
// once a connection through it works. It reaches s by its address on Docker's default network, and
// is removed when the test ends, or ends on its own after lifetime as Start's containers do.
func (s *Server) StartPooler(t testing.TB, mode string) *Pooler {
	t.Helper()
	addr, err := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", s.container).Output() //nolint:gosec // G204: our own container name
	if err != nil || strings.TrimSpace(string(addr)) == "" {
		t.Fatalf("docker inspect %s: no address (%v)", s.container, err)
	}
	name := "byward-pgbouncer-" + randomHex(t)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec // G204: our own container name

	run := exec.Command("docker", "run", "-d", "--rm", "--label", Label, "--name", name, "-p", "127.0.0.1::6432", //nolint:gosec // G204: a pinned image and our own arguments
		"-e", "DB_HOST="+strings.TrimSpace(string(addr)), "-e", "DB_USER=postgres", "-e", "DB_PASSWORD="+s.Password,
		"-e", "AUTH_TYPE=scram-sha-256", "-e", "POOL_MODE="+mode, "-e", "LISTEN_PORT=6432",
		"--entrypoint", "timeout", PgBouncer, "-s", "INT", "-k", "60", strconv.Itoa(int(lifetime.Seconds())),
		"/entrypoint.sh", "/usr/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run %s: %v\n%s", PgBouncer, err, out)
	}
	p := &Pooler{Host: "127.0.0.1", Port: publishedPort(t, name, "6432"), password: s.Password}
	// As start's loop: the ctx bounds a connect that hangs.
	ctx, cancel := context.WithTimeout(context.Background(), startup)
	defer cancel()
	for {
		c, err := pgx.Connect(ctx, p.DSN("postgres"))
		if err == nil {
			_ = c.Close(ctx)
			return p
		}
		select {
		case <-ctx.Done():
			t.Fatalf("PgBouncer did not accept a connection within %s: %v", startup, err)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// DSN is a plaintext URL for database db through the pooler.
func (p *Pooler) DSN(db string) string {
	return (&url.URL{Scheme: "postgres", User: url.UserPassword("postgres", p.password), Host: net.JoinHostPort(p.Host, p.Port),
		Path: "/" + db, RawQuery: url.Values{"sslmode": {"disable"}}.Encode()}).String()
}

// NewDatabase creates an empty database, dropped when the test ends, and returns its name.
func (s *Server) NewDatabase(t testing.TB) string {
	t.Helper()
	name := "t_" + randomHex(t)
	if _, err := s.Admin.Exec(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() { _, _ = s.Admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)") })
	return name
}

// Exec runs a command in the container (pg_dump, pg_restore) as the postgres user and returns its
// standard output; it fails the test on an error.
func (s *Server) Exec(t testing.TB, stdin []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"exec", "-i", "-u", "postgres", s.container}, args...)...) //nolint:gosec // G204: our own container and the test's arguments
	cmd.Stdin = strings.NewReader(string(stdin))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker exec %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

func randomHex(t testing.TB) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
