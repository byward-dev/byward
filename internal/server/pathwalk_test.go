package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/tracing"
)

// pathSetting loads a config with the path variable name set to a new file others can read, beside the
// settings it needs and without those it excludes, and returns the config and the file. The walks below
// read a row for each path variable they do not exempt, so a new path setting needs a row here or an
// exemption in both (#825).
func pathSetting(t *testing.T, name string) (*config.Config, string) {
	t.Helper()
	entra := []string{"BYWARD_ENTRA_TENANT", "BYWARD_ENTRA_CLIENT_ID", "BYWARD_ENTRA_CLIENT_SECRET_FILE"}
	oidc := func() []string { return append(servedEnv(t, entra...), oidcServed()...) }
	stdio := func() []string {
		return append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["/bin/sh"]`)
	}
	// oidc() with the OBO settings of oboServed in TestARefusedFileIsNamedAsGiven (asgiven_test.go)
	oboOIDC := func() []string {
		return append(oidc(), "BYWARD_OIDC_CLIENT_SECRET_FILE="+fileOf(t, "s3cret", 0o600), "BYWARD_OBO_AUDIENCE=downstream-api",
			"BYWARD_OBO_SCOPES=downstream-api", "BYWARD_OBO_CLIENT_ID=exchange-client")
	}
	// An https upstream, which the upstream's TLS settings need (#189).
	httpsServed := func() []string { return append(servedEnv(t), "BYWARD_UPSTREAM_URL=https://u/mcp") }
	tlsPair := []string{"BYWARD_TLS_CERT_FILE=" + fileOf(t, "x", 0o644), "BYWARD_TLS_KEY_FILE=" + fileOf(t, "x", 0o600)}
	rows := map[string]struct {
		content string
		env     func() []string
	}{
		"BYWARD_UPSTREAM_CREDENTIAL_FILE":      {"x", func() []string { return append(servedEnv(t), "BYWARD_ASSERTION_HEADER=X-Byward-Identity") }},
		"BYWARD_UPSTREAM_ENV_FILE":             {"KEY=value", stdio},
		"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE": {"x", httpsServed},
		"BYWARD_UPSTREAM_TLS_CA_FILE":          {"x", httpsServed},
		"BYWARD_TLS_KEY_FILE":                  {"x", func() []string { return append(servedEnv(t), tlsPair...) }},
		"BYWARD_TLS_CERT_FILE":                 {"x", func() []string { return append(servedEnv(t), tlsPair...) }},
		"BYWARD_ENTRA_CLIENT_SECRET_FILE":      {"x", func() []string { return servedEnv(t) }},
		"BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE": {"x", func() []string { return servedEnv(t, "BYWARD_ENTRA_CLIENT_SECRET_FILE") }},
		"BYWARD_ENTRA_FEDERATED_TOKEN_FILE":    {"x", func() []string { return servedEnv(t, "BYWARD_ENTRA_CLIENT_SECRET_FILE") }},
		"BYWARD_OIDC_CLIENT_SECRET_FILE":       {"x", oidc},
		"BYWARD_OIDC_CLIENT_KEY_FILE":          {"x", oidc},
		"BYWARD_KEYS_DIR":                      {"x", func() []string { return servedEnv(t) }},
		"BYWARD_ASSERTION_KEYS_DIR":            {"x", func() []string { return servedEnv(t) }},
		"BYWARD_OBO_CLIENT_SECRET_FILE":        {"x", oboOIDC},
		"BYWARD_OBO_CLIENT_KEY_FILE":           {"x", oboOIDC},
		"BYWARD_STATIC_CLIENTS_FILE":           {`{"clients":[]}`, func() []string { return servedEnv(t) }}, // the plan reads it
		"BYWARD_STORE_DIR":                     {"x", func() []string { return servedEnv(t) }},
		"BYWARD_STORE_POSTGRES_DSN_FILE":       {"x", func() []string { return servedEnv(t, "BYWARD_STORE_DIR") }},
		"BYWARD_STORE_COUNTER_FILE":            {"x", func() []string { return servedEnv(t) }},
		"BYWARD_RESOURCES_FILE": {`{"resources":[{"name":"a","path":"/a","upstream-url":"http://u/mcp"}]}`,
			func() []string { return append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com") }},
	}
	row, ok := rows[name]
	if !ok {
		t.Fatalf("no row says how to load %s: add one", name)
	}
	p := fileOf(t, row.content, 0o644)
	cfg, _, err := config.Load(nil, append(row.env(), name+"="+p), os.ReadFile)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return cfg, p
}

// walkVariables runs check for each of names that exempt does not name, and fails on an exemption that
// names none of them.
func walkVariables(t *testing.T, names []string, exempt map[string]string, check func(t *testing.T, name string)) {
	t.Helper()
	for name := range exempt {
		if !slices.Contains(names, name) {
			t.Errorf("the exemption for %s names no variable the walk covers", name)
		}
	}
	for _, name := range names {
		if _, ok := exempt[name]; !ok {
			t.Run(name, func(t *testing.T) { check(t, name) })
		}
	}
}

// Every path setting is one of byward's own paths, which stdio isolation refuses to overlap
// (ADR-0003, decision 5), or is exempt with its reason (#825). Only a certificate is one that a
// read-only path may hold (#1315).
func TestEveryPathSettingIsOneOfBywardsOwnPathsUnlessExempt(t *testing.T) {
	readable := []string{"BYWARD_TLS_CERT_FILE", "BYWARD_UPSTREAM_TLS_CA_FILE"}
	exempt := map[string]string{
		"BYWARD_DATA_DIR": "byward uses it only as the default parent of the keys, the assertion keys, the static clients and the store, which are walked themselves",
	}
	walkVariables(t, config.PathVariables(), exempt, func(t *testing.T, name string) {
		cfg, p := pathSetting(t, name)
		h := testHost(t, 9)
		own, err := ownPaths(cfg, h)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(own, func(o ownPath) bool { return o.path == resolved(t, p) && strings.HasSuffix(o.what, ", "+name) })
		if i < 0 {
			t.Fatalf("%s=%s is not among byward's own paths %v: add it to ownPaths, or exempt it here with the reason", name, p, own)
		}
		if want := slices.Contains(readable, name); own[i].readable != want {
			t.Errorf("%s: a read-only extra path may hold it: %t, want %t", name, own[i].readable, want)
		}
	})
}

// Every path setting whose file holds a secret is refused at start when others can read it, named by
// its setting, or is exempt with the reason it needs no check of its own (ADR-0018 §11, #825).
func TestEveryPathSettingIsCheckedAsASecretFileUnlessExempt(t *testing.T) {
	exempt := map[string]string{
		"BYWARD_TLS_CERT_FILE":        "the certificate is public: every client is sent it",
		"BYWARD_UPSTREAM_TLS_CA_FILE": "the CA bundle is public: the upstream's own certificate chains to it",
		"BYWARD_DATA_DIR":             "a directory: byward reads no file of its own in it, only the settings that default inside it",
		"BYWARD_KEYS_DIR":             "a directory: token.LoadKeyRing checks each key file in it",
		"BYWARD_ASSERTION_KEYS_DIR":   "a directory: assertion.LoadKeys checks each key file in it",
		"BYWARD_STATIC_CLIENTS_FILE":  "holds no secret: registration.LoadStatic checks each client_secret_file it names",
		"BYWARD_STORE_DIR":            "a directory: the SQLite store creates it with mode 0700 and sets its database files to 0600 itself (ensureFile)",
		"BYWARD_STORE_COUNTER_FILE":   "a count of the store's writes, no secret",
		"BYWARD_RESOURCES_FILE":       "holds no secret: each resource's secret files are checked themselves (TestEveryResourcesSecretFileIsOwnAndChecked)",
	}
	walkVariables(t, config.PathVariables(), exempt, func(t *testing.T, name string) {
		cfg, _ := pathSetting(t, name)
		errs := looseSecretFiles(cfg)
		if len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), name+": secret file has mode 0644") {
			t.Fatalf("a %s others can read gives %v, want only its refusal: check it in looseSecretFiles, or exempt it here with the reason", name, errs)
		}
	})
}

// otlpExempt are the trace exporter's file variables that hold no secret.
var otlpExempt = map[string]string{
	"OTEL_EXPORTER_OTLP_CERTIFICATE":               "a CA certificate, public",
	"OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE":        "a CA certificate, public",
	"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":        "the client's certificate, public: the collector is sent it",
	"OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE": "the client's certificate, public: the collector is sent it",
}

// otlpFile sets the trace exporter's file variable name to a new file others can read, with tracing
// on and the other file variables unset, and returns the file.
func otlpFile(t *testing.T, name string) string {
	t.Helper()
	for _, v := range tracing.FileVariables() {
		t.Setenv(v, "")
	}
	p := fileOf(t, "x", 0o644)
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv(name, p)
	return p
}

// Every file the trace exporter reads, named by an OTEL_ variable rather than a setting, is one of
// byward's own paths or is exempt with its reason (#846).
func TestEveryOTLPFileIsOneOfBywardsOwnPathsUnlessExempt(t *testing.T) {
	walkVariables(t, tracing.FileVariables(), otlpExempt, func(t *testing.T, name string) {
		p := otlpFile(t, name)
		h := testHost(t, 9)
		h.lookup = os.LookupEnv
		own, err := ownPaths(isolationCfg(t, "auto"), h)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(own, func(o ownPath) bool { return o.path == resolved(t, p) && strings.HasSuffix(o.what, ", "+name) }) {
			t.Fatalf("%s=%s is not among byward's own paths %v: add it to ownPaths, or exempt it here with the reason", name, p, own)
		}
	})
}

// Every file the trace exporter reads that holds a secret is refused at start when others can read
// it, named by its variable, or is exempt with its reason; --dev relaxes it, as it relaxes every other
// secret file (ADR-0018 §11, #846).
func TestEveryOTLPFileIsCheckedAsASecretFileUnlessExempt(t *testing.T) {
	walkVariables(t, tracing.FileVariables(), otlpExempt, func(t *testing.T, name string) {
		otlpFile(t, name)
		errs := looseSecretFiles(loadConfig(t, "https://mcp.example.com/mcp"))
		if len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), name+": secret file has mode 0644") {
			t.Fatalf("a %s others can read gives %v, want only its refusal: check it in looseSecretFiles, or exempt it here with the reason", name, errs)
		}
		if errs := looseSecretFiles(loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_DEV=true")); len(errs) != 0 {
			t.Errorf("with --dev, a %s others can read gives %v, want it relaxed", name, errs)
		}
	})
}

// Only the OTLP exporter reads a client key: with tracing off, or another exporter, a loose key is
// neither refused nor an own path.
func TestAnOTLPKeyIsIgnoredUnlessTheExporterIsOTLP(t *testing.T) {
	for _, exporter := range []string{"", "none", "console"} {
		t.Run("OTEL_TRACES_EXPORTER="+exporter, func(t *testing.T) {
			p := otlpFile(t, "OTEL_EXPORTER_OTLP_CLIENT_KEY")
			t.Setenv("OTEL_TRACES_EXPORTER", exporter)
			if errs := looseSecretFiles(loadConfig(t, "https://mcp.example.com/mcp")); len(errs) != 0 {
				t.Errorf("looseSecretFiles = %v, want none", errs)
			}
			h := testHost(t, 9)
			h.lookup = os.LookupEnv
			own, err := ownPaths(isolationCfg(t, "auto"), h)
			if err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(own, func(o ownPath) bool { return o.path == resolved(t, p) }) {
				t.Errorf("own paths %v include the key of an exporter that reads none", own)
			}
		})
	}
}

// pgxExempt are the PostgreSQL driver's file variables that hold no secret.
var pgxExempt = map[string]string{
	"PGSSLCERT":     "the client's certificate, public: the server is sent it",
	"PGSSLROOTCERT": "a CA certificate, public",
}

// pgxFile loads a config with the PostgreSQL store, whose DSN names no file, and the driver's file
// variable name set to a new file others can read, beside what the driver needs to read it, with
// extra settings; and returns the config and the refusal the file should get. The home is empty
// and no other PG* variable is set (pgtest.ClearEnvKeepDefaults).
func pgxFile(t *testing.T, name string, extra ...string) (*config.Config, string) {
	t.Helper()
	pgtest.ClearEnvKeepDefaults(t)
	rows := map[string]struct {
		content, what, setting string
		env                    []string
	}{
		"PGPASSFILE":    {"*:*:*:*:s3cret\n", "the PostgreSQL password file", "passfile", nil},
		"PGSSLKEY":      {"x", "the PostgreSQL client key", "sslkey", []string{"PGSSLCERT=/nonexistent/client.crt"}},
		"PGSERVICEFILE": {"[svc]\n", "the PostgreSQL service file", "servicefile", []string{"PGSERVICE=svc"}},
	}
	row, ok := rows[name]
	if !ok {
		t.Fatalf("no row says how the driver reads %s: add one", name)
	}
	p := fileOf(t, row.content, 0o644)
	for _, kv := range append(row.env, name+"="+p) {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	return pgxConfig(t, "host=db.example sslmode=verify-full", extra...), fmt.Sprintf("%s %s (%s, from %s): secret file has mode 0644, so other users", row.what, p, row.setting, name)
}

// pgxConfig loads a config with the PostgreSQL store on dsn, from a private DSN file, with extra
// settings.
func pgxConfig(t *testing.T, dsn string, extra ...string) *config.Config {
	t.Helper()
	cfg, _, err := config.Load(nil, append(append(servedEnv(t, "BYWARD_STORE_DIR"), "BYWARD_STORE_POSTGRES_DSN_FILE="+fileOf(t, dsn, 0o600)), extra...), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Every file the PostgreSQL driver reads from a PG* variable that holds a secret is refused at
// start when others can read it, named with its path and variable, and --dev relaxes it; or it is
// exempt with its reason (ADR-0018 §11, #851). The driver's files from the DSN, a service and the
// defaults under HOME are resolved the same way (postgres.SecretFiles), against pgx itself.
//
// None is one of byward's own paths: stdio isolation runs only beside a stdio upstream, and the
// PostgreSQL store is refused there (TestThePostgreSQLStoreNeverRunsBesideStdioIsolation).
//
// Other files a dependency reads from the environment are out of this class: Go 1.27.4 reads no
// SSLKEYLOGFILE; SSL_CERT_FILE and SSL_CERT_DIR (crypto/x509) name root certificates, which are
// public; and byward links neither gRPC's xDS nor Google's credentials, which read the files
// GRPC_XDS_BOOTSTRAP and GOOGLE_APPLICATION_CREDENTIALS name.
func TestEveryPostgreSQLFileVariableIsCheckedAsASecretFileUnlessExempt(t *testing.T) {
	walkVariables(t, postgres.FileVariables(), pgxExempt, func(t *testing.T, name string) {
		cfg, want := pgxFile(t, name)
		if errs := looseSecretFiles(cfg); len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), want) {
			t.Fatalf("a %s others can read gives %v, want only %q: check it in looseSecretFiles, or exempt it here with the reason", name, errs, want)
		}
		if cfg, _ := pgxFile(t, name, "BYWARD_DEV=true"); len(looseSecretFiles(cfg)) != 0 {
			t.Errorf("with --dev, a %s others can read gives %v, want it relaxed", name, looseSecretFiles(cfg))
		}
	})
}

// A loose secret file of the PostgreSQL driver is refused with where its setting came from: the
// DSN, by the setting that gave it and never with the DSN's contents; a service's section; or the
// default under HOME (#851). The variables are walked above.
func TestALoosePostgreSQLSecretFileIsRefusedWithWhereItsSettingCameFrom(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setup writes the files and returns the DSN and the loose file.
		setup func(t *testing.T, home string) (dsn, loose string)
		want  string // with <loose> for the loose file
	}{
		{
			name: "the DSN",
			setup: func(t *testing.T, _ string) (string, string) {
				key := fileOf(t, "x", 0o644)
				return "host=db.example sslmode=verify-full password=s3cretpw sslcert=/nonexistent/client.crt sslkey=" + key, key
			},
			want: "the PostgreSQL client key <loose> (sslkey, from the DSN, BYWARD_STORE_POSTGRES_DSN_FILE): secret file has mode 0644, so other users",
		},
		{
			name: "the DSN, a loose file after a private one",
			setup: func(t *testing.T, _ string) (string, string) {
				pass := fileOf(t, "*:*:*:*:s3cret\n", 0o644)
				return "host=db.example sslmode=verify-full sslcert=/nonexistent/client.crt sslkey=" + fileOf(t, "x", 0o600) + " passfile=" + pass, pass
			},
			want: "the PostgreSQL password file <loose> (passfile, from the DSN, BYWARD_STORE_POSTGRES_DSN_FILE): secret file has mode 0644, so other users",
		},
		{
			name: "a service",
			setup: func(t *testing.T, _ string) (string, string) {
				key := fileOf(t, "x", 0o644)
				t.Setenv("PGSERVICEFILE", fileOf(t, "[svc]\nsslcert=/nonexistent/client.crt\nsslkey="+key+"\n", 0o600))
				return "service=svc", key
			},
			want: "the PostgreSQL client key <loose> (sslkey, from service svc): secret file has mode 0644, so other users",
		},
		{
			name: "the default",
			setup: func(t *testing.T, home string) (string, string) {
				dir := filepath.Join(home, ".postgresql")
				if err := os.Mkdir(dir, 0o700); err != nil { //nolint:gosec // G703: the test's own HOME (pgtest.ClearEnvKeepDefaults)
					t.Fatal(err)
				}
				fileAt(t, filepath.Join(dir, "postgresql.crt"), "x", 0o644)
				return "host=db.example sslmode=verify-full", fileAt(t, filepath.Join(dir, "postgresql.key"), "x", 0o644)
			},
			want: "the PostgreSQL client key <loose> (sslkey, the default under HOME): secret file has mode 0644, so other users",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pgtest.ClearEnvKeepDefaults(t)
			dsn, loose := tc.setup(t, os.Getenv("HOME"))
			errs := looseSecretFiles(pgxConfig(t, dsn))
			want := strings.ReplaceAll(tc.want, "<loose>", loose)
			if len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), want) {
				t.Fatalf("looseSecretFiles = %v, want only %q", errs, want)
			}
			if strings.Contains(errs[0].Error(), "s3cretpw") {
				t.Errorf("the refusal %q quotes the DSN", errs[0])
			}
		})
	}
}

// The PostgreSQL store never runs beside stdio isolation: it is refused beside a stdio upstream
// (ADR-0007 §4), so the driver's secret files need not be own paths. If this ever passes a start,
// add them to ownPaths (#851).
func TestThePostgreSQLStoreNeverRunsBesideStdioIsolation(t *testing.T) {
	env, _ := stdioEnv(t, stdioAuthEnv(t))
	dsn := fileOf(t, "host=db.example sslmode=verify-full", 0o600)
	_, _, err := config.Load(nil, append(env, "BYWARD_STORE_POSTGRES_DSN_FILE="+dsn), os.ReadFile)
	if err == nil || !strings.Contains(err.Error(), "BYWARD_STORE_POSTGRES_DSN_FILE: the PostgreSQL store is for several replicas") {
		t.Fatalf("the PostgreSQL store beside a stdio upstream: %v, want it refused", err)
	}
}

// A PostgreSQL password file others can read, at the default under HOME, is refused by check
// --offline and doctor as at startup, named with its path (#851).
func TestALoosePostgreSQLPasswordFileIsRefusedByCheckAndDoctorAsAtStartup(t *testing.T) {
	pgtest.ClearEnvKeepDefaults(t)
	cfg := pgxConfig(t, "host=db.example sslmode=verify-full")
	pgpass := fileAt(t, filepath.Join(os.Getenv("HOME"), ".pgpass"), "*:*:*:*:s3cret\n", 0o644)
	_, checkErr := checkOffline(cfg)
	_, doctorErr := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	s, startErr := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if s != nil && s.closeStore != nil {
		t.Cleanup(func() { _ = s.closeStore() })
	}
	want := "the PostgreSQL password file " + pgpass + " (passfile, the default under HOME): secret file has mode 0644"
	for surface, err := range map[string]error{"check --offline": checkErr, "doctor": doctorErr, "startup": startErr} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", surface, err, want)
		}
	}
}

// Without the PostgreSQL store byward never runs the driver, so its files are not checked: a loose
// ~/.pgpass or PG* file does not stop a SQLite store's start (#851).
func TestThePostgreSQLDriversFilesAreNotCheckedWithoutItsStore(t *testing.T) {
	pgtest.ClearEnvKeepDefaults(t)
	fileAt(t, filepath.Join(os.Getenv("HOME"), ".pgpass"), "*:*:*:*:s3cret\n", 0o644)
	t.Setenv("PGSSLCERT", "/nonexistent/client.crt")
	t.Setenv("PGSSLKEY", fileOf(t, "x", 0o644))
	if errs := looseSecretFiles(pgxConfig(t, "host=db.example sslmode=verify-full")); len(errs) != 2 {
		t.Fatalf("with the PostgreSQL store, the setup gives %v, want both files refused", errs)
	}
	if errs := looseSecretFiles(loadConfig(t, "https://mcp.example.com/mcp")); len(errs) != 0 {
		t.Fatalf("looseSecretFiles with the SQLite store = %v, want none", errs)
	}
}

// A resource's secret file, given in the resources file relative to its directory, is one of
// byward's own paths and is refused when others can read it, named by the file, the resource and the
// key (ADR-0035 §2): the two walks above, for the files a resources file names.
func TestEveryResourcesSecretFileIsOwnAndChecked(t *testing.T) {
	for _, tc := range []struct {
		key, upstream, content string
		env                    func(testing.TB) []string
	}{
		{"upstream-credential-file", `"upstream-url":"http://u/mcp","assertion-header":"X-Byward-Identity"`, "x", authEnv},
		{"upstream-env-file", `"upstream-command":["/bin/sh"]`, "KEY=value", stdioAuthEnv},
		{"upstream-tls-client-cert-file", `"upstream-url":"https://u/mcp"`, "x", authEnv},
	} {
		t.Run(tc.key, func(t *testing.T) {
			dir := t.TempDir()
			secret := fileAt(t, filepath.Join(dir, "secret"), tc.content, 0o644)
			file := fileAt(t, filepath.Join(dir, "resources.json"), `{"resources":[{"name":"a","path":"/a",`+tc.upstream+`,"`+tc.key+`":"secret"}]}`, 0o644)
			cfg := loadResourcesFile(t, tc.env(t), file)
			name := "BYWARD_RESOURCES_FILE: resource a: " + tc.key
			own, err := ownPaths(cfg, testHost(t, 9))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(own, func(o ownPath) bool { return o.path == resolved(t, secret) && o.what == "a secret file, "+name }) {
				t.Errorf("%s is not among byward's own paths %v", name, own)
			}
			if errs := looseSecretFiles(cfg); len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), name+": secret file has mode 0644") {
				t.Errorf("a %s others can read gives %v, want only its refusal", name, errs)
			}
		})
	}
}
