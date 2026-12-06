package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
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
	tlsPair := []string{"BYWARD_TLS_CERT_FILE=" + fileOf(t, "x", 0o644), "BYWARD_TLS_KEY_FILE=" + fileOf(t, "x", 0o600)}
	rows := map[string]struct {
		content string
		env     func() []string
	}{
		"BYWARD_UPSTREAM_CREDENTIAL_FILE":      {"x", func() []string { return append(servedEnv(t), "BYWARD_ASSERTION_HEADER=X-Byward-Identity") }},
		"BYWARD_UPSTREAM_ENV_FILE":             {"KEY=value", stdio},
		"BYWARD_TLS_KEY_FILE":                  {"x", func() []string { return append(servedEnv(t), tlsPair...) }},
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
// (ADR-0003, decision 5), or is exempt with its reason (#825).
func TestEveryPathSettingIsOneOfBywardsOwnPathsUnlessExempt(t *testing.T) {
	exempt := map[string]string{
		"BYWARD_TLS_CERT_FILE": "the certificate is public: every client is sent it",
		"BYWARD_DATA_DIR":      "byward uses it only as the default parent of the keys, the assertion keys, the static clients and the store, which are walked themselves",
	}
	walkVariables(t, config.PathVariables(), exempt, func(t *testing.T, name string) {
		cfg, p := pathSetting(t, name)
		h := testHost(t, 9)
		own, err := ownPaths(cfg, h)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(own, func(o ownPath) bool { return o.path == resolved(t, p) && strings.HasSuffix(o.what, ", "+name) }) {
			t.Fatalf("%s=%s is not among byward's own paths %v: add it to ownPaths, or exempt it here with the reason", name, p, own)
		}
	})
}

// Every path setting whose file holds a secret is refused at start when others can read it, named by
// its setting, or is exempt with the reason it needs no check of its own (ADR-0018 §11, #825).
func TestEveryPathSettingIsCheckedAsASecretFileUnlessExempt(t *testing.T) {
	exempt := map[string]string{
		"BYWARD_TLS_CERT_FILE":       "the certificate is public: every client is sent it",
		"BYWARD_DATA_DIR":            "a directory: byward reads no file of its own in it, only the settings that default inside it",
		"BYWARD_KEYS_DIR":            "a directory: token.LoadKeyRing checks each key file in it",
		"BYWARD_ASSERTION_KEYS_DIR":  "a directory: assertion.LoadKeys checks each key file in it",
		"BYWARD_STATIC_CLIENTS_FILE": "holds no secret: registration.LoadStatic checks each client_secret_file it names",
		"BYWARD_STORE_DIR":           "a directory: the SQLite store creates it with mode 0700 and sets its database files to 0600 itself (ensureFile)",
		"BYWARD_STORE_COUNTER_FILE":  "a count of the store's writes, no secret",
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
