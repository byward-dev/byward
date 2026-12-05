package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
)

// pathSetting loads a config with the path variable name set to a new file others can read, beside the
// settings it needs and without those it excludes, and returns the config and the file. It walks
// config.PathVariables(), so a new path setting needs a row here before the walks below pass (#825).
func pathSetting(t *testing.T, name string) (*config.Config, string) {
	t.Helper()
	entra := []string{"BYWARD_ENTRA_TENANT", "BYWARD_ENTRA_CLIENT_ID", "BYWARD_ENTRA_CLIENT_SECRET_FILE"}
	oidc := func() []string { return append(servedEnv(t, entra...), oidcServed()...) }
	stdio := func() []string {
		return append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["/bin/sh"]`)
	}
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
		"BYWARD_TLS_CERT_FILE":                 {"x", func() []string { return append(servedEnv(t), tlsPair...) }},
		"BYWARD_TLS_KEY_FILE":                  {"x", func() []string { return append(servedEnv(t), tlsPair...) }},
		"BYWARD_ENTRA_CLIENT_SECRET_FILE":      {"x", func() []string { return servedEnv(t) }},
		"BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE": {"x", func() []string { return servedEnv(t, "BYWARD_ENTRA_CLIENT_SECRET_FILE") }},
		"BYWARD_ENTRA_FEDERATED_TOKEN_FILE":    {"x", func() []string { return servedEnv(t, "BYWARD_ENTRA_CLIENT_SECRET_FILE") }},
		"BYWARD_OIDC_CLIENT_SECRET_FILE":       {"x", oidc},
		"BYWARD_OIDC_CLIENT_KEY_FILE":          {"x", oidc},
		"BYWARD_DATA_DIR":                      {"x", func() []string { return servedEnv(t) }},
		"BYWARD_KEYS_DIR":                      {"x", func() []string { return servedEnv(t) }},
		"BYWARD_ASSERTION_KEYS_DIR":            {"x", func() []string { return servedEnv(t) }},
		"BYWARD_OBO_CLIENT_SECRET_FILE":        {"x", oboOIDC},
		"BYWARD_OBO_CLIENT_KEY_FILE":           {"x", oboOIDC},
		"BYWARD_STATIC_CLIENTS_FILE":           {"x", func() []string { return servedEnv(t) }},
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

// walkPathSettings runs check for each path variable that exempt does not name, and fails on an
// exemption that names no path variable.
func walkPathSettings(t *testing.T, exempt map[string]string, check func(t *testing.T, name string)) {
	t.Helper()
	names := config.PathVariables()
	for name := range exempt {
		if !slices.Contains(names, name) {
			t.Errorf("the exemption for %s names no path variable", name)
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
	walkPathSettings(t, exempt, func(t *testing.T, name string) {
		cfg, p := pathSetting(t, name)
		h := testHost(t, 9)
		own := ownPaths(cfg, h)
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
		"BYWARD_STORE_DIR":           "a directory, which the SQLite store creates with mode 0700",
		"BYWARD_STORE_COUNTER_FILE":  "a count of the store's writes, no secret",
	}
	walkPathSettings(t, exempt, func(t *testing.T, name string) {
		cfg, _ := pathSetting(t, name)
		errs := looseSecretFiles(cfg)
		if len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), name+": secret file has mode 0644") {
			t.Fatalf("a %s others can read gives %v, want only its refusal: check it in looseSecretFiles, or exempt it here with the reason", name, errs)
		}
	})
}
