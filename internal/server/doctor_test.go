package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

func TestCheckOfflineAcceptsAWorkingConfigurationAndWritesNothing(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	warnings, err := checkOffline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.StoreDir); !os.IsNotExist(err) {
		t.Fatalf("check --offline created the state directory (%v)", err)
	}
	var texts []string
	for _, w := range warnings {
		texts = append(texts, w.String())
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{"access gate is empty", "consent page uses generic wording (BYWARD_SCOPE_DESCRIPTION: set it"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings %q lack %q", all, want)
		}
	}
}

func TestCheckOfflineFindsWhatStartupWould(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, env []string) []string
		inErr string
	}{
		{"no keys directory", func(t *testing.T, env []string) []string {
			return append(env, "BYWARD_KEYS_DIR="+filepath.Join(t.TempDir(), "missing"))
		}, "BYWARD_KEYS_DIR"},
		{"clients file missing", func(t *testing.T, env []string) []string {
			return append(env, "BYWARD_STATIC_CLIENTS_FILE="+filepath.Join(t.TempDir(), "none.json"))
		}, "BYWARD_STATIC_CLIENTS_FILE"},
		{"a Google-only gate list with Entra", func(_ *testing.T, env []string) []string {
			return append(env, "BYWARD_GATE_HOSTED_DOMAINS=example.com")
		}, "BYWARD_GATE_HOSTED_DOMAINS"},
		{"client denylist entry that is not a valid CIMD client ID", func(_ *testing.T, env []string) []string {
			return append(env, "BYWARD_CLIENT_DENYLIST=https://app.example:8443/client.json")
		}, "BYWARD_CLIENT_DENYLIST: want a CIMD client ID (an https URL) or a host name such as app.example; got entry 1 of 1 (36 characters, not shown): "},
		{"secret file readable by other users", func(t *testing.T, env []string) []string {
			for _, kv := range env {
				if f, ok := strings.CutPrefix(kv, "BYWARD_ENTRA_CLIENT_SECRET_FILE="); ok {
					if err := os.Chmod(f, 0o640); err != nil { //nolint:gosec // G302: the loose mode is what the test is about
						t.Fatal(err)
					}
				}
			}
			return env
		}, "BYWARD_ENTRA_CLIENT_SECRET_FILE: secret file"},
		{"sealing key readable by other users", func(t *testing.T, env []string) []string {
			dir := setting(env, "BYWARD_KEYS_DIR")
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) == 0 {
				t.Fatalf("sealing keys in %s: %v", dir, err)
			}
			for _, e := range entries {
				if err := os.Chmod(filepath.Join(dir, e.Name()), 0o644); err != nil { //nolint:gosec // G302: the mode under test
					t.Fatal(err)
				}
			}
			return env
		}, "has mode 0644"}, // the permission check's refusal, not another key error
		{"counter file in a directory that does not exist", func(t *testing.T, env []string) []string {
			return append(env, "BYWARD_STORE_COUNTER_FILE="+filepath.Join(t.TempDir(), "missing", "store-writes"))
		}, "BYWARD_STORE_DIR / BYWARD_STORE_COUNTER_FILE: sqlite store: the counter file's directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := tc.setup(t, append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp"))
			cfg, _, err := config.Load(nil, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := checkOffline(cfg); err == nil || !strings.Contains(err.Error(), tc.inErr) {
				t.Fatalf("err = %v, want %q", err, tc.inErr)
			}
		})
	}
}

func TestCheckOfflineWarnsOfAnExpiringSecret(t *testing.T) {
	soon := time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.DateOnly)
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT="+soon)
	warnings, err := checkOffline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range warnings {
		if w.Setting == "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT" && strings.Contains(w.Message, "expires on "+soon) {
			return
		}
	}
	t.Fatalf("no expiry warning in %v", warnings)
}

func TestCheckOfflineWithoutAuthSaysOnlyTheSettingsWereChecked(t *testing.T) {
	cfg := loadNoAuthConfig(t, "http://u/mcp")
	if w, err := checkOffline(cfg); err != nil || len(w) != 1 || !strings.Contains(w[0].Message, "authentication is off") {
		t.Fatalf("warnings %v, err %v", w, err)
	}
}

// running is the real proxy on a test listener, configured for its own URL, with Entra a fake.
type running struct {
	cfg  *config.Config
	fake *fakeidp.IdP
}

func runProxy(t *testing.T, extra ...string) running {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	publicURL := "http://" + srv.Listener.Addr().String() + "/mcp"
	cfg := loadConfig(t, publicURL, append([]string{"BYWARD_DEV=true"}, extra...)...)
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	srv.Config.Handler = s.Public.Handler
	srv.Start()
	t.Cleanup(srv.Close)
	fake := fixtureEntra(t)
	return running{cfg: cfg, fake: fake}
}

func (r running) doctor(t *testing.T) map[string]doctor.Result {
	t.Helper()
	rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]doctor.Result{}
	for _, c := range rep.Checks {
		out[c.Name] = c
	}
	return out
}

// With app-only tokens on, doctor's hand check of the app roles names the app gate's roles too.
func TestDoctorNamesTheAppRolesWhenAppOnlyTokensAreOn(t *testing.T) {
	r := runProxy(t, "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=byward.app")
	if got := r.doctor(t)["entra app roles"]; !strings.Contains(got.Fix, "with Application among their members: byward.app") {
		t.Fatalf("entra app roles: %+v", got)
	}
}

// The self-probe and the proxy agree: every proxy check passes against the real handler.
func TestDoctorOfAHealthyDeploymentPasses(t *testing.T) {
	r := runProxy(t, "BYWARD_SCOPE_DESCRIPTION=Read your dashboards.")
	rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	if code := rep.ExitCode(); code != 0 {
		var b strings.Builder
		rep.WriteText(&b)
		t.Fatalf("exit code %d:\n%s", code, b.String())
	}
	got := r.doctor(t)
	for _, name := range []string{"protected resource metadata (path-inserted)", "protected resource metadata (root)",
		"authorization server metadata (RFC 8414)", "authorization server metadata (OpenID)", "unauthenticated MCP request", "Host header",
		"entra tenant", "entra signing keys", "entra app and credential", "entra access token", "identity assertion keys (discovery)"} {
		if got[name].Status != doctor.Pass {
			t.Errorf("%s: %+v", name, got[name])
		}
	}
	if got["client secret expiry"].Status != doctor.Skip {
		t.Errorf("secret expiry without the setting: %+v", got["client secret expiry"])
	}
	if got["configuration"].Status != doctor.Warn || !strings.Contains(got["configuration"].Message, "access gate is empty") {
		t.Errorf("empty gate: %+v, want a warning", got["configuration"])
	}
}

func TestDoctorExitsWithTheIdPBitWhenEntraRejectsTheSecret(t *testing.T) {
	r := runProxy(t)
	r.fake.Set(fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.InvalidClientSecret))
	rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	if code := rep.ExitCode(); code != doctor.ExitIdP {
		t.Fatalf("exit code %d, want %d", code, doctor.ExitIdP)
	}
}

type refuse struct{}

func (refuse) RoundTrip(*http.Request) (*http.Response, error) { return nil, http.ErrServerClosed }

func TestDoctorReportsTheSecretExpiry(t *testing.T) {
	past := time.Now().Add(-48 * time.Hour).UTC().Format(time.DateOnly)
	r := runProxy(t, "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT="+past)
	got := r.doctor(t)
	if c := got["client secret expiry"]; c.Status != doctor.Fail || !strings.Contains(c.Fix, "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT") {
		t.Fatalf("%+v", c)
	}
	if c := got["configuration"]; strings.Contains(c.Message, "expired") {
		t.Fatalf("the expiry is reported twice: %+v", c)
	}
}

func TestDoctorNamesTheSettingsInFixes(t *testing.T) {
	r := runProxy(t)
	r.fake.Set(fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.UnknownClient))
	if c := r.doctor(t)["entra app and credential"]; !strings.Contains(c.Fix, "set BYWARD_ENTRA_CLIENT_ID") {
		t.Fatalf("%+v", c)
	}
	r.fake.Set(fakeidp.FailToken(fakeidp.GrantClientCredentials, &fakeidp.InvalidClientSecret))
	if c := r.doctor(t)["entra app and credential"]; !strings.Contains(c.Fix, "BYWARD_ENTRA_CLIENT_SECRET_FILE") {
		t.Fatalf("%+v", c)
	}
}

// Without authentication, doctor lists the relaxations, checks only the upstream and the trust
// store, and warns that authentication is off: there is no IdP to check.
func TestDoctorWithoutAuthListsTheRelaxationsChecksOnlyTheUpstreamAndTheTrustStoreAndWarnsAuthenticationIsOff(t *testing.T) {
	cfg := loadNoAuthConfig(t, "http://u/mcp")
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
	if err != nil || len(rep.Checks) == 0 {
		t.Fatalf("report %+v, err %v", rep, err)
	}
	var names []string
	for _, c := range rep.Checks {
		names = append(names, c.Name)
	}
	for _, c := range rep.Checks[:min(2, len(rep.Checks))] {
		if c.Status != doctor.Warn || !strings.HasPrefix(c.Message, "relaxation: ") {
			t.Fatalf("check %+v; want the two relaxations first", c)
		}
	}
	last := rep.Checks[len(rep.Checks)-1]
	if !slices.Equal(names, []string{"configuration", "configuration", "upstream", "trust store", "TLS key exchange", "authentication"}) ||
		last.Status != doctor.Warn || !strings.Contains(last.Message, "authentication is off") || rep.ExitCode() != 0 {
		t.Fatalf("checks %v, report %+v; want the two relaxations, then upstream, trust store, TLS key exchange and a warning that authentication is off, exit 0", names, rep)
	}
}

// doctor lists each relaxation as startup and check do (L158), with and without authentication:
// its JSON is the monitoring view, which otherwise cannot show that a safety check is off.
func TestDoctorListsEveryRelaxationAsAWarning(t *testing.T) {
	r := runProxy(t)
	withAuth, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	noAuth, err := Doctor(context.Background(), loadNoAuthConfig(t, "http://u/mcp"), DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	// An oidc IdP whose issuer is http on loopback: its relaxation holds colons, in the issuer and
	// after it, so the warning must carry the whole text, not cut it at the first colon.
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}}
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app))
	httpIssuer, err := Doctor(context.Background(), loadOIDC(t, "oidc", fake.Issuer(), app.ID), DoctorOptions{IdP: fake.HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		rep  doctor.Report
		want []string
	}{
		"with authentication (--dev)":                 {withAuth, []string{"secret file permissions are not checked", "http public URL on loopback"}},
		"without authentication (--insecure-no-auth)": {noAuth, []string{"http public URL on loopback", "AUTHENTICATION IS OFF: anyone who can reach http://127.0.0.1:8080/mcp can use the upstream, and the upstream receives no identity"}},
		"with an http IdP issuer on loopback (--dev)": {httpIssuer, []string{"secret file permissions are not checked",
			"http IdP issuer on loopback (" + fake.Issuer() + "): discovery over http, and the IdP's sign-in page, token endpoint and signing keys over http too where it lists them on loopback"}},
	} {
		t.Run(name, func(t *testing.T) {
			// Exactly one warning per relaxation, in config's order, each with the same fix.
			var got []string
			for _, c := range tc.rep.Checks {
				text, ok := strings.CutPrefix(c.Message, "relaxation: ")
				if !ok {
					continue
				}
				if c.Name != "configuration" || c.Status != doctor.Warn || c.Fix != "for trying byward out only: run production without BYWARD_DEV and BYWARD_INSECURE_NO_AUTH" {
					t.Errorf("relaxation check %+v; want a configuration warning with the relaxation fix", c)
				}
				got = append(got, text)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("relaxations %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStartupLogsAnExpiredSecret(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT=2020-01-01")
	var logs strings.Builder
	s, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	for _, rec := range logsink.Records[struct{ Level, Msg, Setting string }](t, logs.String()) {
		if rec.Level == "WARN" && rec.Setting == "BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT" && strings.Contains(rec.Msg, "expired on 2020-01-01") {
			return
		}
	}
	t.Fatalf("no expiry warning in the startup log:\n%s", logs.String())
}

// Doctor checks the store paths as check --offline does, and stops before probing anything.
func TestDoctorStopsAtAStorePathErrorBeforeAnyCheck(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_STORE_COUNTER_FILE="+filepath.Join(t.TempDir(), "missing", "store-writes"))
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: &http.Client{Transport: refuse{}}, Proxy: &http.Client{Transport: refuse{}}})
	if err == nil || !strings.Contains(err.Error(), "BYWARD_STORE_DIR / BYWARD_STORE_COUNTER_FILE") || len(rep.Checks) != 0 {
		t.Fatalf("err %v, checks %v", err, rep.Checks)
	}
}

// stdioEnv configures a stdio upstream whose command, if it ever ran, would leave a marker file.
func stdioEnv(t *testing.T, base []string) (env []string, marker string) {
	t.Helper()
	dir := t.TempDir()
	marker = filepath.Join(dir, "ran")
	script := filepath.Join(dir, "mcp-server")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil { //nolint:gosec // G306: an executable test command
		t.Fatal(err)
	}
	return append(base, "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["`+script+`","--flag"]`), marker
}

func TestCheckOfflineAndDoctorCheckAStdioUpstreamWithoutStartingIt(t *testing.T) {
	env, marker := stdioEnv(t, stdioAuthEnv(t))
	cfg, _, err := config.Load(nil, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkOffline(cfg); err != nil {
		t.Fatalf("check --offline: %v", err)
	}
	fake := fixtureEntra(t)
	rep, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: fake.HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Checks[0]; c.Name != "upstream" || c.Status != doctor.Pass || !strings.Contains(c.Message, "stdio upstream mcp-server: the command was found; doctor does not start it") {
		t.Fatalf("first check %+v", c)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("check --offline or doctor started the stdio upstream")
	}
}

func TestCheckOfflineFindsStdioUpstreamMistakes(t *testing.T) {
	cases := []struct {
		name  string
		env   func(t *testing.T) []string
		inErr string
		notIn string // never in either error: a secret setting's value
	}{
		{"command that does not exist", func(t *testing.T) []string {
			return append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["/nonexistent/mcp-server"]`)
		}, "stdio upstream (BYWARD_UPSTREAM_COMMAND): ", ""}, // no environment file given, so none named (#623)
		{"command not found on the PATH the env file sets: its entries are not shown", func(t *testing.T) []string {
			envFile := filepath.Join(t.TempDir(), "upstream.env")
			if err := os.WriteFile(envFile, []byte("PATH=/opt/S3CRET-path-entry/bin\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["mcp-server-missing"]`, "BYWARD_UPSTREAM_ENV_FILE="+envFile)
		}, `stdio upstream (BYWARD_UPSTREAM_COMMAND, BYWARD_UPSTREAM_ENV_FILE): stdio upstream command not found: "mcp-server-missing" (PATH from the upstream environment`, "S3CRET"},
		{"env file other users can read, without authentication", func(t *testing.T) []string {
			env, _ := stdioEnv(t, []string{"BYWARD_INSECURE_NO_AUTH=true"})
			envFile := filepath.Join(t.TempDir(), "upstream.env")
			if err := os.WriteFile(envFile, []byte("TOKEN=x\n"), 0o644); err != nil { //nolint:gosec // G306: the loose mode is what the test is about
				t.Fatal(err)
			}
			if err := os.Chmod(envFile, 0o644); err != nil { //nolint:gosec // G302: the mode exactly, whatever the umask
				t.Fatal(err)
			}
			for i, kv := range env {
				if strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") {
					env[i] = "BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp"
				}
			}
			return append(env, "BYWARD_UPSTREAM_ENV_FILE="+envFile)
		}, "BYWARD_UPSTREAM_ENV_FILE: secret file", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			never := "" // for the failure message
			if tc.notIn != "" {
				never = fmt.Sprintf(", never %q", tc.notIn)
			}
			cfg, _, err := config.Load(nil, tc.env(t), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := checkOffline(cfg); err == nil || !strings.Contains(err.Error(), tc.inErr) || tc.notIn != "" && strings.Contains(err.Error(), tc.notIn) {
				t.Fatalf("check --offline: err = %v, want %q%s", err, tc.inErr, never)
			}
			if _, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: &http.Client{Transport: refuse{}}, Proxy: &http.Client{Transport: refuse{}}}); err == nil || !strings.Contains(err.Error(), tc.inErr) || tc.notIn != "" && strings.Contains(err.Error(), tc.notIn) {
				t.Fatalf("doctor: err = %v, want %q%s", err, tc.inErr, never)
			}
		})
	}
}

// GODEBUG's x509sslcertoverrideplatform is read as Go reads it: the last entry wins, and only "0"
// keeps the platform verifier.
func TestGODEBUGIsReadAsGoReadsIt(t *testing.T) {
	for _, tc := range []struct{ godebug, want string }{
		{"", ""},
		{"x509sslcertoverrideplatform=0", "0"},
		{"http2client=0,x509sslcertoverrideplatform=0", "0"},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform=1", "1"},
		{"x509sslcertoverrideplatform=00", "00"},
		{"xx509sslcertoverrideplatform=0", ""},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform", "0"},
		{" x509sslcertoverrideplatform=0", ""},
		{"x509sslcertoverrideplatform=0#pattern", "0"},
		{"x509sslcertoverrideplatform= 0", " 0"},
	} {
		if got := godebugValue(tc.godebug, "x509sslcertoverrideplatform"); got != tc.want {
			t.Errorf("godebugValue(%q) = %q, want %q", tc.godebug, got, tc.want)
		}
	}
}

// With GODEBUG x509sslcertoverrideplatform=0, Go keeps a platform verifier and ignores SSL_CERT_FILE
// and SSL_CERT_DIR; on Linux there is no platform verifier either way.
func TestTrustSettingsFollowGODEBUGOnAPlatformVerifier(t *testing.T) {
	platform := runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "ios"
	t.Setenv("SSL_CERT_FILE", "/nonexistent")
	for _, tc := range []struct {
		godebug           string
		verifier, ignored bool
	}{
		{"", platform, false},
		{"x509sslcertoverrideplatform=0", false, platform},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform=1", platform, false},
	} {
		t.Setenv("GODEBUG", tc.godebug)
		if s := trustSettings(); s.PlatformVerifier != tc.verifier || s.SettingsIgnored != tc.ignored {
			t.Errorf("GODEBUG=%q on %s: %+v; want PlatformVerifier %v, SettingsIgnored %v", tc.godebug, runtime.GOOS, s, tc.verifier, tc.ignored)
		}
	}
}

// Doctor warns when GODEBUG turns off a hybrid post-quantum key exchange (#777), read as Go reads
// it: only "0" turns one off, and the last entry wins. tlsmlkem=0 turns off all three, so its
// warning comes first.
func TestDoctorWarnsWhenGODEBUGTurnsOffAHybridPostQuantumKeyExchange(t *testing.T) {
	const on = "hybrid post-quantum key exchanges on: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024"
	const all = "GODEBUG tlsmlkem=0 turns off every hybrid post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024): TLS connections agree a classical one only"
	const secp = "GODEBUG tlssecpmlkem=0 turns off the hybrid post-quantum key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024; X25519MLKEM768 stays on"
	r := runProxy(t)
	withAuth := func(t *testing.T) doctor.Report {
		rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	withoutAuth := func(t *testing.T) doctor.Report {
		rep, err := Doctor(context.Background(), loadNoAuthConfig(t, "http://u/mcp"), DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	for _, tc := range []struct {
		godebug, message, fix string
	}{
		{"", on, ""},
		{"tlsmlkem=1,tlssecpmlkem=1", on, ""},
		{"tlsmlkem=00", on, ""},
		{"tlsmlkem=0,tlsmlkem=1", on, ""},
		{"tlsmlkem=0", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"http2client=0,tlsmlkem=0#pattern", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"tlssecpmlkem=0,tlsmlkem=0", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"tlssecpmlkem=0", secp, "remove tlssecpmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
	} {
		t.Run(tc.godebug, func(t *testing.T) {
			t.Setenv("GODEBUG", tc.godebug)
			want := doctor.Pass
			if tc.fix != "" {
				want = doctor.Warn
			}
			for mode, rep := range map[string]doctor.Report{"with authentication": withAuth(t), "without authentication": withoutAuth(t)} {
				c := keyExchangeCheck(t, rep)
				if c.Status != want || c.Message != tc.message || c.Fix != tc.fix {
					t.Errorf("GODEBUG=%q %s: %+v; want %s %q, fix %q", tc.godebug, mode, c, want, tc.message, tc.fix)
				}
			}
		})
	}
}

// keyExchangeCheck is the report's one TLS key exchange result.
func keyExchangeCheck(t *testing.T, rep doctor.Report) doctor.Result {
	t.Helper()
	var found []doctor.Result
	for _, c := range rep.Checks {
		if c.Name == "TLS key exchange" {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("TLS key exchange results %+v in %+v; want one", found, rep.Checks)
	}
	return found[0]
}
