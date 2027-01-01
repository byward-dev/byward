package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/commanddir"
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

// report is doctor's report on the running proxy.
func (r running) report(t *testing.T) doctor.Report {
	t.Helper()
	rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// noAuthReport is doctor's report without authentication, where no request leaves the process.
func noAuthReport(t *testing.T) doctor.Report {
	t.Helper()
	rep, err := Doctor(context.Background(), loadNoAuthConfig(t, "http://u/mcp"), DoctorOptions{Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func (r running) doctor(t *testing.T) map[string]doctor.Result {
	t.Helper()
	out := map[string]doctor.Result{}
	for _, c := range r.report(t).Checks {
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
	rep := r.report(t)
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
	rep := r.report(t)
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

// Without authentication, doctor lists the relaxations, runs the proxy checks but none of the
// IdP's, and warns that authentication is off: there is no IdP to check.
func TestDoctorWithoutAuthListsTheRelaxationsSkipsTheIdPChecksAndWarnsAuthenticationIsOff(t *testing.T) {
	rep := noAuthReport(t)
	if len(rep.Checks) == 0 {
		t.Fatalf("report %+v", rep)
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
	if !slices.Equal(names, []string{"configuration", "configuration", "upstream", "trust store", "TLS key exchange", "FIPS 140-3 mode", "authentication"}) ||
		last.Status != doctor.Warn || !strings.Contains(last.Message, "authentication is off") || rep.ExitCode() != 0 {
		t.Fatalf("checks %v, report %+v; want the two relaxations, then upstream, trust store, TLS key exchange, FIPS 140-3 mode and a warning that authentication is off, exit 0", names, rep)
	}
}

// With authentication, doctor runs the checks in the order docs/reference/commands.md lists them:
// the upstream and environment checks, then the configuration (its relaxations first), then the
// self-probe, then the IdP's. Without authentication the configuration comes first (the test above).
func TestDoctorWithAuthRunsTheChecksInTheReferenceOrder(t *testing.T) {
	r := runProxy(t, "BYWARD_IDENTITY_HEADERS=true")
	public := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	rep, err := Doctor(context.Background(), r.cfg, DoctorOptions{IdP: r.fake.HTTPClient(), Resolve: public})
	if err != nil {
		t.Fatal(err)
	}
	var names []string // each run of one check once
	for _, c := range rep.Checks {
		if len(names) == 0 || names[len(names)-1] != c.Name {
			names = append(names, c.Name)
		}
	}
	want := []string{"upstream", "trust store", "TLS key exchange", "FIPS 140-3 mode", "upstream hop", "identity headers", "rate limits", "configuration", "protected resource metadata (path-inserted)"}
	if len(names) < len(want) || !slices.Equal(names[:len(want)], want) {
		t.Fatalf("checks %q; want them to start %q", names, want)
	}
	if c := rep.Checks[slices.IndexFunc(rep.Checks, func(c doctor.Result) bool { return c.Name == "configuration" })]; !strings.HasPrefix(c.Message, "relaxation: ") {
		t.Errorf("first configuration check %+v; want a relaxation", c)
	}
	if i := slices.IndexFunc(rep.Checks, func(c doctor.Result) bool { return c.Class == doctor.ClassIdP }); i < 0 || slices.ContainsFunc(rep.Checks[i:], func(c doctor.Result) bool { return c.Class != doctor.ClassIdP }) {
		t.Errorf("checks %q; want the IdP's last", names)
	}
}

// doctor lists each relaxation as startup and check do (L158), with and without authentication:
// its JSON is the monitoring view, which otherwise cannot show that a safety check is off.
func TestDoctorListsEveryRelaxationAsAWarning(t *testing.T) {
	r := runProxy(t)
	withAuth, noAuth := r.report(t), noAuthReport(t)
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
	dir := commanddir.Dir(t) // isolation refuses a command inside the temporary directory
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

// doctor fails, naming the directory and TMPDIR, when byward cannot make a stdio process's session
// directory, so that every request to the upstream would fail (#1292): a read-only or a missing temporary
// directory. It leaves nothing behind in a writable one, and a command that uses no session directory,
// without isolation, needs none. check --offline writes nothing, so it passes each.
func TestDoctorFailsWhenAStdioUpstreamsSessionDirectoryCannotBeMade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	const sessionArg = `"{session_dir}"`
	for name, tc := range map[string]struct {
		mode os.FileMode // of the temporary directory; 0 for none
		arg  string
		want doctor.Status
	}{
		"writable":                             {0o700, sessionArg, doctor.Pass},
		"read-only":                            {0o500, sessionArg, doctor.Fail},
		"missing":                              {0, sessionArg, doctor.Fail},
		"read-only, with no session directory": {0o500, `"--flag"`, doctor.Pass},
	} {
		t.Run(name, func(t *testing.T) {
			env, _ := stdioEnv(t, stdioAuthEnv(t))
			env = append(env, `BYWARD_UPSTREAM_COMMAND=["/bin/sh",`+tc.arg+`]`, "BYWARD_STDIO_ISOLATION=off")
			tmp := filepath.Join(t.TempDir(), "tmp")
			if tc.mode != 0 {
				if err := os.Mkdir(tmp, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("TMPDIR", tmp)
			cfg, _, err := config.Load(nil, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := checkOffline(cfg); err != nil {
				t.Errorf("check --offline: %v, want it to leave the temporary directory to doctor", err)
			}
			c := checkNamed(t, doctorReport(t, cfg), doctor.CheckUpstream.Name())
			if c.Status != tc.want {
				t.Fatalf("upstream: %+v, want %v", c, tc.want)
			}
			cause := map[os.FileMode]string{0o500: "permission denied", 0: "no such file or directory"}[tc.mode]
			if tc.want == doctor.Fail && (!strings.Contains(c.Message, "the command was found") || !strings.Contains(c.Message, "session directory in its temporary directory "+tmp) ||
				!strings.HasSuffix(c.Message, "fails: "+cause) || !strings.Contains(c.Fix, tmp) || !strings.Contains(c.Fix, "TMPDIR")) {
				t.Errorf("upstream: %+v, want the command found, and the directory, its cause %q and TMPDIR named", c, cause)
			}
			if left, _ := os.ReadDir(tmp); len(left) != 0 {
				t.Errorf("doctor left %v in the temporary directory", left)
			}
		})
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

// Doctor reports the TLS key exchange check, with and without authentication, from the GODEBUG the
// process runs with (doctor.KeyExchange's own test walks every GODEBUG form, #777).
func TestDoctorReportsTheKeyExchangeFromGODEBUG(t *testing.T) {
	r := runProxy(t)
	for _, tc := range []struct {
		godebug string
		want    doctor.Status
	}{
		{"", doctor.Pass},
		{"tlsmlkem=0", doctor.Warn},
	} {
		t.Run(tc.godebug, func(t *testing.T) {
			t.Setenv("GODEBUG", tc.godebug)
			for mode, rep := range map[string]doctor.Report{"with authentication": r.report(t), "without authentication": noAuthReport(t)} {
				if c := checkNamed(t, rep, "TLS key exchange"); c.Status != tc.want {
					t.Errorf("GODEBUG=%q %s: %+v; want %s", tc.godebug, mode, c, tc.want)
				}
			}
		})
	}
}

// Doctor reports FIPS 140-3 mode, with and without authentication, as this process runs it
// (doctor.FIPS's own test walks every mode, #190). mise run test:fips runs this in FIPS 140-3 mode.
func TestDoctorReportsFIPSModeAsTheProcessRunsIt(t *testing.T) {
	// The two ways the suite runs: mise run test (the standard build) and mise run test:fips (built
	// with GOFIPS140=v1.26.0, GODEBUG=fips140=on). doctor.SystemFIPSMode's own test reads the build.
	want := doctor.Result{Class: doctor.ClassProxy, Name: "FIPS 140-3 mode", Status: doctor.Pass,
		Message: "off: this is the standard build; the FIPS 140-3 variant is the -fips image and archives"}
	if info, ok := debug.ReadBuildInfo(); ok && slices.ContainsFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == "GOFIPS140" }) {
		want.Message = "on, with the Go Cryptographic Module v1.26.0 (CMVP certificate #5581)"
	}
	for mode, rep := range map[string]doctor.Report{"with authentication": runProxy(t).report(t), "without authentication": noAuthReport(t)} {
		if c := checkNamed(t, rep, "FIPS 140-3 mode"); c != want {
			t.Errorf("%s: %+v; want %+v", mode, c, want)
		}
	}
}

// The rate limits line says where the budgets are counted: in this proxy's memory with SQLite;
// shared through PostgreSQL, naming the configured wait before each replica counts alone (#902).
func TestTheRateLimitsLineSaysWhereTheBudgetsAreCounted(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want string
	}{
		{"SQLite", config.Config{PublicURL: &url.URL{}}, "counted in this proxy's memory (the SQLite store serves one replica)"},
		{"PostgreSQL", config.Config{PublicURL: &url.URL{}, StorePostgresDSN: "host=db", RateLimitStoreTimeout: 750 * time.Millisecond},
			"shared by every replica through the PostgreSQL store; when it does not answer within 750ms (BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT), each replica applies its own budget alone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rateLimitsResult(&tc.cfg)
			if r.Name != "rate limits" || r.Status != doctor.Pass || !strings.Contains(r.Message, tc.want) {
				t.Fatalf("%s %s: %q; want a pass saying %q", r.Name, r.Status, r.Message, tc.want)
			}
		})
	}
}

// check --offline sizes BYWARD_STDIO_MAX_PROCESSES only when a gateway resource has a stdio upstream
// (ADR-0036 §14), counting every stdio upstream, a direct resource's too: how many users it serves
// at once with a process of each, when it is above, at and below that count.
func TestStdioSizingCountsEveryStdioUpstreamOnlyBesideAGatewayOfStdio(t *testing.T) {
	const direct = `{"name": "d", "path": "/d", "upstream-command": ["/bin/cat"]}`
	gateway := func(ups ...string) string {
		return `{"name": "g", "path": "/g", "upstreams": [` + strings.Join(ups, ", ") + `]}`
	}
	stdio := func(name string) string { return `{"name": "` + name + `", "upstream-command": ["/bin/cat"]}` }
	const web = `{"name": "web", "upstream-url": "http://web/mcp"}`
	const http = `{"name": "h", "path": "/h", "upstream-url": "http://h/mcp"}` // for authEnv's assertion keys
	const variants = "a user can hold a process of each legacy-era stdio upstream per elicitation variant their clients declare (none, form, form+url), so fewer users fit"
	for _, tc := range []struct {
		name, max string
		noAuth    bool
		resources []string
		want      []string
	}{
		{"direct stdio only", "4", false, []string{direct}, nil},
		{"a gateway of HTTP upstreams beside direct stdio", "4", false, []string{direct, gateway(web)}, nil},
		{"more processes than stdio upstreams", "7", false, []string{direct, gateway(stdio("a"), web, stdio("b"))},
			[]string{"3 stdio upstreams: BYWARD_STDIO_MAX_PROCESSES (7) serves about 2 users at once, each with a process of every one (ADR-0036 §14)", variants}},
		{"as many", "3", false, []string{direct, gateway(stdio("a"), stdio("b"))},
			[]string{"3 stdio upstreams: BYWARD_STDIO_MAX_PROCESSES (3) serves about 1 users at once, each with a process of every one (ADR-0036 §14)", variants}},
		{"fewer", "2", false, []string{direct, gateway(stdio("a"), stdio("b"))},
			[]string{"3 stdio upstreams: BYWARD_STDIO_MAX_PROCESSES (2) is fewer, so no user holds a process of every one at once (ADR-0036 §14)", variants}},
		{"without authentication, at the default", "", true, []string{gateway(stdio("a"), stdio("b"))},
			[]string{"2 stdio upstreams: BYWARD_STDIO_MAX_PROCESSES (64) serves about 32 users at once, each with a process of every one (ADR-0036 §14)", variants}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resources := func(rs ...string) string {
				return fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources": [`+strings.Join(rs, ", ")+`]}`, 0o600)
			}
			var cfg *config.Config
			if tc.noAuth {
				cfg = loadNoAuthResources(t, resources(tc.resources...))
			} else {
				cfg = loadResourcesFile(t, append(authEnv(t), "BYWARD_STDIO_MAX_PROCESSES="+tc.max, "BYWARD_STDIO_MAX_PROCESSES_PER_USER=2"), resources(append(tc.resources, http)...))
			}
			if got := stdioSizing(cfg); !slices.Equal(got, tc.want) {
				t.Errorf("stdioSizing =\n%q\nwant\n%q", got, tc.want)
			}
			if !tc.noAuth {
				return
			}
			// check --offline reports it without authentication too, as with it (cmd/byward's test).
			if report, err := CheckOfflineReport(cfg); err != nil || !slices.Equal(report.Sizing, tc.want) {
				t.Errorf("CheckOfflineReport: sizing %q, err %v; want %q", report.Sizing, err, tc.want)
			}
		})
	}
}
