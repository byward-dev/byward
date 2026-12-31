package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/commanddir"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// editHost changes the running host, as the isolation plan sees it, for the test.
func editHost(t *testing.T, edit func(*isolationHost)) {
	t.Helper()
	real := hostIsolation
	hostIsolation = func() isolationHost {
		h := real()
		edit(&h)
		return h
	}
	t.Cleanup(func() { hostIsolation = real })
}

// withABI makes the running host a Linux one whose Landlock probe answers abi, for the test.
func withABI(t *testing.T, abi func() (int, error)) {
	t.Helper()
	editHost(t, func(h *isolationHost) { h.abi, h.filter, h.goos = abi, func() error { return nil }, "linux" })
}

// isolationWiringConfigs are a stdio upstream with authentication and one without: startup, check
// and doctor take a branch of their own for each.
func isolationWiringConfigs(t *testing.T) map[string]*config.Config {
	t.Helper()
	auth, _ := stdioEnv(t, stdioAuthEnv(t))
	// As doctor_test.go's "without authentication" case: plain http needs a loopback public URL, and
	// the last setting given wins.
	noAuth, _ := stdioEnv(t, []string{"BYWARD_INSECURE_NO_AUTH=true"})
	noAuth = append(noAuth, "BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp")
	out := map[string]*config.Config{}
	for name, env := range map[string][]string{"authentication": auth, "no authentication": noAuth} {
		cfg, _, err := config.Load(nil, env, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = cfg
	}
	return out
}

func doctorReport(t *testing.T, cfg *config.Config) doctor.Report {
	t.Helper()
	d, err := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Under auto without Landlock, the plan's failure is the operator's only sign that upstream
// processes run unisolated: startup logs it, check --offline prints it and doctor fails on it. Under
// on, startup and check refuse.
func TestTheIsolationPlanReachesTheStartupLogCheckAndDoctor(t *testing.T) {
	withABI(t, func() (int, error) { return 0, syscall.ENOSYS })
	const cause = "Landlock is unavailable: the kernel was built without Landlock"
	for name, cfg := range isolationWiringConfigs(t) {
		t.Run(name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			up, err := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), slog.New(slog.NewJSONHandler(logs, nil)), Observability{}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = up.shutdown(context.Background()) })
			var warned bool
			for _, r := range logsink.Records[struct{ Level, Msg, Setting string }](t, logs.String()) {
				warned = warned || r.Level == "WARN" && r.Setting == "BYWARD_STDIO_ISOLATION" && strings.Contains(r.Msg, cause)
			}
			if !warned {
				t.Errorf("startup log %s, want a WARN naming the cause and the setting", logs.String())
			}

			ws, err := checkOffline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(fmt.Sprint(ws), cause) {
				t.Errorf("check --offline warnings %v, want one naming the cause", ws)
			}

			if c := checkNamed(t, doctorReport(t, cfg), doctor.CheckStdioIsolation.Name()); c.Status != doctor.Fail || !strings.Contains(c.Message, cause) {
				t.Errorf("doctor's stdio isolation check %+v, want a failure naming the cause", c)
			}

			on := *cfg
			on.Resources = slices.Clone(cfg.Resources) // cfg's resource stays as it is
			on.DefaultResource = &on.Resources[0]
			on.Resources[0].Upstream.StdioIsolation = "on"
			const refusal = "BYWARD_STDIO_ISOLATION is on, but " + cause
			if _, err := checkOffline(&on); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("check --offline under on: %v, want the refusal", err)
			}
			if _, err := newUpstream(&on, &on.Resources[0].Upstream, testPool(&on), slog.New(slog.DiscardHandler), Observability{}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Errorf("startup under on: %v, want the refusal", err)
			}
		})
	}
}

// With Landlock, the pass is information: startup logs it at INFO, check --offline prints no warning
// for it, and doctor passes. Each gap the ABI leaves open is a warning in the startup log, in check
// and in doctor, beside the pass.
func TestWithLandlockThePassIsInformationAndEachGapAWarning(t *testing.T) {
	withABI(t, func() (int, error) { return 5, nil })
	const pass = "stdio upstream processes are isolated with Landlock (ABI 5), and a seccomp filter refuses changes to other processes' limits and priority and to file mode, owner, times and extended attributes"
	gaps := []string{
		"an upstream process can signal byward and other upstream processes, and connect to abstract Unix sockets (Landlock ABI < 6)",
		"an upstream process can connect to Unix sockets outside its rules (Landlock ABI < 9); token sockets still refuse other processes",
	}
	for name, cfg := range isolationWiringConfigs(t) {
		t.Run(name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			up, err := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), slog.New(slog.NewJSONHandler(logs, nil)), Observability{}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = up.shutdown(context.Background()) })
			logged := map[string]bool{}
			for _, r := range logsink.Records[struct{ Level, Msg, Setting string }](t, logs.String()) {
				switch {
				case r.Msg == pass:
					logged[pass] = r.Level == "INFO"
				case slices.Contains(gaps, r.Msg):
					logged[r.Msg] = r.Level == "WARN" && r.Setting == "BYWARD_STDIO_ISOLATION"
				}
			}
			if !logged[pass] {
				t.Errorf("startup log %s, want the pass at INFO", logs.String())
			}

			ws, err := checkOffline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprint(ws), pass) {
				t.Errorf("check --offline warnings %v, want none for the pass", ws)
			}

			// Doctor may also fail on the fake upstream's directory, which can be outside the defaults.
			d := doctorReport(t, cfg)
			var passed bool
			warned := map[string]bool{}
			for _, c := range d.Checks {
				if c.Name != doctor.CheckStdioIsolation.Name() {
					continue
				}
				passed = passed || c.Status == doctor.Pass && c.Message == pass
				warned[c.Message] = warned[c.Message] || c.Status == doctor.Warn
			}
			if !passed {
				t.Errorf("doctor checks %+v, want the stdio isolation pass", d.Checks)
			}
			for _, gap := range gaps {
				if !logged[gap] {
					t.Errorf("startup log %s, want a WARN naming the setting for %q", logs.String(), gap)
				}
				if !strings.Contains(fmt.Sprint(ws), gap) {
					t.Errorf("check --offline warnings %v, want %q", ws, gap)
				}
				if !warned[gap] {
					t.Errorf("doctor checks %+v, want a warning for %q", d.Checks, gap)
				}
			}
		})
	}
}

// With Landlock, byward sets HOME and TMPDIR inside each session directory, so an upstream env file
// that sets one is refused by check --offline and doctor as at startup; without Landlock it is not.
func TestAnUpstreamEnvSettingHomeIsRefusedByCheckAndDoctorAsAtStartupWhereIsolated(t *testing.T) {
	const refusal = "stdio upstream (BYWARD_UPSTREAM_COMMAND, BYWARD_UPSTREAM_ENV_FILE): stdio: env HOME: with isolation, byward sets HOME inside each process's session directory; remove it"
	for _, tc := range []struct {
		name    string
		abi     func() (int, error)
		refused bool
	}{
		{"isolated by Landlock", func() (int, error) { return 5, nil }, true},
		{"without Landlock", func() (int, error) { return 0, syscall.ENOSYS }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withABI(t, tc.abi)
			envFile := filepath.Join(t.TempDir(), "upstream.env")
			if err := os.WriteFile(envFile, []byte("HOME=/srv/home\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env, _ := stdioEnv(t, stdioAuthEnv(t))
			cfg, _, err := config.Load(nil, append(env, "BYWARD_UPSTREAM_ENV_FILE="+envFile), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			_, checkErr := checkOffline(cfg)
			_, doctorErr := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
			up, startErr := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), slog.New(slog.DiscardHandler), Observability{}, nil, nil, nil)
			if startErr == nil {
				t.Cleanup(func() { _ = up.shutdown(context.Background()) })
			}
			for surface, err := range map[string]error{"check --offline": checkErr, "doctor": doctorErr, "startup": startErr} {
				if got := err != nil && err.Error() == refusal; got != tc.refused || !tc.refused && err != nil {
					t.Errorf("%s: %v, want refused %v", surface, err, tc.refused)
				}
			}
		})
	}
}

// An extra path holding a secret file that no path setting names, a static client's or the trace
// exporter's client key, is refused by check --offline and doctor as at startup (#846).
func TestAnExtraPathHoldingASecretNoSettingNamesIsRefusedByCheckAndDoctorAsAtStartup(t *testing.T) {
	withABI(t, func() (int, error) { return 5, nil })
	for _, tc := range []struct {
		name, what string
		set        func(t *testing.T, dir string) []string // the environment to add
	}{
		{"a static client's secret file", "static client app's client_secret_file, BYWARD_STATIC_CLIENTS_FILE", func(t *testing.T, dir string) []string {
			secret := filepath.Join(dir, "pasted-S3CRET") // named a pasted secret, which no surface may show
			if err := os.WriteFile(secret, []byte(strings.Repeat("s", 32)), 0o600); err != nil {
				t.Fatal(err)
			}
			clients := fileOf(t, `{"clients":[{"client_id":"app","token_endpoint_auth_method":"client_secret_basic",`+
				`"redirect_uris":["http://127.0.0.1/callback"],"client_secret_file":"`+secret+`"}]}`, 0o600)
			return []string{"BYWARD_STATIC_CLIENTS_FILE=" + clients}
		}},
		{"the OTLP client key", "the OTLP client key, OTEL_EXPORTER_OTLP_CLIENT_KEY", func(t *testing.T, dir string) []string {
			key := fileIn(t, dir, "pasted-S3CRET")
			t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
			t.Setenv("OTEL_EXPORTER_OTLP_CLIENT_KEY", key)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := commanddir.Dir(t) // outside TMPDIR, which is an own path of its own
			env, _ := stdioEnv(t, stdioAuthEnv(t))
			env = append(append(env, tc.set(t, dir)...), "BYWARD_STDIO_ISOLATION_PATHS="+dir)
			cfg, _, err := config.Load(nil, env, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			_, checkErr := checkOffline(cfg)
			_, doctorErr := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
			up, startErr := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), slog.New(slog.DiscardHandler), Observability{}, nil, nil, nil)
			if startErr == nil {
				t.Cleanup(func() { _ = up.shutdown(context.Background()) })
			}
			for surface, err := range map[string]error{"check --offline": checkErr, "doctor": doctorErr, "startup": startErr} {
				if err == nil || !strings.Contains(err.Error(), "BYWARD_STDIO_ISOLATION_PATHS: "+dir+" overlaps "+tc.what+", which") || strings.Contains(err.Error(), "S3CRET") {
					t.Errorf("%s: %v, want the overlap refused naming %s without its path", surface, err, tc.what)
				}
			}
		})
	}
}

// An upstream with isolation off whose script is inside an isolated upstream's :rw path is refused by
// check --offline and doctor as at startup (#1198): the plan's off branch refuses since then.
func TestAnUnisolatedUpstreamsCodeInAnIsolatedOnesReadWritePathIsRefusedByCheckAndDoctorAsAtStartup(t *testing.T) {
	withABI(t, func() (int, error) { return 5, nil })
	shared := commanddir.Dir(t)
	script := fileIn(t, shared, "server.js")
	file := filepath.Join(t.TempDir(), "resources.json")
	body, _ := json.Marshal(map[string]any{"resources": []map[string]any{
		{"name": "a", "path": "/a", "scope": "files", "upstream-command": []string{"/bin/sh", script}, "stdio-isolation": "off"},
		{"name": "b", "path": "/b", "scope": "mail", "upstream-command": []string{"/bin/sh"}, "stdio-isolation-paths": []string{shared + ":rw"}},
	}})
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadResourcesFile(t, stdioAuthEnv(t), file)
	_, checkErr := checkOffline(cfg)
	_, doctorErr := Doctor(context.Background(), cfg, DoctorOptions{IdP: fixtureEntra(t).HTTPClient(), Proxy: &http.Client{Transport: refuse{}}})
	up, startErr := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), slog.New(slog.DiscardHandler), Observability{}, nil, nil, nil)
	if startErr == nil {
		t.Cleanup(func() { _ = up.shutdown(context.Background()) })
	}
	for surface, err := range map[string]error{"check --offline": checkErr, "doctor": doctorErr, "startup": startErr} {
		if err == nil || !strings.Contains(err.Error(), "is named as a script (.js), which is inside "+shared) {
			t.Errorf("%s: %v, want the refusal", surface, err)
		}
	}
}

// A gateway upstream's own stdio-isolation-file-metadata is its alone (#1183): the plan allows it for a,
// and warns by a's name and a's own setting, while b beside it is still refused them.
func TestAGatewayUpstreamsFileMetadataSettingIsItsAloneAndNamedInTheWarning(t *testing.T) {
	withABI(t, func() (int, error) { return 9, nil })
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, keys: map[string]map[string]any{"a": {"stdio-isolation-file-metadata": "allow", "stdio-isolation": "auto"}, "b": {"stdio-isolation": "auto"}}})
	planned := map[string]bool{}
	for _, u := range e.cfg.Upstreams() {
		planned[u.Name] = true
		iso, findings, err := planIsolation(e.cfg, u, hostIsolation())
		if err != nil {
			t.Fatal(err)
		}
		allowed := u.Name == "a"
		if iso.AllowFileMetadata != allowed {
			t.Errorf("%s: file metadata allowed %v, want %v", u.Name, iso.AllowFileMetadata, allowed)
		}
		warned := slices.DeleteFunc(findings, func(f isolationFinding) bool { return !strings.Contains(f.message, "may change file metadata") })
		if (len(warned) == 1) != allowed {
			t.Fatalf("%s: warnings %+v, want one for a alone", u.Name, warned)
		}
		if allowed && (!strings.HasPrefix(warned[0].message, "stdio upstream a may change") || !strings.HasPrefix(warned[0].setting, "BYWARD_RESOURCES_FILE: resource ") || !strings.HasSuffix(warned[0].setting, "upstream a: stdio-isolation-file-metadata")) {
			t.Errorf("the warning is %+v, want one naming upstream a and its setting", warned[0])
		}
		// Where seccomp(2) is refused, the fix names the upstream's own settings too.
		h := hostIsolation()
		h.filter = func() error { return syscall.EPERM }
		_, findings, err = planIsolation(e.cfg, u, h)
		if err != nil || len(findings) == 0 || findings[0].status != doctor.Fail {
			t.Fatalf("%s with a refused filter: %+v, %v; want a failure", u.Name, findings, err)
		}
		_, remove, removes := strings.Cut(findings[0].fix, ", and remove ")
		if !strings.Contains(findings[0].fix, "upstream "+u.Name+": stdio-isolation to off") || removes != allowed || (allowed && !strings.Contains(remove, "upstream a: stdio-isolation-file-metadata")) {
			t.Errorf("%s with a refused filter: fix %q, want its own settings, and a's metadata setting removed for a alone", u.Name, findings[0].fix)
		}
	}
	if !planned["a"] || !planned["b"] {
		t.Fatalf("planned %v, want upstreams a and b", planned)
	}
}
