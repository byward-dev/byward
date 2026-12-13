package server

import (
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/byward-dev/byward/internal/config"
)

func TestThePtraceWarningIsGivenWhenTheHostLetsProcessesReadEachOther(t *testing.T) {
	for _, tc := range []struct {
		name, goos, scope string
		missing           bool
		want              string // in the message; empty: no warning
	}{
		{name: "ptrace_scope 0 warns", goos: "linux", scope: "0\n", want: "kernel.yama.ptrace_scope is 0"},
		{name: "no Yama warns", goos: "linux", missing: true, want: "the kernel has no Yama"},
		{name: "ptrace_scope 1 is quiet", goos: "linux", scope: "1\n"},
		{name: "ptrace_scope 3 is quiet", goos: "linux", scope: "3"},
		{name: "macOS is quiet", goos: "darwin", scope: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(path string) ([]byte, error) {
				if path != ptraceScopeFile {
					t.Fatalf("read %s, want %s", path, ptraceScopeFile)
				}
				if tc.missing {
					return nil, errors.New("no such file")
				}
				return []byte(tc.scope), nil
			}
			w := ptraceWarning(tc.goos, read)
			if tc.want == "" {
				if w != nil {
					t.Fatalf("warned %q, want no warning", w.Message)
				}
				return
			}
			if w == nil || !strings.Contains(w.Message, tc.want) || !strings.Contains(w.Fix, "kernel.yama.ptrace_scope=1") || w.Setting != "BYWARD_OBO_SCOPES" {
				t.Fatalf("warning %+v, want one saying %q with the sysctl fix, naming BYWARD_OBO_SCOPES", w, tc.want)
			}
		})
	}
}

// Only stdio processes holding downstream tokens make the host's ptrace setting matter.
func TestThePtraceWarningIsGivenOnlyForOnBehalfOfWithAStdioUpstream(t *testing.T) {
	warn := &Warning{Message: "the host lets processes read each other", Setting: "BYWARD_OBO_SCOPES", Fix: "restrict ptrace"} // as ptraceWarning names it
	for _, tc := range []struct {
		name      string
		cfg       config.Config
		hostWarns bool
		setting   string // the setting the warning names, the one that turns downstream tokens on; "" for none
	}{
		{name: "On-Behalf-Of with a stdio upstream warns", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOScopes: []string{graphUserRead}, Command: []string{"/bin/server"}}}}}, hostWarns: true, setting: "BYWARD_OBO_SCOPES"},
		{name: "On-Behalf-Of with an HTTP upstream is quiet", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOScopes: []string{graphUserRead}}}}}, hostWarns: true},
		{name: "a token exchange with a stdio upstream warns", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOAudience: "downstream-api", Command: []string{"/bin/server"}}}}}, hostWarns: true, setting: "BYWARD_OBO_AUDIENCE"},
		{name: "a token exchange with its client scope and a stdio upstream names the audience", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOAudience: "downstream-api", OBOScopes: []string{"downstream-api"}, Command: []string{"/bin/server"}}}}}, hostWarns: true, setting: "BYWARD_OBO_AUDIENCE"},
		{name: "a token exchange on a host that restricts ptrace is quiet", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOAudience: "downstream-api", Command: []string{"/bin/server"}}}}}},
		{name: "a stdio upstream without On-Behalf-Of is quiet", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{Command: []string{"/bin/server"}}}}}, hostWarns: true},
		{name: "a host that restricts ptrace is quiet", cfg: config.Config{Resources: []config.Resource{{Upstream: config.Upstream{OBOScopes: []string{graphUserRead}, Command: []string{"/bin/server"}}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := func() *Warning {
				if tc.hostWarns {
					return warn
				}
				return nil
			}
			got := isolationWarning(&tc.cfg, &tc.cfg.Resources[0].Upstream, host)
			if (got != nil) != (tc.setting != "") || got != nil && (got.Setting != tc.setting || got.Message != warn.Message || got.Fix != warn.Fix) {
				t.Fatalf("warning %+v, want the host's, naming %q", got, tc.setting)
			}
			if warn.Setting != "BYWARD_OBO_SCOPES" {
				t.Fatalf("the host's warning was changed to name %q", warn.Setting)
			}
		})
	}
}

// The warning reaches startup and doctor, which both read the auth parts' warnings, unless Landlock
// isolates the processes: a process then cannot attach to one outside its own domain.
func TestOnBehalfOfWithAStdioUpstreamAddsThePtraceWarningToTheStartupWarningsUnlessIsolated(t *testing.T) {
	orig := hostPtraceWarning
	t.Cleanup(func() { hostPtraceWarning = orig })
	hostPtraceWarning = func() *Warning { return &Warning{Message: "the host lets processes read each other"} }
	for _, tc := range []struct {
		name  string
		abi   func() (int, error)
		env   []string
		warns bool
	}{
		{"without Landlock", func() (int, error) { return 0, syscall.ENOSYS }, nil, true},
		{"isolated by Landlock", func() (int, error) { return 1, nil }, nil, false},
		{"isolation off on a Landlock host", func() (int, error) { return 1, nil }, []string{"BYWARD_STDIO_ISOLATION=off"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withABI(t, tc.abi)
			cfg, _, err := config.Load([]string{"--", "/bin/server"}, append(append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp",
				"BYWARD_OBO_SCOPES="+graphUserRead), tc.env...), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			parts, err := loadAuthParts(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(parts.warnings, func(w Warning) bool { return w.Message == "the host lets processes read each other" }); got != tc.warns {
				t.Fatalf("warnings %+v: the host's ptrace warning given %v, want %v", parts.warnings, got, tc.warns)
			}
		})
	}
}
