//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/isolation"
)

func TestIsolationRefusesAnOperatorEnvThatSetsHomeOrTmpdir(t *testing.T) {
	for _, name := range []string{"HOME", "TMPDIR"} {
		_, err := New(Config{Command: []string{fakeBin}, Env: map[string]string{name: "/srv/x"}, LookupEnv: lookup(proxyEnv),
			Isolation: &Isolation{}})
		if err == nil || !strings.Contains(err.Error(), "env "+name) || strings.Contains(err.Error(), "/srv/x") {
			t.Errorf("env %s: New = %v, want a refusal naming %s and not its value", name, err, name)
		}
	}
	if _, err := New(Config{Command: []string{fakeBin}, Env: map[string]string{"HOME": "/srv/x"}, LookupEnv: lookup(proxyEnv)}); err != nil {
		t.Errorf("without isolation, an env HOME is the operator's: %v", err)
	}
}

func TestWithoutLandlockTheLauncherRefusesAndTheStartFailsNamingIt(t *testing.T) {
	if _, err := isolation.ABI(); err == nil {
		t.Skip("Landlock is available here; the isolation tests cover the start")
	}
	launcher, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.Isolation = &Isolation{Launcher: launcher} })
	_, _, err = h.m.Get(t.Context(), "a1", alice)
	if err == nil || !strings.Contains(err.Error(), "Landlock is unavailable") {
		t.Fatalf("Get: %v, want a start error naming Landlock", err)
	}
	if n := h.m.Len(); n != 0 {
		t.Fatalf("%d processes left after a refused start", n)
	}
}

// fakeLauncher is a launcher that runs script instead of confining anything: it reports on
// descriptor 3 as isolation.Launch does, so every report byward reads is reachable on any host.
func fakeLauncher(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "launcher")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // G306: the test runs it
		t.Fatal(err)
	}
	return p
}

func report(step string, rule int, no syscall.Errno) string {
	return "echo '" + step + " " + strconv.Itoa(rule) + " " + strconv.Itoa(int(no)) + "' >&3; exit 121"
}

func TestALauncherFailureFailsTheStartNamingItsCauseAndLeavesNothingBehind(t *testing.T) {
	defaults := len(isolation.DefaultRules())
	fakeDir := filepath.Dir(fakeBin)
	cases := []struct {
		name    string
		script  string
		hidden  bool // the command is found on the operator env's PATH, which is secret
		want    []string
		hide    string // never in the error, when set
		wantErr error
		timeout time.Duration // the spawn timeout, when not guard
	}{
		{name: "never execs", script: "sleep 5", timeout: 300 * time.Millisecond, want: []string{"spawn timeout", "did not exec"}, wantErr: context.DeadlineExceeded},
		{name: "unreadable report", script: "echo junk >&3; exit 121", want: []string{"unreadable report"}},
		{name: "rule: the session directory", script: report(isolation.StepRule, defaults, syscall.EINVAL),
			want: []string{"isolation: rule for ", "/byward-session-"}, wantErr: syscall.EINVAL},
		{name: "rule under the operator's PATH entry", script: report(isolation.StepRule, defaults+1, syscall.EINVAL), hidden: true,
			want: []string{"isolation: rule " + strconv.Itoa(defaults+1) + ":"}, hide: fakeDir, wantErr: syscall.EINVAL},
		{name: "rule outside the operator's PATH entry, the command found on it", script: report(isolation.StepRule, defaults, syscall.EINVAL), hidden: true,
			want: []string{"isolation: rule for ", "/byward-session-"}, wantErr: syscall.EINVAL},
		{name: "rule at a negative index", script: report(isolation.StepRule, -1, syscall.EINVAL), want: []string{"isolation: rule -1:"}, wantErr: syscall.EINVAL},
		{name: "rule out of range", script: report(isolation.StepRule, 999, syscall.EINVAL), want: []string{"isolation: rule 999:"}, wantErr: syscall.EINVAL},
		{name: "restrict", script: report(isolation.StepRestrict, 0, syscall.EPERM), want: []string{"isolation: restrict:"}, wantErr: syscall.EPERM},
		{name: "exec refused", script: report(isolation.StepExec, 0, syscall.EACCES),
			want: []string{"isolation: exec ", "must be under a path the isolation rules allow"}, wantErr: syscall.EACCES},
		{name: "exec refused, found on the operator's PATH", script: report(isolation.StepExec, 0, syscall.EACCES), hidden: true,
			want: []string{"fakestdio (found on the PATH from the upstream environment)"}, hide: fakeDir, wantErr: syscall.EACCES},
		{name: "Landlock unavailable", script: report(isolation.StepABI, 0, syscall.ENOSYS), want: []string{"Landlock is unavailable"}, wantErr: syscall.ENOSYS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmp := t.TempDir()
			h := newHarness(t, func(cfg *Config) {
				cfg.TempDir, cfg.SpawnTimeout = tmp, guard
				if c.timeout != 0 {
					cfg.SpawnTimeout = c.timeout
				}
				cfg.Isolation = &Isolation{Launcher: fakeLauncher(t, c.script)}
				if c.hidden {
					cfg.Command, cfg.Env = []string{"fakestdio"}, map[string]string{"PATH": fakeDir}
					cfg.Isolation.Paths = []isolation.Rule{{Path: fakeDir, Access: isolation.ReadExec}}
				}
			})
			_, _, err := h.m.Get(t.Context(), "a1", alice)
			if err == nil {
				t.Fatal("Get succeeded, want the launcher's failure")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Get: %v, want it to contain %q", err, w)
				}
			}
			if c.hide != "" && strings.Contains(err.Error(), c.hide) {
				t.Errorf("Get: %v shows the PATH entry %s", err, c.hide)
			}
			if c.wantErr != nil && !errors.Is(err, c.wantErr) {
				t.Errorf("Get: %v, want it to wrap %v", err, c.wantErr)
			}
			h.wantNothingLeft(t, tmp)
		})
	}
}

// launcherArgs starts a process with edit's config and a launcher that records its arguments and
// fails, and returns the arguments: the command after --, and the session directory's rule.
func launcherArgs(t *testing.T, edit func(*Config)) (command, session string) {
	t.Helper()
	argsFile := filepath.Join(t.TempDir(), "args")
	h := newHarness(t, func(c *Config) {
		edit(c)
		c.Isolation = &Isolation{Launcher: fakeLauncher(t, `printf '%s\n' "$@" > '`+argsFile+`'; `+report(isolation.StepExec, 0, syscall.EACCES))}
	})
	if _, _, err := h.m.Get(t.Context(), "a1", alice); err == nil {
		t.Fatal("Get succeeded, want the scripted exec failure")
	}
	b, err := os.ReadFile(argsFile) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	i := slices.Index(args, "--")
	if i < 0 || i+1 >= len(args) {
		t.Fatalf("the launcher got %q, want a command after --", args)
	}
	session, ok := strings.CutPrefix(args[2+len(isolation.DefaultRules())], "f:")
	if !ok {
		t.Fatalf("the launcher got %q, want the session directory's rule after the defaults", args)
	}
	return args[i+1], session
}

// The launcher takes only absolute paths, so byward makes a relative command and TempDir absolute.
func TestWithIsolationARelativeCommandAndTempDirReachTheLauncherAbsolute(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Symlink(fakeBin, "fakestdio"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("sessions", 0o700); err != nil {
		t.Fatal(err)
	}
	command, session := launcherArgs(t, func(c *Config) { c.Command, c.TempDir = []string{"./fakestdio"}, "sessions" })
	if !filepath.IsAbs(command) || filepath.Base(command) != "fakestdio" {
		t.Errorf("the launcher got the command %q, want it absolute", command)
	}
	if !filepath.IsAbs(session) || !strings.Contains(session, "/sessions/byward-session-") {
		t.Errorf("the session directory is %q, want an absolute path under sessions", session)
	}
}

// A command path with a link followed by .. names the program the kernel finds there, from where the
// link leads, not the one a cleaned path names (#1315): the plan checks the one the launcher runs.
func TestWithIsolationTheCommandAfterALinkAndDotDotIsTheOneTheKernelFinds(t *testing.T) {
	here, there := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(there, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{filepath.Join(here, "link"): filepath.Join(there, "sub"), filepath.Join(there, "server"): fakeBin, filepath.Join(here, "server"): "/bin/sh"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(here)
	want, err := filepath.EvalSymlinks(fakeBin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{here + "/link/../server", "link/../server"} {
		ran, _ := launcherArgs(t, func(c *Config) { c.Command = []string{name} })
		checked, err := CommandPaths([]string{name}, nil, os.LookupEnv)
		if err != nil {
			t.Fatal(err)
		}
		for what, p := range map[string]string{"runs": ran, "is checked as": checked[0].Path} {
			if got, err := filepath.EvalSymlinks(p); err != nil || got != want {
				t.Errorf("%s %s %s (%v), want %s", name, what, got, err, want)
			}
		}
	}
}

// Without a TempDir, the session directories are made in TMPDIR, not byward's working directory.
func TestWithIsolationAnUnsetTempDirMeansTMPDIR(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	_, session := launcherArgs(t, func(c *Config) { c.TempDir = "" })
	if filepath.Dir(session) != tmp {
		t.Errorf("the session directory is %q, want it in TMPDIR %s", session, tmp)
	}
}
