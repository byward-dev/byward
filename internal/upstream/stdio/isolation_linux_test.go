//go:build linux

package stdio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
)

// requireLandlock skips without Landlock, except on CI, whose runner has it: there the isolation
// tests must run, not pass by skipping.
func requireLandlock(t *testing.T) {
	t.Helper()
	if _, err := isolation.ABI(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("Landlock is unavailable on this CI runner (%v); the isolation tests need it", err)
		}
		t.Skipf("Landlock is unavailable here: %v", err)
	}
}

// fakeRule lets an isolated process run the fake upstream, which is built outside the default
// rules.
func fakeRule() isolation.Rule {
	return isolation.Rule{Path: filepath.Dir(fakeBin), Access: isolation.ReadExec}
}

// isolatedHarness is newHarness with every process isolated; this test binary is the launcher
// (TestMain).
func isolatedHarness(t *testing.T, edit func(*Config)) *harness {
	t.Helper()
	requireLandlock(t)
	launcher, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return newHarness(t, func(c *Config) {
		c.Isolation = &Isolation{Launcher: launcher, Paths: []isolation.Rule{fakeRule()}}
		if edit != nil {
			edit(c)
		}
	})
}

// sessionDir is p's session directory, read from the HOME isolation sets inside it.
func sessionDir(t *testing.T, p *Process) string {
	t.Helper()
	home := envOf(t, p)["HOME"]
	if !strings.HasSuffix(home, "/home") {
		t.Fatalf("HOME %q is not inside a session directory", home)
	}
	return filepath.Dir(home)
}

// envOf is p's environment, from the fake's env command.
func envOf(t *testing.T, p *Process) map[string]string {
	t.Helper()
	line := call(t, p, "env")
	var env []string
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatalf("env: %q is not a JSON array", line)
	}
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

// secretFile is a file of byward's own, outside every rule, as its keys and store are.
func secretFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func proc(pid int, file string) string { return "/proc/" + strconv.Itoa(pid) + "/" + file }

func TestTheIsolatedProgramRunsConfinedFromItsFirstInstructionWithItsOwnPID(t *testing.T) {
	h := isolatedHarness(t, nil)
	p := h.get(t, "a1", alice)
	if got := call(t, p, "nonewprivs"); got != "NoNewPrivs: 1" {
		t.Fatalf("the process reports %q, want NoNewPrivs: 1", got)
	}
	if got := call(t, p, "open "+secretFile(t, "key")); !strings.HasPrefix(got, "error ") {
		t.Fatalf("a file outside the rules opened: %q", got)
	}
	// The exec kept the launcher's PID: the PID byward holds is the upstream program's.
	exe, err := os.Readlink(proc(p.PID(), "exe"))
	if err != nil || exe != fakeBin {
		t.Fatalf("PID %d runs %q (%v), want the upstream %s", p.PID(), exe, err, fakeBin)
	}
}

func TestAnIsolatedProcessCannotReachAnotherUsersFilesEnvironmentOrMemory(t *testing.T) {
	h := isolatedHarness(t, nil)
	a, b := h.get(t, "a1", alice), h.get(t, "b1", bob)
	bobDir := sessionDir(t, b)
	if got := call(t, b, "write "+filepath.Join(bobDir, "secret")); got != "ok" {
		t.Fatalf("bob could not write his own session directory: %q", got)
	}
	// Controls: each probe works on the process's own files and its own /proc entries.
	for _, own := range []string{filepath.Join(bobDir, "secret"), bobDir, proc(b.PID(), "environ"), proc(b.PID(), "mem")} {
		if got := call(t, b, "open "+own); got != "ok" {
			t.Fatalf("bob could not open his own %s: %q", own, got)
		}
	}
	// Opening /proc/<pid>/fd itself takes no ptrace check; reading an entry's link does.
	if got := call(t, b, "readlink "+proc(b.PID(), "fd/0")); got != "ok" {
		t.Fatalf("bob could not read his own descriptor's link: %q", got)
	}
	for _, theirs := range []string{filepath.Join(bobDir, "secret"), bobDir, proc(b.PID(), "environ"), proc(b.PID(), "mem")} {
		if got := call(t, a, "open "+theirs); !strings.HasPrefix(got, "error ") {
			t.Errorf("alice opened bob's %s: %q", theirs, got)
		}
	}
	if got := call(t, a, "readlink "+proc(b.PID(), "fd/0")); !strings.HasPrefix(got, "error ") {
		t.Errorf("alice read bob's descriptor's link: %q", got)
	}
}

func TestAnIsolatedProcessCannotReadBywardsKeysStoreOrEnvironment(t *testing.T) {
	keys, store := secretFile(t, "sealing-key"), secretFile(t, "byward.db")
	byward := []string{keys, store, filepath.Dir(keys), proc(os.Getpid(), "environ")}
	// The control: without isolation the same process reads every one of them.
	plain := newHarness(t, nil).get(t, "a1", alice)
	for _, path := range byward {
		if got := call(t, plain, "open "+path); got != "ok" {
			t.Fatalf("without isolation, %s did not open (%q): the probe proves nothing", path, got)
		}
	}
	p := isolatedHarness(t, nil).get(t, "a1", alice)
	// byward's memory has no control: Yama at ptrace_scope 1, as on the CI runner, already refuses a
	// child access to its parent's. Landlock refuses it on any host.
	for _, path := range append(byward, proc(os.Getpid(), "mem")) {
		if got := call(t, p, "open "+path); !strings.HasPrefix(got, "error ") {
			t.Errorf("an isolated process opened byward's %s: %q", path, got)
		}
	}
}

func TestAnIsolatedProcessWritesOnlyInsideItsSessionDirectoryAndTheDeviceFiles(t *testing.T) {
	p := isolatedHarness(t, nil).get(t, "a1", alice)
	env := envOf(t, p)
	dir := sessionDir(t, p)
	for _, path := range []string{filepath.Join(dir, "f"), filepath.Join(env["HOME"], "f"), filepath.Join(env["TMPDIR"], "f"), "/dev/null"} {
		if got := call(t, p, "write "+path); got != "ok" {
			t.Errorf("write %s: %q, want ok", path, got)
		}
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "f"), filepath.Join(filepath.Dir(fakeBin), "f"), filepath.Join(filepath.Dir(dir), "f")} {
		if got := call(t, p, "write "+path); !strings.HasPrefix(got, "error ") {
			t.Errorf("write %s outside the session directory: %q, want an error", path, got)
		}
	}
}

func TestAReadWriteExtraPathIsWritableAndAReadOnlyOneIsNot(t *testing.T) {
	ro, rw := t.TempDir(), t.TempDir()
	p := isolatedHarness(t, func(c *Config) {
		c.Isolation.Paths = append(c.Isolation.Paths, isolation.Rule{Path: ro, Access: isolation.ReadExecUnix},
			isolation.Rule{Path: rw, Access: isolation.Full})
	}).get(t, "a1", alice)
	if got := call(t, p, "write "+filepath.Join(rw, "f")); got != "ok" {
		t.Errorf("write to the read-write extra path: %q", got)
	}
	if got := call(t, p, "open "+ro); got != "ok" {
		t.Errorf("open of the read-only extra path: %q", got)
	}
	if got := call(t, p, "write "+filepath.Join(ro, "f")); !strings.HasPrefix(got, "error ") {
		t.Errorf("write to the read-only extra path: %q, want an error", got)
	}
}

func TestTheTokenSocketAndDescendantCheckWorkUnderTheLauncher(t *testing.T) {
	k := &tokens{}
	h := isolatedHarness(t, func(c *Config) {
		c.DownstreamToken = k.answer
		c.TempDir = faketokensocket.Dir(t)
	})
	a, b := h.get(t, "a1", alice), h.get(t, "b1", bob)
	if tok, _, code := answerOf(t, call(t, a, "token")); tok == "" || code != "" {
		t.Fatalf("the isolated process got no token from its own socket: %q %q", tok, code)
	}
	if tok, _, code := answerOf(t, call(t, a, "tokenchild")); tok == "" || code != "" {
		t.Fatalf("the isolated process's child got no token: %q %q", tok, code)
	}
	// Bob's socket refuses alice: Landlock from ABI 9 (the connect fails), the descendant check below.
	bobSocket := envOf(t, b)[EnvDownstreamTokenSocket]
	got := call(t, a, "tokenat "+bobSocket)
	if !strings.HasPrefix(got, "error ") {
		if tok, _, code := answerOf(t, got); tok != "" || code != TokenRefused {
			t.Fatalf("alice asked bob's socket and got %q, want a refusal", got)
		}
	}
}

func TestAnIsolatedCommandOutsideTheRulesFailsItsStartNamingIsolation(t *testing.T) {
	h := isolatedHarness(t, func(c *Config) { c.Isolation.Paths = nil }) // the fake's directory is in no rule
	_, _, err := h.m.Get(t.Context(), "a1", alice)
	if err == nil || !strings.Contains(err.Error(), "isolation") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Get: %v, want a start error naming isolation and the permission refusal", err)
	}
	if n := h.m.Len(); n != 0 {
		t.Fatalf("%d processes left after a refused start", n)
	}
}
