//go:build linux

package stdio

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/tokensocket"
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
	want, err := filepath.EvalSymlinks(fakeBin) // the kernel links the resolved path
	if err != nil {
		t.Fatal(err)
	}
	if exe, err := os.Readlink(proc(p.PID(), "exe")); err != nil || exe != want {
		t.Fatalf("PID %d runs %q (%v), want the upstream %s", p.PID(), exe, err, want)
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
	// Yama alone would refuse mem as well; environ and the descriptor link show Landlock's refusal.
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

// Landlock handles no metadata rights; the launcher's seccomp filter refuses the calls that change a
// file's mode, owner, times and extended attributes, with EPERM (#1183). So a process denied opening
// byward's key file cannot change the mode, owner or times of the file or its directory either, nor
// of its own files. The control: without isolation the same process changes them all.
func TestAnIsolatedProcessCannotChangeTheModeOwnerOrTimesOfAnyFile(t *testing.T) {
	type state struct {
		mode os.FileMode
		mod  time.Time
	}
	stat := func(t *testing.T, path string) state {
		t.Helper()
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return state{st.Mode().Perm(), st.ModTime()}
	}
	changes := []string{"chown", "chtimes", "chmod"}
	plainKey := secretFile(t, "sealing-key")
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(plainKey), 0o700) }) //nolint:gosec // G302: a directory needs x; restored before t.TempDir removes it
	plain := newHarness(t, nil).get(t, "a1", alice)
	for _, change := range changes {
		if got := call(t, plain, change+" "+plainKey); got != "ok" {
			t.Fatalf("without isolation, %s %s: %q; the probe proves nothing", change, plainKey, got)
		}
	}

	key := secretFile(t, "sealing-key")
	p := isolatedHarness(t, nil).get(t, "a1", alice)
	if got := call(t, p, "open "+key); !strings.HasPrefix(got, "error ") {
		t.Fatalf("an isolated process opened byward's key: %q; the probe proves nothing", got)
	}
	own := filepath.Join(sessionDir(t, p), "own")
	if got := call(t, p, "write "+own); got != "ok" {
		t.Fatalf("the process could not write its own file: %q", got)
	}
	for _, path := range []string{key, filepath.Dir(key), own} {
		before := stat(t, path)
		for _, change := range changes {
			if got := call(t, p, change+" "+path); !strings.HasSuffix(got, "operation not permitted") {
				t.Errorf("%s %s: %q, want EPERM", change, path, got)
			}
		}
		if after := stat(t, path); after != before {
			t.Errorf("%s changed from %v to %v", path, before, after)
		}
	}
}

// Every metadata call the filter names gets EPERM, each made with every argument invalid, so that
// without the filter it fails otherwise (EFAULT, EBADF or EINVAL), as the control shows. The calls
// are this file's literals, per arch (metadataCalls), not the launcher's own list.
func TestTheFilterRefusesEachMetadataCallWithEPERM(t *testing.T) {
	plain := newHarness(t, nil).get(t, "a1", alice)
	p := isolatedHarness(t, nil).get(t, "a1", alice)
	eperm := strconv.Itoa(int(syscall.EPERM))
	for name, nr := range metadataCalls {
		probe := "rawsyscall " + strconv.FormatUint(uint64(nr), 10)
		switch got := call(t, plain, probe); {
		case got == eperm && name == "io_uring_setup":
			// Docker's default seccomp profile refuses it too, and so does io_uring_disabled=2.
			t.Logf("the host refuses %s without isolation: the probe proves nothing for it here", name)
			continue
		case got == eperm || got == "0":
			t.Errorf("without isolation, %s answered errno %s; the probe proves nothing", name, got)
		}
		if got := call(t, p, probe); got != eperm {
			t.Errorf("%s under isolation: errno %s, want EPERM (%s)", name, got, eperm)
		}
	}
	if got := call(t, p, "rawsyscall "+strconv.Itoa(syscall.SYS_GETPID)); got != "0" { // an allowed call still runs
		t.Errorf("getpid under isolation: errno %s, want 0", got)
	}
}

func TestAnIsolatedProcessWritesOnlyInsideItsSessionDirectoryAndTheDeviceFiles(t *testing.T) {
	p := isolatedHarness(t, nil).get(t, "a1", alice)
	env := envOf(t, p)
	dir := sessionDir(t, p)
	for _, path := range []string{filepath.Join(dir, "f"), filepath.Join(env["HOME"], "f"), filepath.Join(env["TMPDIR"], "f"), "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"} {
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
	bobSocket := envOf(t, b)[tokensocket.EnvDownstreamTokenSocket]
	if bobSocket == "" {
		t.Fatalf("bob's process has no %s", tokensocket.EnvDownstreamTokenSocket)
	}
	if tok, _, code := answerOf(t, call(t, b, "tokenat "+bobSocket)); tok == "" || code != "" {
		t.Fatalf("bob got no token from his own socket by path: %q %q", tok, code)
	}
	// Bob's socket refuses alice: from ABI 9 Landlock refuses the connect; below it the descendant
	// check refuses the request.
	got := call(t, a, "tokenat "+bobSocket)
	if abi, _ := isolation.ABI(); abi >= 9 {
		if !strings.HasPrefix(got, "error ") || !strings.Contains(got, "permission denied") {
			t.Fatalf("alice asked bob's socket and got %q, want Landlock's refusal of the connect at ABI %d", got, abi)
		}
		return
	}
	if strings.HasPrefix(got, "error ") {
		t.Fatalf("alice asked bob's socket and got %q, want the descendant check's refusal", got)
	}
	if tok, _, code := answerOf(t, got); tok != "" || code != tokensocket.TokenRefused {
		t.Fatalf("alice asked bob's socket and got %q, want a refusal", got)
	}
}

func TestAnIsolatedProcessCannotSignalOrReachTheAbstractSocketsOfProcessesOutsideItsDomain(t *testing.T) {
	h := isolatedHarness(t, nil)
	if abi, _ := isolation.ABI(); abi < 6 {
		t.Skipf("Landlock ABI %d scopes neither signals nor abstract sockets; ABI 6 does", abi)
	}
	name := "byward-scope-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	ln, err := net.Listen("unix", "@"+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	a, b := h.get(t, "a1", alice), h.get(t, "b1", bob)
	// Controls: a process signals itself, and without isolation the probes reach byward.
	if got := call(t, b, "kill "+strconv.Itoa(b.PID())); got != "ok" {
		t.Fatalf("bob could not signal himself: %q", got)
	}
	plain := newHarness(t, nil).get(t, "a1", alice)
	for _, probe := range []string{"kill " + strconv.Itoa(os.Getpid()), "connect " + name} {
		if got := call(t, plain, probe); got != "ok" {
			t.Fatalf("without isolation, %s: %q: the probe proves nothing", probe, got)
		}
	}
	for _, probe := range []string{"kill " + strconv.Itoa(b.PID()), "kill " + strconv.Itoa(os.Getpid()), "connect " + name} {
		if got := call(t, a, probe); !strings.HasPrefix(got, "error ") {
			t.Errorf("alice: %s: %q, want an error", probe, got)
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

func TestAnExtraPathTheLauncherCannotAddFailsTheStartNamingIt(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "loop") // as internal/isolation's addRule test makes one
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	h := isolatedHarness(t, func(c *Config) {
		c.TempDir = tmp
		c.Isolation.Paths = append(c.Isolation.Paths, isolation.Rule{Path: loop, Access: isolation.ReadExec})
	})
	_, _, err := h.m.Get(t.Context(), "a1", alice)
	if err == nil || !strings.Contains(err.Error(), "isolation: rule for "+loop+":") || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("Get: %v, want a start error naming the rule for %s and ELOOP", err, loop)
	}
	h.wantNothingLeft(t, tmp)
}

// An earlier process cannot move a later process's rule (#1165). With data read-write and data/models
// read-only, a pair the start now refuses to plan, the first process replaces data/models with a link
// to a directory outside the rules. The next process's start fails on that rule, naming it, instead
// of allowing the link's target.
func TestALinkAnEarlierProcessPlantsFailsTheNextProcesssRuleInsteadOfMovingIt(t *testing.T) {
	data, err := filepath.EvalSymlinks(t.TempDir()) // as startup resolves an extra path; TMPDIR may be a link
	if err != nil {
		t.Fatal(err)
	}
	models := filepath.Join(data, "models")
	if err := os.Mkdir(models, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := secretFile(t, "k1")
	tmp := t.TempDir()
	h := isolatedHarness(t, func(c *Config) {
		c.TempDir = tmp
		c.Isolation.Paths = append(c.Isolation.Paths, isolation.Rule{Path: data, Access: isolation.Full, Exact: true},
			isolation.Rule{Path: models, Access: isolation.ReadExecUnix, Exact: true})
	})
	first := h.get(t, "a1", alice)
	if got := call(t, first, "open "+secret); !strings.HasPrefix(got, "error ") {
		t.Fatalf("the first process read %s: %q, so isolation is not in effect", secret, got)
	}
	if got := call(t, first, "relink "+models+" "+filepath.Dir(secret)); got != "ok" {
		t.Fatalf("relink %s: %q", models, got)
	}
	next, release, err := h.m.Get(t.Context(), "b1", bob)
	if err == nil {
		defer release()
		t.Fatalf("the next process started; its read of %s: %q", secret, call(t, next, "open "+secret))
	}
	if !strings.Contains(err.Error(), "isolation: rule for "+models+":") || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("Get: %v, want a start error naming the rule for %s and ELOOP", err, models)
	}
	if n := h.m.Len(); n != 1 {
		t.Fatalf("%d processes, want the first one only", n)
	}
}

// A script one process rewrites under a read-write extra path is what the next process runs (#1198):
// no link is needed, and nothing in the adapter stops it. Alice's process rewrites the script its
// command runs, and Bob's next process runs Alice's script, with Bob's rules. This is why startup
// refuses a command or script inside any isolated upstream's :rw path (planIsolation, internal/server); the
// manager is handed the rules that check refuses.
func TestAScriptOneProcessRewritesUnderAReadWritePathIsWhatTheNextProcessRuns(t *testing.T) {
	data, err := filepath.EvalSymlinks(t.TempDir()) // as startup resolves an extra path; TMPDIR may be a link
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(data, "server.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec '"+fakeBin+"' \"$@\"\n"), 0o700); err != nil { //nolint:gosec // G306: the script the command runs
		t.Fatal(err)
	}
	h := isolatedHarness(t, func(c *Config) {
		c.Command = []string{"/bin/sh", script}
		c.Isolation.Paths = append(c.Isolation.Paths, isolation.Rule{Path: data, Access: isolation.Full, Exact: true})
	})
	first := h.get(t, "a1", alice)
	if got := call(t, first, "script "+script); got != "ok" {
		t.Fatalf("alice's process could not rewrite %s, inside its :rw path: %q", script, got)
	}
	next := h.get(t, "b1", bob)
	select {
	case got, ok := <-next.Messages():
		if !ok || string(got) != "rewritten" {
			t.Fatalf("bob's next process said %q (open %v), want the line alice's script prints", got, ok)
		}
	case <-time.After(guard):
		t.Fatal("bob's next process said nothing: it did not run alice's script")
	}
}
