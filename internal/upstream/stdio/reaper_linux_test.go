//go:build linux

package stdio

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/isolation"
)

// withReaper makes the test binary a child subreaper, as byward's main makes byward, and returns a
// Reaper; both end with the test, after the harness made later has shut down. The tests of this
// package run one at a time, but an earlier one can leave a child of the test binary behind: the
// Reaper takes those already there as registered, so it counts and kills only this test's orphans.
func withReaper(t *testing.T) *Reaper {
	t.Helper()
	if err := isolation.ChildSubreaper(); err != nil {
		t.Fatal(err)
	}
	if !isolation.IsChildSubreaper() {
		t.Fatal("ChildSubreaper took no effect: IsChildSubreaper is false")
	}
	r := NewReaper()
	r.mu.Lock()
	for _, pid := range children() {
		r.started[pid] = struct{}{}
	}
	r.mu.Unlock()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), guard)
		defer cancel()
		_, _ = r.killOrphans(ctx)
		r.Close()
		_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	})
	return r
}

// reaperHarness is a harness whose Manager has r, with real grace periods.
func reaperHarness(t *testing.T, r *Reaper) *harness {
	return newHarness(t, func(c *Config) { c.Clock, c.KillGrace, c.Reaper = realClock{}, 50*time.Millisecond, r })
}

// orphaned starts a grandchild of p in a session of its own, crashes p, and returns the grandchild's
// PID once it is the test binary's child. It does not wait for p's Done, which the grandchild, holding
// p's pipes, can put off for KillGrace.
func orphaned(t *testing.T, p *Process) int {
	t.Helper()
	pid := detached(t, p)
	_ = p.Send(context.Background(), []byte("crash"))
	eventually(t, "the grandchild "+strconv.Itoa(pid)+" to become the test binary's child", func() bool {
		ppid, ok := parentOf(pid)
		return ok && ppid == os.Getpid()
	})
	return pid
}

// reaped reports whether pid is no process at all: not even a zombie, which kill(pid, 0) still finds.
func reaped(pid int) bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }

// A descendant in its own session becomes byward's child once its parent has ended, before the
// parent is reaped, so by Shutdown's return it is killed and reaped (#1183).
func TestWithAReaperADescendantInItsOwnSessionEndsWithShutdown(t *testing.T) {
	h := reaperHarness(t, withReaper(t))
	p := h.get(t, "s1", alice)
	pid := detached(t, p)
	if err := h.m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reaped(pid) {
		t.Fatalf("the detached grandchild %d is still there after Shutdown returned", pid)
	}
	if got := h.log.with("killed upstream descendants outside their process group"); len(got) != 1 || got[0].attrs["descendants"] != int64(1) {
		t.Errorf("the kill was logged as %v, want once with count 1", got)
	}
}

// A descendant's own descendant in yet another session becomes byward's child only as the first is
// killed: Shutdown looks again after each round, and returns once a look finds none.
func TestWithAReaperShutdownEndsTheDescendantsAnOrphanStartedToo(t *testing.T) {
	h := reaperHarness(t, withReaper(t))
	p := h.get(t, "s1", alice)
	var pids []int
	for f := range strings.FieldsSeq(call(t, p, "detachtree")) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("detachtree answered %q", f)
		}
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		pids = append(pids, pid)
	}
	if len(pids) != 2 {
		t.Fatalf("detachtree started %v, want a child and a grandchild", pids)
	}
	if err := h.m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, pid := range pids {
		if !reaped(pid) {
			t.Errorf("descendant %d is still there after Shutdown returned", pid)
		}
	}
}

// A second stop signal's Kill cannot wait, but it still kills, once, the descendants outside their
// group that are byward's already, so they do not go to PID 1 as byward exits; a brief holder of the
// Reaper's lock, such as a reap on SIGCHLD, which Kill's own group kill sets off, does not make it
// skip them.
func TestWithAReaperKillEndsTheOrphansThatAreBywardsAlready(t *testing.T) {
	h := reaperHarness(t, withReaper(t))
	p := h.get(t, "s1", alice)
	pid := orphaned(t, p)
	waitDone(t, p)
	held := make(chan struct{})
	go func() { // a brief holder of the Reaper's lock, as a reap on SIGCHLD is: Kill waits it out
		h.m.cfg.Reaper.mu.Lock()
		close(held)
		time.Sleep(20 * time.Millisecond)
		h.m.cfg.Reaper.mu.Unlock()
	}()
	<-held
	h.m.Kill()
	// Ended, maybe not reaped: byward exits after Kill, and PID 1 reaps what is left.
	eventually(t, "the orphan "+strconv.Itoa(pid)+" to end after Kill", func() bool { return pidGone(pid) })
	if got := h.log.with("killed upstream descendants outside their process group"); len(got) != 1 || got[0].attrs["descendants"] != int64(1) {
		t.Errorf("the kill was logged as %v, want once with descendants 1", got)
	}
}

// At Shutdown's deadline the kill loop runs once without waiting: an orphan that is byward's
// already is killed even while another process holds Shutdown past its ctx.
func TestWithAReaperShutdownsDeadlineStillKillsTheOrphans(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.Clock, c.KillGrace, c.Reaper = realClock{}, time.Minute, withReaper(t)
		c.Command = []string{fakeBin, "-stubborn"} // survives stdin closing and SIGTERM
	})
	a := h.get(t, "a1", alice)
	pid := orphaned(t, a) // not a's Done: the grandchild holds a's pipes, so it waits out KillGrace too
	h.get(t, "b1", bob)   // holds Shutdown for KillGrace, past its ctx
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := h.m.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want its deadline while a process ignores the stop", err)
	}
	eventually(t, "the orphan "+strconv.Itoa(pid)+" to be reaped after Shutdown's deadline", func() bool { return reaped(pid) })
}

// A process can name itself anything, ")" and spaces included (prctl PR_SET_NAME, or its file's
// name): its parent is still read past the last ")", so a name cannot hide an orphan from the scan.
func TestAnOrphansParentIsReadPastANameThatHoldsAParenthesis(t *testing.T) {
	link := filepath.Join(t.TempDir(), "a) S 1 1 (")
	if err := os.Symlink(fakeBin, link); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(link, "sleep") //nolint:gosec // G204: the fake, under a name of the test's own
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	if comm, _ := os.ReadFile("/proc/" + strconv.Itoa(c.Process.Pid) + "/comm"); !strings.Contains(string(comm), ")") { //nolint:gosec // G304: a fixed /proc path
		t.Fatalf("the child's name is %q: the probe proves nothing", comm)
	}
	if ppid, ok := parentOf(c.Process.Pid); !ok || ppid != os.Getpid() {
		t.Fatalf("parentOf = %d (%v), want the test binary %d", ppid, ok, os.Getpid())
	}
}

// Kill waits for the Reaper's lock only so long: a Shutdown kill loop that holds it longer has killed
// its current round's orphans, and a second stop signal must end byward at once (#710).
func TestKillGivesUpOnTheReapersLockWhileAKillLoopHoldsIt(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	p := h.get(t, "s1", alice)
	pid := orphaned(t, p) // one to kill, for a Kill that went on without the lock
	waitDone(t, p)
	const atMost = 2 * time.Second // a literal: a longer nowWait must fail here
	r.mu.Lock()                    // as a Shutdown's killOrphans holds it, waiting for its orphans
	killed := make(chan struct{})
	go func() { h.m.Kill(); close(killed) }()
	select {
	case <-killed:
	case <-time.After(atMost):
		t.Errorf("Kill still waits for the lock %s after it began", atMost)
	}
	got, gone := h.log.with("killed upstream descendants outside their process group"), false
	for end := time.Now().Add(200 * time.Millisecond); !gone && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		gone = pidGone(pid) // watched for a while: a SIGKILL takes a moment to end it
	}
	r.mu.Unlock()
	<-killed
	if gone {
		t.Errorf("Kill ended the orphan %d without the lock", pid)
	}
	if len(got) != 0 {
		t.Errorf("Kill logged %v without the lock, want no kill", got)
	}
}

// Once Kill has begun, the reap on SIGCHLD no longer takes the Reaper's lock: a stream of exits would
// keep it from Kill for all of its wait, and Kill would leave the orphans.
func TestOnceKillHasBegunAReapDoesNotWaitForTheReapersLock(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	r.mu.Lock() // so a reap that wants the lock cannot return
	killed, reapedOnce := make(chan struct{}), make(chan struct{})
	go func() { h.m.Kill(); close(killed) }()
	eventually(t, "Kill to begin", r.killing.Load)
	go func() { r.reapExited(); close(reapedOnce) }()
	select {
	case <-reapedOnce:
	case <-time.After(2 * time.Second):
		t.Error("a reap still waits for the lock after Kill has begun")
	}
	r.mu.Unlock()
	<-killed
	<-reapedOnce
}

// A scan for orphans leaves a registered process that has exited for os/exec, so its Wait gets its
// own exit status, not ECHILD: only os/exec reaps what a Manager started.
func TestAReapersScanLeavesAnExitedRegisteredProcessForOsExec(t *testing.T) {
	r := withReaper(t)
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	if err := r.start(cmd, (*exec.Cmd).Start); err != nil {
		t.Fatal(err)
	}
	// pidGone holds for a process already reaped too, but then Wait fails below.
	eventually(t, "the process to exit", func() bool { return pidGone(cmd.Process.Pid) })
	r.reapExited()
	err := cmd.Wait()
	r.forget(cmd.Process.Pid)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Fatalf("Wait = %v, want the process's own exit status 3", err)
	}
}

// An orphan that exits while byward runs is reaped at once, so none stays a zombie until the stop.
func TestAReaperReapsAnOrphanThatExitsWhileBywardRuns(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	p := h.get(t, "s1", alice)
	pid := orphaned(t, p)
	waitDone(t, p)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the orphan "+strconv.Itoa(pid)+" to be reaped once it exited", func() bool { return reaped(pid) })
}

// The processes the Managers start are byward's children too, and only os/exec may wait for them:
// the Reaper kills none of them, and forgets each once it has been reaped.
func TestAReaperLeavesTheProcessesItsManagersStartedAlone(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	p := h.get(t, "s1", alice)
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	if _, err := r.killOrphans(ctx); err != nil {
		t.Fatal(err)
	}
	if got := call(t, p, "ping"); got != "ping" { // the fake echoes what it does not know
		t.Fatalf("after killOrphans the process answered %q, want ping", got)
	}
	_ = p.Send(context.Background(), []byte("crash"))
	waitDone(t, p)
	var ee *exec.ExitError
	if err := p.Err(); !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Errorf("the process's exit is %v, want its own exit status 3", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.started[p.pid]; ok {
		t.Errorf("the Reaper still holds %d after the process was reaped", p.pid)
	}
}

// A process is registered before any look for orphans can see it: one that runs while the start is
// under way waits for it, and then takes the new process for the Manager's.
func TestAReaperLooksForOrphansOnlyOnceTheStartIsRegistered(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	looked := make(chan struct{})
	h.m.start = func(c *exec.Cmd) error {
		if err := c.Start(); err != nil {
			return err
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), guard)
			defer cancel()
			_, _ = r.killOrphans(ctx)
			close(looked)
		}()
		select {
		case <-looked:
			t.Error("a look for orphans ran while the start was under way")
		case <-time.After(50 * time.Millisecond):
		}
		return nil
	}
	p := h.get(t, "s1", alice)
	<-looked
	if got := call(t, p, "ping"); got != "ping" {
		t.Fatalf("the new process answered %q after the look, want ping", got)
	}
}
