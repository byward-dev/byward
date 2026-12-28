//go:build linux

package stdio

import (
	"context"
	"errors"
	"os"
	"os/exec"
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
// package run one at a time, so no other test's children are about while it is on.
func withReaper(t *testing.T) *Reaper {
	t.Helper()
	if err := isolation.ChildSubreaper(); err != nil {
		t.Fatal(err)
	}
	if !isolation.IsChildSubreaper() {
		t.Fatal("ChildSubreaper took no effect: IsChildSubreaper is false")
	}
	r := NewReaper()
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
// group that are byward's already, so they do not go to PID 1 as byward exits.
func TestWithAReaperKillEndsTheOrphansThatAreBywardsAlready(t *testing.T) {
	h := reaperHarness(t, withReaper(t))
	p := h.get(t, "s1", alice)
	pid := detached(t, p)
	_ = p.Send(context.Background(), []byte("crash")) // the parent exits; the grandchild is byward's now
	waitDone(t, p)
	if ppid, ok := parentOf(pid); !ok || ppid != os.Getpid() {
		t.Fatalf("the grandchild's parent is %d (%v), want the test binary %d", ppid, ok, os.Getpid())
	}
	h.m.Kill()
	for deadline := time.Now().Add(guard); !reaped(pid); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the orphan %d is still there %s after Kill", pid, guard)
		}
	}
	if got := h.log.with("killed upstream descendants outside their process group"); len(got) != 1 || got[0].attrs["descendants"] != int64(1) {
		t.Errorf("the kill was logged as %v, want once with descendants 1", got)
	}
}

// An orphan that exits while byward runs is reaped at once, so none stays a zombie until the stop.
func TestAReaperReapsAnOrphanThatExitsWhileByWardRuns(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	p := h.get(t, "s1", alice)
	pid := detached(t, p)
	_ = p.Send(context.Background(), []byte("crash")) // the parent exits; the grandchild is byward's now
	waitDone(t, p)
	if ppid, ok := parentOf(pid); !ok || ppid != os.Getpid() {
		t.Fatalf("the grandchild's parent is %d (%v), want the test binary %d", ppid, ok, os.Getpid())
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(guard); !reaped(pid); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the orphan %d is still a zombie %s after it exited", pid, guard)
		}
	}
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
	if len(r.started) != 0 {
		t.Errorf("the Reaper still holds %v after the process was reaped", r.started)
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
