//go:build linux

package stdio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/isolation"
)

// withReaper makes the test binary a child subreaper, as byward's main makes byward, and returns a
// Reaper; both end with the test, after the harness made later has shut down. The tests of this
// package run one at a time, but an earlier one can leave a child of the test binary behind: the
// Reaper never kills a child that was there before it, so it counts and kills only this test's.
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

// parentOf is pid's parent, as the Reaper reads it.
func parentOf(pid int) (int, bool) {
	st, ok := statOf(pid)
	return st.ppid, ok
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

// detachedTree has p start a child in a session of its own that starts a grandchild in another, and
// returns their PIDs. Both are killed when the test ends.
func detachedTree(t *testing.T, p *Process) (child, grandchild int) {
	t.Helper()
	answer := call(t, p, "detachtree")
	if n, err := fmt.Sscanf(answer, "%d %d", &child, &grandchild); n != 2 || err != nil || child <= 1 || grandchild <= 1 {
		t.Fatalf("detachtree answered %q, want a child's and a grandchild's PID", answer) // and kill nothing: kill(0) is this test's own group
	}
	t.Cleanup(func() {
		_ = syscall.Kill(child, syscall.SIGKILL)
		_ = syscall.Kill(grandchild, syscall.SIGKILL)
	})
	return child, grandchild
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
	child, grandchild := detachedTree(t, p)
	if err := h.m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []int{child, grandchild} {
		if !reaped(pid) {
			t.Errorf("descendant %d is still there after Shutdown returned", pid)
		}
	}
}

// At Shutdown's deadline byward kills what it has at once, as on a second stop signal: an orphan that is
// byward's already, and a descendant of a process that ignores the stop, handed over only as that
// process is killed. The Reaper's lock, held here throughout, holds it up no more than there.
func TestWithAReaperShutdownsDeadlineStillEndsEveryDescendant(t *testing.T) {
	r := withReaper(t)
	h := newHarness(t, func(c *Config) {
		c.Clock, c.KillGrace, c.Reaper = realClock{}, time.Minute, r
		c.Command = []string{fakeBin, "-stubborn"} // survives stdin closing and SIGTERM
	})
	held := orphaned(t, h.get(t, "a1", alice)) // not a's Done: the grandchild holds a's pipes, so it waits out KillGrace too
	late := detached(t, h.get(t, "b1", bob))   // b holds Shutdown for KillGrace, past its ctx
	r.mu.Lock()
	unlock := sync.OnceFunc(r.mu.Unlock)
	defer unlock() // on a failure too: the cleanups need the lock
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := h.m.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want its deadline while a process ignores the stop", err)
	}
	for _, pid := range []int{held, late} {
		eventually(t, "descendant "+strconv.Itoa(pid)+" to end after Shutdown's deadline", func() bool { return pidGone(pid) })
	}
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
	eventually(t, "the child to take its file's name", func() bool { // Start can return just before the kernel sets it
		comm, _ := os.ReadFile("/proc/" + strconv.Itoa(c.Process.Pid) + "/comm") //nolint:gosec // G304: a fixed /proc path
		return strings.Contains(string(comm), ")")
	})
	if ppid, ok := parentOf(c.Process.Pid); !ok || ppid != os.Getpid() {
		t.Fatalf("parentOf = %d (%v), want the test binary %d", ppid, ok, os.Getpid())
	}
}

// Kill takes no lock a reap or a Shutdown's kill loop can hold: with the Reaper's lock held for good, a
// second stop signal still ends byward at once (#710), and Kill first ends the orphan that is byward's
// already and the descendant that becomes byward's only as Kill ends its parent.
func TestKillEndsEveryDescendantWhileTheReapersLockIsHeldForGood(t *testing.T) {
	r := withReaper(t)
	h := reaperHarness(t, r)
	a := h.get(t, "a1", alice)
	held := orphaned(t, a)
	waitDone(t, a)
	late := detached(t, h.get(t, "b1", bob)) // its parent is alive until Kill
	r.mu.Lock()
	unlock := sync.OnceFunc(r.mu.Unlock)
	defer unlock() // on a failure too: the cleanups need the lock
	killed := make(chan struct{})
	go func() { h.m.Kill(); close(killed) }()
	select {
	case <-killed:
	case <-time.After(2 * time.Second):
		t.Fatal("Kill waits for the Reaper's lock")
	}
	for _, pid := range []int{held, late} { // ended, maybe not reaped: byward exits next
		eventually(t, "descendant "+strconv.Itoa(pid)+" to end", func() bool { return pidGone(pid) })
	}
	if got := h.log.with("killed upstream descendants outside their process group"); len(got) != 1 || got[0].attrs["descendants"] != int64(2) || got[0].attrs["upstream"] != nil {
		t.Errorf("Kill logged %v, want the two descendants once, not their processes, and no upstream: the Reaper is every Manager's", got)
	}
}

// killOrphans ends with its ctx even while it waits for the Reaper's lock, and between two looks, where
// descendants that fork and exit could keep it going for ever.
func TestAReapersKillLoopEndsAtItsDeadline(t *testing.T) {
	t.Run("the lock is held", func(t *testing.T) {
		r := withReaper(t)
		r.mu.Lock()
		unlock := sync.OnceFunc(r.mu.Unlock)
		defer unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		ended := make(chan error, 1)
		go func() { _, err := r.killOrphans(ctx); ended <- err }()
		select {
		case err := <-ended:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("killOrphans = %v, want its deadline", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("killOrphans waits for the lock past its deadline")
		}
		unlock()
		time.Sleep(20 * time.Millisecond) // the lock goes to what is still queued for it
		eventually(t, "the lock it queued for to be free again", func() bool {
			ok := r.mu.TryLock()
			if ok {
				r.mu.Unlock()
			}
			return ok
		})
	})
	t.Run("each look finds more", func(t *testing.T) {
		r := withReaper(t)
		h := reaperHarness(t, r)
		p := h.get(t, "s1", alice)
		child, _ := detachedTree(t, p) // the grandchild becomes byward's as the child ends
		_ = p.Send(context.Background(), []byte("crash"))
		eventually(t, "the child to become the test binary's", func() bool { ppid, ok := parentOf(child); return ok && ppid == os.Getpid() })
		if n, err := r.killOrphans(endedUnannounced{context.Background()}); n != 1 || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("killOrphans = %d, %v; want one round's kill and the deadline", n, err)
		}
	})
}

// endedUnannounced is a ctx that has ended, but whose Done never says so: only code that asks Err sees it.
type endedUnannounced struct{ context.Context }

func (endedUnannounced) Err() error { return context.DeadlineExceeded }

// A child byward had before the Reaper was made is no upstream's: a helper an entrypoint script starts
// before it execs byward. Neither Shutdown nor Kill ends it.
func TestAReaperNeverKillsAChildThatWasThereBeforeIt(t *testing.T) {
	helper := exec.Command(fakeBin, "sleep") //nolint:gosec // G204: the fake
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = helper.Process.Kill(); _ = helper.Wait() })
	r := withReaper(t)
	h := reaperHarness(t, r)
	orphan := orphaned(t, h.get(t, "s1", alice)) // the control: this one is killed
	if err := h.m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.m.Kill()
	if !reaped(orphan) {
		t.Errorf("the orphan %d outlived Shutdown: the test proves nothing", orphan)
	}
	if pidGone(helper.Process.Pid) {
		t.Errorf("the helper %d, byward's child before the Reaper, was killed", helper.Process.Pid)
	}
	if later := (process{helper.Process.Pid, 1}); r.before[later] { // its PID, another start time
		t.Error("a later process with the helper's PID is spared too")
	}
}

// A Manager's process that os/exec reaps and forgets while killOrphans reads /proc is no orphan: as when
// one upstream's shutdown looks for orphans while another's processes exit. It is not counted, and its
// PID, free by then, is not signalled.
func TestAReaperTakesNoProcessThatExitsDuringItsScanForAnOrphan(t *testing.T) {
	r := withReaper(t)
	for range 20 { // each round misses the moment less than half the time
		var exits sync.WaitGroup
		for range 8 {
			c := exec.Command("/bin/sleep", "0.02")
			if err := r.start(c, (*exec.Cmd).Start); err != nil {
				t.Fatal(err)
			}
			exits.Go(func() { _ = c.Wait(); r.forget(c) })
		}
		exited := make(chan struct{})
		go func() { exits.Wait(); close(exited) }()
		for running := true; running; {
			select {
			case <-exited:
				running = false
			default:
			}
			if n, err := r.killOrphans(context.Background()); n != 0 || err != nil {
				<-exited
				t.Fatalf("killOrphans took %d of the Managers' processes for orphans (%v)", n, err)
			}
		}
	}
}

// The last kill, which byward exits after, ends the Managers' own processes too, and looks again for
// what their end hands to byward; it counts only the descendants no Manager started.
func TestAReapersLastKillLooksAgainUntilNoChildIsLeft(t *testing.T) {
	r := withReaper(t)
	p := reaperHarness(t, r).get(t, "s1", alice)
	late := detached(t, p) // p's child at the first look, which finds p alone
	if n := r.killAllNow(); n != 1 {
		t.Errorf("killAllNow counted %d, want 1: the descendant, not the Manager's process", n)
	}
	waitDone(t, p)
	eventually(t, "the descendant "+strconv.Itoa(late)+" to end", func() bool { return pidGone(late) })
}

// firstThreadExits, set to 1, has this test binary end its first thread and run on.
const firstThreadExits = "TEST_FIRST_THREAD_EXITS"

func init() {
	if os.Getenv(firstThreadExits) != "1" {
		return
	}
	runtime.LockOSThread() // init runs on the first thread
	go func() { time.Sleep(time.Minute); os.Exit(0) }()
	time.Sleep(50 * time.Millisecond)                    // the goroutine has a thread of its own
	_, _, _ = syscall.Syscall(syscall.SYS_EXIT, 0, 0, 0) // not RawSyscall: with one CPU the others would never run
}

// A process whose first thread has exited shows as a zombie in /proc while its other threads run: the
// last kill does not take it for dead.
func TestAReapersLastKillEndsAProcessWhoseFirstThreadHasExited(t *testing.T) {
	r := withReaper(t)
	c := exec.Command(os.Args[0]) //nolint:gosec // G204: this test binary
	c.Env = append(os.Environ(), firstThreadExits+"=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	eventually(t, "its first thread to exit", func() bool { st, ok := statOf(pid); return ok && st.state == 'Z' && st.threads > 1 })
	if n := r.killAllNow(); n != 1 {
		t.Errorf("killAllNow counted %d, want 1", n)
	}
	eventually(t, "its other threads to end", func() bool { st, ok := statOf(pid); return !ok || st.threads <= 1 })
}

// The last kill gives up in time even when children start faster than it ends them, so that a second
// stop signal ends byward at once (#710).
func TestAReapersLastKillEndsInTimeWhileChildrenKeepStarting(t *testing.T) {
	r := withReaper(t)
	stop := make(chan struct{})
	var starting sync.WaitGroup
	for range 4 {
		starting.Go(func() {
			var started []*exec.Cmd
			for {
				select {
				case <-stop:
					for _, c := range started {
						_ = c.Process.Kill()
						_ = c.Wait()
					}
					return
				default:
					if c := exec.Command("/bin/sleep", "60"); c.Start() == nil {
						started = append(started, c)
					}
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond) // they are at it
	ended := make(chan struct{})
	go func() { r.killAllNow(); close(ended) }()
	const atMost = 1500 * time.Millisecond // a literal: a longer killNowFor must fail here
	select {
	case <-ended:
	case <-time.After(atMost):
		t.Errorf("killAllNow still runs after %s", atMost)
	}
	close(stop)
	starting.Wait()
	<-ended
}

// killChild signals only the process it was given, and only as byward's child: not a later one with its
// PID, which has another start time, nor one that is some other process's child.
func TestAReaperSignalsNeitherAReusedPIDNorAnothersChild(t *testing.T) {
	r := withReaper(t)
	p := reaperHarness(t, r).get(t, "s1", alice)
	others := detached(t, p)
	for _, tc := range []struct {
		name  string
		pid   int
		later uint64
		want  bool
	}{{"a reused PID", p.PID(), 1, false}, {"another process's child", others, 0, false}, {"byward's child", p.PID(), 0, true}} {
		st, ok := statOf(tc.pid)
		if !ok {
			t.Fatalf("%s: process %d is gone", tc.name, tc.pid)
		}
		if got := killChild(process{tc.pid, st.start + tc.later}); got != tc.want {
			t.Errorf("%s: signalled %v, want %v", tc.name, got, tc.want)
		}
		time.Sleep(20 * time.Millisecond) // a SIGKILL takes a moment
		if !tc.want && pidGone(tc.pid) {
			t.Fatalf("%s: process %d was killed", tc.name, tc.pid)
		}
	}
	waitDone(t, p)
}

// killChild signals through a pidfd opened before it checks the process, and by PID only where pidfds are
// refused, after checking again. So a process that ended meanwhile, whose PID may be another's by then, is
// not signalled.
func TestAReaperSignalsByPIDOnlyWithoutPidfdsAndOnlyItsOwnChild(t *testing.T) {
	realOpen, realSend, realKill := pidfdOpen, pidfdSendSignal, killPID
	t.Cleanup(func() { pidfdOpen, pidfdSendSignal, killPID = realOpen, realSend, realKill })
	for _, tc := range []struct {
		name         string
		open, send   error
		endsAt       string // the call during which the child ends and is reaped
		later        uint64 // how much later than the child the process looked for started
		want         bool
		sends, kills int // the signals tried through the pidfd and by PID
	}{
		{name: "pidfds work", want: true, sends: 1},
		{name: "the child ends as its pidfd is opened", endsAt: "open"},
		{name: "no pidfds in the kernel", open: unix.ENOSYS, want: true, kills: 1},
		{name: "opening one is refused", open: unix.EPERM, want: true, kills: 1},
		{name: "no pidfds and a reused PID", open: unix.ENOSYS, later: 1},
		{name: "signalling through one is refused", send: unix.EPERM, want: true, sends: 1, kills: 1},
		{name: "signalling is refused and the child ended", send: unix.EPERM, endsAt: "send", sends: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exec.Command(fakeBin, "sleep") //nolint:gosec // G204: the fake
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			child := c.Process.Pid
			end := sync.OnceFunc(func() { _ = c.Process.Kill(); _ = c.Wait() })
			t.Cleanup(end)
			st, ok := statOf(child)
			if !ok {
				t.Fatal("the child is gone")
			}
			sends, kills := 0, 0
			pidfdOpen = func(pid, flags int) (int, error) {
				if tc.open != nil {
					return -1, tc.open
				}
				fd, err := realOpen(pid, flags)
				if tc.endsAt == "open" {
					end()
				}
				return fd, err
			}
			pidfdSendSignal = func(fd int, sig unix.Signal, info *unix.Siginfo, flags int) error {
				sends++
				if tc.endsAt == "send" {
					end()
				}
				if tc.send != nil {
					return tc.send
				}
				return realSend(fd, sig, info, flags)
			}
			killPID = func(pid int, sig syscall.Signal) error {
				kills++
				if pid != child || sig != syscall.SIGKILL {
					t.Errorf("signalled %d with %v, want the child %d with SIGKILL", pid, sig, child)
					return nil
				}
				if tc.endsAt != "" {
					return nil // never the real one: the PID is free
				}
				return realKill(pid, sig)
			}
			got := killChild(process{child, st.start + tc.later})
			if got != tc.want || sends != tc.sends || kills != tc.kills {
				t.Errorf("killChild = %v with %d signals through the pidfd and %d by PID; want %v, %d and %d", got, sends, kills, tc.want, tc.sends, tc.kills)
			}
			if tc.want {
				eventually(t, "the child to end", func() bool { return pidGone(child) })
			}
		})
	}
}

// A process whose launcher fails is forgotten once it is reaped: left registered, its PID would hide a
// later orphan that got it.
func TestAReaperForgetsAProcessWhoseLaunchFails(t *testing.T) {
	r := withReaper(t)
	h := newHarness(t, func(c *Config) {
		c.Clock, c.Reaper, c.Isolation = realClock{}, r, &Isolation{Launcher: fakeLauncher(t, report("args", 0, syscall.EINVAL))}
	})
	var launched int
	h.m.start = func(c *exec.Cmd) error {
		err := c.Start()
		if err == nil {
			launched = c.Process.Pid
		}
		return err
	}
	if _, _, err := h.m.Get(context.Background(), "s1", alice); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Get = %v, want the launcher's failure, EINVAL", err)
	}
	if launched <= 1 {
		t.Fatalf("the launcher's PID is %d: it never started, so the test proves nothing", launched)
	}
	if r.registered(launched) {
		t.Errorf("the failed launcher %d is still registered", launched)
	}
}

// A process is forgotten by its own exec.Cmd: a late forget leaves a newer process with its PID registered.
func TestAReaperForgetsAProcessOnlyByItsOwnCommand(t *testing.T) {
	r := withReaper(t)
	older, newer := &exec.Cmd{Process: &os.Process{Pid: 1 << 30}}, &exec.Cmd{Process: &os.Process{Pid: 1 << 30}}
	started := func(*exec.Cmd) error { return nil }
	_ = r.start(older, started)
	_ = r.start(newer, started) // the PID, reused before older was forgotten
	r.forget(older)
	if !r.registered(1 << 30) {
		t.Error("forgetting the older process unregistered the newer one")
	}
	r.forget(newer)
	if r.registered(1 << 30) {
		t.Error("the newer process is still registered after its own forget")
	}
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
	r.forget(cmd)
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
	if r.registered(p.pid) {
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
