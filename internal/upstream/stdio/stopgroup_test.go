//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// joinsBywardsGroup starts the fake upstream so that it leaves the group byward started it in for
// byward's own, which every stop's group signal misses (#1327), and ignores all but SIGKILL.
func joinsBywardsGroup(c *Config) { joinsGroup(syscall.Getpgrp())(c) }

func joinsGroup(pgid int) func(*Config) {
	return func(c *Config) { c.Command = []string{fakeBin, "-stubborn", "-joingroup=" + strconv.Itoa(pgid)} }
}

// waitJoinedGroup waits until pid is in the group pgid: in its own, the group's signal would reach it,
// and the test would prove nothing.
func waitJoinedGroup(t *testing.T, pid, pgid int) {
	t.Helper()
	t.Cleanup(func() { // the harness kills its group, which it left
		if !pidGone(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	eventually(t, "the process to join the other group", func() bool {
		got, err := syscall.Getpgid(pid)
		return err == nil && got == pgid
	})
}

// everyStop has each way a stop reaches its signals. An MCP session's end, a revocation, an eviction, a
// fault and a shutdown with time left all take the first one's.
var everyStop = map[string]func(t *testing.T, h *harness){
	"a stop": func(_ *testing.T, h *harness) {
		h.m.Stop("s1")
		h.clk.Advance(DefaultKillGrace)
		h.clk.Advance(DefaultKillGrace)
	},
	"the idle timeout": func(_ *testing.T, h *harness) {
		h.clk.Advance(h.m.cfg.IdleTimeout)
		h.clk.Advance(DefaultKillGrace)
		h.clk.Advance(DefaultKillGrace)
	},
	"a shutdown at its deadline": func(t *testing.T, h *harness) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := h.m.Shutdown(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown = %v, want context.Canceled", err)
		}
	},
	"a second stop signal": func(_ *testing.T, h *harness) { h.m.Kill() },
}

// stopsAProcessThatLeftItsGroup runs every stop on a process that joined byward's own group.
func stopsAProcessThatLeftItsGroup(t *testing.T, start func(t *testing.T, edit func(*Config)) *harness) {
	t.Helper()
	for name, stop := range everyStop {
		t.Run(name, func(t *testing.T) {
			h := start(t, joinsBywardsGroup)
			p := h.get(t, "s1", alice)
			waitJoinedGroup(t, p.PID(), syscall.Getpgrp())
			stop(t, h)
			waitDone(t, p)
		})
	}
}

func TestEveryStopEndsAProcessThatJoinedBywardsGroup(t *testing.T) {
	stopsAProcessThatLeftItsGroup(t, newHarness)
}

// A start that fails once its process runs ends that process too, whatever group it is in: else the
// failed start would wait for it for good. What the process started in its first group ends as well.
func TestAFailedStartEndsAProcessThatJoinedBywardsGroup(t *testing.T) {
	sent := recordSignals(t)
	h := newHarness(t, joinsBywardsGroup)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, joined := make(chan int, 1), make(chan struct{})
	endStart := sync.OnceFunc(func() { close(joined) })
	t.Cleanup(endStart)
	h.m.start = func(c *exec.Cmd) error { // held as in TestKillEndsAProcessStillSpawningAndRefusesNewOnes
		err := c.Start()
		if err == nil {
			started <- c.Process.Pid
			<-joined
		}
		cancel() // the start ends too late
		return err
	}
	got := make(chan error, 1)
	go func() { _, _, err := h.m.Get(ctx, "s1", alice); got <- err }()
	pid := 0
	select {
	case pid = <-started:
		waitJoinedGroup(t, pid, syscall.Getpgrp())
		endStart()
	case err := <-got:
		t.Fatalf("Get = %v before its process ran", err)
	case <-time.After(guard):
		t.Fatal("the process never started")
	}
	select {
	case err := <-got:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Get = %v, want context.Canceled", err)
		}
	case <-time.After(guard):
		t.Fatal("the failed start never ended its process")
	}
	want := []sentSignal{{pid: -pid, sig: syscall.SIGKILL}, {pid: pid, sig: syscall.SIGKILL}}
	if got := sent.with(syscall.SIGKILL); !slices.Equal(got, want) {
		t.Errorf("sent %+v, want %+v", got, want)
	}
}

// signals records every signal byward sends, with whether the process it names had been reaped by then.
type signals struct {
	mu   sync.Mutex
	sent []sentSignal
}

type sentSignal struct {
	pid    int
	sig    syscall.Signal
	reaped bool
}

// recordSignals comes before the harness: a process's goroutines read killPID as long as it runs.
func recordSignals(t *testing.T) *signals {
	t.Helper()
	r, real := &signals{}, killPID
	killPID = func(pid int, sig syscall.Signal) error {
		r.mu.Lock()
		r.sent = append(r.sent, sentSignal{pid, sig, syscall.Kill(max(pid, -pid), 0) != nil})
		r.mu.Unlock()
		return real(pid, sig)
	}
	t.Cleanup(func() { killPID = real })
	return r
}

// with returns the signals sig, by the PID or group they name: a group's come first.
func (r *signals) with(sig syscall.Signal) []sentSignal {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sentSignal
	for _, s := range r.sent {
		if s.sig == sig {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b sentSignal) int { return a.pid - b.pid })
	return out
}

// SIGTERM reaches a process once, wherever it is: many servers take a second one as an order to quit
// at once.
func TestAStopSendsAProcessSIGTERMOnce(t *testing.T) {
	other := exec.Command("/bin/sleep", "600")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	for name, joins := range map[string]int{ // the group it joins, or 0 to stay in its own
		"in its own group":   0,
		"in byward's group":  syscall.Getpgrp(),
		"in another's group": other.Process.Pid,
	} {
		t.Run(name, func(t *testing.T) {
			sent := recordSignals(t)
			edit := func(c *Config) { c.Command = []string{fakeBin, "-stubborn"} }
			if joins != 0 {
				edit = joinsGroup(joins)
			}
			h := newHarness(t, edit)
			p := h.get(t, "s1", alice)
			want := []sentSignal{{pid: -p.PID(), sig: syscall.SIGTERM}} // the group's
			if joins != 0 {
				waitJoinedGroup(t, p.PID(), joins)
				want = append(want, sentSignal{pid: p.PID(), sig: syscall.SIGTERM})
			}
			h.m.Stop("s1")
			h.clk.Advance(DefaultKillGrace)
			got := sent.with(syscall.SIGTERM)
			if !slices.Equal(got, want) {
				t.Errorf("sent %+v, want %+v", got, want)
			}
			h.clk.Advance(DefaultKillGrace)
			waitDone(t, p)
			kills := sent.with(syscall.SIGKILL) // to both, so that a process that leaves its group in between ends too
			for _, pid := range []int{-p.PID(), p.PID()} {
				if !slices.Contains(kills, sentSignal{pid: pid, sig: syscall.SIGKILL}) {
					t.Errorf("sent %+v, want a SIGKILL to %d", kills, pid)
				}
			}
		})
	}
}

// Once a process is reaped its PID, and its group's number, can be another user's process's: byward
// signals neither from then on, and still kills what the process left in its group (#1290). cmd.Wait
// stays until its stdin's copy ends, which keeps the moment between the reap and its return open.
func TestNoSignalIsSentOnceTheProcessIsReaped(t *testing.T) {
	sent := recordSignals(t)
	h := newHarness(t, nil)
	held, release := io.Pipe()
	t.Cleanup(func() { _ = release.Close() })
	h.m.start = func(c *exec.Cmd) error {
		c.Stdin = held
		return c.Start()
	}
	p := h.get(t, "s1", alice)
	if _, err := release.Write([]byte("child\n")); err != nil {
		t.Fatal(err)
	}
	child, _ := strconv.Atoi(receive(t, p, `after "child"`))
	if child <= 1 {
		t.Fatal("the fake started no child")
	}
	if err := syscall.Kill(p.PID(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the process to be reaped", func() bool { return reaped(p.PID()) })
	h.m.Kill() // the stop between the reap and Wait's return
	_ = release.Close()
	waitDone(t, p)
	eventually(t, "the process's child to end", func() bool { return pidGone(child) })
	kills := sent.with(syscall.SIGKILL)
	if len(kills) != 1 || kills[0] != (sentSignal{pid: -p.PID(), sig: syscall.SIGKILL}) {
		t.Errorf("sent %+v, want the group killed once, before the reap", kills)
	}
}

// Where byward finds its process reaped already, the PID and the group's number may be another's: it
// warns, and no stop signals either, not even one before cmd.Wait returns (#1290).
func TestAnExitSeenOnlyAfterTheReapIsWarnedOfAndSignalsNothing(t *testing.T) {
	sent := recordSignals(t)
	h := newHarness(t, nil)
	held, release := io.Pipe()
	t.Cleanup(func() { _ = release.Close() })
	h.m.start = func(c *exec.Cmd) error { // reaped behind byward's back, so its wait gets ECHILD
		c.Stdin = held
		if err := c.Start(); err != nil {
			return err
		}
		_ = syscall.Kill(c.Process.Pid, syscall.SIGKILL)
		_, err := syscall.Wait4(c.Process.Pid, nil, 0, nil)
		return err
	}
	p := h.get(t, "s1", alice)
	eventually(t, "the warning", func() bool {
		return len(h.log.with("cannot wait for the upstream process's exit before reaping it")) == 1
	})
	h.m.Kill() // before cmd.Wait returns: it waits for its stdin's copy
	h.clk.Advance(h.m.cfg.IdleTimeout)
	h.clk.Advance(DefaultKillGrace)
	h.clk.Advance(DefaultKillGrace)
	_ = release.Close()
	waitDone(t, p)
	if got := append(sent.with(syscall.SIGTERM), sent.with(syscall.SIGKILL)...); len(got) != 0 {
		t.Errorf("sent %+v after the reap, want nothing", got)
	}
}

// awaitExitUnreaped returns once the child has exited, stopped or not in between, however often it is
// asked, and leaves its exit status for os/exec.
func TestAwaitExitUnreapedWaitsForTheExitAndLeavesTheStatus(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "read x; exit 3")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	await := func() <-chan error {
		exited := make(chan error, 1)
		go func() { exited <- awaitExitUnreaped(cmd.Process.Pid) }()
		return exited
	}
	during := await()
	_ = cmd.Process.Signal(syscall.SIGSTOP)
	select {
	case err := <-during:
		t.Fatalf("awaitExitUnreaped = %v for a stopped process, want it to wait", err)
	case <-time.After(200 * time.Millisecond):
	}
	_ = cmd.Process.Signal(syscall.SIGCONT)
	_ = in.Close()
	wantExit := func(when string, exited <-chan error) {
		t.Helper()
		select {
		case err := <-exited:
			if err != nil {
				t.Fatalf("awaitExitUnreaped = %v %s", err, when)
			}
		case <-time.After(guard):
			t.Fatalf("awaitExitUnreaped never returned %s", when)
		}
	}
	wantExit("for a process that exits during the wait", during)
	wantExit("for a process that has exited already", await())
	_ = cmd.Wait()
	if got := cmd.ProcessState.ExitCode(); got != 3 {
		t.Errorf("exit code %d after the waits, want 3", got)
	}
	if err := awaitExitUnreaped(cmd.Process.Pid); !errors.Is(err, syscall.ECHILD) {
		t.Errorf("awaitExitUnreaped = %v for a reaped process, want ECHILD", err)
	}
}
