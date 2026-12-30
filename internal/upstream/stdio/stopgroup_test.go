//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// joinsBywardsGroup starts the fake upstream so that it leaves the group byward started it in for
// byward's own, which every stop's group signal misses (#1327), and ignores all but SIGKILL.
func joinsBywardsGroup(c *Config) {
	c.Command = []string{fakeBin, "-stubborn", "-joingroup=" + strconv.Itoa(syscall.Getpgrp())}
}

// leftItsGroup fails t unless pid is in byward's group: in its own, the group's signal would reach it,
// and the test would prove nothing.
func leftItsGroup(t *testing.T, pid int) {
	t.Helper()
	eventually(t, "the process to join byward's group", func() bool {
		pgid, err := syscall.Getpgid(pid)
		return err == nil && pgid == syscall.Getpgrp()
	})
	t.Cleanup(func() { // the harness kills its group, which it left
		if !pidGone(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
}

// everyStop are the ways byward ends a process it has started; stop is what a session's end and a
// revocation call.
var everyStop = map[string]func(t *testing.T, h *harness, p *Process){
	"a stop": func(_ *testing.T, h *harness, _ *Process) {
		h.m.Stop("s1")
		h.clk.Advance(DefaultKillGrace)
		h.clk.Advance(DefaultKillGrace)
	},
	"the idle timeout": func(_ *testing.T, h *harness, _ *Process) {
		h.clk.Advance(h.m.cfg.IdleTimeout)
		h.clk.Advance(DefaultKillGrace)
		h.clk.Advance(DefaultKillGrace)
	},
	"a shutdown at its deadline": func(t *testing.T, h *harness, _ *Process) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := h.m.Shutdown(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown = %v, want context.Canceled", err)
		}
	},
	"a second stop signal": func(_ *testing.T, h *harness, _ *Process) { h.m.Kill() },
}

// stopsAProcessThatLeftItsGroup runs every stop on a process that joined byward's own group.
func stopsAProcessThatLeftItsGroup(t *testing.T, start func(t *testing.T, edit func(*Config)) *harness) {
	t.Helper()
	for name, stop := range everyStop {
		t.Run(name, func(t *testing.T) {
			h := start(t, joinsBywardsGroup)
			p := h.get(t, "s1", alice)
			leftItsGroup(t, p.PID())
			stop(t, h, p)
			waitDone(t, p)
		})
	}
}

func TestEveryStopEndsAProcessThatJoinedBywardsGroup(t *testing.T) {
	stopsAProcessThatLeftItsGroup(t, newHarness)
}

// A start that fails once its process runs ends that process too, whatever group it is in: else the
// failed start would wait for it for good.
func TestAFailedStartEndsAProcessThatJoinedBywardsGroup(t *testing.T) {
	h := newHarness(t, joinsBywardsGroup)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.m.start = func(c *exec.Cmd) error {
		err := c.Start()
		if err == nil {
			leftItsGroup(t, c.Process.Pid)
		}
		cancel() // the start ends too late
		return err
	}
	got := make(chan error, 1)
	go func() { _, _, err := h.m.Get(ctx, "s1", alice); got <- err }()
	select {
	case err := <-got:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Get = %v, want context.Canceled", err)
		}
	case <-time.After(guard):
		t.Fatal("the failed start never ended its process")
	}
}

// signals records every signal byward sends, with whether its target's PID was a process's by then.
type signals struct {
	mu   sync.Mutex
	sent []sentSignal
}

type sentSignal struct {
	pid    int
	sig    syscall.Signal
	reaped bool // the process whose PID, or group number, it names had been reaped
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

func (r *signals) with(sig syscall.Signal) []sentSignal {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sentSignal
	for _, s := range r.sent {
		if s.sig == sig {
			out = append(out, s)
		}
	}
	return out
}

// SIGTERM reaches a process once, wherever it is: many servers take a second one as an order to quit
// at once.
func TestAStopSendsAProcessSIGTERMOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Config)
		left bool
	}{
		"in its own group": {func(c *Config) { c.Command = []string{fakeBin, "-stubborn"} }, false},
		"in byward's":      {joinsBywardsGroup, true},
	} {
		t.Run(name, func(t *testing.T) {
			sent := recordSignals(t)
			h := newHarness(t, tc.edit)
			p := h.get(t, "s1", alice)
			want := []sentSignal{{pid: -p.PID(), sig: syscall.SIGTERM}} // the group's
			if tc.left {
				leftItsGroup(t, p.PID())
				want = append(want, sentSignal{pid: p.PID(), sig: syscall.SIGTERM})
			}
			h.m.Stop("s1")
			h.clk.Advance(DefaultKillGrace)
			if got := sent.with(syscall.SIGTERM); len(got) != len(want) || got[0] != want[0] || got[len(got)-1] != want[len(want)-1] {
				t.Errorf("sent %+v, want %+v", got, want)
			}
			h.clk.Advance(DefaultKillGrace)
			waitDone(t, p)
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
	child := 0
	select {
	case line := <-p.Messages():
		child, _ = strconv.Atoi(string(line))
	case <-time.After(guard):
	}
	if child <= 1 {
		t.Fatal("the fake started no child")
	}
	if err := syscall.Kill(p.PID(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the process to be reaped", func() bool { return errors.Is(syscall.Kill(p.PID(), 0), syscall.ESRCH) })
	h.m.Kill() // the stop between the reap and Wait's return
	_ = release.Close()
	waitDone(t, p)
	eventually(t, "the process's child to end", func() bool { return pidGone(child) })
	kills := sent.with(syscall.SIGKILL)
	if len(kills) != 1 || kills[0] != (sentSignal{pid: -p.PID(), sig: syscall.SIGKILL}) {
		t.Errorf("sent %+v, want the group killed once, before the reap", kills)
	}
}

// awaitExit returns once the child has exited, stopped or not in between, and leaves its exit status
// for os/exec.
func TestAwaitExitWaitsForTheExitAndLeavesTheStatus(t *testing.T) {
	for name, before := range map[string]bool{"it exits during the wait": false, "it has exited already": true} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", "read x; exit 3")
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan error, 1)
			if before {
				_ = in.Close()
				time.Sleep(200 * time.Millisecond) // no way to see the exit but the one under test
				go func() { exited <- awaitExit(cmd.Process.Pid) }()
			} else {
				go func() { exited <- awaitExit(cmd.Process.Pid) }()
				_ = cmd.Process.Signal(syscall.SIGSTOP)
				select {
				case err := <-exited:
					t.Errorf("awaitExit = %v for a stopped process, want it to wait", err)
				case <-time.After(200 * time.Millisecond):
				}
				_ = cmd.Process.Signal(syscall.SIGCONT)
				_ = in.Close()
			}
			select {
			case err := <-exited:
				if err != nil {
					t.Errorf("awaitExit = %v", err)
				}
			case <-time.After(guard):
				_ = cmd.Process.Kill()
				t.Error("awaitExit never returned")
			}
			_ = cmd.Wait()
			if got := cmd.ProcessState.ExitCode(); got != 3 {
				t.Errorf("exit code %d after awaitExit, want 3", got)
			}
		})
	}
}
