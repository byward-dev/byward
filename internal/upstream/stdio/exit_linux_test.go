//go:build linux

package stdio

import (
	"os/exec"
	"syscall"
	"testing"
)

// Where the exit cannot be waited for before the reap, the group's number may be another's by the time
// byward knows of the exit: it warns, and signals nothing (#1290).
func TestAnExitSeenOnlyAfterTheReapIsWarnedOfAndSignalsNothing(t *testing.T) {
	sent := recordSignals(t)
	h := newHarness(t, nil)
	h.m.start = func(c *exec.Cmd) error { // reaped behind byward's back, so its wait gets ECHILD
		if err := c.Start(); err != nil {
			return err
		}
		_ = syscall.Kill(c.Process.Pid, syscall.SIGKILL)
		_, err := syscall.Wait4(c.Process.Pid, nil, 0, nil)
		return err
	}
	waitDone(t, h.get(t, "s1", alice))
	if got := h.log.with("cannot wait for the upstream process's exit before reaping it"); len(got) != 1 {
		t.Errorf("%d warnings of the failed wait, want 1: %v", len(got), h.log.warnings())
	}
	h.clk.Advance(h.m.cfg.IdleTimeout) // the exit is recorded, so no idle stop follows
	h.clk.Advance(DefaultKillGrace)
	h.clk.Advance(DefaultKillGrace)
	if got := append(sent.with(syscall.SIGTERM), sent.with(syscall.SIGKILL)...); len(got) != 0 {
		t.Errorf("sent %+v after the reap, want nothing", got)
	}
}
