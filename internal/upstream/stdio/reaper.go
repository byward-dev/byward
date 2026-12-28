//go:build linux || darwin

package stdio

import (
	"context"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Reaper ends the descendants of upstream processes that left their process group, which the group
// kill misses: one that started its own session (setsid) or group outlived Shutdown (#1183). byward
// is a child subreaper (isolation.ChildSubreaper), so such a descendant becomes byward's child when
// its parent ends. Every process a Manager starts is registered here, and only os/exec may wait for
// those; any other child of byward is an orphan, which the Reaper reaps when it exits and kills when
// the upstreams shut down. Without /proc (macOS) it finds no orphans.
//
// One Reaper serves every Manager of the process. A nil *Reaper does nothing, for a process that is
// not a subreaper.
type Reaper struct {
	// mu orders the starts, the reaps and the kills: a process is registered before any scan can see
	// it, and a PID the Reaper reaps or kills is never one os/exec waits for.
	mu      sync.Mutex
	started map[int]struct{}
	// killing is set once a killOrphansNow has begun: byward is ending at once, so the reaps on SIGCHLD
	// stop, or a stream of exits would keep mu from it for all of nowWait.
	killing atomic.Bool
	stop    chan struct{}
	done    chan struct{}
}

// reapPoll is how often killOrphans checks that the orphans it killed have exited.
const reapPoll = 5 * time.Millisecond

// NewReaper returns a Reaper that reaps each orphan as it exits, on SIGCHLD. Close stops that.
func NewReaper() *Reaper {
	r := &Reaper{started: map[int]struct{}{}, stop: make(chan struct{}), done: make(chan struct{})}
	go r.watch()
	return r
}

// Close stops reaping on SIGCHLD; tests close the Reaper they made.
func (r *Reaper) Close() {
	if r == nil {
		return
	}
	close(r.stop)
	<-r.done
}

// start runs start(cmd) and registers the process it started, both under mu, so no scan sees it
// unregistered.
func (r *Reaper) start(cmd *exec.Cmd, start func(*exec.Cmd) error) error {
	if r == nil {
		return start(cmd)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	err := start(cmd)
	if err == nil {
		r.started[cmd.Process.Pid] = struct{}{}
	}
	return err
}

// forget unregisters pid once os/exec has reaped it. Until then a scan skips it, as it skips any
// process registered under a PID reused since.
func (r *Reaper) forget(pid int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.started, pid)
}

// killOrphans kills every orphan, waits until each has exited and reaps it, then looks again: an
// orphan's own descendants become byward's children as it dies, before it can be reaped. It returns
// when a look finds none, with how many it killed, or when ctx ends, with ctx's error: the orphans
// killed in that round are then not waited for, nor their descendants reached.
func (r *Reaper) killOrphans(ctx context.Context) (int, error) {
	if r == nil {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	killed := 0
	for {
		orphans := r.orphansLocked()
		if len(orphans) == 0 {
			return killed, nil
		}
		for _, pid := range orphans {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		killed += len(orphans)
		for len(orphans) > 0 {
			orphans = reapEach(orphans)
			if len(orphans) == 0 {
				break
			}
			select {
			case <-ctx.Done():
				return killed, ctx.Err()
			case <-time.After(reapPoll):
			}
		}
	}
}

// nowWait bounds how long killOrphansNow waits for mu. Its brief holders, a start, a forget, the reap
// on SIGCHLD under way (no other begins, see killing), are normally done within it. A killOrphans, or other Managers' killOrphansNow, holding
// it longer have killed the orphans they found, and those that become byward's later are left to PID 1.
const nowWait = 100 * time.Millisecond

// killOrphansNow kills every orphan once and reaps those already gone, without waiting for them: for
// a stop that cannot wait (Manager.Kill). Its first round is killOrphans', without the wait. It waits
// up to nowWait for mu, then gives up.
func (r *Reaper) killOrphansNow() int {
	if r == nil {
		return 0
	}
	r.killing.Store(true)
	for deadline := time.Now().Add(nowWait); !r.mu.TryLock(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			return 0
		}
	}
	defer r.mu.Unlock()
	orphans := r.orphansLocked()
	for _, pid := range orphans {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	reapEach(orphans)
	return len(orphans)
}

// reapEach reaps each of pids that has exited and returns the rest.
func reapEach(pids []int) []int {
	left := pids[:0]
	for _, pid := range pids {
		if !reap(pid) {
			left = append(left, pid)
		}
	}
	return left
}

// orphansLocked are byward's children that no Manager started. Callers hold mu.
func (r *Reaper) orphansLocked() []int {
	var out []int
	for _, pid := range children() {
		if _, ok := r.started[pid]; !ok {
			out = append(out, pid)
		}
	}
	return out
}

// reap reaps pid if it has exited, and reports whether it is gone: reaped now, or no longer a child
// of byward.
func reap(pid int) bool {
	var ws syscall.WaitStatus
	for {
		got, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if err == syscall.EINTR { //nolint:errorlint // Wait4 returns a bare Errno
			continue
		}
		return got == pid || err != nil // ECHILD: not byward's child, so not one to wait for
	}
}
