//go:build linux || darwin

package stdio

import (
	"context"
	"maps"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Reaper ends the descendants of upstream processes that left their process group, which the group
// kill misses: one that started its own session (setsid) or group outlived Shutdown (#1183). byward
// is a child subreaper (isolation.ChildSubreaper), so such a descendant becomes byward's child when
// its parent ends. Every process a Manager starts is registered here, and only os/exec may wait for
// those; any other child of byward is an orphan, which the Reaper reaps when it exits and kills when
// the upstreams shut down. A child byward had before the Reaper was made is no upstream's, such as a
// helper its entrypoint script started before the exec: it is reaped, never killed. Without /proc
// (macOS) the Reaper finds no orphans.
//
// One Reaper serves every Manager of the process. A nil *Reaper does nothing, for a process that is
// not a subreaper.
type Reaper struct {
	// mu orders the starts, the reaps and killOrphans: a process is registered before any of their scans
	// can see it, and a PID they reap or kill is never one os/exec waits for.
	mu      sync.Mutex
	reg     sync.Mutex // guards started alone; never held across a system call
	started map[int]*exec.Cmd
	before  map[process]bool // byward's children when the Reaper was made; never changes
	stop    chan struct{}
	done    chan struct{}
}

// process is one process: its PID, which can be reused, and its start time, in clock ticks since boot.
type process struct {
	pid   int
	start uint64 //nolint:unused // read on Linux only; macOS has no /proc to read it from
}

// child is a child of byward as a scan of /proc found it. ended: it has exited and waits to be reaped.
type child struct {
	process
	ended bool
}

// reapPoll is how often killOrphans checks that the orphans it killed have exited.
const reapPoll = 5 * time.Millisecond

// NewReaper returns a Reaper that reaps each orphan as it exits, on SIGCHLD. Close stops that.
func NewReaper() *Reaper {
	r := &Reaper{started: map[int]*exec.Cmd{}, before: map[process]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	for _, c := range children() {
		r.before[c.process] = true
	}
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
		r.reg.Lock()
		r.started[cmd.Process.Pid] = cmd
		r.reg.Unlock()
	}
	return err
}

// forget unregisters cmd once os/exec has reaped it. Its PID may be a newer registered process's by
// then, which stays. Until then a scan skips the PID, as it skips any registered one.
func (r *Reaper) forget(cmd *exec.Cmd) {
	if r == nil {
		return
	}
	r.reg.Lock()
	defer r.reg.Unlock()
	if r.started[cmd.Process.Pid] == cmd {
		delete(r.started, cmd.Process.Pid)
	}
}

func (r *Reaper) registered(pid int) bool {
	r.reg.Lock()
	defer r.reg.Unlock()
	_, ok := r.started[pid]
	return ok
}

// lockBefore locks mu, unless ctx ends first; it reports whether it did. The goroutine queues for mu,
// where polling could miss each moment it is free.
func (r *Reaper) lockBefore(ctx context.Context) bool {
	if r.mu.TryLock() {
		return true
	}
	locked := make(chan struct{})
	go func() {
		r.mu.Lock()
		select {
		case locked <- struct{}{}:
		case <-ctx.Done():
			r.mu.Unlock()
		}
	}()
	select {
	case <-locked:
		return true
	case <-ctx.Done():
		return false
	}
}

// killOrphans kills every orphan, waits until each has exited and reaps it, then looks again: an
// orphan's own descendants become byward's children as it dies, before it can be reaped. It returns
// when a look finds none, with how many it killed, or when ctx ends, with ctx's error, even while
// descendants that fork and exit keep each look finding more.
func (r *Reaper) killOrphans(ctx context.Context) (int, error) {
	if r == nil {
		return 0, nil
	}
	if !r.lockBefore(ctx) {
		return 0, ctx.Err()
	}
	defer r.mu.Unlock()
	killed := 0
	for {
		var orphans []int
		for _, c := range r.orphansLocked() {
			if !r.before[c.process] {
				orphans = append(orphans, c.pid)
			}
		}
		if len(orphans) == 0 {
			return killed, nil
		}
		for _, pid := range orphans {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		killed += len(orphans)
		for orphans = reapEach(orphans); len(orphans) > 0; orphans = reapEach(orphans) {
			select {
			case <-ctx.Done():
				return killed, ctx.Err()
			case <-time.After(reapPoll):
			}
		}
		if err := ctx.Err(); err != nil {
			return killed, err
		}
	}
}

// killNowFor and killNowPoll bound killAllNow: how long it goes on looking, and how often.
const (
	killNowFor  = 100 * time.Millisecond
	killNowPoll = 2 * time.Millisecond
)

// killAllNow is for a stop that cannot wait for exits: a second stop signal (Manager.Kill) or the end
// of Shutdown's deadline. It kills every living child of byward, registered or not, and looks again
// until a look finds none alive, as a killed process's own descendants become byward's; or until
// killNowFor has passed, and what is left goes to PID 1. It takes no lock that a reap or a killOrphans
// can hold, and reaps nothing: byward exits next. It returns how many it killed that no Manager started.
func (r *Reaper) killAllNow() int {
	if r == nil {
		return 0
	}
	n, seen := 0, map[process]bool{}
	for end := time.Now().Add(killNowFor); ; time.Sleep(killNowPoll) {
		alive := false
		for _, c := range children() {
			if c.ended || r.before[c.process] {
				continue
			}
			alive = true
			orphan := !r.registered(c.pid) // before the kill: os/exec may reap and forget it right after
			if killChild(c.process) && orphan && !seen[c.process] {
				seen[c.process] = true
				n++
			}
		}
		if !alive || time.Now().After(end) {
			return n
		}
	}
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

// orphansLocked are byward's children that no Manager started. Callers hold mu, so no start is
// missing from the registry. It is read before the scan: a registered process the scan finds can be
// reaped and forgotten before the scan ends, and its PID is then no orphan's.
func (r *Reaper) orphansLocked() []child {
	r.reg.Lock()
	started := maps.Clone(r.started)
	r.reg.Unlock()
	var out []child
	for _, c := range children() {
		if _, ok := started[c.pid]; !ok {
			out = append(out, c)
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
