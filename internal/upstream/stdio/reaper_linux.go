//go:build linux

package stdio

import (
	"bytes"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

// watch reaps the orphans that have exited each time a child of byward exits, until Close.
func (r *Reaper) watch() {
	defer close(r.done)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGCHLD)
	defer signal.Stop(sig)
	for {
		select {
		case <-sig:
			r.reapExited()
		case <-r.stop:
			return
		}
	}
}

// reapExited reaps every orphan that has exited, unless a killOrphansNow has begun: byward is ending,
// and PID 1 reaps what is left.
func (r *Reaper) reapExited() {
	if r.killing.Load() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, pid := range r.orphansLocked() {
		reap(pid)
	}
}

// children are byward's child processes, read from /proc: each process whose parent is byward.
func children() []int {
	self := os.Getpid()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, ok := parentOf(pid); ok && ppid == self {
			out = append(out, pid)
		}
	}
	return out
}

// parentOf is pid's parent, from /proc/<pid>/stat's fourth field. A copy of internal/tokensocket's
// parentOf (peer_linux.go), returning a bool; shared code is extracted at its third caller.
func parentOf(pid int) (int, bool) {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: a fixed /proc path
	if err != nil {
		return 0, false
	}
	i := bytes.LastIndexByte(stat, ')') // the command name, in parentheses, may hold spaces and parentheses
	if i < 0 {
		return 0, false
	}
	fields := bytes.Fields(stat[i+1:]) // state, ppid, ...
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(string(fields[1]))
	return ppid, err == nil
}
