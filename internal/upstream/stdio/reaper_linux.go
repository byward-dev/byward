//go:build linux

package stdio

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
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

// reapExited reaps every orphan that has exited.
func (r *Reaper) reapExited() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.orphansLocked() {
		reap(c.pid)
	}
}

// children are byward's child processes, read from /proc: each process whose parent is byward.
func children() []child {
	self := os.Getpid()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []child
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if st, ok := statOf(pid); ok && st.ppid == self {
			// A process whose first thread has exited shows Z too while its other threads run.
			out = append(out, child{process{pid, st.start}, st.state == 'Z' && st.threads <= 1})
		}
	}
	return out
}

// The system calls killChild signals with; tests replace them, as a kernel or a seccomp profile that
// refuses pidfds would.
var (
	pidfdOpen       = unix.PidfdOpen
	pidfdSendSignal = unix.PidfdSendSignal
	killPID         = syscall.Kill
)

// killChild sends SIGKILL to p if it is still a child of byward, and reports whether it did. The pidfd
// is opened before p is checked, so it pins the process that was checked: a PID reused in between is
// never signalled. Where the kernel has no pidfds (before 5.3), or a seccomp profile refuses them, p is
// checked and its PID signalled; only a PID reused between those two calls could then be hit.
func killChild(p process) bool {
	fd, err := pidfdOpen(p.pid, 0)
	if err == nil {
		defer func() { _ = unix.Close(fd) }()
	}
	if errors.Is(err, unix.ESRCH) || !isChild(p) {
		return false
	}
	if err == nil {
		if err = pidfdSendSignal(fd, unix.SIGKILL, nil, 0); err == nil || errors.Is(err, unix.ESRCH) {
			return err == nil
		}
		if !isChild(p) { // again: the PID, not the pidfd, is signalled next
			return false
		}
	}
	return killPID(p.pid, syscall.SIGKILL) == nil
}

// isChild reports whether p, not a later process with its PID, is a child of byward.
func isChild(p process) bool {
	st, ok := statOf(p.pid)
	return ok && st.ppid == os.Getpid() && st.start == p.start
}

// stat is what the Reaper reads of /proc/<pid>/stat: fields 3, 4, 20 and 22 (proc_pid_stat(5)).
type stat struct {
	state   byte
	ppid    int
	threads int
	start   uint64
}

// statOf reads pid's stat; ok is false when it is gone. It finds the fields as internal/tokensocket's
// parentOf does (peer_linux.go), which reads the parent alone.
func statOf(pid int) (st stat, ok bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: a fixed /proc path
	if err != nil {
		return stat{}, false
	}
	i := bytes.LastIndexByte(b, ')') // the command name, in parentheses, may hold spaces and parentheses
	f := bytes.Fields(b[i+1:])       // from field 3 on
	if i < 0 || len(f) < 20 {
		return stat{}, false
	}
	ppid, err1 := strconv.Atoi(string(f[1]))
	threads, err2 := strconv.Atoi(string(f[17]))
	start, err3 := strconv.ParseUint(string(f[19]), 10, 64)
	return stat{f[0][0], ppid, threads, start}, err1 == nil && err2 == nil && err3 == nil
}
