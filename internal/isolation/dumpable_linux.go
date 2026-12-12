//go:build linux

package isolation

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// NonDumpable makes byward's process non-dumpable (#786), so no other process of its uid, its stdio
// upstream processes among them, can read its /proc/<pid>/environ or /proc/<pid>/mem, or see what
// its fds are: each needs a ptrace check that a non-dumpable target fails. Its /proc files then
// belong to root, so only a root process can still list its fd numbers. The flag is per process, so it
// covers every thread; a child's execve sets its own back, so upstream processes are unaffected.
// byward's own /proc/self reads and its reads of its children's /proc/<pid>/stat still work. The
// cost: no core dump, and no `cat /proc/<pid>/environ` or debugger attach by the operator either.
func NonDumpable() error { return nonDumpable(unix.Prctl) }

func nonDumpable(prctl func(option int, arg2, arg3, arg4, arg5 uintptr) error) error {
	if err := prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("cannot make byward non-dumpable (prctl PR_SET_DUMPABLE): %w; without it, its stdio upstream processes could read its environment and memory; allow prctl in the container's seccomp profile", err)
	}
	return nil
}
