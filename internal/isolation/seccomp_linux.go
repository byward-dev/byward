//go:build linux

package isolation

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// The offsets of struct seccomp_data's nr, arch and args, which the filter loads.
const (
	seccompNR   = 0
	seccompArch = 4
	seccompArgs = 16
)

// ownCall is a call a process may make on itself only, and what its leading arguments, each an int,
// must be for that.
type ownCall struct {
	nr   uint32
	args []uint32
}

// ownCalls are the calls that change a process's resource limits, priority, scheduling policy, CPU
// affinity or I/O priority. Landlock's signal scope does not cover them, and the kernel allows them on
// any process of the same uid, byward's own and other users' among them (#1298). PID 0 is the caller,
// and the only PID the filter allows: it cannot tell the caller's own PID, or one of its threads or
// children, from another process's. setpriority and ioprio_set first say what the ID after it names; a
// process group or a user is refused, as either can hold other processes.
var ownCalls = []ownCall{
	{unix.SYS_PRLIMIT64, []uint32{0}},
	{unix.SYS_SCHED_SETSCHEDULER, []uint32{0}},
	{unix.SYS_SCHED_SETPARAM, []uint32{0}},
	{unix.SYS_SCHED_SETATTR, []uint32{0}},
	{unix.SYS_SCHED_SETAFFINITY, []uint32{0}},
	{unix.SYS_SETPRIORITY, []uint32{unix.PRIO_PROCESS, 0}},
	{unix.SYS_IOPRIO_SET, []uint32{ioprioWhoProcess, 0}},
}

// ioprioWhoProcess is IOPRIO_WHO_PROCESS (include/uapi/linux/ioprio.h), which x/sys does not have.
const ioprioWhoProcess = 1

// launchFilter is the seccomp program the launcher installs after Landlock. Each call in refused gets
// EPERM, and so does each in own that names anything but the caller, so the call fails and the process
// goes on. A program that takes that for fatal ends, as libgomp does when it may not pin a thread it
// starts to a CPU. refused are the metadata calls (#1183): Landlock handles no metadata rights, so
// without the filter a process could change the mode, owner, times and extended attributes of any file
// of byward's uid that it can name, its keys among them. A call of another ABI than the build's, a
// 32-bit or x32 one, kills the process: refused and own name the 64-bit numbers only, and a foreign
// ABI's own numbers would pass them.
func launchFilter(arch uint32, refused []uint32, own []ownCall, x32 bool) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	load := func(offset uint32) unix.SockFilter { return stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offset) }
	jeq := func(k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jt, Jf: jf, K: k}
	}
	allow := stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW)
	refuse := stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	// The program's end: allow, refuse, kill. Jumps count the instructions they skip.
	tail := []unix.SockFilter{allow, refuse, stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS)}
	// Each own call is a block that ends in its own allow and refuse; any other call jumps over it,
	// its number still loaded. The arguments are ints, of which the kernel reads the low 32 bits, so
	// the block does too: on byward's little-endian arches, the first word.
	var checks []unix.SockFilter
	for _, c := range own {
		checks = append(checks, jeq(c.nr, 0, uint8(2*len(c.args)+2))) //nolint:gosec // G115: two arguments at most
		for i, want := range c.args {
			toRefuse := 2*(len(c.args)-i-1) + 1                                                   // the arguments after this one, and allow
			checks = append(checks, load(seccompArgs+8*uint32(i)), jeq(want, 0, uint8(toRefuse))) //nolint:gosec // G115: as above
		}
		checks = append(checks, allow, refuse)
	}
	for i, nr := range refused {
		left := len(refused) - i - 1                       // checks after this one
		checks = append(checks, jeq(nr, uint8(left+1), 0)) //nolint:gosec // G115: a few dozen at most
	}
	head := []unix.SockFilter{load(seccompArch)}
	// The arch check jumps to kill on a mismatch: past the nr load, the x32 check and every check.
	skip := 1 + len(checks) + 2 // to kill: the nr load, the checks, allow and refuse
	if x32 {
		skip++
	}
	head = append(head, jeq(arch, 0, uint8(skip)), load(seccompNR)) //nolint:gosec // G115: under a hundred instructions
	if x32 {
		// __X32_SYSCALL_BIT: x32 calls carry the x86-64 arch with this bit set in nr.
		head = append(head, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, Jt: uint8(len(checks) + 2), K: 0x40000000}) //nolint:gosec // G115: as above
	}
	prog := append(head, checks...)
	return append(prog, tail...)
}

// installFilter installs prog on the calling thread, which must have no_new_privs. Like Landlock's
// restriction, it holds for the thread only, and execve keeps it for the command.
func installFilter(prog []unix.SockFilter) error {
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}                                                        //nolint:gosec // G115: a few dozen instructions
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 { //nolint:gosec // G103: the syscall's struct
		return e
	}
	return nil
}

// FilterAvailable reports why the launcher could not install its filter here, nil when it could: a
// container's seccomp profile that refuses seccomp(2) (EPERM as a rule), or an arch without a table
// (ENOSYS). It installs nothing.
func FilterAvailable() error {
	if metadataCalls == nil {
		return unix.ENOSYS
	}
	action := uint32(unix.SECCOMP_RET_ERRNO)
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action))); e != 0 { //nolint:gosec // G103: the syscall reads the action
		return e
	}
	return nil
}
