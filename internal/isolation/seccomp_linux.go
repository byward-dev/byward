//go:build linux

package isolation

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// The offsets of struct seccomp_data's nr and arch, which the filter loads.
const (
	seccompNR   = 0
	seccompArch = 4
)

// metadataFilter is the seccomp program the launcher installs after Landlock (#1183). Landlock
// handles no metadata rights, so without it a process could change the mode, owner, times and
// extended attributes of any file of byward's uid that it can name, its keys among them. Each call
// in refused gets EPERM, so a server that tries one fails softly. A call of another ABI than the
// build's, a 32-bit or x32 one, kills the process: refused names the 64-bit numbers only, and a
// foreign ABI's own numbers would pass it.
func metadataFilter(arch uint32, refused []uint32, x32 bool) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jeq := func(k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: jt, Jf: jf, K: k}
	}
	// The program's end: allow, refuse, kill. Jumps count the instructions they skip.
	tail := []unix.SockFilter{
		stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW),
		stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)),
		stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS),
	}
	var checks []unix.SockFilter
	for i, nr := range refused {
		left := len(refused) - i - 1                       // checks after this one
		checks = append(checks, jeq(nr, uint8(left+1), 0)) //nolint:gosec // G115: a few dozen at most
	}
	head := []unix.SockFilter{stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompArch)}
	// The arch check jumps to kill on a mismatch: past the nr load, the x32 check and every check.
	skip := 1 + len(checks) + 2 // to kill: the nr load, the checks, allow and refuse
	if x32 {
		skip++
	}
	head = append(head, jeq(arch, 0, uint8(skip)), stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompNR)) //nolint:gosec // G115: as above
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
	if refusedCalls == nil {
		return unix.ENOSYS
	}
	action := uint32(unix.SECCOMP_RET_ERRNO)
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action))); e != 0 { //nolint:gosec // G103: the syscall reads the action
		return e
	}
	return nil
}
