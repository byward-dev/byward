//go:build linux

package isolation

import (
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rulesetAttr is struct landlock_ruleset_attr up to scoped (ABI 6). The kernel takes a shorter or
// longer struct than its own, so long as the bytes it does not know are zero.
type rulesetAttr struct {
	handledFS, handledNet, scoped uint64
}

// fileRights are the rights a rule on a file, not a directory, may carry (ACCESS_FILE in
// security/landlock/fs.c).
const fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
	unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV | unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX

// ABI is the running kernel's Landlock ABI version. The error is the call's errno: ENOSYS when the
// kernel was built without Landlock, EOPNOTSUPP when it is not in the active LSM list, anything else
// when the call was refused (an old seccomp profile).
func ABI() (int, error) {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0, e
	}
	return int(v), nil
}

// handledFS is every filesystem right ABI abi has: 13 at ABI 1, then REFER (2), TRUNCATE (3),
// IOCTL_DEV (5) and RESOLVE_UNIX (9).
func handledFS(abi int) uint64 {
	h := uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SYM<<1 - 1) // EXECUTE .. MAKE_SYM
	for _, r := range []struct {
		abi   int
		right uint64
	}{{2, unix.LANDLOCK_ACCESS_FS_REFER}, {3, unix.LANDLOCK_ACCESS_FS_TRUNCATE}, {5, unix.LANDLOCK_ACCESS_FS_IOCTL_DEV},
		{9, unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX}} {
		if abi >= r.abi {
			h |= r.right
		}
	}
	return h
}

// rights is what a rule of access a allows, within the handled rights.
func (a Access) rights(handled uint64) uint64 {
	const readExec = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	var r uint64
	switch a {
	case ReadExec:
		r = readExec
	case ReadExecUnix:
		r = readExec | unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	case ReadWriteFile:
		r = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	case Full:
		r = handled
	}
	return r & handled
}

// restrictAndExec returns only on failure.
func restrictAndExec(l launch) Failure {
	abi, err := ABI()
	if err != nil {
		return Failure{Step: StepABI, Errno: errno(err)}
	}
	attr := rulesetAttr{handledFS: handledFS(abi)}
	if abi >= 6 {
		attr.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	rfd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0) //nolint:gosec // G103: the syscall's struct, as x/sys passes its own
	if e != 0 {
		return Failure{Step: StepRuleset, Errno: e}
	}
	for i, r := range l.rules {
		if f, ok := addRule(int(rfd), i, r, attr.handledFS); !ok {
			return f
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return Failure{Step: StepNoNew, Errno: errno(err)}
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rfd, 0, 0); e != 0 {
		return Failure{Step: StepRestrict, Errno: e}
	}
	_ = unix.Close(int(rfd))
	if metadataCalls == nil { // an arch without a syscall table: never run the command unfiltered
		return Failure{Step: StepSeccomp, Errno: unix.ENOSYS}
	}
	refused := metadataCalls
	if l.metadata {
		refused = nil
	}
	if err := installFilter(launchFilter(filterArch, refused, ownCalls, filterX32)); err != nil {
		return Failure{Step: StepSeccomp, Errno: errno(err)}
	}
	unix.CloseOnExec(l.errFD)                        // a successful exec closes it, which byward reads as success
	err = syscall.Exec(l.path, l.argv, os.Environ()) //nolint:gosec // G204: the upstream command byward resolved and passed; never through a shell
	return Failure{Step: StepExec, Errno: errno(err)}
}

// addRule adds r, as rule i; a path that does not exist is skipped.
func addRule(rfd, i int, r Rule, handled uint64) (Failure, bool) {
	pfd, err := openRule(r)
	if errors.Is(err, unix.ENOENT) {
		return Failure{}, true
	}
	if err != nil {
		return Failure{Step: StepRule, Rule: i, Errno: errno(err)}, false
	}
	defer func() { _ = unix.Close(pfd) }()
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return Failure{Step: StepRule, Rule: i, Errno: errno(err)}, false
	}
	allowed := r.Access.rights(handled)
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		allowed &= fileRights
	}
	pb := unix.LandlockPathBeneathAttr{Allowed_access: allowed, Parent_fd: int32(pfd)} //nolint:gosec // G115: a descriptor fits an int32
	if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rfd), unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&pb)), 0, 0, 0); e != 0 { //nolint:gosec // G103: the syscall's struct, as x/sys passes its own
		return Failure{Step: StepRule, Rule: i, Errno: e}, false
	}
	return Failure{}, true
}

// openRule opens r's path for landlock_add_rule. An exact rule is opened with RESOLVE_NO_SYMLINKS,
// which fails with ELOOP on a link in any component: O_NOFOLLOW would not do, as with O_PATH it opens
// a final link itself and it follows a link in an earlier component (#1165).
func openRule(r Rule) (int, error) {
	if !r.Exact {
		return unix.Open(r.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	return unix.Openat2(unix.AT_FDCWD, r.Path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
}

// errno is err's error number; EINVAL when it has none.
func errno(err error) syscall.Errno {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e
	}
	return syscall.EINVAL
}
