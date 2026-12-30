//go:build linux

package isolation

import "golang.org/x/sys/unix"

// filterArch is the build's seccomp arch.
const filterArch = unix.AUDIT_ARCH_X86_64

// filterX32 has the filter kill x32 calls, which share x86-64's arch.
const filterX32 = true

// metadataCalls are the metadata calls the filter refuses on x86-64: every call that changes a
// file's mode, owner, times or extended attributes, by path or by descriptor, and io_uring_setup,
// as io_uring sets extended attributes without a system call the filter sees.
var metadataCalls = []uint32{
	unix.SYS_CHMOD, unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
	unix.SYS_CHOWN, unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_LCHOWN,
	unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_UTIMENSAT, unix.SYS_FUTIMESAT,
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_SETXATTRAT,
	unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
	unix.SYS_FILE_SETATTR, // inode flags by path, without opening the file (Linux 6.17)
	unix.SYS_IO_URING_SETUP,
}
