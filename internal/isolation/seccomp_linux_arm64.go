//go:build linux

package isolation

import "golang.org/x/sys/unix"

// filterArch is the build's seccomp arch.
const filterArch = unix.AUDIT_ARCH_AARCH64

// filterX32 is x86-64's alone.
const filterX32 = false

// metadataCalls are the metadata calls the filter refuses on arm64, whose table has only the *at
// and descriptor forms: every call that changes a file's mode, owner, times or extended
// attributes, and io_uring_setup, as io_uring sets extended attributes without a system call the
// filter sees.
var metadataCalls = []uint32{
	unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
	unix.SYS_FCHOWN, unix.SYS_FCHOWNAT,
	unix.SYS_UTIMENSAT,
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_SETXATTRAT,
	unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
	unix.SYS_FILE_SETATTR, // inode flags by path, without opening the file (Linux 6.17)
	unix.SYS_IO_URING_SETUP,
}
