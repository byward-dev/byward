//go:build linux

package isolation

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ChildSubreaper makes byward's process a child subreaper (#1183): a descendant of a stdio upstream
// process whose parent ends then becomes byward's child, not PID 1's, so byward can end it with the
// upstream even after it left the process group. Only byward's main calls it, so a test binary,
// which starts children of its own, never reaps them as orphans.
func ChildSubreaper() error {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("cannot make byward a child subreaper (prctl PR_SET_CHILD_SUBREAPER): %w; allow prctl in the container's seccomp profile", err)
	}
	return nil
}

// IsChildSubreaper reports whether ChildSubreaper took effect.
func IsChildSubreaper() bool {
	var v int32
	err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&v)), 0, 0, 0) //nolint:gosec // G103: prctl writes the int
	return err == nil && v != 0
}
