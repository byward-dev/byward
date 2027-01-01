package isolation

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ReadMounts reads the running process's mount table.
func ReadMounts() (Mounts, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return Mounts{}, err
	}
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, "/", 0, unix.STATX_MNT_ID, &st); err != nil {
		return Mounts{}, fmt.Errorf("statx /: %w", err)
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return Mounts{}, errors.New("the kernel does not say which mount / is on")
	}
	return ParseMounts(string(b), st.Mnt_id)
}
