//go:build linux

package stdio

import (
	"errors"

	"golang.org/x/sys/unix"
)

// awaitExit waits until the child pid has exited, without reaping it: pid stays its own until
// os/exec does.
func awaitExit(pid int) error {
	for {
		if err := unix.Waitid(unix.P_PID, pid, nil, unix.WEXITED|unix.WNOWAIT, nil); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
