//go:build darwin

package stdio

import (
	"errors"

	"golang.org/x/sys/unix"
)

// awaitExit waits until the child pid has exited, without reaping it: pid stays its own until
// os/exec does. It asks kqueue, as macOS's waitid also returns for a stopped child (golang/go#19314).
func awaitExit(pid int) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(kq) }()
	exit := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}} //nolint:gosec // G115: a PID is positive
	for {
		_, err := unix.Kevent(kq, exit, exit, nil)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ESRCH): // a child that has exited already
			return nil
		}
		return err
	}
}
