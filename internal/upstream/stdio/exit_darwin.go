//go:build darwin

package stdio

import (
	"errors"

	"golang.org/x/sys/unix"
)

// awaitExitUnreaped waits until the child pid has exited, without reaping it: pid stays its own until
// os/exec does. It fails with ECHILD where pid has been reaped already. It asks kqueue, as macOS's waitid
// also returns for a stopped child (golang/go#19314).
func awaitExitUnreaped(pid int) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(kq) }()
	exit := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}} //nolint:gosec // G115: a PID is positive
	got := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, exit, got, nil)
		if err == nil && n == 1 && got[0].Flags&unix.EV_ERROR != 0 { // the registration failed, which is no exit
			err = unix.Errno(got[0].Data) //nolint:gosec // G115: an errno is small and positive
		}
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ESRCH): // a child that has exited already: a reaped one is no process at all
			// EPERM is a child that changed its user. wait4 cannot ask: on macOS it reaps, whatever WNOWAIT says.
			if errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
				return unix.ECHILD
			}
			return nil
		}
		return err
	}
}
