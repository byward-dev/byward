//go:build !linux

package isolation

import "syscall"

// ABI reports Landlock as absent: it is Linux's.
func ABI() (int, error) { return 0, syscall.ENOSYS }

// restrictAndExec refuses: there is no Landlock to confine the command with, and the launcher
// never runs it unconfined.
func restrictAndExec(launch) Failure { return Failure{Step: StepABI, Errno: syscall.ENOSYS} }

// FilterAvailable reports the seccomp filter as absent: it is Linux's.
func FilterAvailable() error { return syscall.ENOSYS }
