//go:build linux

package tokensocket

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// SO_PEERPIDFD fails both on kernels without it and, on 6.5 and later, for a peer that has already
// exited: only the first may go unpinned.
func TestAPeerIsUnpinnedOnlyOnAKernelWithoutPidfds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fd        int
		err       error
		wantFD    int
		wantError bool
	}{
		{name: "pinned", fd: 9, wantFD: 9},
		{name: "a kernel before 6.5", err: unix.ENOPROTOOPT, wantFD: -1},
		{name: "a peer already reaped", err: unix.EINVAL, wantFD: -1, wantError: true},
		{name: "a peer that is gone", err: unix.ESRCH, wantFD: -1, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := pinPeer(func() (int, error) { return tc.fd, tc.err })
			if fd != tc.wantFD || (err != nil) != tc.wantError {
				t.Fatalf("got pidfd %d, error %v; want %d and an error %v", fd, err, tc.wantFD, tc.wantError)
			}
		})
	}
}

// A process chooses its own name, and /proc/<pid>/stat shows it in parentheses before the parent's
// PID: a name that looks like the rest of the line must not fake the ancestry.
func TestAProcessNameCannotFakeItsParent(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	src, err := os.ReadFile(sleep) //nolint:gosec // G304: copies the system sleep binary
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), "x) S 1 1 (")
	if err := os.WriteFile(fake, src, 0o700); err != nil { //nolint:gosec // G306: an executable test binary
		t.Fatal(err)
	}
	c := exec.Command(fake, "30") //nolint:gosec // G204: the copy of sleep this test made
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	if got, err := parentOf(c.Process.Pid); err != nil || got != os.Getpid() {
		t.Fatalf("parent %d, %v; want this test process %d", got, err, os.Getpid())
	}
}

// A pinned peer is the same process only while it lives: once reaped, its pidfd says so.
func TestAPinnedPeerIsTheSameProcessOnlyWhileItLives(t *testing.T) {
	p, end := sleeper(t)
	pidfd, err := unix.PidfdOpen(p.Pid, 0)
	if err != nil {
		t.Skipf("no pidfd_open: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(pidfd) })
	if !(peerCred{pid: p.Pid, pidfd: pidfd}).stillSame() {
		t.Fatal("a live peer is not the same process")
	}
	if (peerCred{pid: p.Pid + 1, pidfd: pidfd}).stillSame() {
		t.Fatal("a pidfd of another process passed")
	}
	if (peerCred{pid: p.Pid, pidfd: 1 << 20}).stillSame() {
		t.Fatal("an unreadable pidfd passed")
	}
	end()
	if (peerCred{pid: p.Pid, pidfd: pidfd}).stillSame() {
		t.Fatal("a reaped peer is still the same process")
	}
	if !(peerCred{pid: 42, pidfd: -1}).stillSame() {
		t.Fatal("an unpinned peer (a kernel before 6.5) has nothing to check, so it passes")
	}
}

// byward is not dumpable (#786), and neither is a byward downstream-token asking the token socket,
// which clears its own flag as byward does: the descendant check still reads the asker's parent and
// its pidfd's fdinfo.
func TestTheDescendantCheckReadsANonDumpableAskerFromANonDumpableProxy(t *testing.T) {
	if rerun.Child() { // the asker
		err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
		d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		fmt.Printf("\nASKER dumpable=%d err=%v\n", d, err)
		rerun.Hold()
		return
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) })
	asker := rerun.Start(t, t.Name())
	if got := asker.Line(t, "ASKER "); got != "dumpable=0 err=<nil>" {
		t.Fatalf("asker: %s, want it not dumpable", got)
	}
	if got, err := parentOf(asker.Pid); err != nil || got != os.Getpid() { // the asker's own stat: descends must not pass on pid == root
		t.Fatalf("parent of %d: %d, %v; want this test process %d", asker.Pid, got, err, os.Getpid())
	}
	if err := descends(asker.Pid, os.Getpid(), parentOf); err != nil {
		t.Fatalf("a non-dumpable child is not a descendant: %v", err)
	}
	pidfd, err := unix.PidfdOpen(asker.Pid, 0)
	if err != nil {
		t.Skipf("no pidfd_open: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(pidfd) })
	if !(peerCred{pid: asker.Pid, pidfd: pidfd}).stillSame() {
		t.Fatal("a live non-dumpable asker is not the same process")
	}
}

// Without pidfds the os package tells a reaped process by its own record alone (ADR-0029), so the root's
// check must hold there too: before Linux 5.4, and where a seccomp profile refuses one of the calls. The
// child has such a filter from before it starts its first process, when the os package tries them.
func TestAPeerIsRefusedOnceTheUpstreamProcessIsReapedWithoutPidfds(t *testing.T) {
	const refusedCall = "TEST_REFUSED_CALL"
	calls := map[string]uint32{"pidfd_open": unix.SYS_PIDFD_OPEN, "pidfd_send_signal": unix.SYS_PIDFD_SEND_SIGNAL}
	if rerun.Child() {
		refuseCall(t, calls[os.Getenv(refusedCall)])
		p, _ := sleeper(t)
		if err := p.WithHandle(func(uintptr) {}); !errors.Is(err, os.ErrNoHandle) {
			t.Fatalf("the os package has a pidfd (%v), so this would test the same as with one", err)
		}
		refusedOnceReaped(t)
		return
	}
	for name := range calls {
		t.Run(name, func(t *testing.T) {
			rerun.Run(t, "TestAPeerIsRefusedOnceTheUpstreamProcessIsReapedWithoutPidfds", refusedCall+"="+name)
		})
	}
}

// refuseCall makes the system call nr fail with EPERM in this whole process, for good, as
// internal/isolation's installFilter does for one thread.
func refuseCall(t *testing.T, nr uint32) {
	t.Helper()
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS}, // the call's number
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: nr},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]} //nolint:gosec // G115: four instructions
	runtime.LockOSThread()                                            // no_new_privs is the thread's; TSYNC gives both to the others
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog))); e != 0 { //nolint:gosec // G103: the syscall's struct
		t.Fatalf("install the seccomp filter: %v", e)
	}
}
