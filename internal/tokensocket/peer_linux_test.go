//go:build linux

package tokensocket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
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
	if err := (peerCred{pid: p.Pid, pidfd: pidfd}).stillSame(); err != nil {
		t.Fatalf("a live peer is not the same process: %v", err)
	}
	if err := (peerCred{pid: p.Pid + 1, pidfd: pidfd}).stillSame(); !errors.Is(err, errPeerExited) {
		t.Fatalf("a pidfd of another process: %v, want %v", err, errPeerExited)
	}
	if (peerCred{pid: p.Pid, pidfd: 1 << 20}).stillSame() == nil {
		t.Fatal("an unreadable pidfd passed")
	}
	end()
	if err := (peerCred{pid: p.Pid, pidfd: pidfd}).stillSame(); !errors.Is(err, errPeerExited) {
		t.Fatalf("a reaped peer: %v, want %v", err, errPeerExited)
	}
	if (peerCred{pid: 42, pidfd: -1}).stillSame() != nil {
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
	if (peerCred{pid: asker.Pid, pidfd: pidfd}).stillSame() != nil {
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

// With few file descriptors left, the accept can take the last one, and the peer check then has none for the
// peer's pidfd or to read its fdinfo. The upstream process, this one here, is told that byward is short, not
// that it may not ask (#1289). In a child, as the limit is the whole process's.
func TestTheUpstreamProcessIsToldToAskAgainWhenItsCheckFindsNoDescriptor(t *testing.T) {
	const left = "TEST_DESCRIPTORS_LEFT" // when Serve starts
	codes := map[string]string{"1": "unavailable", "2": "unavailable", "3": ""}
	if !rerun.Child() {
		for n := range codes {
			t.Run(n+" left", func(t *testing.T) {
				rerun.Run(t, "TestTheUpstreamProcessIsToldToAskAgainWhenItsCheckFindsNoDescriptor", left+"="+n)
			})
		}
		return
	}
	free, _ := strconv.Atoi(os.Getenv(left))
	want := codes[os.Getenv(left)]
	log := &logsink.Buffer{}
	s := listen(t, &tokens{}, log)
	c, root := connect(t, s.Path), self(t)
	send(t, c, `{}`)
	needPeerPidfds(t, c)
	taken := takeDescriptors(t)
	for _, fd := range taken[:free] {
		_ = unix.Close(fd)
	}
	go s.Serve(root)
	line := answerTo(t, c)
	for _, fd := range taken[free:] {
		_ = unix.Close(fd)
	}
	if tok, _, code := answerOf(t, line); code != want || (tok != "") != (want == "") {
		t.Fatalf("token %q, error %q, want error %q; log %s", tok, code, want, log.String())
	}
	var unchecked []refusal // beside them, the next accept can warn that it found no descriptor either
	for _, r := range logsink.Records[refusal](t, log.String()) {
		if r.Reason != "" {
			unchecked = append(unchecked, r)
		}
	}
	if want == "" && len(unchecked) != 0 {
		t.Fatalf("log %s, want no record of the peer", log.String())
	}
	if want != "" && (len(unchecked) != 1 || unchecked[0].Reason != "token_peer_unchecked" || unchecked[0].PeerProcess != os.Getpid() || !strings.Contains(unchecked[0].Error, "too many open files")) {
		t.Fatalf("log %s, want one record of the peer, naming this process and saying why", log.String())
	}
}

// A peer that exits while it is checked is refused, though every parent link says that it may ask.
func TestAPeerThatExitsDuringItsCheckIsRefused(t *testing.T) {
	const path = "TEST_SOCKET"
	if rerun.Child() { // the asker
		send(t, connect(t, os.Getenv(path)), `{}`)
		fmt.Println("\nASKED")
		rerun.Hold()
		return
	}
	log, k := &logsink.Buffer{}, &tokens{}
	s := listen(t, k, log)
	asker := rerun.Start(t, t.Name(), path+"="+s.Path)
	asker.Line(t, "ASKED")
	needPeerPidfds(t, connect(t, s.Path))
	s.parentOf = func(pid int) (int, error) {
		if pid == asker.Pid {
			_ = unix.Kill(pid, unix.SIGKILL)
			_, _ = unix.Wait4(pid, nil, 0, nil)
		}
		return os.Getpid(), nil
	}
	go s.Serve(self(t))
	poll.Until(t, "the peer to be refused", guard, 10*time.Millisecond, func() bool { return strings.Contains(log.String(), errPeerExited.Error()) })
	if k.count() != 0 {
		t.Fatal("a peer that exited reached the token source")
	}
}

// needPeerPidfds skips t on a kernel without SO_PEERPIDFD (before 6.5), whose check takes other descriptors.
func needPeerPidfds(t *testing.T, c *net.UnixConn) {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Control(func(s uintptr) {
		fd, got := unix.GetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err = got; got == nil {
			_ = unix.Close(fd)
		}
	})
	if errors.Is(err, unix.ENOPROTOOPT) {
		t.Skip("this kernel has no SO_PEERPIDFD")
	}
	if err != nil {
		t.Fatal(err)
	}
}

// takeDescriptors lowers this process's limit and takes every descriptor left.
func takeDescriptors(t *testing.T) []int {
	t.Helper()
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 64, Max: 64}); err != nil {
		t.Fatal(err)
	}
	var fds []int
	for {
		fd, err := unix.Dup(0)
		if errors.Is(err, unix.EMFILE) {
			return fds
		}
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, fd)
	}
}
