//go:build linux

package isolation

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestTheRulesetHandlesEveryFilesystemRightOfTheRunningABI(t *testing.T) {
	const abi1 = 0x1fff // EXECUTE .. MAKE_SYM
	cases := []struct {
		abi  int
		want uint64
	}{
		{1, abi1},
		{2, abi1 | unix.LANDLOCK_ACCESS_FS_REFER},
		{3, abi1 | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE},
		{4, abi1 | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE},
		{5, 0xffff},
		{8, 0xffff},
		{9, 0x1ffff},
		{12, 0x1ffff},
	}
	for _, c := range cases {
		if got := handledFS(c.abi); got != c.want {
			t.Errorf("ABI %d: handled %#x, want %#x", c.abi, got, c.want)
		}
	}
}

func TestEachAccessAllowsOnlyItsRightsWithinTheHandledOnes(t *testing.T) {
	const (
		rx = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
		rw = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
	)
	cases := []struct {
		a    Access
		abi  int
		want uint64
	}{
		{ReadExec, 9, rx},
		{ReadExecUnix, 9, rx | unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX},
		{ReadExecUnix, 8, rx}, // RESOLVE_UNIX only once the ruleset handles it
		{ReadWriteFile, 3, rw},
		{ReadWriteFile, 2, rw &^ unix.LANDLOCK_ACCESS_FS_TRUNCATE},
		{Full, 1, handledFS(1)},
		{Full, 9, handledFS(9)},
	}
	for _, c := range cases {
		if got := c.a.rights(handledFS(c.abi)); got != c.want {
			t.Errorf("access %d at ABI %d: %#x, want %#x", c.a, c.abi, got, c.want)
		}
	}
}

// A rule on a file gets only the file rights (Landlock refuses directory rights on a file with
// EINVAL), a missing path is skipped, and a failing rule is reported by its index. An exact rule also
// fails on a link in any component of its path, while a default rule still follows links (#1165). addRule only adds
// to a ruleset this test never enforces, so the test's own thread stays unconfined.
// The ruleset is created as restrictAndExec creates it, without the scopes addRule does not use.
func TestRulesOnFilesGetFileRightsMissingPathsAreSkippedAndAFailingRuleIsReportedByIndex(t *testing.T) {
	abi, err := ABI()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("Landlock is unavailable on this CI runner: %v", err)
		}
		t.Skipf("Landlock is unavailable here: %v", err)
	}
	attr := rulesetAttr{handledFS: handledFS(abi)}
	rfd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0) //nolint:gosec // G103: the syscall's struct
	if e != 0 {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = unix.Close(int(rfd)) })
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	// An exact rule's path as an earlier process could leave it (#1165): a link to a directory in
	// place of the path, or a link in an earlier component. A socket, a FIFO or a device is a path
	// an operator may list, and stays allowed. The temporary directories are resolved, as startup
	// resolves an extra path, since TMPDIR may itself be a link.
	dir, tmp := resolvedTempDir(t), resolvedTempDir(t)
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link, linkedParent := filepath.Join(tmp, "link"), filepath.Join(tmp, "parent")
	for _, l := range []string{link, linkedParent} {
		if err := os.Symlink(dir, l); err != nil {
			t.Fatal(err)
		}
	}
	sock, fifo := filepath.Join(tmp, "sock"), filepath.Join(tmp, "fifo")
	if err := unix.Mknod(sock, unix.S_IFSOCK|0o600, 0); err != nil { // no listener, so no sun_path limit
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		rule Rule
		want syscall.Errno // 0: added or skipped
	}{
		{"a file with every right", Rule{Path: "/dev/null", Access: Full}, 0},
		{"a directory with every right", Rule{Path: t.TempDir(), Access: Full}, 0},
		{"a missing path", Rule{Path: filepath.Join(t.TempDir(), "missing"), Access: ReadExec}, 0},
		{"a symbolic link loop", Rule{Path: loop, Access: ReadExec}, unix.ELOOP},
		{"a link to a directory, followed by a default rule", Rule{Path: link, Access: ReadExec}, 0},
		{"an exact directory", Rule{Path: dir, Access: Full, Exact: true}, 0},
		{"an exact regular file", Rule{Path: file, Access: ReadExecUnix, Exact: true}, 0},
		{"an exact missing path", Rule{Path: filepath.Join(dir, "missing"), Access: ReadExecUnix, Exact: true}, 0},
		{"an exact path that is a link", Rule{Path: link, Access: ReadExecUnix, Exact: true}, unix.ELOOP},
		{"an exact path through a linked directory", Rule{Path: filepath.Join(linkedParent, "file"), Access: ReadExecUnix, Exact: true}, unix.ELOOP},
		{"an exact socket", Rule{Path: sock, Access: ReadExecUnix, Exact: true}, 0},
		{"an exact FIFO", Rule{Path: fifo, Access: Full, Exact: true}, 0},
		{"an exact device", Rule{Path: "/dev/null", Access: Full, Exact: true}, 0},
	}
	for i, c := range cases {
		f, ok := addRule(int(rfd), i, c.rule, attr.handledFS)
		switch {
		case c.want == 0 && !ok:
			t.Errorf("%s: %+v, want it added or skipped", c.name, f)
		case c.want != 0 && f != (Failure{Step: StepRule, Rule: i, Errno: c.want}):
			t.Errorf("%s: %+v, want rule %d failing with %v", c.name, f, i, c.want)
		}
	}
}

// resolvedTempDir is t.TempDir() with its links resolved.
func resolvedTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}
