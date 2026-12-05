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
// EINVAL), a missing path is skipped, and a failing rule is reported by its index. addRule only adds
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
	cases := []struct {
		name string
		rule Rule
		want syscall.Errno // 0: added or skipped
	}{
		{"a file with every right", Rule{Path: "/dev/null", Access: Full}, 0},
		{"a directory with every right", Rule{Path: t.TempDir(), Access: Full}, 0},
		{"a missing path", Rule{Path: filepath.Join(t.TempDir(), "missing"), Access: ReadExec}, 0},
		{"a symbolic link loop", Rule{Path: loop, Access: ReadExec}, unix.ELOOP},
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
