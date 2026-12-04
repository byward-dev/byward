//go:build linux

package isolation

import (
	"os"
	"path/filepath"
	"testing"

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
// EINVAL), a missing path is skipped, and the first rule that fails is reported by its index. The
// last rule always fails, so restrictAndExec returns before it confines this test's thread.
func TestRulesOnFilesGetFileRightsMissingPathsAreSkippedAndAFailingRuleIsReportedByIndex(t *testing.T) {
	if _, err := ABI(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("Landlock is unavailable on this CI runner: %v", err)
		}
		t.Skipf("Landlock is unavailable here: %v", err)
	}
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	l := launch{errFD: -1, path: "/bin/true", argv: []string{"true"}, rules: []Rule{
		{Path: "/dev/null", Access: Full},
		{Path: filepath.Join(t.TempDir(), "missing"), Access: ReadExec},
		{Path: loop, Access: ReadExec},
	}}
	if got, want := restrictAndExec(l), (Failure{Step: StepRule, Rule: 2, Errno: unix.ELOOP}); got != want {
		t.Fatalf("restrictAndExec: %+v, want %+v", got, want)
	}
}
