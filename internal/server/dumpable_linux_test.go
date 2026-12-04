//go:build linux

package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// dumpableRole tells this test's processes apart: the stand-in for byward ("byward", or
// "byward-control", which skips NonDumpable) and the stand-in's child ("child-of-<stand-in pid>",
// so a value from the shell never makes a test take a role). Not a BYWARD_ name.
const dumpableRole = "DUMPABLE_TEST_ROLE"

// dumpableReads is what the stand-in reports. Each read is "ok", "denied" (EACCES or EPERM) or the
// error.
type dumpableReads struct {
	Dumpable             int    // the stand-in's flag, after NonDumpable or without it
	ChildStartedDumpable int    // the child's flag as it started: its execve set it again
	Environ, Mem, FDLink string // the child's reads of the stand-in: environ, a mem open, what fd 0 is
	Stat                 string // the child's read of the stand-in's /proc/<pid>/stat
	NetDev, Yama         string // the stand-in's own reads: /proc/self/net/dev (config_noauth.go), the Yama sysctl (ptrace.go)
}

// Once byward is not dumpable, a child of its uid cannot read its environ or memory or see what its
// fds are, root or not, while byward's own /proc/self/net/dev and Yama sysctl reads still work
// (#786). The control run, without NonDumpable, shows the child's reads are open on this host
// otherwise. Its memory open is not compared: Yama ≥ 1 refuses a child attaching to its parent
// anyway. Listing /proc/<pid>/fd is not checked: a non-dumpable process's /proc files belong to
// root, so a root child still lists the fd numbers. The descendant check's reads are
// TestTheDescendantCheckReadsANonDumpableAskerFromANonDumpableProxy, in internal/upstream/stdio.
func TestAChildCannotReadBywardOnceItIsNotDumpable(t *testing.T) {
	if role := os.Getenv(dumpableRole); role == "child-of-"+strconv.Itoa(os.Getppid()) {
		readParent()
		return
	} else if rerun.Child() {
		standIn(t, role == "byward")
		return
	}
	control := dumpableRun(t, "byward-control")
	if want := (dumpableReads{Dumpable: 1, ChildStartedDumpable: 1, Environ: "ok", Mem: control.Mem, FDLink: "ok", Stat: "ok",
		NetDev: "ok", Yama: control.Yama}); control != want {
		t.Fatalf("control run (dumpable):\n got  %+v\n want %+v", control, want)
	}
	got := dumpableRun(t, "byward")
	want := dumpableReads{Dumpable: 0, ChildStartedDumpable: 1, Environ: "denied", Mem: "denied", FDLink: "denied", Stat: "ok",
		NetDev: "ok", Yama: control.Yama}
	if got != want {
		t.Fatalf("not dumpable:\n got  %+v\n want %+v", got, want)
	}
}

// dumpableRun runs the stand-in in role and returns what it reported.
func dumpableRun(t *testing.T, role string) dumpableReads {
	t.Helper()
	out := rerun.Run(t, t.Name(), dumpableRole+"="+role)
	var r dumpableReads
	if err := json.Unmarshal([]byte(lineAfter(out, "RESULT ")), &r); err != nil {
		t.Fatalf("%s: %v\n%s", role, err, out)
	}
	return r
}

// standIn is byward: it clears its dumpable flag unless this is the control run, starts a child that
// reads its /proc files, makes its own reads, and prints them all.
func standIn(t *testing.T, call bool) {
	if call {
		if err := NonDumpable(); err != nil {
			t.Fatal(err)
		}
	}
	child := rerun.Start(t, t.Name(), dumpableRole+"=child-of-"+strconv.Itoa(os.Getpid()))
	var r dumpableReads
	if err := json.Unmarshal([]byte(child.Line(t, "CHILD ")), &r); err != nil {
		t.Fatal(err)
	}
	r.Dumpable = dumpable(t)
	r.NetDev = readResult(os.ReadFile("/proc/self/net/dev"))
	r.Yama = readResult(os.ReadFile(ptraceScopeFile))
	b, _ := json.Marshal(r)
	_, _ = os.Stdout.WriteString("\nRESULT " + string(b) + "\n")
}

// readParent is the child: it reads the stand-in's /proc files, reports, and stays alive until the
// stand-in's test ends.
func readParent() {
	proc := "/proc/" + strconv.Itoa(os.Getppid()) + "/"
	d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	r := dumpableReads{ChildStartedDumpable: d}
	r.Environ = readResult(os.ReadFile(proc + "environ")) //nolint:gosec // G304: the parent's /proc file, the read under test
	f, err := os.Open(proc + "mem")                       //nolint:gosec // G304: the parent's /proc file, the read under test
	if err == nil {
		_ = f.Close()
	}
	r.Mem = readResult(nil, err)
	_, err = os.Readlink(proc + "fd/0")
	r.FDLink = readResult(nil, err)
	r.Stat = readResult(os.ReadFile(proc + "stat")) //nolint:gosec // G304: the parent's /proc file, the read under test
	b, _ := json.Marshal(r)
	_, _ = os.Stdout.WriteString("\nCHILD " + string(b) + "\n")
	rerun.Hold()
}

func readResult(_ []byte, err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, fs.ErrPermission):
		return "denied"
	}
	return err.Error()
}

func dumpable(t *testing.T) int {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// lineAfter is the rest of the first line of out that starts with prefix; "" if none does.
func lineAfter(out, prefix string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			return v
		}
	}
	return ""
}

// NonDumpable makes exactly the call prctl(PR_SET_DUMPABLE, 0): nil when it succeeds, and when it is
// refused an error that names the call and the fix, wrapping the kernel's error.
func TestNonDumpableMakesOneCallAndReportsItsRefusal(t *testing.T) {
	err := nonDumpable(func(option int, arg2, _, _, _ uintptr) error {
		if option != unix.PR_SET_DUMPABLE || arg2 != 0 {
			t.Fatalf("prctl(%d, %d), want PR_SET_DUMPABLE, 0", option, arg2)
		}
		return unix.EPERM
	})
	if !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "prctl PR_SET_DUMPABLE") || !strings.Contains(err.Error(), "seccomp profile") {
		t.Fatalf("err %v, want EPERM naming prctl PR_SET_DUMPABLE and the seccomp profile", err)
	}
	if err := nonDumpable(func(int, uintptr, uintptr, uintptr, uintptr) error { return nil }); err != nil {
		t.Fatalf("err %v, want nil", err)
	}
}
