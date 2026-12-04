//go:build linux

package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// dumpableRole tells this test's processes apart: the stand-in for byward, run by rerun ("byward" or
// "byward-control", which skips NonDumpable), and the stand-in's child ("child-of-<stand-in pid>",
// so a value from the shell never makes a test take a role). Not a BYWARD_ name.
const dumpableRole = "DUMPABLE_TEST_ROLE"

// dumpableReads is what the stand-in and its child could read: "ok", "denied" (EACCES or EPERM),
// or the error. Mem is the child's open of byward's /proc/<pid>/mem.
type dumpableReads struct {
	Dumpable             int    // the stand-in's flag, after NonDumpable or without it
	ChildStartedDumpable int    // the child's own flag before it cleared it, as downstream-token does
	Environ, Mem, FD     string // the child's reads of the stand-in
	Stat                 string // the child's read of the stand-in's /proc/<pid>/stat
	NetDev, FDInfo       string // the stand-in's own /proc/self reads (config_noauth.go, peer_linux.go)
	ChildStat            string // the stand-in's read of its child's /proc/<pid>/stat (the descendant check)
	Yama                 string // the stand-in's read of the Yama sysctl (ptrace.go)
}

// Once byward is not dumpable, its child cannot read its environ or memory or list its fds, while
// byward's own reads still work: its /proc/self files, its child's /proc/<pid>/stat and its pidfd's
// fdinfo (the token socket's descendant check, also when the child cleared its own flag as
// downstream-token does), and the Yama sysctl (#786). The control run, without NonDumpable, shows the
// child's reads are open on this host otherwise. Its memory open is not compared: Yama ≥ 1 refuses a
// child attaching to its parent anyway.
func TestAChildCannotReadBywardOnceItIsNotDumpable(t *testing.T) {
	if role := os.Getenv(dumpableRole); role == "child-of-"+strconv.Itoa(os.Getppid()) {
		readParent(t)
		return
	} else if rerun.Child() {
		standIn(t, role == "byward")
		return
	}
	control := dumpableRun(t, "byward-control")
	if control.Dumpable != 1 || control.Environ != "ok" || control.FD != "ok" || control.Stat != "ok" {
		t.Fatalf("control run (dumpable): %+v; want dumpable 1 and the child's environ, fd and stat reads ok", control)
	}
	got := dumpableRun(t, "byward")
	want := dumpableReads{Dumpable: 0, ChildStartedDumpable: 1, Environ: "denied", Mem: "denied", FD: "denied", Stat: "ok",
		NetDev: "ok", FDInfo: "ok", ChildStat: "ok", Yama: control.Yama}
	if got != want {
		t.Fatalf("not dumpable:\n got  %+v\n want %+v", got, want)
	}
	if control.NetDev != "ok" || control.FDInfo != "ok" || control.ChildStat != "ok" || control.ChildStartedDumpable != 1 {
		t.Fatalf("control run's own reads: %+v; want ok", control)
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
// reads its /proc files, then makes its own reads while the child waits, and prints them all.
func standIn(t *testing.T, call bool) {
	if call {
		if err := NonDumpable(); err != nil {
			t.Fatal(err)
		}
	}
	var r dumpableReads
	r.Dumpable = dumpable(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.timeout=60s") //nolint:gosec // G204: this test binary
	child.Env = append(os.Environ(), dumpableRole+"=child-of-"+strconv.Itoa(os.Getpid()))
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = child.Wait() }()
	lines := bufio.NewScanner(stdout)
	for lines.Scan() { // the child's reads first, then it waits for stdin to close
		if v, ok := strings.CutPrefix(lines.Text(), "CHILD "); ok {
			var c dumpableReads
			if err := json.Unmarshal([]byte(v), &c); err != nil {
				t.Fatal(err)
			}
			r.ChildStartedDumpable, r.Environ, r.Mem, r.FD, r.Stat = c.ChildStartedDumpable, c.Environ, c.Mem, c.FD, c.Stat
			break
		}
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	pid := child.Process.Pid
	r.NetDev = readResult(os.ReadFile("/proc/self/net/dev"))
	r.FDInfo = pidfdInfo(pid)
	r.ChildStat = childStat(pid)
	r.Yama = readResult(os.ReadFile(ptraceScopeFile))
	b, _ := json.Marshal(r)
	_, _ = os.Stdout.WriteString("\nRESULT " + string(b) + "\n")
}

// readParent is the child: it reads the stand-in's /proc files, clears its own flag as
// downstream-token does, reports, and waits for the stand-in to close its stdin.
func readParent(t *testing.T) {
	proc := "/proc/" + strconv.Itoa(os.Getppid()) + "/"
	var r dumpableReads
	r.ChildStartedDumpable = dumpable(t)
	r.Environ = readResult(os.ReadFile(proc + "environ")) //nolint:gosec // G304: the parent's /proc file, the read under test
	f, err := os.Open(proc + "mem")                       //nolint:gosec // G304: the parent's /proc file, the read under test
	if err == nil {
		_ = f.Close()
	}
	r.Mem = readResult(nil, err)
	_, err = os.ReadDir(proc + "fd")
	r.FD = readResult(nil, err)
	r.Stat = readResult(os.ReadFile(proc + "stat")) //nolint:gosec // G304: the parent's /proc file, the read under test
	if err := NonDumpable(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	_, _ = os.Stdout.WriteString("\nCHILD " + string(b) + "\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// pidfdInfo reads the fdinfo of a pidfd for pid, as the descendant check's stillSame does, and
// checks it names pid.
func pidfdInfo(pid int) string {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = unix.Close(fd) }()
	info, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return readResult(nil, err)
	}
	if !bytes.Contains(info, []byte("\nPid:\t"+strconv.Itoa(pid)+"\n")) {
		return "no Pid line for " + strconv.Itoa(pid) + ": " + string(info)
	}
	return "ok"
}

// childStat reads pid's /proc/<pid>/stat, as the descendant check's parentOf does, and checks its
// parent is this process.
func childStat(pid int) string {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return readResult(nil, err)
	}
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 2 || string(fields[1]) != strconv.Itoa(os.Getpid()) {
		return "parent is not this process: " + string(stat)
	}
	return "ok"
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

// A refused prctl is an error that names the call and the fix, wrapping the kernel's error.
func TestNonDumpableReportsARefusedPrctl(t *testing.T) {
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
