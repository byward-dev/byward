//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/byward-dev/byward/internal/testutil/commanddir"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// byward's main makes it a child subreaper, so a stdio upstream's descendant in a session of its own
// becomes byward's child when its parent ends, and the stop kills and reaps it before byward exits
// (#1183). Before, it went to PID 1 and outlived byward.
func TestAStopEndsAnUpstreamDescendantInASessionOfItsOwn(t *testing.T) {
	pidDir := commanddir.Dir(t) // the isolated upstream writes here: an extra path, outside the temporary directory
	pidFile := filepath.Join(pidDir, "detached.pid")
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skipf("no setsid here: %v", err)
	}
	cmd := exec.Command(os.Args[0], "--", "/bin/sh", "-c", `"$1" sleep 1000 </dev/null >/dev/null 2>&1 & echo $! > "$0"; exec sleep 1000`, pidFile, setsid) //nolint:gosec // G204: this test binary, run as byward
	_, logs := startByward(t, cmd, "BYWARD_STDIO_ISOLATION_PATHS="+pidDir+":rw")
	detached := 0 // read as TestASecondSignalEndsTheProcessAndItsUpstreamAtOnce reads its PID file
	for deadline := time.Now().Add(10 * time.Second); detached == 0; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil { //nolint:gosec // G304: the test's own temp file
			detached, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		if time.Now().After(deadline) {
			t.Fatalf("the upstream process never started its descendant:\n%s", logs.String())
		}
	}
	t.Cleanup(func() { _ = syscall.Kill(detached, syscall.SIGKILL) })
	poll.Until(t, "descendant "+strconv.Itoa(detached)+" to lead a session of its own", 5*time.Second, 20*time.Millisecond, func() bool {
		sid, err := unix.Getsid(detached) // setsid execs sleep in its own session
		return err == nil && sid == detached
	})
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("byward exited with %v, want 0:\n%s", err, logs.String())
	}
	if err := syscall.Kill(detached, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("descendant %d is still there after byward exited (kill: %v):\n%s", detached, err, logs.String())
	}
	var killed []int
	for _, r := range logsink.Records[struct {
		Msg         string
		Descendants int
	}](t, logs.String()) {
		if r.Msg == "killed upstream descendants outside their process group" {
			killed = append(killed, r.Descendants)
		}
	}
	if len(killed) != 1 || killed[0] != 1 {
		t.Errorf("byward logged the kill with descendants %v, want once with 1:\n%s", killed, logs.String())
	}
}
