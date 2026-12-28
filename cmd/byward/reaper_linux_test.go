//go:build linux

package main

import (
	"errors"
	"net/http"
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
	cmd.Env = append([]string{asMain + "=1", "PATH=" + os.Getenv("PATH"), "BYWARD_INSECURE_NO_AUTH=true", "BYWARD_STDIO_ISOLATION_PATHS=" + pidDir + ":rw"},
		without(serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0"), "BYWARD_UPSTREAM_URL=")...)
	logs, listening := listenWatch()
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := listening(t)
	go func() { // starts the upstream process; never answered, ended by the stop
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
	}()
	detached := 0
	for deadline := time.Now().Add(10 * time.Second); detached == 0; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil { //nolint:gosec // G304: the test's own temp file
			detached, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		if time.Now().After(deadline) {
			t.Fatalf("the upstream process never started its descendant:\n%s", logs.String())
		}
	}
	t.Cleanup(func() { _ = syscall.Kill(detached, syscall.SIGKILL) })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) { // setsid execs sleep in its own session
		if sid, err := unix.Getsid(detached); err == nil && sid == detached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("descendant %d never led a session of its own", detached)
		}
	}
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
