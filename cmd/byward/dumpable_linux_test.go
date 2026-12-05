//go:build linux

package main

import (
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
)

// byward is not dumpable after any command (#786): the proxy, started and stopped once it listens,
// an operator's command, downstream-token (run inside an upstream process), and a mistaken flag.
// While it serves a stdio upstream: TestAStdioUpstreamCannotReadBywardsEnvironmentOrMemory.
func TestBywardIsNotDumpableAfterAnyCommand(t *testing.T) {
	t.Cleanup(func() { setDumpable(t, 1) })
	for _, tc := range []struct {
		name string
		args []string
		env  []string
	}{
		{"the proxy, stopped once it listens", nil, append([]string{"BYWARD_INSECURE_NO_AUTH=true"}, serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0")...)},
		{"--version", []string{"--version"}, nil},
		{"downstream-token", []string{"downstream-token"}, nil},
		{"a mistaken flag", []string{"--no-such-flag"}, nil},
	} {
		setDumpable(t, 1)
		code, _, stderr := runDone(tc.args, tc.env...)
		if tc.args == nil && (code != exitOK || !strings.Contains(stderr, `"msg":"listening"`)) {
			t.Fatalf("%s: exit %d, want it to serve:\n%s", tc.name, code, stderr)
		}
		if got, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || got != 0 {
			t.Errorf("%s: dumpable %d (%v) after run, want 0", tc.name, got, err)
		}
	}
}

// A stdio upstream process cannot read byward's environment or memory, or see what byward's fds
// are (security invariant 20, #786), while it still reads its own environment and byward's stat.
// The upstream writes what it could read and stays. Launching byward and starting its upstream
// follow TestASecondSignalEndsTheProcessAndItsUpstreamAtOnce (stop_test.go).
//
// Isolation is off: Landlock would also deny the reads (a process cannot ptrace outside its own
// domain), so under auto this would pass without the dumpable guarantee, which holds in every mode.
func TestAStdioUpstreamCannotReadBywardsEnvironmentOrMemory(t *testing.T) {
	out := filepath.Join(t.TempDir(), "reads")
	probe := `echo $$ > "$0.pid"
p=$PPID
r() { if e=$("$@" 2>&1 >/dev/null); then echo ok; else case $e in *"ermission denied"*) echo denied ;; *) echo "error: $e" ;; esac; fi; }
{ echo "environ=$(r cat /proc/$p/environ)"; echo "mem=$(r sh -c ': < "$1"' _ /proc/$p/mem)"; echo "fd=$(r readlink -v /proc/$p/fd/0)"
  echo "stat=$(r cat /proc/$p/stat)"; echo "own=$(r cat /proc/self/environ)"; } > "$0.part" && mv "$0.part" "$0"
exec sleep 1000`
	cmd := exec.Command(os.Args[0], "--", "/bin/sh", "-c", probe, out) //nolint:gosec // G204: this test binary, run as byward
	cmd.Env = append([]string{asMain + "=1", "PATH=" + os.Getenv("PATH"), "BYWARD_INSECURE_NO_AUTH=true", "BYWARD_STDIO_ISOLATION=off"},
		without(serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0"), "BYWARD_UPSTREAM_URL=")...)
	logs, listening := listenWatch()
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	t.Cleanup(func() { // first: a SIGKILLed byward cannot stop its upstream, which runs in a process group of its own
		if b, err := os.ReadFile(out + ".pid"); err == nil { //nolint:gosec // G304: the test's own temp file
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 1 {
				_ = syscall.Kill(n, syscall.SIGKILL)
			}
		}
	})
	addr := listening(t)
	go func() { // starts the upstream process; never answered
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
	}()
	var got []byte
	for deadline := time.Now().Add(10 * time.Second); got == nil; time.Sleep(20 * time.Millisecond) {
		got, _ = os.ReadFile(out) //nolint:gosec // G304: the test's own temp file
		if got == nil && time.Now().After(deadline) {
			t.Fatalf("the upstream never wrote its reads:\n%s", logs.String())
		}
	}
	if reads, want := string(got), "environ=denied\nmem=denied\nfd=denied\nstat=ok\nown=ok\n"; reads != want {
		t.Fatalf("the upstream's reads of byward:\n%s\nwant\n%s", reads, want)
	}
}

func setDumpable(t *testing.T, v uintptr) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, v, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
}
