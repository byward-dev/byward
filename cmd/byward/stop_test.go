//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/server"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// asMain, set to 1, makes the test binary run main instead of the tests (TestMain).
const asMain = "TEST_RUN_AS_BYWARD" // not BYWARD_: byward refuses a setting it does not know

var publicListenLine = regexp.MustCompile(`"msg":"listening","listen":"([^"]+)"`)

// After the first stop signal, a second ends the process at once, by that signal's default action
// (#710): an operator who sends it means "now". The stdio upstream ignores SIGTERM and never reads
// stdin, so the first signal's shutdown waits out its stop for seconds; the second kills it with
// byward, in its own process group, so it does not outlive byward.
func TestASecondSignalEndsTheProcessAndItsUpstreamAtOnce(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "upstream.pid")
	cmd := exec.Command(os.Args[0], "--", "/bin/sh", "-c", `echo $$ > "$0"; trap '' TERM; exec sleep 1000`, pidFile) //nolint:gosec // G204: this test binary, run as byward
	cmd.Env = append([]string{asMain + "=1", "PATH=" + os.Getenv("PATH"), "BYWARD_INSECURE_NO_AUTH=true"},
		without(serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0"), "BYWARD_UPSTREAM_URL=")...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	public := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if m := publicListenLine.FindStringSubmatch(sc.Text()); m != nil {
				public <- m[1]
			}
		}
	}()
	var addr string
	select {
	case addr = <-public:
	case <-time.After(10 * time.Second):
		t.Fatal("byward did not log its public listener")
	}
	go func() { // starts the upstream process; never answered, ended by the shutdown
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
	}()
	upstream := 0
	for deadline := time.Now().Add(10 * time.Second); upstream == 0; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil { //nolint:gosec // G304: the test's own temp file
			upstream, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		if time.Now().After(deadline) {
			t.Fatal("the upstream process never started")
		}
	}
	t.Cleanup(func() { _ = syscall.Kill(upstream, syscall.SIGKILL) })
	time.Sleep(200 * time.Millisecond) // it has exec'd sleep, which keeps SIGTERM ignored
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the first signal's shutdown is under way
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	second := time.Now()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("byward exited with %v, want ended by SIGINT", err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGINT {
			t.Fatalf("byward exited with %v, want ended by SIGINT", err)
		}
		if took := time.Since(second); took > 2*time.Second {
			t.Errorf("byward exited %s after the second signal, want at once", took)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("byward was still running 10 s after the second signal")
	}
	for deadline := time.Now().Add(2 * time.Second); syscall.Kill(upstream, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the upstream process %d outlived byward", upstream)
		}
	}
}

// A stop signal while the store opens ends the startup with exit 0 and says so: it is what the
// operator asked for, not a configuration error (#710). The PostgreSQL server accepts and never
// answers.
func TestAStopDuringStartupExits0(t *testing.T) {
	pgtest.ClearEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // a silent server, as internal/server's TestAStopWhileTheStoreOpensEndsTheStartup has
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	dsn := filepath.Join(t.TempDir(), "dsn")
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(dsn, []byte("host=127.0.0.1 port="+port+" user=byward sslmode=verify-full"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(without(authEnv(t), "BYWARD_STORE_DIR="), append(serveEnv("https://m.example/mcp", "127.0.0.1:0"), "BYWARD_STORE_POSTGRES_DSN_FILE="+dsn)...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)
	var out, errb strings.Builder
	start := time.Now()
	code := run(ctx, nil, env, &out, &errb)
	if code != exitOK || !strings.Contains(errb.String(), `"msg":"stopped during startup"`) || strings.Contains(errb.String(), "configuration error") {
		t.Fatalf("exit %d, want %d with \"stopped during startup\" and no configuration error; stderr:\n%s", code, exitOK, errb.String())
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("startup ended %s after it began, want soon after the stop at 200ms", took)
	}
}

// The tracing flush after a stop takes only what is left of the exit's budget (#710).
func TestTheTracingFlushAfterAStopFitsInsideTheExitBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if got := tracingFlushFor(ctx); got != 5*time.Second {
		t.Errorf("after a failure the flush gets %s, want 5s", got)
	}
	cancel()
	if got := tracingFlushFor(ctx); got != server.FlushReserve {
		t.Errorf("after a stop the flush gets %s, want server.FlushReserve, %s", got, server.FlushReserve)
	}
}
