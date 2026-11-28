//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"net"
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

// internalListenLine is internal/server's of the same name (exitbudget_test.go), which this package
// cannot import.
var internalListenLine = regexp.MustCompile(`"msg":"internal listener","listen":"([^"]+)"`)

// After the first stop signal, a second ends the process at once, by that signal's default action
// (#710): an operator who sends it means "now". An internal connection that never finishes its
// headers holds the shutdown for seconds, so only the second signal can end it this soon.
func TestASecondSignalEndsTheProcessAtOnce(t *testing.T) {
	cmd := exec.Command(os.Args[0]) //nolint:gosec // G204: this test binary, run as byward
	cmd.Env = append([]string{asMain + "=1", "PATH=" + os.Getenv("PATH"), "BYWARD_INSECURE_NO_AUTH=true"},
		serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0")...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	internal := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if m := internalListenLine.FindStringSubmatch(sc.Text()); m != nil {
				internal <- m[1]
			}
		}
	}()
	var addr string
	select {
	case addr = <-internal:
	case <-time.After(10 * time.Second):
		t.Fatal("byward did not log its internal listener")
	}
	stalled, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stalled.Close() })
	if _, err := stalled.Write([]byte("GET /metrics HTTP/1.1\r\nHost: x\r\n")); err != nil { // headers never finished
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the connection is the server's before the shutdown starts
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
