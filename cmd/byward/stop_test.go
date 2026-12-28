//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"github.com/byward-dev/byward/internal/testutil/commanddir"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/testutil/silentport"
	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
)

// asMain, set to 1, makes the test binary run main instead of the tests (TestMain).
const asMain = "TEST_RUN_AS_BYWARD" // not BYWARD_: byward refuses a setting it does not know

// publicListenLine is internal/server's listenLine (server_test.go), which this package cannot import.
var publicListenLine = regexp.MustCompile(`"msg":"listening","listen":"([^"]+)"`)

// listenWatch is stderr for a byward that serves; its wait returns the public listener's address once
// byward logs it, and fails the test with the log if that takes over 10 s. internal/server's
// newListenWatcher (server_test.go) is the same watch, which this package cannot import.
func listenWatch() (*logsink.Watch, func(*testing.T) string) {
	listening := make(chan struct{})
	logs := logsink.NewWatch(publicListenLine.Match, func() { close(listening) })
	return logs, func(t *testing.T) string {
		t.Helper()
		select {
		case <-listening:
		case <-time.After(10 * time.Second):
			t.Fatalf("byward did not log its public listener:\n%s", logs.String())
		}
		return publicListenLine.FindStringSubmatch(logs.String())[1]
	}
}

// After the first stop signal, a second ends the process at once (#710): an operator who sends it
// means "now". The stdio upstream ignores SIGTERM and never reads stdin, so the first signal's
// shutdown waits out its stop for seconds; the second kills it with byward, in its own process
// group, so it does not outlive byward. byward ends by that signal; when SIGINT was ignored as byward
// started (nohup, or & in a script), the re-raised SIGINT does nothing, so byward exits 1, never 0
// and never hanging.
func TestASecondSignalEndsTheProcessAndItsUpstreamAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name       string
		intIgnored bool
		within     time.Duration // from the second signal to the exit
	}{
		{"ended by the signal", false, 2 * time.Second},
		{"SIGINT ignored at start: exit 1 after a second", true, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pidDir := commanddir.Dir(t) // the isolated upstream writes here: an extra path, outside the temporary directory
			pidFile := filepath.Join(pidDir, "upstream.pid")
			args := []string{os.Args[0], "--", "/bin/sh", "-c", `echo $$ > "$0"; trap '' TERM; exec sleep 1000`, pidFile}
			if tc.intIgnored { // a shell ignores SIGINT, then execs byward, which inherits the ignore
				args = append([]string{"/bin/sh", "-c", `trap '' INT; exec "$0" "$@"`}, args...)
			}
			cmd := exec.Command(args[0], args[1:]...) //nolint:gosec // G204: this test binary, run as byward
			addr, _ := startByward(t, cmd, "BYWARD_STDIO_ISOLATION_PATHS="+pidDir+":rw")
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
			time.Sleep(300 * time.Millisecond)                                   // the first signal's shutdown is under way
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil { // it closed the public listener
				_ = c.Close()
				t.Fatal("byward still accepts connections after the first signal")
			}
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
					t.Fatalf("byward exited with %v, want ended by SIGINT or exit %d", err, exitRuntime)
				}
				ws, ok := ee.Sys().(syscall.WaitStatus)
				switch {
				case !ok:
					t.Fatalf("byward exited with %v, want a wait status", err)
				case !tc.intIgnored && (!ws.Signaled() || ws.Signal() != syscall.SIGINT):
					t.Fatalf("byward exited with %v, want ended by SIGINT", err)
				case tc.intIgnored && (ws.Signaled() || ws.ExitStatus() != exitRuntime):
					t.Fatalf("byward exited with %v, want exit %d", err, exitRuntime)
				}
				if took := time.Since(second); took > tc.within {
					t.Errorf("byward exited %s after the second signal, want within %s", took, tc.within)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("byward was still running 10 s after the second signal")
			}
			for deadline := time.Now().Add(2 * time.Second); !pidGone(upstream); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the upstream process %d outlived byward", upstream)
				}
			}
		})
	}
}

// startByward starts cmd, this test binary run as byward (asMain), without sign-in and with setting,
// waits until it listens and sends it an initialize, which starts its stdio upstream's process. It
// returns the public listener's address and byward's log, and kills byward when the test ends.
func startByward(t *testing.T, cmd *exec.Cmd, setting string) (addr string, logs *logsink.Watch) {
	t.Helper()
	cmd.Env = append([]string{asMain + "=1", "PATH=" + os.Getenv("PATH"), "BYWARD_INSECURE_NO_AUTH=true", setting},
		without(serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0"), "BYWARD_UPSTREAM_URL=")...)
	logs, listening := listenWatch()
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr = listening(t)
	go postInitialize(addr)
	return addr, logs
}

// postInitialize sends byward at addr a legacy initialize, which starts its stdio upstream's process.
// The upstreams of these tests never answer it, so it runs in a goroutine and ends with byward.
func postInitialize(addr string) {
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if res, err := http.DefaultClient.Do(req); err == nil {
		_ = res.Body.Close()
	}
}

// pidGone reports whether the process pid has ended: there is no such process, or it is a zombie
// (Linux's /proc/<pid>/stat state Z). A process whose parent died before reaping it goes to PID 1, and
// stays a zombie when PID 1 does not reap it, as when this test binary is PID 1 of a container
// (#799); kill(pid, 0) still finds a zombie. Without /proc (macOS), kill(pid, 0) alone decides.
func pidGone(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return true
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: a fixed /proc path
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(stat, ')') // the command name, in parentheses, may hold spaces and parentheses
	return i >= 0 && len(stat) > i+2 && stat[i+2] == 'Z'
}

// A stop signal while the store opens ends the startup with exit 0 and says so: it is what the
// operator asked for, not a configuration error (#710). The PostgreSQL server accepts and never
// answers.
func TestAStopDuringStartupExits0(t *testing.T) {
	pgtest.ClearEnv(t)
	_, port, _ := net.SplitHostPort(silentport.Addr(t)) // a PostgreSQL server that never answers
	dsn := postgresDSNFile(t, port, "")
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

// After a stop, the tracing flush takes only what is left of the exit's budget (#710): with a
// collector that never answers, the proxy exits FlushReserve after its shutdown, not the 5 s a
// flush after a failure gets.
func TestAfterAStopAHangingTracingFlushTakesOnlyTheBudgetsReserve(t *testing.T) {
	// The tracing setup of TestATracingErrorReachesTheLogAtWarnLevel (main_test.go), to a collector
	// that never answers.
	for _, kv := range os.Environ() { // the exporter reads the process environment: a developer's proxy too
		if k, _, _ := strings.Cut(kv, "="); strings.HasSuffix(strings.ToUpper(k), "_PROXY") {
			t.Setenv(k, "")
		}
	}
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+silentport.Addr(t))
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
		otel.SetLogger(logr.Discard())
	})
	logs, listening := listenWatch()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// run decides from env whether tracing is on; the exporter reads its endpoint from the process.
	env := append([]string{"BYWARD_INSECURE_NO_AUTH=true", "OTEL_TRACES_EXPORTER=otlp"}, serveEnv("http://127.0.0.1:8080/mcp", "127.0.0.1:0")...)
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, env, io.Discard, logs) }()
	req, _ := http.NewRequest(http.MethodGet, "http://"+listening(t)+"/mcp", nil)
	req.Host = "127.0.0.1:8080"
	if res, err := http.DefaultClient.Do(req); err == nil { // a span for the flush to send
		_ = res.Body.Close()
	}
	stopped := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after the stop")
	}
	if !strings.Contains(logs.String(), `"msg":"tracing on"`) {
		t.Fatalf("tracing never started, so this test proves nothing:\n%s", logs.String())
	}
	if took := time.Since(stopped); took > server.FlushReserve+time.Second {
		t.Errorf("run returned %s after the stop, want within FlushReserve (%s) and a second for the shutdown", took, server.FlushReserve)
	}
}

// After a failure rather than a stop, the tracing flush keeps its 5 s: no exit budget is running.
func TestAfterAFailureTheTracingFlushGets5s(t *testing.T) {
	if got := tracingFlushFor(context.Background()); got != 5*time.Second {
		t.Errorf("after a failure the flush gets %s, want 5s", got)
	}
}
