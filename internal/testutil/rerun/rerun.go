// Package rerun runs the current test again in a child process with more environment variables:
// the way to test code that reads the environment once per process, such as Go's environment proxy.
package rerun

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/testutil/closedport"
)

// childVar marks the child, so the test can tell which side of the run it is on: Run sets it to
// its own process ID, which only its child sees as its parent's. A value from the shell then never
// makes a test take the child's side and pass without checking anything. It is not a BYWARD_ name,
// which is kept for settings.
const childVar = "RERUN_TEST_CHILD"

// Child reports whether this process is the child of a Run.
func Child() bool { return os.Getenv(childVar) == strconv.Itoa(os.Getppid()) }

// Run runs the test named name again in a child process, with env added to this process's
// environment, and returns the child's combined output. The child gets what is left of this test's
// deadline, and a child that fails fails the test.
func Run(t *testing.T, name string, env ...string) string {
	t.Helper()
	out, err := command(t, name, env).CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	return string(out)
}

// valuePrefix starts the line on which a child's Print writes its value.
const valuePrefix = "RERUN_VALUE="

// Print is the child's side of Decode: it writes v to stdout as one line of JSON.
func Print(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // a test's own value: a type JSON cannot hold is the test's mistake
	}
	fmt.Println(valuePrefix + string(b))
}

// Decode reads back the value the child printed with Print, from Run's output out. Output without
// such a line, or one that does not decode, fails the test, showing what the child printed.
func Decode[T any](t *testing.T, out string) T {
	t.Helper()
	var v T
	for line := range strings.Lines(out) {
		if s, ok := strings.CutPrefix(line, valuePrefix); ok {
			if err := json.Unmarshal([]byte(s), &v); err != nil {
				t.Fatalf("child value %q: %v", s, err)
			}
			return v
		}
	}
	t.Fatalf("child printed no value:\n%s", out)
	return v
}

// command is the child process that runs the test named name again, with env added.
func command(t *testing.T, name string, env []string) *exec.Cmd {
	args := []string{"-test.run=^" + name + "$", "-test.count=1"}
	if d, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+time.Until(d).String())
	}
	cmd := exec.Command(os.Args[0], args...) //nolint:gosec // G204: this test binary, re-run as its own child
	cmd.Env = append(append(os.Environ(), childVar+"="+strconv.Itoa(os.Getpid())), env...)
	return cmd
}

// Started is a child that Start left running.
type Started struct {
	Pid   int
	lines *bufio.Scanner
	seen  []string
}

// Start is Run for a test that looks at its child while the child runs: it starts the test named
// name again with env added, and returns at once. The child's stdin stays open until the test ends,
// so a child that reads it to the end (Hold) lives until then; the test then waits for it to exit.
func Start(t *testing.T, name string, env ...string) *Started {
	t.Helper()
	cmd := command(t, name, env)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout // a failing child's message joins its output, for Line to show
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_, _ = io.Copy(io.Discard, stdout)
		_ = cmd.Wait()
	})
	return &Started{Pid: cmd.Process.Pid, lines: bufio.NewScanner(stdout)}
}

// Line reads the child's output up to the first line that starts with prefix and returns the rest
// of that line. A child whose output ends first fails the test, showing what it printed.
func (c *Started) Line(t *testing.T, prefix string) string {
	t.Helper()
	for c.lines.Scan() {
		if v, ok := strings.CutPrefix(c.lines.Text(), prefix); ok {
			return v
		}
		c.seen = append(c.seen, c.lines.Text())
	}
	t.Fatalf("child %d ended without a %q line:\n%s", c.Pid, prefix, strings.Join(c.seen, "\n"))
	return ""
}

// Hold is the child's side of Start: it returns once its parent's test has ended.
func Hold() { _, _ = io.Copy(io.Discard, os.Stdin) }

// ProxyEnv is the environment for a child whose requests go through setting as the environment
// proxy, whatever proxy variables this process has.
func ProxyEnv(setting string) []string {
	return []string{"HTTPS_PROXY=" + setting, "HTTP_PROXY=" + setting, "https_proxy=", "http_proxy=", "NO_PROXY=", "no_proxy=", "REQUEST_METHOD="}
}

// EachProxySetting runs the test named name in a child once per environment proxy setting aimed at a
// local address nothing listens on: one Go misreads (its credentials split by a /), whose dialled
// address is part of the credentials, and a well-formed one. check gets the child's output, the
// dialled address, and whether the setting was misread.
func EachProxySetting(t *testing.T, name string, check func(t *testing.T, out, addr string, misread bool)) {
	t.Helper()
	addr := closedport.Addr(t)
	for _, tc := range []struct {
		name    string
		setting string
		misread bool
	}{
		{"a misread setting", addr + "/pw-secret@egress.example:3128", true},
		{"a well-formed setting", "http://" + addr, false},
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, Run(t, name, ProxyEnv(tc.setting)...), addr, tc.misread) })
	}
}

// CauseOnlyIfMisread fails t unless the child's output out names envproxy.Cause and never addr when
// the setting was misread, and quotes addr without the cause when it was well-formed.
func CauseOnlyIfMisread(t *testing.T, out, addr string, misread bool) {
	t.Helper()
	if strings.Contains(out, addr) == misread || strings.Contains(out, envproxy.Cause) != misread {
		t.Fatalf("child output %q; misread %v", out, misread)
	}
}

// CallFailedWithCauseOnlyIfMisread is the check for a child that prints its call's error as ERR=:
// the call failed, and its error says CauseOnlyIfMisread.
func CallFailedWithCauseOnlyIfMisread(t *testing.T, out, addr string, misread bool) {
	t.Helper()
	if !strings.Contains(out, "ERR=") || strings.Contains(out, "ERR=<nil>") {
		t.Fatalf("child output %q; want the call to fail", out)
	}
	CauseOnlyIfMisread(t, out, addr, misread)
}
