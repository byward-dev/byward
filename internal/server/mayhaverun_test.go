//go:build linux || darwin

package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// What a client is told of a tools/call that failed. Literals, so a changed text fails.
const (
	toldRan        = "The upstream b is temporarily unavailable; the call may have run: check before calling again."
	toldAgain      = "The upstream b is temporarily unavailable; try again later."
	toldTimeoutRan = "The upstream MCP server did not answer in time; the call may have run: check before calling again, or ask your operator."
	toldExited     = "upstream process exited"
	toldNothing    = "upstream unavailable" // a 502, which gives no advice
)

// Through the whole server, no tools/call its HTTP upstream got is answered with "try again", at a
// gateway resource or a direct one (#1373). One that never reached it, or that it refused with 401 or
// 403, is, by a gateway resource. A call over the relay's 64 KiB copy of a body gets the gateway's own answer.
func TestAToolCallAnHTTPUpstreamFailsTellsItsClientWhetherItMayHaveRun(t *testing.T) {
	breaksOff := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	// As in gateway_answered_test.go, with its switch below (second copies).
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	for _, c := range []struct {
		name            string
		fail            http.HandlerFunc // answers the call; nil: nothing listens any more
		large           bool
		gateway, direct string // what the client is told; empty: not run there
	}{
		{"nothing listens", nil, false, toldAgain, toldNothing},
		{"it breaks off", breaksOff, false, toldRan, toldNothing},
		{"HTTP 500", status(http.StatusInternalServerError), false, toldRan, ""}, // a direct resource relays it
		{"a redirect", status(http.StatusTemporaryRedirect), false, toldRan, toldNothing},
		{"a timeout", answersLate, false, toldTimeoutRan, toldTimeoutRan},
		{"a timeout of a large call", answersLate, true, toldRan, "upstream did not answer in time"},
		{"403 to a large call", status(http.StatusForbidden), true, toldAgain, "upstream refused the proxy"},
	} {
		for _, r := range []struct{ name, want string }{{"gateway", c.gateway}, {"direct", c.direct}} {
			if r.want == "" {
				continue
			}
			t.Run(c.name+"/"+r.name, func(t *testing.T) {
				o := severalOptions{gateway: r.name == "gateway"}
				if strings.Contains(c.name, "timeout") { // only there, so no other row times out on a loaded machine
					o.keys = map[string]map[string]any{"b": {"upstream-header-timeout": "1s"}}
				}
				e := severalServerWith(t, o)
				up := e.ups[resourceB]
				up.Config.SetKeepAlivesEnabled(false) // each request dials, so one sent once nothing listens finds that out
				var failing atomic.Bool
				serving := up.Handler
				up.Handler = func(w http.ResponseWriter, r *http.Request) {
					if failing.Load() {
						c.fail(w, r)
						return
					}
					serving(w, r)
				}
				args := map[string]any{}
				if c.large {
					args["pad"] = strings.Repeat("x", 64<<10)
				}
				got := e.failedCall(r.name == "gateway", "y", args, func() {
					if c.fail == nil {
						up.Close()
					}
					failing.Store(true)
				})
				if !strings.Contains(got, r.want) {
					t.Errorf("the client got %s, want %q in it", got, r.want)
				}
			})
		}
	}
}

// failedCall is the answer to a 2026-07-28 tools/call of b's tool with args, at the gateway resource or
// at b's own, once its tools were listed there and fails then ran.
func (e *severalEnv) failedCall(gatewayed bool, tool string, args map[string]any, fails func()) string {
	e.t.Helper()
	res := resourceB
	if gatewayed {
		res, tool = gatewayResource, "b_"+tool
	}
	access, _ := e.tokenFor(res)
	e.modernAt(res, access, "tools/list", nil, nil)
	fails()
	return e.modernAt(res, access, "tools/call", nil, map[string]any{"name": tool, "arguments": args}).Body.String()
}

// The same of a stdio upstream (#1373): a process that exits with the call is answered so, with no
// advice; one that does not answer in time may have run it, and one that is gone did not.
func TestAToolCallAStdioUpstreamFailsTellsItsClientWhetherItMayHaveRun(t *testing.T) {
	for _, c := range []struct {
		name, tool string
		args       func(fifo string) map[string]any
		gone       bool // the process has exited, and its command with it
		want       string
	}{
		{"it exits with the call", "env", func(string) map[string]any { return map[string]any{"crash": true} }, false, toldExited},
		{"it does not answer in time", "open", func(fifo string) map[string]any { return map[string]any{"path": fifo} }, false, toldTimeoutRan},
		{"it has exited and cannot be started again", "env", func(string) map[string]any { return nil }, true, toldAgain},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin, err := fakeStdio()
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			own, fifo := filepath.Join(dir, "upstream"), filepath.Join(dir, "fifo")
			if err := os.Symlink(bin, own); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(fifo, 0o600); err != nil { // opening it waits for a writer, and none comes
				t.Fatal(err)
			}
			keys := map[string]any{"upstream-command": []string{own, "-tools", "-mcp"}, "stdio-isolation": "off"}
			if c.want == toldTimeoutRan { // only there, as for HTTP
				keys["stdio-request-timeout"] = "2s"
			}
			e := severalServerWith(t, severalOptions{gateway: true, stdio: true, keys: map[string]map[string]any{"b": keys}})
			got := e.failedCall(true, c.tool, c.args(fifo), func() {
				if !c.gone {
					return
				}
				if err := os.Remove(own); err != nil {
					t.Fatal(err)
				}
				if out := e.failedCall(true, "env", map[string]any{"crash": true}, func() {}); !strings.Contains(out, toldExited) {
					t.Fatalf("the process did not exit: %s", out)
				}
			})
			if !strings.Contains(got, c.want) {
				t.Errorf("the client got %s, want %q in it", got, c.want)
			}
		})
	}
}

// At a direct stdio resource too (#1373), to a 2025-11-25 client.
func TestAToolCallADirectStdioUpstreamFailsTellsItsClientWhetherItMayHaveRun(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, keys: map[string]map[string]any{"b": {"stdio-request-timeout": "2s"}}})
	access, _ := e.tokenFor(resourceB)
	sid := legacySession(t, e.public, resourceB, access)
	for _, c := range []struct{ name, args, want string }{
		{"it does not answer in time", `{}`, toldTimeoutRan},
		{"it exits with the call", `{"crash":true}`, toldExited},
	} {
		w := legacyRPC(t, e.public, resourceB, access, sid, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow","arguments":`+c.args+`}}`)
		if !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: the client got %d %s, want %q in it", c.name, w.Code, w.Body, c.want)
		}
	}
}
