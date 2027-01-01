//go:build linux || darwin

package stdio

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/mcpschema"
)

// Every message the stdio bridge writes a client or the upstream itself keeps to MCP's schema of the
// revision its reader speaks (#1362).
func TestEveryMessageTheStdioBridgeWritesKeepsToMCPsSchema(t *testing.T) {
	const (
		// JSON-RPC 2.0 §5 has the id null when the request's could not be read; MCP's schema has it
		// a string, an integer or absent (to be left out in v0.11, #1362).
		nullID = "RequestId"
		legacy = mcpschema.V20251125
		modern = mcpschema.V20260728
	)
	// bounded is b, whose requests end once guard has passed: one never answered fails its row, not the run.
	bounded := func(t *testing.T, b *bridgeHarness) *bridgeHarness {
		end := time.AfterFunc(guard, b.srv.CloseClientConnections)
		t.Cleanup(func() { end.Stop() })
		return b
	}
	// inSession posts body in a session, and is what the client got.
	inSession := func(body string, header ...string) func(*testing.T) string {
		return func(t *testing.T) string {
			b := bounded(t, newBridge(t, nil))
			return answerbody.Read(t, b.do(t, context.Background(), http.MethodPost, "alice", b.initialize(t, "alice"), body, header...))
		}
	}
	// posted posts body without a session to a 2026-07-28 upstream.
	posted := func(body string, header ...string) func(*testing.T) string {
		return func(t *testing.T) string {
			return answerbody.Read(t, bounded(t, newModernBridge(t, nil)).do(t, context.Background(), http.MethodPost, "alice", "", body, header...))
		}
	}
	// asked sends a 2026-07-28 request with its headers.
	asked := func(body string) func(*testing.T) string {
		return func(t *testing.T) string {
			return answerbody.Read(t, bounded(t, newModernBridge(t, nil)).modern(t, "alice", body))
		}
	}
	call := modernBody(`5`, "tools/call", "", `"name":"x"`)
	badToken := modernBody(`5`, "tools/call", `"progressToken":1.5`, `"name":"x"`)
	mcpschema.Table(t, ".", []string{"writeRPCError"}, map[string]string{
		"cancel: literal": "the fake upstream tells only the request ID of a cancellation",
	}, []mcpschema.Row{
		{Site: "post: writeRPCError", Method: "tools/list", Want: "-32600", Breaks: nullID, Send: posted(`[]`)},
		{Site: "post: Invalid Request:", Revision: modern, Method: "tools/list", Want: "Invalid Request: ", Breaks: nullID,
			Send: posted(strings.Replace(call, `"io.modelcontextprotocol/protocolVersion":"2026-07-28"`, `"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/protocolVersion":"2026-07-28"`, 1))},
		{Site: "session: writeRPCError", Revision: legacy, Method: "tools/list", Want: "-32600", Breaks: nullID,
			Send: inSession(`{"jsonrpc":"2.0","id":5,"method":"echo"}`, "MCP-Protocol-Version", "2025-06-18")},
		{Site: "request: a request with this id is already in flight", Revision: legacy, Method: "tools/list", Want: "already in flight", Send: func(t *testing.T) string {
			b := bounded(t, newBridge(t, nil))
			sid := b.initialize(t, "alice")
			eventsOf(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":5,"method":"hold"}`))
			return answerbody.Read(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`))
		}},
		{Site: "request: Timeout", Revision: legacy, Method: "initialize", Want: "did not answer in time", Send: func(t *testing.T) string {
			b := timed(newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=hold"} }))
			return whenExpired(t, b, func() string { return answerbody.Read(t, b.post(t, "alice", "", initialize)) })
		}},
		{Site: "request: Timeout #2", Revision: legacy, Method: "tools/call", Want: "did not answer in time", Send: func(t *testing.T) string {
			b := timed(newBridge(t, nil))
			sid := b.initialize(t, "alice")
			return whenExpired(t, b, func() string {
				return answerbody.Read(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow"}}`))
			})
		}},
		{Site: "request: upstream process exited", Revision: legacy, Method: "tools/list", Want: "upstream process exited", Send: inSession(`{"jsonrpc":"2.0","id":5,"method":"crash"}`)},
		{Site: "modernPost: Invalid Request: no request awaits a client response", Revision: modern, Method: "tools/list", Want: "no request awaits", Breaks: nullID,
			Send: posted(`{"jsonrpc":"2.0","id":5,"result":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)},
		{Site: "modernPost: Invalid Request:", Revision: modern, Method: "tools/call", Want: "must be a string or an integer", Breaks: nullID, Send: asked(badToken)},
		{Site: "modernPost: Header mismatch:", Revision: modern, Method: "tools/call", Want: "Header mismatch: ", Send: posted(call)},
		{Site: "legacyFallback: Bad Request: this server speaks MCP 2025-11-25; start a session with initialize", Method: "tools/list", Want: "start a session with initialize", Breaks: nullID,
			Send: func(t *testing.T) string {
				return answerbody.Read(t, newBridge(t, nil).modern(t, "alice", modernBody(`5`, "tools/list", "", "")))
			}},
		{Site: "request: ListenComplete", Revision: modern, Method: "subscriptions/listen", Want: `"complete"`, Send: func(t *testing.T) string {
			b := newModernBridge(t, nil)
			revoke := b.endsWithToken(t, often)
			listen := b.listenModern(t, context.Background(), `5`)
			revoke()
			return strings.Join(listen.all(), "")
		}},
		{Site: "request: Timeout #3", Revision: modern, Method: "tools/list", Want: "did not answer in time", Send: func(t *testing.T) string {
			b := timed(newModernBridge(t, nil))
			return whenExpired(t, b, func() string { return answerbody.Read(t, b.modern(t, "alice", modernBody(`5`, "hold", "", ""))) })
		}},
		{Site: "request: Timeout #3", Revision: modern, Method: "tools/call", Want: "did not answer in time", Send: func(t *testing.T) string {
			b := timed(newModernBridge(t, nil))
			return whenExpired(t, b, func() string {
				return answerbody.Read(t, b.modern(t, "alice", modernBody(`5`, "tools/call", "", `"name":"slow"`)))
			})
		}},
		{Site: "exitAnswer: ListenComplete", Revision: modern, Method: "subscriptions/listen", Want: `"complete"`, Send: func(t *testing.T) string {
			b := newModernBridge(t, nil)
			listen := b.listenModern(t, context.Background(), `5`)
			b.bridge.Drain()
			return strings.Join(listen.all(), "")
		}},
		{Site: "exitAnswer: upstream process exited", Revision: modern, Method: "tools/list", Want: "upstream process exited", Send: asked(modernBody(`5`, "crash", "", ""))},
		{Site: "routeResponse: the upstream sent an ambiguous response", Revision: modern, Method: "tools/list", Want: "ambiguous response", Send: asked(modernBody(`5`, "dupid", "", ""))},

		// what byward sends the upstream
		{Site: "probeRequest: literal", Revision: modern, Want: "server/discover", Send: func(*testing.T) string { return string(probeRequest) }},
		{Site: "pong: Pong", Revision: legacy, Method: "ping", Want: `"result"`, Send: func(t *testing.T) string {
			b := pinged(newBridge(t, nil), true)
			b.initialize(t, "alice")
			b.ping(t)
			b.saidOnStderr(t, "ping answered: "+pong)
			return pong
		}},
		{Site: "undeliverable: client not connected", Revision: legacy, Method: "sampling/createMessage", Want: "client not connected", Send: func(t *testing.T) string {
			b := newBridge(t, nil)
			sid := b.initialize(t, "alice")
			readEvents(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":1,"method":"asklater"}`))
			eventually(t, "the upstream's request to be refused", func() bool {
				return len(b.log.with("upstream request answered with an error: no client stream")) == 1
			})
			var got string
			eventually(t, "the upstream to receive the error", func() bool { got = b.last(t, sid); return got != "null" })
			return got
		}},
		{Site: "route: server-to-client requests are not part of MCP 2026-07-28", Revision: modern, Method: "sampling/createMessage", Want: "server-to-client", Send: func(t *testing.T) string {
			_, got := lastResult(t, readEvents(t, newModernBridge(t, nil).modern(t, "alice", modernBody(`1`, "ask", "", ""))))
			return string(got)
		}},
	})
}

// whenExpired is send's answer, the clock moved past the request timeout once its request waits.
func whenExpired(t *testing.T, b *bridgeHarness, send func() string) string {
	t.Helper()
	got := make(chan string, 1)
	go func() { defer close(got); got <- send() }() // closed also when send fails t
	t.Cleanup(b.srv.CloseClientConnections)         // a request still unanswered would keep the server from closing
	b.expire(t)
	select {
	case body := <-got:
		return body
	case <-time.After(guard):
		t.Fatal("no answer once the request timeout passed")
		return ""
	}
}
