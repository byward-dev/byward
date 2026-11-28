//go:build linux || darwin

package stdio

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// requestTimeout is the request timeout of these tests; the fake clock moves past it, nothing sleeps.
const requestTimeout = 7 * time.Second

// timeoutAnswerFor5 is the relay's timeout answer to a request with id 5 that is no tools/call,
// pinned byte for byte: the stdio bridge answers exactly as the relay does (ADR-0018 §7).
const timeoutAnswerFor5 = `{"error":{"code":-32603,"data":{"upstreamTimeout":true},"message":"The upstream MCP server did not answer in time; try again later, or ask your operator."},"id":5,"jsonrpc":"2.0"}`

// timed arms the request timeout on b, before its first request.
func timed(b *bridgeHarness) *bridgeHarness {
	b.bridge.c.RequestTimeout = requestTimeout
	return b
}

// expire moves the fake clock past the request timeout once the request's timer is armed.
func (b *bridgeHarness) expire(t *testing.T) {
	t.Helper()
	eventually(t, "the request timeout to be armed", func() bool { return b.clk.armedAt(requestTimeout) })
	b.clk.Advance(requestTimeout)
}

func (b *bridgeHarness) loggedTimeouts() int {
	return len(b.log.with("upstream did not answer in time"))
}

func TestARequestTheUpstreamNeverAnswersGetsTheRelaysTimeoutAnswerAsItsLastEvent(t *testing.T) {
	for _, era := range []struct {
		name string
		new  func(*testing.T, func(*Config)) *bridgeHarness
		post func(*testing.T, *bridgeHarness, string, string) *http.Response // (b, session, body)
		hold string
		echo string
	}{
		{"legacy", newBridge,
			func(t *testing.T, b *bridgeHarness, sid, body string) *http.Response {
				return b.post(t, "alice", sid, body)
			},
			`{"jsonrpc":"2.0","id":5,"method":"hold"}`, `{"jsonrpc":"2.0","id":6,"method":"echo","params":{"x":1}}`},
		{"modern", newModernBridge,
			func(t *testing.T, b *bridgeHarness, _, body string) *http.Response { return b.modern(t, "alice", body) },
			modernBody(`5`, "hold", "", ""), modernBody(`6`, "echo", "", `"x":1`)},
	} {
		t.Run(era.name, func(t *testing.T) {
			b := timed(era.new(t, nil))
			sid := ""
			if era.name == "legacy" {
				sid = b.initialize(t, "alice")
			}
			ev := eventsOf(t, era.post(t, b, sid, era.hold))
			b.expire(t)
			if got := ev.all(); len(got) != 1 || got[0] != timeoutAnswerFor5 {
				t.Fatalf("events %q, want exactly the relay's timeout answer, then the stream's end", got)
			}
			if n := b.loggedTimeouts(); n != 1 {
				t.Fatalf("%d timeouts logged, want 1", n)
			}
			// The process was not stopped: it serves the next request of its session or user.
			if got := readEvents(t, era.post(t, b, sid, era.echo)); len(got) != 1 || !strings.Contains(got[0], `"x":1`) {
				t.Fatalf("after the timeout, echo got %q", got)
			}
			if n := len(b.log.with("stopping upstream process")); n != 0 {
				t.Fatalf("%d processes stopped, want none", n)
			}
			if era.name == "modern" { // told, as when the client leaves (2026-07-28 cancellation)
				if ids := b.awaitUpstreamCancellation(t); len(ids) != 1 || ids[0] == "5" {
					t.Fatalf("upstream saw cancellations %q; want one, under the proxy's id", ids)
				}
			}
			// The late answer is one for no waiting request: it reaches no stream.
			release := `{"jsonrpc":"2.0","id":7,"method":"release"}`
			if era.name == "modern" {
				release = modernBody(`7`, "release", "", "")
			}
			readEvents(t, era.post(t, b, sid, release))
			eventually(t, "the late answer to be dropped", func() bool {
				return len(b.log.with("upstream response for no waiting request")) == 1
			})
		})
	}
}

func TestAnAnswerThatStartsInTimeIsNotCutByTheRequestTimeout(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		b := timed(newBridge(t, nil))
		sid := b.initialize(t, "alice")
		ev := eventsOf(t, b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":5,"method":"ask"}`))
		ask, _ := ev.next() // the upstream's first message: a request to the client
		if !strings.Contains(ask, `"sampling/createMessage"`) {
			t.Fatalf("first event %s, want the upstream's request", ask)
		}
		b.clk.Advance(2 * requestTimeout)
		res := b.post(t, "alice", sid, `{"jsonrpc":"2.0","id":"srv-1","result":{"ok":true}}`)
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("client's answer: status %d", res.StatusCode)
		}
		if got := ev.all(); len(got) != 1 || !strings.Contains(got[0], `"id":5`) || !strings.Contains(got[0], `"ok":true`) {
			t.Fatalf("after the timeout passed, events %q, want the upstream's answer to 5", got)
		}
		if n := b.loggedTimeouts(); n != 0 {
			t.Fatalf("%d timeouts logged, want none", n)
		}
	})
	t.Run("modern", func(t *testing.T) {
		b := timed(newModernBridge(t, nil))
		ev := eventsOf(t, b.modern(t, "alice", modernBody(`5`, "progresshold", `"progressToken":"p"`, "")))
		if got, _ := ev.next(); !strings.Contains(got, "notifications/progress") {
			t.Fatalf("first event %s, want the progress notification", got)
		}
		b.clk.Advance(2 * requestTimeout)
		readEvents(t, b.modern(t, "alice", modernBody(`6`, "release", "", "")))
		if got := ev.all(); len(got) != 1 || !strings.Contains(got[0], `"id":5`) || !strings.Contains(got[0], `"released"`) {
			t.Fatalf("after the timeout passed, events %q, want the upstream's answer to 5", got)
		}
		if n := b.loggedTimeouts(); n != 0 {
			t.Fatalf("%d timeouts logged, want none", n)
		}
	})
}

func TestAQuietSubscriptionOutlivesTheRequestTimeout(t *testing.T) {
	b := timed(newModernBridge(t, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ev := b.listenModern(t, ctx, `"L"`)
	b.clk.Advance(2 * requestTimeout)
	readEvents(t, b.modern(t, "alice", modernBody(`1`, "notify", "", "")))
	if got, _ := ev.next(); !strings.Contains(got, "notifications/tools/list_changed") {
		t.Fatalf("after the timeout passed, the subscription got %s, want its notification", got)
	}
	if n := b.loggedTimeouts(); n != 0 {
		t.Fatalf("%d timeouts logged, want none", n)
	}
}

func TestASubscriptionsFirstAnswerIsNeverTimed(t *testing.T) {
	// The acknowledgement normally comes at once; a subscription is not timed even before it.
	c := newFakeClock()
	if f := awaitFirstAnswer(c, requestTimeout, "subscriptions/listen"); f.elapsed() != nil || len(c.timers) != 0 {
		t.Fatal("subscriptions/listen is timed")
	}
	if f := awaitFirstAnswer(c, requestTimeout, "tools/call"); f.elapsed() == nil || !c.armedAt(requestTimeout) {
		t.Fatal("tools/call is not timed")
	}
	if f := awaitFirstAnswer(c, 0, "tools/call"); f.elapsed() != nil {
		t.Fatal("a zero timeout times a request")
	}
}

func TestALegacyInitializeThatTimesOutGetsPlainJSONAndNoSession(t *testing.T) {
	b := timed(newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=hold"} }))
	type answered struct {
		res *http.Response
		err error
	}
	done := make(chan answered, 1)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, b.srv.URL, strings.NewReader(initialize))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	setHeaders(req.Header, "alice", "")
	go func() { res, err := b.srv.Client().Do(req); done <- answered{res, err} }()
	b.expire(t)
	a := <-done
	if a.err != nil {
		t.Fatal(a.err)
	}
	res := a.res
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	const want = `{"error":{"code":-32603,"data":{"upstreamTimeout":true},"message":"The upstream MCP server did not answer in time; try again later, or ask your operator."},"id":0,"jsonrpc":"2.0"}`
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || body != want {
		t.Fatalf("status %d, Content-Type %q, body %s; want 200, JSON, the timeout answer", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	if sid := res.Header.Get(sessionHeader); sid != "" {
		t.Fatalf("session %q, want none", sid)
	}
	// It never initialized, so it has no session to serve: stopped as any initialize that failed.
	eventually(t, "the process to stop", func() bool { return b.stops("initialize_failed") == 1 })
}
