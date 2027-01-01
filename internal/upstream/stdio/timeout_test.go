//go:build linux || darwin

package stdio

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// awaitTimed waits until a request's timer is armed, now: it is only once the request is sent.
func (b *bridgeHarness) awaitTimed(t *testing.T) {
	t.Helper()
	eventually(t, "the request timeout to be armed", func() bool { return b.clk.armedAt(requestTimeout) })
}

// expire moves the fake clock past the request timeout once the request's timer is armed.
func (b *bridgeHarness) expire(t *testing.T) {
	t.Helper()
	b.awaitTimed(t)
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
			if why := b.log.with("upstream did not answer in time")[0].attrs["reason"]; why != "no answer within 7s" {
				t.Errorf("logged with reason %q", why)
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
	// The upstream holds the subscription without even acknowledging it: nothing comes, and still a
	// subscription is no slow answer, so it is not timed.
	b := timed(newModernBridge(t, nil))
	ev := eventsOf(t, b.modern(t, "alice", modernBody(`"L"`, "subscriptions/listen", "", `"tag":"holdack","notifications":{"toolsListChanged":true}`)))
	b.saidOnStderr(t, "holding listen")
	// A whole request after the listen was sent: a timer the listen armed would be armed by now.
	readEvents(t, b.modern(t, "alice", modernBody(`1`, "echo", "", "")))
	b.clk.Advance(2 * requestTimeout)
	readEvents(t, b.modern(t, "alice", modernBody(`2`, "release", "", "")))
	if got := ev.all(); len(got) != 1 || !strings.Contains(got[0], `"released"`) {
		t.Fatalf("after the timeout passed, the subscription got %q, want only the upstream's own answer", got)
	}
	if n := b.loggedTimeouts(); n != 0 {
		t.Fatalf("%d timeouts logged, want none", n)
	}
}

func TestASubscriptionsFirstAnswerIsNeverTimed(t *testing.T) {
	// The acknowledgement normally comes at once; a subscription is not timed even before it.
	c := newFakeClock()
	if f := awaitFirstAnswer(c, c.Now(), requestTimeout, "subscriptions/listen"); f.elapsed() != nil || len(c.timers) != 0 {
		t.Fatal("subscriptions/listen is timed")
	}
	if f := awaitFirstAnswer(c, c.Now(), requestTimeout, "tools/call"); f.elapsed() == nil || !c.armedAt(requestTimeout) {
		t.Fatal("tools/call is not timed")
	}
	if f := awaitFirstAnswer(c, c.Now(), 0, "tools/call"); f.elapsed() != nil {
		t.Fatal("a zero timeout times a request")
	}
}

func TestALegacyInitializeThatTimesOutGetsPlainJSONAndNoSession(t *testing.T) {
	b := timed(newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=hold"} }))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- b.serve(context.Background(), http.MethodPost, "alice", "", initialize) }()
	b.expire(t)
	rec := <-done
	res, body := rec.Result(), rec.Body.String()
	const want = `{"error":{"code":-32603,"data":{"upstreamTimeout":true},"message":"The upstream MCP server did not answer in time; try again later, or ask your operator."},"id":0,"jsonrpc":"2.0"}`
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || body != want {
		t.Fatalf("status %d, Content-Type %q, body %s; want 200, JSON, the timeout answer", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	if sid := res.Header.Get(sessionHeader); sid != "" {
		t.Fatalf("session %q, want none", sid)
	}
	// It never initialized, so it has no session to serve: stopped as any initialize that failed.
	eventually(t, "the process to stop", func() bool { return b.stops("initialize_failed") == 1 })
	// Logged with its cause, never as a client that went away.
	if failed := b.log.with("initialize failed: no MCP session"); len(failed) != 1 || failed[0].attrs["reason"] != "upstream_timeout" {
		t.Fatalf("initialize failures logged %v, want one, with reason upstream_timeout", failed)
	}
}

func TestATimedOutToolCallGetsAToolResultWithIsError(t *testing.T) {
	for era, call := range map[string]func(t *testing.T) (*bridgeHarness, *http.Response){
		"legacy": func(t *testing.T) (*bridgeHarness, *http.Response) {
			b := timed(newBridge(t, nil))
			return b, b.post(t, "alice", b.initialize(t, "alice"), `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
		},
		"modern": func(t *testing.T) (*bridgeHarness, *http.Response) {
			b := timed(newModernBridge(t, nil))
			return b, b.modern(t, "alice", modernBody(`5`, "tools/call", "", `"name":"slow","arguments":{}`))
		},
	} {
		t.Run(era, func(t *testing.T) {
			b, res := call(t)
			ev := eventsOf(t, res)
			b.expire(t)
			const want = `{"id":5,"jsonrpc":"2.0","result":{"content":[{"text":"The upstream MCP server did not answer in time; the call may have run: check before calling again, or ask your operator.","type":"text"}],"isError":true,"resultType":"complete"}}`
			if got := ev.all(); len(got) != 1 || got[0] != want {
				t.Fatalf("events %q, want the relay's tool result with isError: the model reads it", got)
			}
		})
	}
}

// firedClock's timer has fired already: Stop reports false, and its callback runs when the test
// says, as a real timer's runs on its own goroutine, possibly after the first answer arrived.
type firedClock struct{ callback func() }

func (c *firedClock) Now() time.Time { return time.Time{} }
func (c *firedClock) AfterFunc(_ time.Duration, f func()) Timer {
	c.callback = f
	return firedTimer{f} // stdio_test.go's: Stop reports false
}

func TestATimeoutFiringAsTheFirstAnswerArrivesNeitherPanicsNorAnswers(t *testing.T) {
	c := &firedClock{}
	f := awaitFirstAnswer(c, c.Now(), requestTimeout, "tools/call")
	f.arrived()
	c.callback() // the timer's own goroutine, late: it must not close what arrived cleared
	if f.elapsed() != nil {
		t.Fatal("the request still waits for its timeout after its first answer arrived")
	}
}
