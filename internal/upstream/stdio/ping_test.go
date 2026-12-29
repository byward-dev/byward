//go:build linux || darwin

package stdio

import (
	"context"
	"log/slog"
	"net/http"
	"syscall"
	"testing"
	"time"
)

const (
	keepalive = `{"jsonrpc":"2.0","id":"keepalive","method":"ping"}`
	pong      = `{"id":"keepalive","jsonrpc":"2.0","result":{}}`
)

// ping has the fake upstream ping its client, without any message to it.
func (b *bridgeHarness) ping(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(b.process(t).PID(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
}

// pinged is b as the bridge of a gateway resource's upstream, or of a direct resource's.
func pinged(b *bridgeHarness, gateway bool) *bridgeHarness {
	b.bridge.c.AnswerPings = gateway
	return b
}

// process is the harness's one session's process.
func (b *bridgeHarness) process(t *testing.T) *Process {
	t.Helper()
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	if len(b.bridge.sessions) != 1 {
		t.Fatalf("%d sessions, want 1", len(b.bridge.sessions))
	}
	for _, s := range b.bridge.sessions {
		return s.p
	}
	return nil
}

// byward answers a ping itself when no client could answer it in time: any ping of a gateway
// resource's upstream, whose core reads no stream of a call that waits for its user, and one that no
// client stream can take. An upstream that sends keep-alives exited on it before (#1272).
func TestBywardAnswersAPingNoClientCouldAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gateway bool
		open    string // the method of the request in flight; "" for none
	}{
		{"in a gateway resource, while a call waits for its user", true, "ask"},
		{"in a gateway resource, while a call runs", true, "hold"},
		{"in a gateway resource, nothing in flight", true, ""},
		{"in direct mode, nothing in flight and no GET stream", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := pinged(newBridge(t, nil), tc.gateway)
			a := asking{t, b, b.initialize(t, "alice")}
			var call *events
			if tc.open != "" {
				call = a.open("one", tc.open)
			}
			switch tc.open {
			case "ask":
				a.next("the call", call, question(1))
			case "hold":
				b.saidOnStderr(t, "holding")
			}
			b.ping(t)
			b.saidOnStderr(t, "ping answered: "+pong)
			switch tc.open { // the call's stream never carried the ping
			case "ask":
				a.answer(1)
				a.next("the call, answered", call, result("one", 1))
			case "hold":
				a.open("two", "release")
				a.next("the call, released", call, `{"jsonrpc":"2.0","id":"one","result":"released"}`)
			}
			if w := b.log.warnings(); len(w) != 0 {
				t.Errorf("warnings %v, want none", w)
			}
		})
	}
}

// A ping for a client stream whose buffer is full is answered by byward, as nothing else would.
func TestBywardAnswersAPingAFullStreamCannotTake(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
	st := newStream(nil)
	for range streamBuffer {
		st.out <- []byte(`{}`)
	}
	s := &session{p: h.get(t, "s1", alice), log: slog.New(h.log), getStream: st}
	s.route([]byte(keepalive))
	h.saidOnStderr(t, "ping answered: "+pong)
}

// In direct mode a ping that a client can answer reaches it, and byward adds no answer of its own.
func TestInDirectModeAPingReachesTheClientOnItsGETStream(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	get := b.listen(t, context.Background(), s)
	b.ping(t)
	if got, _ := get.next(); got != keepalive {
		t.Fatalf("the GET stream got %q, want the ping", got)
	}
	const answer = `{"jsonrpc":"2.0","id":"keepalive","result":{"from":"the client"}}`
	if res := b.post(t, "alice", s, answer); res.StatusCode != http.StatusAccepted {
		t.Fatalf("the client's answer: status %d, want 202", res.StatusCode)
	}
	b.saidOnStderr(t, "ping answered: "+answer)
	for _, rec := range b.log.with("upstream stderr") {
		if rec.attrs["line"] == "ping answered: "+pong {
			t.Error("byward answered the ping too")
		}
	}
}

// Neither a ping byward answers nor that answer is traffic: an upstream that sends keep-alives still
// idles out, by byward's timeout.
func TestAnUpstreamThatOnlyPingsIdlesOut(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gateway bool
	}{{"in a gateway resource", true}, {"in direct mode", false}} {
		t.Run(tc.name, func(t *testing.T) {
			b := pinged(newBridge(t, nil), tc.gateway)
			b.initialize(t, "alice")
			p := b.process(t)
			eventually(t, "the idle timer to run", func() bool { return b.clk.armedAt(DefaultIdleTimeout) }) // the initialize let go of the process
			b.clk.Advance(DefaultIdleTimeout - time.Minute)
			b.ping(t)
			b.saidOnStderr(t, "ping answered: "+pong)
			b.clk.Advance(time.Minute) // the idle timeout since the initialize
			if stops := b.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "idle" {
				t.Fatalf("stop records = %v, want one with reason=idle", stops)
			}
			waitDone(t, p)
		})
	}
}

// A process whose call waits for its user is in use: it does not idle out, its pings no traffic or not.
func TestAnUpstreamThatPingsWhileItsCallWaitsForItsUserIsNotEndedAsIdle(t *testing.T) {
	b := pinged(newBridge(t, nil), true)
	a := asking{t, b, b.initialize(t, "alice")}
	call := a.open("one", "ask")
	a.next("the call", call, question(1))
	for range 2 {
		b.ping(t)
		b.clk.Advance(DefaultIdleTimeout)
	}
	b.saidOnStderr(t, "ping answered: "+pong)
	a.answer(1)
	a.next("the call, answered", call, result("one", 1))
	if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
		t.Errorf("stop records = %v, want none", stops)
	}
}

// Only a ping is no traffic, and only as the upstream's request: what merely holds the word is.
func TestOnlyAPingRequestIsNoTraffic(t *testing.T) {
	for msg, want := range map[string]bool{
		keepalive: false,
		`{"id":7, "method" : "ping", "params":{}, "jsonrpc":"2.0"}`: false,
		`{"jsonrpc":"2.0","method":"ping"}`:                         true, // a notification: nothing to answer
		`{"jsonrpc":"2.0","id":1,"result":{"method":"ping"}}`:       true,
		`{"jsonrpc":"2.0","id":1,"method":"roots/list"}`:            true,
		`a line with "ping" that is no JSON-RPC`:                    true,
	} {
		if got := countsAsTraffic([]byte(msg)); got != want {
			t.Errorf("countsAsTraffic(%s) = %v, want %v", msg, got, want)
		}
	}
}
