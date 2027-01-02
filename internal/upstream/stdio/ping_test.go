//go:build linux || darwin

package stdio

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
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
	b.signal(t, syscall.SIGUSR2)
}

// pinged is b as the bridge of a gateway resource's upstream, or of a direct resource's.
func pinged(b *bridgeHarness, gateway bool) *bridgeHarness {
	b.bridge.c.AnswerPings = gateway
	return b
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

// In direct mode byward answers a ping that a client stream was there for and could not deliver, as
// nothing else would.
func TestBywardAnswersAPingTheClientsStreamCannotDeliver(t *testing.T) {
	for name, lose := range map[string]func(*session, *stream){
		"its buffer is full": func(s *session, st *stream) {
			for range streamBuffer {
				st.out <- &parcel{msg: []byte(`{}`)}
			}
			s.route(&parcel{msg: []byte(keepalive)})
		},
		"the client left before it was written": func(s *session, st *stream) {
			s.route(&parcel{msg: []byte(keepalive)})
			s.clearListen(st, nil, "client_disconnected", false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
			st := newStream(nil)
			lose(&session{p: h.get(t, "s1", alice), log: slog.New(h.log), getStream: st}, st)
			h.saidOnStderr(t, "ping answered: "+pong)
		})
	}
}

// A ping counts as the first answer of the call it would have gone to, though byward answers it: a call
// that works in silence for longer than the request timeout completes, as in direct mode.
func TestAPingBywardAnswersEndsItsCallsWaitForAFirstAnswer(t *testing.T) {
	b := timed(pinged(newBridge(t, nil), true))
	a := asking{t, b, b.initialize(t, "alice")}
	call := a.open("one", "hold")
	b.saidOnStderr(t, "holding")
	b.awaitTimed(t)
	b.ping(t)
	eventually(t, "the call to be timed no more", func() bool { return !b.clk.armedAt(requestTimeout) })
	b.clk.Advance(2 * requestTimeout)
	a.open("two", "release")
	a.next("the call, released", call, `{"jsonrpc":"2.0","id":"one","result":"released"}`)
	if n := b.loggedTimeouts(); n != 0 {
		t.Errorf("%d timeouts logged, want none", n)
	}
}

// A ping byward answers ends the wait of one call alone, the one it would have gone to: the oldest whose
// user has no question open. A newer call is still timed. The older one is then as any call whose answer
// has started: no longer timed, it ends with its session at the latest.
func TestAPingBywardAnswersLeavesOtherCallsTimed(t *testing.T) {
	b := timed(pinged(newBridge(t, nil), true))
	a := asking{t, b, b.initialize(t, "alice")}
	asked := a.open("asked", "ask")
	a.next("the asking call", asked, question(1))
	const apart = time.Second
	older := a.open("older", "hold")
	b.awaitTimed(t)
	b.clk.Advance(apart)
	newer := a.open("newer", "hold")
	b.awaitTimed(t)
	b.ping(t)
	eventually(t, "the older call to be timed no more", func() bool { return !b.clk.armedAt(requestTimeout - apart) })
	b.clk.Advance(requestTimeout)
	if got, _ := newer.next(); !strings.Contains(got, `"upstreamTimeout":true`) {
		t.Fatalf("the newer call got %q, want the timeout answer", got)
	}
	b.clk.Advance(2 * requestTimeout)
	if n := b.loggedTimeouts(); n != 1 {
		t.Fatalf("%d timeouts logged, want the newer call's alone", n)
	}
	b.endSession(t, a.s)
	if got, _ := older.next(); !strings.Contains(got, "upstream process exited") {
		t.Errorf("the older call got %q as its session ended, want an error", got)
	}
}

// Pings that a call has not read yet do not hold up the messages after them: its handler may still be
// sending the call to a process that reads nothing.
func TestPingsNoCallHasReadYetDoNotBlockTheSession(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
	s := &session{p: h.get(t, "s1", alice), log: slog.New(h.log), posts: []*stream{newStream(json.RawMessage(`1`))}, answerPings: true}
	routed := make(chan struct{})
	go func() {
		defer close(routed)
		for range 2 {
			s.route(&parcel{msg: []byte(keepalive)})
		}
	}()
	select {
	case <-routed:
	case <-time.After(guard):
		t.Fatal("the second ping blocks the session's messages")
	}
}

// A client's answer to a ping is a message to the process, so it is traffic, unlike byward's own.
func TestAClientsAnswerToAPingIsTraffic(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	p := b.process(t)
	b.clk.Advance(time.Minute)
	if res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"keepalive","result":{}}`); res.StatusCode != http.StatusAccepted {
		t.Fatalf("the client's answer: status %d, want 202", res.StatusCode)
	}
	if got, want := p.lastTraffic(), b.clk.Now(); !got.Equal(want) {
		t.Errorf("last traffic at %v, want %v", got, want)
	}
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
