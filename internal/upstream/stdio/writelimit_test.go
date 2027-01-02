//go:build linux || darwin

package stdio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// writeLimit is the request timeout of the tests that let it pass in real time: the write to a
// process's stdin is timed by the real clock.
const writeLimit = 300 * time.Millisecond

// writeEra is what a test needs to send one era's requests.
type writeEra struct {
	name string
	new  func(*testing.T, func(*Config)) *bridgeHarness
}

var writeEras = []writeEra{{"legacy", newBridge}, {"modern", newModernBridge}}

// request is the body and headers of a request in the era, with meta's extra _meta members for 2026-07-28.
func (e writeEra) request(id, method, meta, params string) (body string, headers []string) {
	if e.name == "legacy" {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{` + params + `}}`, nil
	}
	body = modernBody(id, method, meta, params)
	return body, modernHeaders(body)
}

// start starts the era's process with limit as its request timeout, and returns how to send it a
// request.
func (e writeEra) start(t *testing.T, limit time.Duration) (*bridgeHarness, sender) {
	t.Helper()
	b := e.new(t, nil)
	b.bridge.c.RequestTimeout = limit
	sid := e.join(t, b, "alice")
	return b, func(id, method, params string) *httptest.ResponseRecorder {
		body, headers := e.request(id, method, "", params)
		return b.serveInTime("alice", sid, body, headers...)
	}
}

// sender sends a request of alice's with an id, a method and extra params.
type sender func(id, method, params string) *httptest.ResponseRecorder

// pause has the process read nothing more until resume.
func pause(t *testing.T, send sender) {
	t.Helper()
	if got := send(`"pause"`, "pauseread", "").Body.String(); !strings.Contains(got, `"paused"`) {
		t.Fatalf("pauseread got %q", got)
	}
}

func resume(p *Process) { _ = syscall.Kill(p.pid, syscall.SIGUSR1) }

// unread pauses the process and fills its stdin, so nothing more can be written to it.
func (b *bridgeHarness) unread(t *testing.T, send sender) *Process {
	t.Helper()
	pause(t, send)
	p := b.process(t)
	fillStdin(t, p)
	return p
}

// serveInTime is serve for a client that leaves at guard, so a request nothing else ends fails its
// test rather than hanging it. It leaves, without a deadline: byward answers a deadline as it does its own limit.
func (b *bridgeHarness) serveInTime(user, session, body string, header ...string) *httptest.ResponseRecorder {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer time.AfterFunc(guard, cancel).Stop()
	return b.serve(ctx, http.MethodPost, user, session, body, header...)
}

// A process that does not read its stdin holds up every request to it. Each gets the timeout answer
// in time, whether it waits for room in the pipe or for the message before it, and as nothing of it
// was written, the process goes on and is told of no cancellation (#1325).
func TestARequestTheProcessDoesNotReadGetsTheTimeoutAnswerAndTheProcessGoesOn(t *testing.T) {
	for _, era := range writeEras {
		for _, wait := range []struct {
			name string
			hold func(*testing.T, *bridgeHarness, sender) (release func())
		}{
			{"stdin full", func(t *testing.T, b *bridgeHarness, send sender) func() {
				p := b.unread(t, send)
				return func() { resume(p) }
			}},
			{"behind another message", func(t *testing.T, b *bridgeHarness, _ sender) func() {
				p := b.process(t)
				p.turn <- struct{}{} // white-box: as a write that waits for room holds it
				return func() { <-p.turn }
			}},
		} {
			t.Run(era.name+"/"+wait.name, func(t *testing.T) {
				b, send := era.start(t, writeLimit)
				release := wait.hold(t, b, send)
				if got := send(`5`, "hold", "").Body.String(); !strings.Contains(got, "data: "+timeoutAnswerFor5+"\n") {
					t.Fatalf("got %q, want the relay's timeout answer", got)
				}
				if n := b.loggedTimeouts(); n != 1 {
					t.Errorf("%d timeouts logged, want 1", n)
				} else if why := b.log.with("upstream did not answer in time")[0].attrs["reason"]; why != "the process did not read the request within 300ms" {
					t.Errorf("logged with reason %q, which does not tell it from a request read but not answered", why)
				}
				release()
				// Again if it times out: a process slow to wake may take longer than writeLimit to empty the pipe.
				eventually(t, "the process, reading again, to answer an echo", func() bool {
					return strings.Contains(send(`6`, "echo", `"x":1`).Body.String(), `"x":1`)
				})
				if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
					t.Errorf("stops %v, want none", stops)
				}
				if era.name == "modern" {
					if ids := b.upstreamCancellations(t); len(ids) != 0 {
						t.Errorf("upstream saw cancellations %q of a request it never got", ids)
					}
				}
			})
		}
	}
}

// A request that times out when a part of it is written breaks the framing for every message after
// it, so the process is stopped, and its other requests fail as for an exited process.
func TestARequestThatTimesOutPartlyWrittenStopsTheProcess(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, writeLimit)
			other := make(chan string, 1)
			go func() { other <- send(`1`, "hold", "").Body.String() }()
			p := b.process(t)
			b.saidOnStderr(t, "holding")
			pause(t, send)
			if got := send(`5`, "echo", bigParam()).Body.String(); !strings.Contains(got, "data: "+timeoutAnswerFor5+"\n") {
				t.Fatalf("got %q, want the relay's timeout answer", got)
			}
			if n := b.stops("partial_write"); n != 1 {
				t.Fatalf("stops %v, want one, for the partial write", b.log.with("stopping upstream process"))
			}
			resume(p) // its stdin is closed: it exits
			if got := <-other; !strings.Contains(got, "upstream process exited") {
				t.Fatalf("the other request got %q, want the answer for an exited process", got)
			}
		})
	}
}

// A client that leaves while its message is being written costs no one else the process: it is let go
// at once, and the rest of its message is written once the process reads on. A 2026-07-28 upstream,
// which then has the whole request, is told that it is cancelled.
func TestAClientThatLeavesWhileItsMessageIsWrittenDoesNotStopTheProcess(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, time.Hour)
			p := b.process(t)
			pause(t, send)
			b.leave(t, era, "hold", bigParam(), func() { waitUntilStdinIsNotWritable(t, p) })
			if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
				t.Fatalf("stops %v, want none", stops)
			}
			if len(p.turn) != 1 {
				t.Error("another message may be written before the rest of the cut one")
			}
			resume(p)
			b.saidOnStderr(t, "holding") // it got the cut request whole
			if got := send(`6`, "echo", `"x":1`).Body.String(); !strings.Contains(got, `"x":1`) {
				t.Fatalf("another request, after the cut one, got %q", got)
			}
			if era.name == "modern" {
				if ids := b.awaitUpstreamCancellation(t); len(ids) != 1 {
					t.Errorf("upstream saw cancellations %q, want one, of the request whose client left", ids)
				}
			}
		})
	}
}

// A client that leaves when only its message's newline is left to write does not stop the process either, and
// the message counts as traffic once it is written.
func TestAMessageWhoseNewlineAloneIsLeftWhenItsClientLeavesIsFinished(t *testing.T) {
	h, p, size, _ := stdinFullButOnePage(t)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	sent := make(chan error, 1)
	go func() { sent <- sendWithin(ctx, p, time.Hour, bytes.Repeat([]byte("m"), size), nil) }()
	waitUntilStdinIsNotWritable(t, p)
	h.clk.Advance(time.Minute)
	leave()
	if err := <-sent; !errors.Is(err, context.Canceled) {
		t.Fatalf("sendWithin = %v, want context.Canceled", err)
	}
	resume(p)
	eventually(t, "the newline to be written", func() bool { return len(p.turn) == 0 })
	if stops := h.log.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stops %v, want none", stops)
	}
	if got, want := p.lastTraffic(), h.clk.Now(); !got.Equal(want) {
		t.Errorf("last traffic %v, want %v, when the message was written", got, want)
	}
}

// A client's message counts as traffic, which keeps a process from being stopped as idle, whatever it answers.
func TestAClientsMessageCountsAsTraffic(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=block"} }) // it writes nothing
	p := h.get(t, "s1", alice)
	h.clk.Advance(time.Minute)
	if err := sendWithin(context.Background(), p, time.Hour, []byte(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if got, want := p.lastTraffic(), h.clk.Now(); !got.Equal(want) {
		t.Errorf("last traffic %v, want %v, when the message was written", got, want)
	}
}

// What a client that left had begun to send has the request timeout to be written, counted from its start.
func TestAMessageLeftPartlyWrittenStopsTheProcessWhenTheRequestTimeoutPasses(t *testing.T) {
	const limit = 3 * time.Second
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, limit)
			p := b.process(t)
			pause(t, send)
			b.leave(t, era, "echo", bigParam(), func() {
				waitUntilStdinIsNotWritable(t, p)
				time.Sleep(limit / 2)
			})
			left := time.Now()
			if n := b.stops("partial_write"); n != 0 {
				t.Fatal("stopped when its client left, want only once the request timeout passes")
			}
			eventually(t, "the process to be stopped", func() bool { return b.stops("partial_write") == 1 })
			if took := time.Since(left); took >= limit {
				t.Errorf("stopped %v after its client left, want the half of the request timeout that was left, %v", took, limit/2)
			}
		})
	}
}

// A client that leaves before anything of its message is written takes it along: the process never gets it.
func TestAMessageWhoseClientLeavesBeforeItIsWrittenIsNeverSent(t *testing.T) {
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, time.Hour)
			p := b.unread(t, send)
			// A pauseread the process got would keep it from reading the echo.
			b.leave(t, era, "pauseread", "", func() {
				eventually(t, "the request to wait for room in the pipe", func() bool { return len(p.turn) == 1 })
			})
			resume(p)
			if got := send(`6`, "echo", `"x":1`).Body.String(); !strings.Contains(got, `"x":1`) {
				t.Fatalf("the next request got %q, want its echo: the process was sent the request whose client left", got)
			}
			if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
				t.Errorf("stops %v, want none", stops)
			}
			if era.name == "modern" {
				if ids := b.upstreamCancellations(t); len(ids) != 0 {
					t.Errorf("upstream saw cancellations %q of a request it never got", ids)
				}
			}
		})
	}
}

// A 404 tells a client, and a gateway, to send the message again in a new session: a process that exits with a
// part of it may have run it, so only a message of which nothing was written gets one (#1403).
func TestAMessageTheProcessHadAPartOfWhenItExitedIsNotAnsweredAsAnEndedSession(t *testing.T) {
	for _, c := range []struct {
		name, params string
		ready        func(*testing.T, *bridgeHarness, sender)
		cut          func(*testing.T, *Process)
		status       int
	}{
		{"a part written", bigParam(), func(t *testing.T, _ *bridgeHarness, send sender) { pause(t, send) }, waitUntilStdinIsNotWritable, http.StatusBadGateway},
		{"nothing written", "", func(t *testing.T, b *bridgeHarness, send sender) { b.unread(t, send) }, func(t *testing.T, p *Process) {
			eventually(t, "the request to wait for room in the pipe", func() bool { return len(p.turn) == 1 })
		}, http.StatusNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, send := writeEras[0].start(t, time.Hour)
			p := b.process(t)
			c.ready(t, b, send)
			got := make(chan *httptest.ResponseRecorder, 1)
			go func() { got <- send(`5`, "echo", c.params) }()
			c.cut(t, p)
			if err := syscall.Kill(p.pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			if w := <-got; w.Code != c.status {
				t.Fatalf("answered %d %q, want %d", w.Code, w.Body, c.status)
			}
			if w := send(`6`, "echo", ""); w.Code != http.StatusNotFound {
				t.Errorf("the next request got %d %q, want 404: its client then starts a new session", w.Code, w.Body)
			}
		})
	}
}

// leave sends a request whose client leaves once when returns. It returns once the bridge has let the client go.
func (b *bridgeHarness) leave(t *testing.T, era writeEra, method, params string, when func()) {
	t.Helper()
	session := ""
	if era.name == "legacy" {
		session = b.session()
	}
	body, headers := era.request(`5`, method, "", params)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left := make(chan struct{})
	go func() {
		defer close(left)
		b.serve(ctx, http.MethodPost, "alice", session, body, headers...)
	}()
	when()
	cancel()
	select {
	case <-left:
	case <-time.After(guard):
		t.Fatal("the request is still held after its client left")
	}
}

// session is the ID of the one MCP session.
func (b *bridgeHarness) session() (id string) {
	b.bridge.mu.Lock()
	defer b.bridge.mu.Unlock()
	for id = range b.bridge.sessions {
	}
	return id
}

func TestAnInitializeTheProcessDoesNotReadTimesOutAsPlainJSONWithoutASession(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=block"} })
	b.bridge.c.RequestTimeout = writeLimit
	w := b.serveInTime("alice", "", strings.Replace(initialize, `"params":{`, `"params":{`+bigParam()+`,`, 1))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get(sessionHeader) != "" || !strings.Contains(w.Body.String(), `"upstreamTimeout":true`) {
		t.Fatalf("status %d, headers %v, body %s; want 200, JSON, no session, the timeout answer", w.Code, w.Header(), w.Body)
	}
	if failed := b.log.with("initialize failed: no MCP session"); len(failed) != 1 || failed[0].attrs["reason"] != "upstream_timeout" {
		t.Errorf("initialize failures logged %v, want one, with reason upstream_timeout", failed)
	}
	if n := b.stops("partial_write"); n != 1 {
		t.Errorf("stops %v, want one, for the partial write", b.log.with("stopping upstream process"))
	}
}

// A message that gets no answer has the limit for its write alone, and so does a subscription, whose
// answer may stay away for good.
func TestAMessageWithoutATimedAnswerStopsWaitingToBeWrittenInTime(t *testing.T) {
	legacy, modern := writeEras[0], writeEras[1]
	const listen = `"notifications":{"toolsListChanged":true}`
	listenBody := modernBody(`"L"`, "subscriptions/listen", "", listen)
	for _, c := range []struct {
		name, body string
		era        writeEra
		status     int
		answer     string
	}{
		{"legacy notification", `{"jsonrpc":"2.0","method":"notifications/x"}`, legacy, http.StatusBadGateway, "upstream"},
		{"legacy answer", `{"jsonrpc":"2.0","id":"srv-9","result":{}}`, legacy, http.StatusBadGateway, "upstream"},
		{"modern notification", `{"jsonrpc":"2.0","method":"notifications/x","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, modern, http.StatusBadGateway, "upstream"},
		{"modern subscription", listenBody, modern, http.StatusOK, `"upstreamTimeout":true`},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, send := c.era.start(t, writeLimit)
			var headers []string
			session := ""
			if c.era.name == "legacy" {
				session = b.session()
			} else if c.status == http.StatusOK {
				headers = modernHeaders(c.body)
			}
			b.unread(t, send)
			w := b.serveInTime("alice", session, c.body, headers...)
			if w.Code != c.status || !strings.Contains(w.Body.String(), c.answer) {
				t.Fatalf("status %d, body %q; want %d with %q", w.Code, w.Body, c.status, c.answer)
			}
			if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
				t.Errorf("stops %v, want none: nothing was written", stops)
			}
		})
	}
}

// The gateway bounds a list by its request's context, which must end the wait for a turn too.
func TestTheRequestsEndEndsItsWaitForAnotherMessagesWrite(t *testing.T) {
	h := newHarness(t, nil)
	p := h.get(t, "s1", alice)
	p.turn <- struct{}{} // white-box: as a write that waits for room holds it
	defer func() { <-p.turn }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	sent := make(chan error, 1)
	go func() { sent <- p.Send(ctx, []byte("m")) }()
	select {
	case err := <-sent:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Send = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(guard):
		t.Fatal("Send still waits after its request ended")
	}
}

// One limit covers the write and the first answer: the time a request waited to be written is gone
// from the time its answer has.
func TestTheWaitToBeWrittenCountsTowardsTheRequestTimeout(t *testing.T) {
	const waited = 3 * time.Second
	for _, era := range writeEras {
		t.Run(era.name, func(t *testing.T) {
			b, send := era.start(t, requestTimeout)
			p := b.process(t)
			p.turn <- struct{}{} // white-box: the request waits its turn
			got := make(chan string, 1)
			go func() { got <- send(`5`, "hold", "").Body.String() }()
			eventually(t, "the request to be registered, its time running", func() bool { return b.held().inFlight > 0 })
			b.clk.Advance(waited)
			<-p.turn
			eventually(t, "the rest of the request timeout to be armed", func() bool { return b.clk.armedAt(requestTimeout - waited) })
			b.clk.Advance(requestTimeout - waited)
			if s := <-got; !strings.Contains(s, timeoutAnswerFor5) {
				t.Fatalf("got %q, want the relay's timeout answer", s)
			}
		})
	}
}

// Every ping gets an answer, which waits while the process does not read. A process that never reads
// them is stopped once too many wait, instead of filling byward's memory (#1283).
func TestAProcessThatReadsNoneOfItsAnswersIsStopped(t *testing.T) {
	b, send := writeEras[1].start(t, 0)
	got := make(chan string, 1)
	// More than the pipe holds and may wait together.
	n := 2*maxAnswers + pipeSize()/len(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	go func() { got <- send(`5`, "pingflood", fmt.Sprintf(`"n":%d`, n)).Body.String() }()
	eventually(t, "the process to be stopped", func() bool { return b.stops("stdin_unread") == 1 && b.clk.armedAt(DefaultKillGrace) })
	b.clk.Advance(DefaultKillGrace)
	if s := <-got; !strings.Contains(s, "upstream process exited") {
		t.Fatalf("its request got %q, want the answer for an exited process", s)
	}
}

// A process that reads its answers late, not never, keeps running.
func TestAProcessThatReadsItsAnswersLateKeepsRunning(t *testing.T) {
	b, send := writeEras[1].start(t, 0)
	p := b.unread(t, send)
	for range maxAnswers {
		p.pong([]byte(`1`))
	}
	resume(p)
	if got := send(`6`, "echo", `"x":1`).Body.String(); !strings.Contains(got, `"x":1`) {
		t.Fatalf("echo got %q", got)
	}
	if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stops %v, want none", stops)
	}
}

// Every kind of answer to the process's own requests waits in the one bounded queue, and few answers can
// be large, as each holds the id the process chose, so what waits is bounded in bytes too.
func TestEveryKindOfAnswerCountsTowardsTheLimit(t *testing.T) {
	ping, roots := []byte(keepalive), []byte(`{"jsonrpc":"2.0","id":1,"method":"roots/list"}`)
	for _, c := range []struct {
		name string
		n    int // as many as may wait
		add  func(*session)
	}{
		{"pongs", maxAnswers, func(s *session) { s.route(&parcel{msg: ping}) }},
		{"errors for questions no client takes", maxAnswers, func(s *session) { s.route(&parcel{msg: roots}) }},
		{"bytes", 1, func(s *session) { s.p.answer(bytes.Repeat([]byte("m"), maxAnswerBytes)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
			p := h.get(t, "s1", alice)
			p.turn <- struct{}{} // white-box: nothing can be written
			defer func() { <-p.turn }()
			s := &session{p: p, log: slog.New(h.log)}
			for range c.n {
				c.add(s)
			}
			if stops := h.log.with("stopping upstream process"); len(stops) != 0 {
				t.Fatalf("stops %v at the limit, want one only past it", stops)
			}
			c.add(s)
			if stops := h.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "stdin_unread" {
				t.Fatalf("stops %v, want one, with reason stdin_unread", stops)
			}
		})
	}
}

// A client causes cancellations at will, and the process may serve others too: past the limit they
// are dropped, and logged at most once a minute with a count, never a reason to stop it.
func TestCancellationsAProcessDoesNotReadAreDroppedAndDoNotStopIt(t *testing.T) {
	b, send := writeEras[1].start(t, 0)
	p := b.process(t)
	const extra = 5
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{}, maxCancellations+extra)
	for i := range maxCancellations + extra {
		body := modernBody(fmt.Sprint(i+100), "hold", "", "")
		go func() {
			b.serve(ctx, http.MethodPost, "alice", "", body, modernHeaders(body)...)
			ended <- struct{}{}
		}()
	}
	eventually(t, "the requests to be in flight", func() bool { return b.held().leases == maxCancellations+extra })
	all := fmt.Sprintf(`"result":%d`, maxCancellations+extra)
	eventually(t, "the process to have read every request", func() bool { return strings.Contains(send(`6`, "holds", "").Body.String(), all) })
	b.unread(t, send)
	cancel()
	for range maxCancellations + extra {
		<-ended
	}
	const dropped = "cancellation not sent: the upstream process does not read its stdin"
	if got := b.log.with(dropped); len(got) != 1 || got[0].attrs["reason"] != "cancellations_full" {
		t.Fatalf("logged %v, want one line, with reason cancellations_full", got)
	}
	b.clk.Advance(time.Minute)
	p.cancel([]byte(`{}`))
	if got := b.log.with(dropped); len(got) != 2 || fmt.Sprint(got[1].attrs["suppressed"]) != fmt.Sprint(extra-1) {
		t.Fatalf("logged %v, want a second line a minute later, counting %d", got, extra-1)
	}
	if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stops %v, want none", stops)
	}
	resume(p)
	if got := send(`7`, "echo", `"x":2`).Body.String(); !strings.Contains(got, `"x":2`) {
		t.Fatalf("once the process reads again, echo got %q", got)
	}
}

// Nothing of byward's own waits for a process that has ended, also when the first message was
// being written.
func TestWhatWaitsForAProcessGoesWithIt(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(*bridgeHarness, *Process)
	}{
		{"killed", func(_ *bridgeHarness, p *Process) { _ = syscall.Kill(p.pid, syscall.SIGKILL) }},
		{"stopped by byward", func(b *bridgeHarness, p *Process) {
			p.retire(stopIdle)
			resume(p)
			b.clk.Advance(DefaultKillGrace)
		}},
	} {
		t.Run(end.name, func(t *testing.T) {
			b, send := writeEras[1].start(t, 0)
			p := b.unread(t, send)
			for range 3 {
				p.answer([]byte(`{}`))
				p.cancel([]byte(`{}`))
			}
			eventually(t, "a message to be in its write", func() bool { return len(p.turn) == 1 })
			end.do(b, p)
			for name, o := range map[string]*outbox{"answers": p.answers, "cancellations": p.cancellations} {
				eventually(t, "the "+name+" to be gone and their writer to end", func() bool {
					o.mu.Lock()
					defer o.mu.Unlock()
					return len(o.waiting) == 0 && o.bytes == 0 && !o.writing
				})
			}
		})
	}
}

func TestAnOutboxRefusesAMessageByWhatAlreadyWaits(t *testing.T) {
	big := bytes.Repeat([]byte("m"), 101)
	for _, c := range []struct {
		name    string
		max     int
		bytes   int
		add     [][]byte
		refused int
	}{
		{"one message over the byte limit, alone", 10, 100, [][]byte{big}, 0},
		{"a message after one over the byte limit", 10, 100, [][]byte{big, []byte("m")}, 1},
		{"up to the byte limit, then one more", 10, 100, [][]byte{big[:99], big, []byte("m")}, 1},
		{"up to the count, then one more", 2, 0, [][]byte{big, big, big}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var refused, sent atomic.Int32
			o := &outbox{max: c.max, maxBytes: c.bytes, full: func() { refused.Add(1) }}
			release := make(chan struct{})
			for _, m := range c.add {
				o.add(func(context.Context, []byte) error { <-release; sent.Add(1); return nil }, m)
			}
			if got := int(refused.Load()); got != c.refused {
				t.Errorf("%d refused, want %d", got, c.refused)
			}
			close(release)
			eventually(t, "the rest to be sent", func() bool { return int(sent.Load()) == len(c.add)-c.refused })
		})
	}
}

// A message that waited too long is not written late.
func TestAnOutboxGivesEachMessageTheWriteTimeoutFromWhenItWasAdded(t *testing.T) {
	o := &outbox{max: 10, full: func() {}}
	first, second := make(chan struct{}), make(chan time.Time, 1)
	o.add(func(context.Context, []byte) error { <-first; return nil }, []byte("a"))
	before := time.Now()
	o.add(func(ctx context.Context, _ []byte) error { by, _ := ctx.Deadline(); second <- by; return nil }, []byte("b"))
	after := time.Now()
	time.Sleep(20 * time.Millisecond) // a deadline counted from the write would be later than after
	close(first)
	if by := <-second; by.Before(before.Add(writeTimeout)) || by.After(after.Add(writeTimeout)) {
		t.Errorf("deadline %v, want %v after it was added at %v", by, writeTimeout, before)
	}
}

// A cancellation goes into the pipe whole or not at all. Written before its newline, one that just fits
// would leave the newline waiting, and the time limit would stop a process that serves others.
func TestACancellationThatJustFitsThePipeDoesNotStopTheProcess(t *testing.T) {
	b, send := writeEras[1].start(t, 0)
	p := b.process(t)
	pause(t, send)
	size := fillStdin(t, p)
	resume(p)
	send(`6`, "echo", "") // the pipe is empty again
	pause(t, send)
	msg := []byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"byw-123"}}`)
	if _, err := p.stdin.Write(bytes.Repeat([]byte("\n"), size-len(msg))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeLimit) // for the outbox's 30 s
	defer cancel()
	if err := p.Send(ctx, msg); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Send = %v, want context.DeadlineExceeded: there is no room for the newline", err)
	}
	if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stops %v, want none", stops)
	}
	resume(p)
	if got := send(`8`, "echo", `"x":1`).Body.String(); !strings.Contains(got, `"x":1`) {
		t.Fatalf("once the process reads again, echo got %q", got)
	}
}

// pipeSize is at least what a pipe holds: 16 pages by default on Linux, at most 64 KiB on darwin.
func pipeSize() int {
	if runtime.GOOS == "darwin" {
		return 64 << 10
	}
	return 16 * os.Getpagesize()
}

// bigParam is a parameter four times what a pipe holds, so its write to a process that does not read
// stops partway, and small enough to be read and start its write well within a deadline, even under -race.
func bigParam() string { return `"pad":"` + strings.Repeat("a", 4*pipeSize()) + `"` }
