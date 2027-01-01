//go:build linux || darwin

package stdio

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

const userHeader = "X-Test-User" // the bridge harness's stand-in for the signed-in user

type bridgeHarness struct {
	*harness
	bridge *Bridge
	srv    *httptest.Server
}

// newBridge serves the fake upstream in its JSON-RPC mode through a Bridge. The user is taken
// from userHeader: "alice", "bob", or "app", an app-only caller with alice's subject.
func newBridge(t *testing.T, edit func(*Config)) *bridgeHarness {
	t.Helper()
	h := newHarness(t, func(c *Config) {
		c.Command = []string{fakeBin, "-mcp"}
		if edit != nil {
			edit(c)
		}
	})
	app := alice
	app.PrincipalType = "client"
	users := map[string]Identity{"alice": alice, "bob": bob, "app": app}
	b := NewBridge(BridgeConfig{Manager: h.m, Log: slog.New(h.log), Identity: func(r *http.Request) (Identity, bool) {
		id, ok := users[r.Header.Get(userHeader)]
		return id, ok
	}})
	h.bridged = true
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	return &bridgeHarness{harness: h, bridge: b, srv: srv}
}

// emptyValue, given to do as a header value, sends that header present but empty.
const emptyValue = "\x00empty"

// setHeaders sets a request's header pairs as do sends them ("" sends none, emptyValue sends it
// empty; a name given twice is sent twice), then its user and, if not "", its MCP session.
func setHeaders(h http.Header, user, session string, header ...string) {
	for i := 0; i+1 < len(header); i += 2 {
		switch v := header[i+1]; v {
		case "":
		case emptyValue:
			h.Add(header[i], "")
		default:
			h.Add(header[i], v)
		}
	}
	if user != "" {
		h.Set(userHeader, user)
	}
	if session != "" {
		h.Set(sessionHeader, session)
	}
}

// serve sends one request with ctx straight to the bridge, as do sends it over HTTP, and returns
// what the bridge answered. A test server's client never hands its context to the handler, so this
// is how a request carries a cancel cause (the proxy shutting down) to the bridge.
func (b *bridgeHarness) serve(ctx context.Context, method, user, session, body string, header ...string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	b.bridge.ServeHTTP(w, b.request(ctx, method, user, session, body, header...))
	return w
}

// request is the in-process request serve sends.
func (b *bridgeHarness) request(ctx context.Context, method, user, session, body string, header ...string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, "/", strings.NewReader(body))
	r.Header.Set("Accept", "application/json, text/event-stream")
	setHeaders(r.Header, user, session, header...)
	return r
}

// do sends one request; header holds extra name/value pairs, sent in order (a name given twice is
// sent twice): "" sends none, emptyValue sends it empty.
func (b *bridgeHarness) do(t *testing.T, ctx context.Context, method, user, session, body string, header ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, b.srv.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	setHeaders(req.Header, user, session, header...)
	res, err := b.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func (b *bridgeHarness) post(t *testing.T, user, session, body string) *http.Response {
	t.Helper()
	return b.do(t, context.Background(), http.MethodPost, user, session, body)
}

const initialize = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`

// initialize starts a session for user and returns its ID.
func (b *bridgeHarness) initialize(t *testing.T, user string) string {
	t.Helper()
	res := b.post(t, user, "", initialize)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initialize: status %d", res.StatusCode)
	}
	events := readEvents(t, res)
	if len(events) != 1 || !strings.Contains(events[0], `"result":`) {
		t.Fatalf("initialize events = %q", events)
	}
	return res.Header.Get(sessionHeader)
}

// events reads SSE data lines one at a time and counts comment lines (keep-alives).
type events struct {
	t        *testing.T
	ch       chan string
	err      error        // what cut the stream off, nil at its end; read once ch is closed
	comments atomic.Int64 // comment lines seen, which a client ignores: keep-alives
}

func eventsOf(t *testing.T, res *http.Response) *events {
	t.Helper()
	if ct := res.Header.Get("Content-Type"); ct != "text/event-stream" {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		t.Fatalf("Content-Type = %q, want text/event-stream; status %d, body %q", ct, res.StatusCode, body)
	}
	if v := res.Header.Get("X-Accel-Buffering"); v != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no: a buffering reverse proxy would hold the stream back", v)
	}
	e := &events{t: t, ch: make(chan string, 64)}
	go func() {
		defer close(e.ch)
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), ":") {
				e.comments.Add(1) // counted before any later event is delivered
			} else if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				e.ch <- d
			}
		}
		e.err = sc.Err()
	}()
	return e
}

// next returns the next event; ok is false once the stream has ended.
func (e *events) next() (data string, ok bool) {
	e.t.Helper()
	select {
	case d, ok := <-e.ch:
		return d, ok
	case <-time.After(guard):
		e.t.Fatal("no event")
		return "", false
	}
}

func (e *events) all() []string {
	var out []string
	for d, ok := e.next(); ok; d, ok = e.next() {
		out = append(out, d)
	}
	return out
}

func readEvents(t *testing.T, res *http.Response) []string {
	t.Helper()
	return eventsOf(t, res).all()
}

// eventually fails the test unless cond becomes true within guard.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	poll.Until(t, what, guard, 10*time.Millisecond, cond)
}

func rpcErrorCode(t *testing.T, body []byte) int {
	t.Helper()
	var m struct {
		Error struct{ Code int } `json:"error"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not JSON-RPC: %q", body)
	}
	return m.Error.Code
}

func TestEachInitializeStartsItsOwnUpstreamProcessUnderAProxyIssuedMCPSessionID(t *testing.T) {
	b := newBridge(t, nil)
	s1, s2 := b.initialize(t, "alice"), b.initialize(t, "alice")
	for _, s := range []string{s1, s2} {
		if len(s) != 43 || strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			t.Fatalf("session ID %q: want 43 visible ASCII characters", s)
		}
	}
	if s1 == s2 || b.m.Len() != 2 {
		t.Fatalf("sessions %q, %q with %d processes; want two distinct sessions, two processes", s1, s2, b.m.Len())
	}
}

func TestPostWithoutAnMCPSessionOtherThanInitializeIs400AndStartsNoUpstreamProcess(t *testing.T) {
	b := newBridge(t, nil)
	for name, body := range map[string]string{
		"legacy request":               `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		"older protocol version":       `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"}}}`,
		"notification":                 `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"initialize as a notification": `{"jsonrpc":"2.0","method":"initialize"}`,
	} {
		t.Run(name, func(t *testing.T) {
			res := b.post(t, "alice", "", body)
			raw, _ := io.ReadAll(res.Body)
			// Not a modern error code (-32020, -32022), so a dual-era client falls back to initialize.
			if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != mcpmessage.CodeInvalidRequest {
				t.Fatalf("status %d, body %s; want 400 with code %d", res.StatusCode, raw, mcpmessage.CodeInvalidRequest)
			}
		})
	}
	if b.m.Len() != 0 {
		t.Fatalf("Len = %d, want no process started", b.m.Len())
	}
}

func TestMalformedPostsAre400AndStartNothing(t *testing.T) {
	b := newBridge(t, nil)
	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"batch":                            {`[` + initialize + `]`, mcpmessage.CodeInvalidRequest},
		"not JSON":                         {`{"jsonrpc":`, mcpmessage.CodeParseError},
		"not object":                       {`"initialize"`, mcpmessage.CodeParseError},
		"empty":                            {``, mcpmessage.CodeParseError},
		"no method":                        {`{"jsonrpc":"2.0","id":1}`, mcpmessage.CodeInvalidRequest},
		"null response id":                 {`{"jsonrpc":"2.0","id":null,"result":{}}`, mcpmessage.CodeInvalidRequest},
		"null request id":                  {`{"jsonrpc":"2.0","id":null,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"boolean id":                       {`{"jsonrpc":"2.0","id":true,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"fractional id":                    {`{"jsonrpc":"2.0","id":1.5,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"object id":                        {`{"jsonrpc":"2.0","id":{},"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"method repeated, initialize last": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"method also in another case, initialize last": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"id in another case":                           {`{"jsonrpc":"2.0","ID":1,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"id in another case, title case":               {`{"jsonrpc":"2.0","Id":1,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
		"another top-level key repeated":               {`{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"initialize"}`, mcpmessage.CodeInvalidRequest},
	} {
		t.Run(name, func(t *testing.T) {
			res := b.post(t, "alice", "", tc.body)
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != tc.code {
				t.Fatalf("status %d, body %s; want 400 with code %d", res.StatusCode, raw, tc.code)
			}
		})
	}
	if b.m.Len() != 0 {
		t.Fatalf("Len = %d, want 0", b.m.Len())
	}
}

func TestAmbiguousMessagesInASessionAreRefused(t *testing.T) {
	// In a session these would be relayed (202, or 200 for a request) if the ambiguity were not caught
	// for every kind; an upstream that reads only the exact key would never answer such a request.
	b := newBridge(t, nil)
	session := b.initialize(t, "alice")
	for name, body := range map[string]string{
		"notification with the method also in another case": `{"jsonrpc":"2.0","method":"notifications/x","METHOD":"notifications/y"}`,
		"response with a top-level key repeated":            `{"jsonrpc":"2.0","id":1,"result":{},"result":{"a":1}}`,
		"request with the id in another case":               `{"jsonrpc":"2.0","ID":2,"method":"tools/list"}`,
		"response with the id in another case":              `{"jsonrpc":"2.0","ID":1,"result":{}}`,
		"request with the id in another case, title case":   `{"jsonrpc":"2.0","Id":3,"method":"tools/list"}`,
	} {
		t.Run(name, func(t *testing.T) {
			res := b.post(t, "alice", session, body)
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != mcpmessage.CodeInvalidRequest || !strings.Contains(string(raw), "ambiguous") {
				t.Fatalf("status %d, body %s; want 400 -32600 naming the ambiguity", res.StatusCode, raw)
			}
		})
	}
}

func TestRequestWithoutAUserIsRefused(t *testing.T) {
	b := newBridge(t, nil)
	if res := b.post(t, "", "", initialize); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", res.StatusCode)
	}
}

func TestUnknownOrAnotherUsersMCPSessionIs404(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	echo := `{"jsonrpc":"2.0","id":1,"method":"echo","params":{}}`
	for _, tc := range []struct{ user, session string }{{"alice", "nope"}, {"bob", s}} {
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
			if res := b.do(t, context.Background(), method, tc.user, tc.session, echo); res.StatusCode != http.StatusNotFound {
				t.Errorf("%s by %s on %q: status %d, want 404", method, tc.user, tc.session, res.StatusCode)
			}
		}
	}
	// bob's DELETE must not have stopped alice's process: a stopping one would get 404 here.
	if got := readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":2,"method":"echo","params":{}}`)); len(got) != 1 {
		t.Fatalf("alice's own request after the others' attempts got %q", got)
	}
}

func TestRequestStreamCarriesItsRelatedMessagesThenItsResponse(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	got := readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"p","method":"progress"}`))
	want := []string{
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":0}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}`,
		`{"jsonrpc":"2.0","id":"p","result":"done"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestBodyIsRelayedUnchangedExceptLineBreaks(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	for name, tc := range map[string]struct{ body, line string }{
		"kept as sent": {` {"jsonrpc":"2.0", "id":1, "method":"line", "params":{"a": "é\\n", "b":1.50}} `,
			`{"jsonrpc":"2.0", "id":1, "method":"line", "params":{"a": "é\\n", "b":1.50}}`},
		"pretty-printed": {"{\n  \"jsonrpc\": \"2.0\",\r\n  \"id\": 2,\n  \"method\": \"line\"\n}",
			`{"jsonrpc":"2.0","id":2,"method":"line"}`},
	} {
		t.Run(name, func(t *testing.T) {
			got := readEvents(t, b.post(t, "alice", s, tc.body))
			var m struct{ Result string }
			if len(got) != 1 || json.Unmarshal([]byte(got[0]), &m) != nil || m.Result != tc.line {
				t.Fatalf("events %q: upstream received %q, want %q", got, m.Result, tc.line)
			}
		})
	}
}

func TestUpstreamLineThatIsNotAJSONRPCMessageIsDroppedAndLogged(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`))
	b.post(t, "alice", s, `{"jsonrpc":"2.0","method":"x"}`) // keeps the order: hold is in before noresult
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := b.do(t, ctx, http.MethodPost, "alice", s, `{"jsonrpc":"2.0","id":"n","method":"noresult"}`)
	ev := eventsOf(t, res)
	eventually(t, "the invalid line to be dropped", func() bool {
		return len(b.log.with("upstream wrote a line that is not a JSON-RPC message")) == 1
	})
	cancel()
	if got := ev.all(); len(got) != 0 {
		t.Fatalf("the request the invalid line claims to answer got %q", got)
	}
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"r","method":"release"}`))
	if got := held.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":"h","result":"released"}` {
		t.Fatalf("held request got %q: the invalid line must reach no stream", got)
	}
}

func TestUpstreamOutputWithABareCRStaysOneEvent(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	got := readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"raw"}`))
	if len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":1,"result":"raw"}` {
		t.Fatalf("events = %q", got)
	}
}

func TestUpstreamRequestReachesTheClientAndItsAnswerReachesTheUpstream(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	ev := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"q","method":"ask"}`))
	if got, _ := ev.next(); got != `{"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage","params":{}}` {
		t.Fatalf("first event %q, want the upstream's sampling request", got)
	}
	if res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"srv-1","result":{"answer":42}}`); res.StatusCode != http.StatusAccepted {
		t.Fatalf("client response: status %d, want 202", res.StatusCode)
	}
	if got := ev.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":"q","result":{"answer":42}}` {
		t.Fatalf("then %q, want the result carrying the client's answer", got)
	}
}

func TestClientNotificationIsAcceptedWith202AndNoBody(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	res := b.post(t, "alice", s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusAccepted || len(body) != 0 {
		t.Fatalf("status %d, body %q; want 202 with no body", res.StatusCode, body)
	}
}

// last asks the fake upstream for the last client response it could not match.
func (b *bridgeHarness) last(t *testing.T, session string) string {
	t.Helper()
	got := readEvents(t, b.post(t, "alice", session, `{"jsonrpc":"2.0","id":"last","method":"last"}`))
	if len(got) != 1 {
		t.Fatalf("last: %q", got)
	}
	var m struct{ Result json.RawMessage }
	_ = json.Unmarshal([]byte(got[0]), &m)
	return string(m.Result)
}

func TestUpstreamRequestWithNoClientStreamIsAnsweredWithAnErrorAndLogged(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"asklater"}`))
	// No HTTP request until the upstream's request has been routed: an open one would carry it.
	eventually(t, "the undeliverable request to be logged", func() bool {
		return len(b.log.with("upstream request answered with an error: no client stream")) == 1
	})
	var got string
	eventually(t, "the upstream to receive the error", func() bool { got = b.last(t, s); return got != "null" })
	if !strings.Contains(got, `"id":"srv-later"`) || !strings.Contains(got, `"code":-32603`) || !strings.Contains(got, "client not connected") {
		t.Fatalf("upstream got %s, want a -32603 error for srv-later", got)
	}
}

func (b *bridgeHarness) listen(t *testing.T, ctx context.Context, session string, header ...string) *events {
	t.Helper()
	res := b.do(t, ctx, http.MethodGet, "alice", session, "", header...)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET: status %d", res.StatusCode)
	}
	return eventsOf(t, res)
}

func TestMessagesOutsideARequestGoToTheNewestGETStream(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	first := b.listen(t, context.Background(), s)
	second := b.listen(t, context.Background(), s)
	if got := first.all(); len(got) != 0 {
		t.Fatalf("the replaced GET stream got %q", got)
	}
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"announce"}`))
	if got, _ := second.next(); got != `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}` {
		t.Fatalf("GET stream got %q", got)
	}
}

func TestNotificationsWithoutAStreamAreQueuedInOrderDroppingTheOldestPastTheLimit(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	n := maxQueued + 10
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"floodlater","params":{"n":`+itoa(n)+`}}`))
	eventually(t, "the 10 oldest notifications to be dropped", func() bool {
		return len(b.log.with("upstream notification dropped")) == 10
	})
	ev := b.listen(t, context.Background(), s)
	for i := 10; i < n; i++ {
		want := `{"jsonrpc":"2.0","method":"notifications/message","params":{"i":` + itoa(i) + `}}`
		if got, _ := ev.next(); got != want {
			t.Fatalf("GET event for i=%d is %s, want %s", i, got, want)
		}
	}
}

func TestNewNotificationNeverOvertakesQueuedOnes(t *testing.T) {
	// White-box: a GET stream whose buffer filled while notifications were still queued.
	s := &session{log: slog.New(slog.DiscardHandler), byID: map[string]*stream{}}
	for i := range streamBuffer + 1 {
		s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"n","params":{"i":` + itoa(i) + `}}`)})
	}
	st := newStream(nil)
	s.setListen(st)
	s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"late"}`)})
	var got []string
	for range streamBuffer + 2 {
		got = append(got, string((<-st.out).msg))
		s.refill(st)
	}
	queued := `{"jsonrpc":"2.0","method":"n","params":{"i":` + itoa(streamBuffer) + `}}`
	if got[streamBuffer] != queued || got[streamBuffer+1] != `{"jsonrpc":"2.0","method":"late"}` {
		t.Fatalf("delivered %q last, want %s then late", got[streamBuffer:], queued)
	}
}

func TestFullStreamDropsNotificationsAndAnswersUpstreamRequestsWithAnErrorAtOnce(t *testing.T) {
	// White-box: a client stream whose buffer is full, on a real upstream process.
	h := newHarness(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp"} })
	p := h.get(t, "s1", alice)
	s := &session{p: p, log: slog.New(h.log), byID: map[string]*stream{}}
	st := newStream(nil)
	for range streamBuffer {
		st.out <- &parcel{msg: []byte(`{}`)}
	}
	s.setListen(st)
	s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"notifications/message"}`)})
	s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","id":"srv-x","method":"roots/list"}`)})
	if len(h.log.with("upstream notification dropped")) != 1 {
		t.Fatal("the notification for the full stream was not dropped")
	}
	var got string
	eventually(t, "the upstream to receive the error", func() bool {
		got = call(t, p, `{"jsonrpc":"2.0","id":"last","method":"last"}`)
		return !strings.Contains(got, `"result":null`)
	})
	if !strings.Contains(got, `"id":"srv-x"`) || !strings.Contains(got, "client not connected") {
		t.Fatalf("upstream got %s, want an error for srv-x", got)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestDeleteStopsTheUpstreamProcessAndEndsTheMCPSession(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	if res := b.do(t, context.Background(), http.MethodDelete, "alice", s, ""); res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204", res.StatusCode)
	}
	eventually(t, "the process to exit after DELETE", func() bool { return b.m.Len() == 0 })
	if res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"echo"}`); res.StatusCode != http.StatusNotFound {
		t.Fatalf("POST after DELETE: status %d, want 404", res.StatusCode)
	}
}

// Lifecycle cells legacy request, upstream gone / streaming and not started (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestCrashFailsInFlightRequestsAndLaterOnesGet404(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`))
	crash := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"c","method":"crash"}`))
	for name, ev := range map[string]*events{"held": held, "crashing": crash} {
		got := ev.all()
		if len(got) != 1 || !strings.Contains(got[0], `"code":-32603`) || !strings.Contains(got[0], "upstream process exited") {
			t.Fatalf("%s request got %q, want a -32603 error", name, got)
		}
	}
	deadline := time.Now().Add(guard)
	for {
		res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"echo"}`)
		if res.StatusCode == http.StatusNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("POST after the crash: status %d, want 404", res.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestClientDisconnectFreesTheRequestIDAndDropsTheLateResponse(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	res := b.do(t, ctx, http.MethodPost, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	cancel()
	// The id is free again once the route is gone; until then it is a duplicate.
	deadline := time.Now().Add(guard)
	for {
		res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"echo","params":{}}`)
		if res.StatusCode == http.StatusOK {
			readEvents(t, res)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %d: the disconnected request's route was never dropped", res.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"r","method":"release"}`)); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":"r","result":"ok"}` {
		t.Fatalf("release got %q", got)
	}
	// The held request's response came first, for nobody: it was dropped and logged.
	if len(b.log.with("upstream response for no waiting request")) != 1 {
		t.Fatal("the late response was not logged as unrouted")
	}
}

func TestDuplicateInFlightRequestIDIs400AndLeavesTheFirstRequestRunning(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":7,"method":"hold"}`))
	res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":7,"method":"echo"}`)
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != mcpmessage.CodeInvalidRequest {
		t.Fatalf("status %d, body %s; want 400", res.StatusCode, raw)
	}
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":8,"method":"release"}`))
	if got := held.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":7,"result":"released"}` {
		t.Fatalf("held request got %q", got)
	}
}

// JSON-RPC 2.0 asks a response for the request's id value, not its bytes. An upstream that writes
// the id back another way (stdlib JSON escaping, -0 as 0) still answers that request, the client
// gets the response as the upstream wrote it, and the id is free again once it is answered (L156).
func TestAResponseAnswersTheRequestWhoseIDHasTheSameValueHoweverWritten(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	// Every row has a value of its own, so a row that fails leaves nothing in flight for the next.
	for _, tc := range []struct{ name, sent, answered string }{
		{"minus zero as zero", `-0`, `0`},
		{"an escaped e-acute unescaped", `"\u00e9"`, `"é"`},
		{"a u-umlaut escaped", `"ü"`, `"\u00fc"`},
		{"an escaped slash unescaped", `"\/x"`, `"/x"`},
		{"a less-than escaped", `"a<b"`, `"a\u003cb"`},
		{"an integer past 2^53, written back as sent", `9007199254740993`, `9007199254740993`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":` + tc.sent + `,"method":"answeras","params":{"id":` + tc.answered + `}}`
			want := `{"jsonrpc":"2.0","id":` + tc.answered + `,"result":"answered"}`
			if got := readEvents(t, b.post(t, "alice", s, body)); len(got) != 1 || got[0] != want {
				t.Fatalf("got %q, want the upstream's response as it wrote it, %s", got, want)
			}
			// The answered request's id is free: the same id, as sent, is accepted again.
			again := `{"jsonrpc":"2.0","id":` + tc.sent + `,"method":"echo","params":{}}`
			if res := b.post(t, "alice", s, again); res.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(res.Body)
				t.Fatalf("the same id again: status %d, body %s; want it free once answered", res.StatusCode, raw)
			} else {
				readEvents(t, res)
			}
		})
	}
}

// A response id of another value answers no request, even where a float64 or a type-blind
// comparison would match: 9007199254740992 is not 9007199254740993, and 1 is not "1". The check
// is made while the request still waits, so a slow upstream cannot make a wrong match pass.
func TestAResponseWhoseIDIsAnotherValueAnswersNoRequest(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	for _, tc := range []struct{ name, sent, answered string }{
		{"past 2^53, one apart", `9007199254740993`, `9007199254740992`},
		{"a string and an integer", `"1"`, `1`},
		{"two different strings", `"a"`, `"b"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(b.log.with("upstream response for no waiting request"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := `{"jsonrpc":"2.0","id":` + tc.sent + `,"method":"answeras","params":{"id":` + tc.answered + `}}`
			e := eventsOf(t, b.do(t, ctx, http.MethodPost, "alice", s, body))
			eventually(t, "the response logged as unrouted while the request waits", func() bool {
				return len(b.log.with("upstream response for no waiting request")) == before+1
			})
			cancel()
			if got := e.all(); len(got) != 0 {
				t.Fatalf("the request got %q from a response to another id", got)
			}
		})
	}
}

// Two in-flight requests whose ids are one value spelled two ways are one id: the second is 400, as
// an exact repeat is, so the upstream's one answer cannot go to the wrong request; the first goes on.
func TestARequestWhoseIDHasTheValueOfAnInFlightOneIs400AndLeavesTheFirstRunning(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"é","method":"hold"}`))
	ctx, cancel := context.WithTimeout(context.Background(), guard) // a response sent to the wrong request would hang it
	defer cancel()
	res := b.do(t, ctx, http.MethodPost, "alice", s, `{"jsonrpc":"2.0","id":"\u00e9","method":"echo"}`)
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadRequest || rpcErrorCode(t, raw) != mcpmessage.CodeInvalidRequest || !strings.Contains(string(raw), "already in flight") {
		t.Fatalf("status %d, body %s; want 400, a request with this id is already in flight", res.StatusCode, raw)
	}
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":8,"method":"release"}`))
	if got := held.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":"é","result":"released"}` {
		t.Fatalf("the held request got %q, want only its own \"released\" answer", got)
	}
}

// Ids that name no character are still distinct values: two lone surrogates, a lone surrogate
// and U+FFFD itself, or two bytes that are not UTF-8, which encoding/json would all read as
// U+FFFD. Each request is relayed and answered
// under its own id, never refused as already in flight (L173).
func TestRequestsWhoseIDsDecodeToTheSameReplacementCharacterAreEachAnswered(t *testing.T) {
	for _, tc := range []struct{ name, held, other string }{
		{"two lone surrogates", `"\ud800"`, `"\udc00"`},
		{"a lone surrogate and U+FFFD", `"\ud800"`, `"\ufffd"`},
		{"two bytes that are not UTF-8", "\"\xff\"", "\"\xfe\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridge(t, nil)
			s := b.initialize(t, "alice")
			held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":`+tc.held+`,"method":"hold"}`))
			want := `{"jsonrpc":"2.0","id":` + tc.other + `,"result":"answered"}`
			res := b.post(t, "alice", s, `{"jsonrpc":"2.0","id":`+tc.other+`,"method":"answeras","params":{"id":`+tc.other+`}}`)
			if res.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(res.Body)
				t.Fatalf("the second id: status %d, body %s; want it relayed beside the first", res.StatusCode, raw)
			}
			if got := readEvents(t, res); len(got) != 1 || got[0] != want {
				t.Fatalf("the second id got %q, want %s", got, want)
			}
			readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":8,"method":"release"}`))
			if got := held.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":`+tc.held+`,"result":"released"}` {
				t.Fatalf("the held request got %q, want only its own \"released\" answer", got)
			}
		})
	}
}

func TestUserAtTheirCapWithEveryProcessInUseGets503WhileOthersStillStart(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Pool = NewPool(0, 1) })
	s := b.initialize(t, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.listen(t, ctx, s) // an open GET stream keeps the process in use
	res := b.post(t, "alice", "", initialize)
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != busyRetryAfter {
		t.Fatalf("status %d, Retry-After %q; want 503 and %s", res.StatusCode, res.Header.Get("Retry-After"), busyRetryAfter)
	}
	if b.post(t, "bob", "", initialize).StatusCode != http.StatusOK {
		t.Fatal("bob is under his own cap and must get a session")
	}
}

// Lifecycle cells legacy initialize, upstream gone / not started and awaiting headers (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestInitializeThatCannotStartOrReachTheUpstreamProcessIs502WithoutAnMCPSession(t *testing.T) {
	for name, tc := range map[string]struct {
		command []string // nil: the fake upstream in its JSON-RPC mode
		start   func(*exec.Cmd) error
	}{
		"start fails": {start: func(*exec.Cmd) error { return errors.New("exec failed") }},
		"stdin closed": {start: func(c *exec.Cmd) error {
			c.Stdin = nil // the process reads /dev/null and exits: the write fails, or it has ended already
			return c.Start()
		}},
		"exits before answering": {command: []string{fakeBin, "-mcp", "-init=exit"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, func(c *Config) {
				if tc.command != nil {
					c.Command = tc.command
				}
			})
			if tc.start != nil {
				b.m.start = tc.start
			}
			res := b.post(t, "alice", "", initialize)
			// A 404 would read as a legacy HTTP+SSE server to a dual-era client.
			if res.StatusCode != http.StatusBadGateway || res.Header.Get(sessionHeader) != "" {
				t.Fatalf("status %d, session %q; want 502 and no session ID", res.StatusCode, res.Header.Get(sessionHeader))
			}
			eventually(t, "no upstream process left", func() bool { return b.m.Len() == 0 })
		})
	}
}

func TestARequestOnASessionWhoseProcessHasAlreadyEndedIs502ForInitializeAnd404Otherwise(t *testing.T) {
	// White-box: an initialize finds its session ended only if the process ends between starting
	// the session and registering the request. It must not get the 404 a dual-era client reads as
	// a legacy HTTP+SSE server; any later request gets 404 and the client starts again.
	for _, tc := range []struct {
		initialize bool
		body       string
		want       int
	}{{true, initialize, http.StatusBadGateway}, {false, `{"jsonrpc":"2.0","id":0,"method":"tools/list"}`, http.StatusNotFound}} {
		log := &recorder{mu: &sync.Mutex{}, recs: &[]record{}}
		s := &session{key: "session-id", p: &Process{clock: newFakeClock()}, log: slog.New(log), byID: map[string]*stream{}} // a key, so a leaked header would show
		s.end()
		rec := httptest.NewRecorder()
		s.request(rec, httptest.NewRequest(http.MethodPost, "/", nil), []byte(tc.body), json.RawMessage(`0`), "ping", tc.initialize)
		if rec.Code != tc.want || rec.Header().Get(sessionHeader) != "" {
			t.Errorf("initialize %v: status %d, session %q; want %d and no session ID", tc.initialize, rec.Code, rec.Header().Get(sessionHeader), tc.want)
		}
		if failed := log.with("initialize failed: no MCP session"); tc.initialize != (len(failed) == 1 && failed[0].attrs["reason"] == "session_ended") {
			t.Errorf("initialize %v: logged %v", tc.initialize, failed)
		}
	}
}

func TestARequestOnAnMCPSessionWhoseUpstreamProcessCanNoLongerTakeMessagesIs404AndNotLoggedAsAFailure(t *testing.T) {
	// White-box: Send wraps ErrExited around a failed write's own error, so the bridge must match it
	// with errors.Is. A 502 would tell the MCP client the upstream is down, not that its MCP session
	// ended.
	log := &recorder{mu: &sync.Mutex{}, recs: &[]record{}}
	s := &session{log: slog.New(log), byID: map[string]*stream{}}
	rec := httptest.NewRecorder()
	s.sendFailed(rec, httptest.NewRequest(http.MethodPost, "/", nil), fmt.Errorf("%w: write |1: broken pipe", ErrExited))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status %d, want %d", rec.Code, http.StatusNotFound)
	}
	if failed := log.with("relaying to the upstream process failed"); len(failed) != 0 {
		t.Errorf("logged %v, want no failure: the MCP session ended", failed)
	}
}

// A process that crashes as its initialize is sent is logged as having crashed, not as stopped
// for a failed initialize: Send arms the stop for a process whose reader is gone, and its exit
// cancels it (#571). The initialize is larger than any pipe holds, and the -readn process reads
// nothing until a SIGUSR2 closes its stdin, so the write fails, part-way in practice.
// Lifecycle cells legacy initialize, upstream gone / body in flight (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestUpstreamProcessCrashingAsItsInitializeIsSentIsLoggedAsACrash(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-readn=1"} })
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		answered <- b.serve(context.Background(), http.MethodPost, "alice", "", strings.Replace(initialize, `"params":{`, `"params":{"pad":"`+strings.Repeat("a", 4<<20)+`",`, 1))
	}()
	b.saidOnStderr(t, "waiting")
	var started []record // its stderr may be logged before its start is
	eventually(t, "the process's start to be logged", func() bool {
		started = b.log.with("upstream process started")
		return len(started) == 1
	})
	pid64, ok := started[0].attrs["process"].(int64)
	if !ok {
		t.Fatalf("start record %v has no process ID", started[0])
	}
	pid := int(pid64)
	if err := syscall.Kill(pid, syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	b.saidOnStderr(t, "closed")
	select {
	case w := <-answered:
		if w.Code != http.StatusBadGateway {
			t.Fatalf("status %d, want %d", w.Code, http.StatusBadGateway)
		}
	case <-time.After(guard):
		t.Fatal("the initialize was never answered")
	}
	if stops := b.log.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stop records = %v, want none yet: the process may be crashing", stops)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL) // it crashes within the grace period
	eventually(t, "the process to be gone", func() bool { return b.m.Len() == 0 })
	b.clk.Advance(DefaultKillGrace)
	b.log.wantLoggedAsCrash(t)
}

// An initialize whose request's deadline has already passed when it is sent is no crash: Send
// fails with the deadline, not ErrExited, and the process is stopped at once, as for any
// initialize that gets no result.
func TestAnInitializeWhoseRequestPassedItsDeadlineBeforeItIsSentStopsItsProcessAtOnce(t *testing.T) {
	// White-box: through the bridge, Manager.Get spawns with the same context, so a deadline
	// already past fails the spawn before any Send. Here Send returns it before writing.
	h := newHarness(t, nil)
	p := h.get(t, "s1", alice)
	s := &session{p: p, log: slog.New(h.log), byID: map[string]*stream{}}
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel()
	rec := httptest.NewRecorder()
	s.request(rec, httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx), []byte(initialize), json.RawMessage(`0`), "initialize", true)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want %d", rec.Code, http.StatusBadGateway)
	}
	if stops := h.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "initialize_failed" {
		t.Fatalf("stop records = %v, want one with reason=initialize_failed", stops)
	}
}

// Lifecycle cells legacy GET, upstream gone / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestOpenGETStreamEndsWhenTheUpstreamProcessExits(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	ev := b.listen(t, context.Background(), s)
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"c","method":"crash"}`))
	if got := ev.all(); len(got) != 0 { // all returns once the stream has ended
		t.Fatalf("GET stream got %q", got)
	}
	eventually(t, "the MCP session to end", func() bool {
		return b.do(t, context.Background(), http.MethodGet, "alice", s, "").StatusCode == http.StatusNotFound
	})
}

func TestStoppingMCPSessionIs404ForEveryMethod(t *testing.T) {
	// A stubborn upstream keeps running after DELETE until the kill timers, which the fake clock
	// never fires: the session is stopping for the whole test.
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-stubborn"} })
	s := b.initialize(t, "alice")
	if res := b.do(t, context.Background(), http.MethodDelete, "alice", s, ""); res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d", res.StatusCode)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		if res := b.do(t, context.Background(), method, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"echo","params":{}}`); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s on the stopping session: status %d, want 404", method, res.StatusCode)
		}
	}
	if b.m.Len() != 1 {
		t.Fatalf("Len = %d: the test needs the process still stopping", b.m.Len())
	}
}

func TestMissingOrDuplicateMCPSessionHeadersAndUnsupportedMethodsStartNoProcess(t *testing.T) {
	b := newBridge(t, nil)
	s := b.initialize(t, "alice")
	for name, tc := range map[string]struct {
		method   string
		sessions []string
		want     int
		allow    string // the Allow header expected; only a 405 lists the methods
	}{
		"two MCP session headers":                      {http.MethodPost, []string{s, s}, http.StatusBadRequest, ""},
		"GET without an MCP session is not allowed":    {http.MethodGet, nil, http.StatusMethodNotAllowed, "POST"},
		"DELETE without an MCP session is not allowed": {http.MethodDelete, nil, http.StatusMethodNotAllowed, "POST"},
		"PUT": {http.MethodPut, []string{s}, http.StatusMethodNotAllowed, "GET, POST, DELETE"},
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, b.srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"echo","params":{}}`))
			req.Header.Set(userHeader, "alice")
			for _, v := range tc.sessions {
				req.Header.Add(sessionHeader, v)
			}
			res, err := b.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != tc.want || res.Header.Get("Allow") != tc.allow {
				t.Fatalf("status %d, Allow %q; want %d, %q", res.StatusCode, res.Header.Get("Allow"), tc.want, tc.allow)
			}
		})
	}
	if b.m.Len() != 1 {
		t.Fatalf("Len = %d, want only the one session's process", b.m.Len())
	}
}

func TestBodyOverTheLimitIs413AndStartsNoProcess(t *testing.T) {
	b := newBridge(t, nil)
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64) // as the server's body limit does
		b.bridge.ServeHTTP(w, r)
	}))
	t.Cleanup(limited.Close)
	req, _ := http.NewRequest(http.MethodPost, limited.URL, strings.NewReader(initialize))
	req.Header.Set(userHeader, "alice")
	res, err := limited.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge || b.m.Len() != 0 {
		t.Fatalf("status %d with %d processes, want 413 and none", res.StatusCode, b.m.Len())
	}
}

func TestInitializeTheUpstreamFailsGetsNoMCPSessionAndStopsTheProcess(t *testing.T) {
	t.Run("error answer", func(t *testing.T) {
		b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=error"} })
		res := b.post(t, "alice", "", initialize)
		body, _ := io.ReadAll(res.Body)
		// The upstream's own answer reaches the client, as JSON, with no session ID.
		if res.StatusCode != http.StatusOK || res.Header.Get(sessionHeader) != "" || rpcErrorCode(t, body) != -32602 {
			t.Fatalf("status %d, session %q, body %s; want the upstream's error and no session ID", res.StatusCode, res.Header.Get(sessionHeader), body)
		}
		eventually(t, "no upstream process left", func() bool { return b.m.Len() == 0 })
	})
	t.Run("error after a notification", func(t *testing.T) {
		// The stream has started, with the session ID, before the error: the process still stops.
		b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=lognerror"} })
		res := b.post(t, "alice", "", initialize)
		if got := readEvents(t, res); len(got) != 2 || !strings.Contains(got[1], "-32022") {
			t.Fatalf("events %q, want the notification then the upstream's error", got)
		}
		eventually(t, "no upstream process left", func() bool { return b.m.Len() == 0 })
		// The ID that went out leads nowhere: no MCP session.
		if got := b.do(t, context.Background(), http.MethodGet, "alice", res.Header.Get(sessionHeader), "").StatusCode; got != http.StatusNotFound {
			t.Fatalf("GET with the issued ID: status %d, want 404", got)
		}
	})
	t.Run("client leaves after a notification", func(t *testing.T) {
		b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=lognhold"} })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ev := eventsOf(t, b.do(t, ctx, http.MethodPost, "alice", "", initialize))
		if got, _ := ev.next(); !strings.Contains(got, "notifications/message") {
			t.Fatalf("first event %q, want the upstream's notification", got)
		}
		cancel()
		eventually(t, "the unusable process to be stopped", func() bool { return b.m.Len() == 0 })
	})
	t.Run("client leaves before the answer", func(t *testing.T) {
		b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=hold"} })
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.srv.URL, strings.NewReader(initialize))
		req.Header.Set(userHeader, "alice")
		done := make(chan struct{})
		go func() {
			defer close(done)
			if res, err := b.srv.Client().Do(req); err == nil {
				_ = res.Body.Close()
			}
		}()
		eventually(t, "the process to start", func() bool { return b.m.Len() == 1 })
		cancel()
		<-done
		// Stopping closes stdin; the fake then exits, and nobody holds a session for it.
		eventually(t, "the unusable process to be stopped", func() bool { return b.m.Len() == 0 })
	})
}

func TestDeleteEndsTheMCPSessionsOpenStreamsAtOnce(t *testing.T) {
	// A stubborn upstream keeps running after DELETE until the kill timers, which the fake clock
	// never fires: only DELETE itself can end the streams.
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-stubborn"} })
	s := b.initialize(t, "alice")
	get := b.listen(t, context.Background(), s)
	held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`))
	if res := b.do(t, context.Background(), http.MethodDelete, "alice", s, ""); res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d", res.StatusCode)
	}
	if got := get.all(); len(got) != 0 {
		t.Fatalf("GET stream got %q", got)
	}
	if got := held.all(); len(got) != 1 || !strings.Contains(got[0], "-32603") {
		t.Fatalf("held request got %q, want a -32603 error", got)
	}
}

func TestUpstreamProcessCrashingDuringInitializeIsLoggedAsACrash(t *testing.T) {
	b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-init=exit"} })
	if res := b.post(t, "alice", "", initialize); res.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.StatusCode)
	}
	eventually(t, "the process to be gone", func() bool { return b.m.Len() == 0 })
	b.log.wantLoggedAsCrash(t)
}

// The MCP-Protocol-Version a legacy-era request may carry: none, an empty one, or one copy of the
// version this MCP session negotiated (any, when the upstream named none). Another version, or a
// repeated header whatever its values, gets 400, as the modern path refuses a repeat: an
// intermediary could read another copy than the bridge.
func TestProtocolVersionHeaderIs400WhenRepeatedOrNamingAnotherVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		negotiated string   // the version the upstream's InitializeResult names; "none" leaves it out
		headers    []string // the values sent, in order; nil sends none
		problem    string   // after "Bad Request: "; "" means accepted
	}{
		"absent":             {"2025-11-25", nil, ""},
		"present but empty":  {"2025-11-25", []string{emptyValue}, ""},
		"the negotiated one": {"2025-11-25", []string{"2025-11-25"}, ""},
		"another version":    {"2025-11-25", []string{"2025-03-26"}, "unsupported MCP-Protocol-Version; this MCP session negotiated 2025-11-25"},
		"not a version":      {"2025-11-25", []string{"latest"}, "unsupported MCP-Protocol-Version; this MCP session negotiated 2025-11-25"},
		"the negotiated one when the upstream chose an older version": {"2025-06-18", []string{"2025-06-18"}, ""},
		"a newer version than the upstream negotiated":                {"2025-06-18", []string{"2025-11-25"}, "unsupported MCP-Protocol-Version; this MCP session negotiated 2025-06-18"},
		"any one version when the upstream named no version":          {"none", []string{"2025-11-25"}, ""},
		"the negotiated one twice":                                    {"2025-11-25", []string{"2025-11-25", "2025-11-25"}, "repeated MCP-Protocol-Version"},
		"the negotiated one, then another":                            {"2025-11-25", []string{"2025-11-25", "2025-03-26"}, "repeated MCP-Protocol-Version"},
		"another, then the negotiated one":                            {"2025-11-25", []string{"2025-03-26", "2025-11-25"}, "repeated MCP-Protocol-Version"},
		"an empty one, then the negotiated one":                       {"2025-11-25", []string{emptyValue, "2025-11-25"}, "repeated MCP-Protocol-Version"},
		"twice when the upstream named no version":                    {"none", []string{"2025-11-25", "2025-11-25"}, "repeated MCP-Protocol-Version"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, func(c *Config) { c.Command = []string{fakeBin, "-mcp", "-version=" + tc.negotiated} })
			s := b.initialize(t, "alice")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel() // ends the GET stream
			var header []string
			for _, v := range tc.headers {
				header = append(header, "MCP-Protocol-Version", v)
			}
			for _, m := range []struct {
				method string
				ok     int
			}{{http.MethodPost, http.StatusOK}, {http.MethodGet, http.StatusOK}, {http.MethodDelete, http.StatusNoContent}} {
				res := b.do(t, ctx, m.method, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"echo","params":{}}`, header...)
				want := m.ok
				if tc.problem != "" {
					want = http.StatusBadRequest
				}
				// The status first: a wrongly accepted GET is an open stream, which reading would wait on.
				if res.StatusCode != want {
					t.Fatalf("%s: status %d, want %d", m.method, res.StatusCode, want)
				}
				if tc.problem != "" {
					body, _ := io.ReadAll(res.Body)
					if rpcErrorCode(t, body) != mcpmessage.CodeInvalidRequest || !strings.Contains(string(body), `"id":null`) ||
						!strings.Contains(string(body), `"message":"Bad Request: `+tc.problem+`"`) {
						t.Fatalf("%s: body %s, want a -32600 error with no id and the message %q", m.method, body, "Bad Request: "+tc.problem)
					}
				}
			}
			if tc.problem != "" { // the refused DELETE left the MCP session as it was
				got := readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":2,"method":"echo","params":{}}`))
				if len(got) != 1 || !strings.Contains(got[0], `"id":2`) || !strings.Contains(got[0], `"result"`) {
					t.Fatalf("the MCP session after refused requests got %q, want the echo's result", got)
				}
			}
		})
	}
}

func TestRejectedProtocolVersionLeavesTheProcessIdle(t *testing.T) {
	// At a per-user cap of one, a new MCP session can start only by evicting the idle process: a
	// rejected request that kept its lease would make that a 503.
	b := newBridge(t, func(c *Config) { c.Pool = NewPool(0, 1) })
	s := b.initialize(t, "alice")
	if res := b.do(t, context.Background(), http.MethodPost, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"echo","params":{}}`,
		"MCP-Protocol-Version", "2025-03-26"); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", res.StatusCode)
	}
	if got := b.post(t, "alice", "", initialize).StatusCode; got != http.StatusOK {
		t.Fatalf("a new MCP session at the cap: status %d, want 200", got)
	}
}

// Lifecycle cells legacy GET, timeout / streaming (TestTheStdioBridgeLifecycleMatrix); kept for what it pins beyond them.
func TestAQuietGETStreamsProcessIsEvictedForANewSessionAndItsSessionThenGets404(t *testing.T) {
	b := newBridge(t, func(c *Config) {
		c.Pool = NewPool(0, 1)
		c.StreamIdleTimeout = streamIdle
	})
	s := b.initialize(t, "alice")
	ev := b.listen(t, context.Background(), s)
	if res := b.post(t, "alice", "", initialize); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("initialize while the GET stream has been quiet under %s: status %d, want 503", streamIdle, res.StatusCode)
	}
	b.clk.Advance(streamIdle)
	if s2 := b.initialize(t, "alice"); s2 == "" || s2 == s {
		t.Fatalf("new session %q, want a new one", s2)
	}
	if got := ev.all(); len(got) != 0 { // all returns once the stream has ended
		t.Fatalf("the evicted GET stream got %q, want it to end", got)
	}
	// The client's next request on the old session gets 404 and it starts a new one (2025-11-25
	// transports, Session Management).
	if code := b.do(t, context.Background(), http.MethodGet, "alice", s, "").StatusCode; code != http.StatusNotFound {
		t.Fatalf("the evicted session: status %d, want 404", code)
	}
}

func TestALegacyRequestAwaitingItsAnswerKeepsItsProcessBesideAQuietGETStream(t *testing.T) {
	b := newBridge(t, func(c *Config) {
		c.Pool = NewPool(0, 1)
		c.StreamIdleTimeout = streamIdle
	})
	s := b.initialize(t, "alice")
	b.listen(t, context.Background(), s)
	eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`)) // in flight: a request lease
	b.clk.Advance(streamIdle)
	if res := b.post(t, "alice", "", initialize); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("initialize past the timeout with a request in flight: status %d, want 503", res.StatusCode)
	}
}

// An MCP session keeps working after a request to it ends just as its message is written: the next
// notification, from a request still live, is accepted, not answered 404 as if the session were gone
// (#547). The ending races the write; each try ends its request after a different number of
// scheduler yields, so some endings reach the bridge's write whatever the scheduler (under -race
// too), and correct code passes each one. A try whose ending cut the write short stops the process
// (partial_write), as a broken frame must, and the next try starts a new MCP session; any other stop
// is a session wrongly ended, which the next try's 404 catches.
func TestAnMCPSessionKeepsWorkingAfterARequestToItEndsAsItsMessageIsWritten(t *testing.T) {
	b := newBridge(t, nil)
	note := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	sid := b.initialize(t, "alice")
	for i := range 500 {
		stops := b.stops("partial_write")
		ctx, cancel := context.WithCancel(context.Background())
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(note))
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set(userHeader, "alice")
		r.Header.Set(sessionHeader, sid)
		go func(wait time.Duration) {
			for start := time.Now(); time.Since(start) < wait; {
				runtime.Gosched()
			}
			cancel()
		}(raceWait(i))
		b.bridge.ServeHTTP(httptest.NewRecorder(), r)
		if b.stops("partial_write") != stops {
			sid = b.initialize(t, "alice")
			continue
		}
		if res := b.post(t, "alice", sid, note); res.StatusCode != http.StatusAccepted {
			t.Fatalf("try %d: a live notification after one whose request ended: status %d; want 202, its MCP session still working", i, res.StatusCode)
		}
	}
}

// raceWait is how long try i of a race waits before it ends its request: none, then from 1µs to
// about 4ms on a log scale, so some tries land on the window whether the bridge reaches its write
// in microseconds or, under -race, much later.
func raceWait(i int) time.Duration {
	k := i % 49
	if k == 0 {
		return 0
	}
	return time.Duration(float64(time.Microsecond) * math.Pow(2, float64(k-1)/4))
}
