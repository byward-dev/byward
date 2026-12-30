package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// listenedUpstream is a 2026-07-28 upstream that holds each subscriptions/listen open, acknowledged,
// and sends on a subject's open listen each message send gives it ("" ends that listen instead).
// refuse answers a listen with that HTTP status; answer, with that JSON-RPC message, as JSON or, with
// onStream, on an event stream. down is how many requests with a method it first answers HTTP 503,
// unrecorded. seen, when set, is told of each listen as it arrives. It records the subject and the
// body of each listen.
type listenedUpstream struct {
	refuse   int
	answer   string
	onStream bool
	down     map[string]int
	seen     func(r *http.Request)
	legacy   bool // it answers server/discover HTTP 400, as a 2025-11-25 server
	mu       sync.Mutex
	notices  map[string]chan string
	subjects []string
	bodies   []string
	open     int
}

// to is the channel of subject's listens.
func (f *listenedUpstream) to(subject string) chan string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.notices == nil {
		f.notices = map[string]chan string{}
	}
	if f.notices[subject] == nil {
		f.notices[subject] = make(chan string)
	}
	return f.notices[subject]
}

func (f *listenedUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if f.isDown(body) {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case bytes.Contains(body, []byte(`"server/discover"`)) && f.legacy:
		http.Error(w, "no session", http.StatusBadRequest)
		return
	case bytes.Contains(body, []byte(`"server/discover"`)): // as modern answers it (gateway_test.go); this is the 2nd copy
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}`))
		return
	case !bytes.Contains(body, []byte(`"subscriptions/listen"`)):
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[]}}`))
		return
	}
	if f.seen != nil {
		f.seen(r)
	}
	id, _ := resource.IdentityFrom(r.Context())
	f.mu.Lock()
	f.subjects, f.bodies = append(f.subjects, id.Subject), append(f.bodies, string(body))
	f.mu.Unlock()
	switch {
	case f.refuse != 0:
		http.Error(w, "no", f.refuse)
		return
	case f.answer != "" && f.onStream:
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: " + f.answer + "\n\n"))
		return
	case f.answer != "":
		_, _ = w.Write([]byte(f.answer))
		return
	}
	notices := f.to(id.Subject)
	f.mu.Lock()
	f.open++
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.open--; f.mu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n"))
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-notices:
			if msg == "" {
				return
			}
			if _, err := w.Write([]byte("event: message\ndata: " + msg + "\n\n")); err != nil {
				return
			}
		}
	}
}

// isDown reports whether f answers the request with body HTTP 503, and counts it off down.
func (f *listenedUpstream) isDown(body []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for m, n := range f.down {
		if n > 0 && bytes.Contains(body, []byte(`"`+m+`"`)) {
			f.down[m]--
			return true
		}
	}
	return false
}

// state is the subjects of the listens f got, and how many are open now.
func (f *listenedUpstream) state() (subjects []string, open int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.subjects), f.open
}

// listenedGateway is a gateway over f, upstream a, with a hub, served to callers whose tokens live
// for ttl; edit changes its configuration first.
func listenedGateway(t *testing.T, f http.Handler, ttl time.Duration, edit func(*Config)) (*Gateway, *httptest.Server) {
	t.Helper()
	c := Config{Upstreams: []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: f}}, Resource: "g", Changes: NewHub(),
		ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100,
		RetryFirst: time.Millisecond, RetryMax: 20 * time.Millisecond, EraFor: time.Hour}
	if edit != nil {
		edit(&c)
	}
	g := New(c)
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	return g, streamServer(t, g, ttl)
}

// upstreamListenBody is the body of every upstream listen: every list kind, and byward's own _meta,
// never a client's.
const upstreamListenBody = `{"id":1,"jsonrpc":"2.0","method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"byward-gateway","version":"1"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"notifications":` + allListsAck + `}}`

// opened opens subject's listen of every list kind at srv and returns its stream's close.
func opened(t *testing.T, srv *httptest.Server, subject string) (data <-chan string, closeIt func()) {
	t.Helper()
	return openedListen(t, srv, subject, allLists, allListsAck)
}

// holdAs holds g's caller alice's listen to upstream a with no client stream, for the identity of
// subject whose token lives for exp, until release or the end of the test.
func holdAs(t *testing.T, g *Gateway, subject string, exp time.Duration) (release func()) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r = r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: subject, PrincipalType: "user", ExpiresAt: time.Now().Add(exp)}))
	return holdFor(t, g, r, "user\x00alice")
}

// holdFor holds caller's listen to g's upstream a with no client stream, for r, until release or the
// end of the test.
func holdFor(t *testing.T, g *Gateway, r *http.Request, caller string) (release func()) {
	t.Helper()
	release = g.states["a"].holdListen(request{r: r, caller: caller, version: Version})
	t.Cleanup(release)
	return release
}

// takenFor2025 reports whether g holds its upstream a for a 2025-11-25 one.
func takenFor2025(g *Gateway) bool {
	st := g.states["a"]
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.verdict == eraLegacy
}

// sent sends msg on ch, failing the test when nothing takes it within a few seconds.
func sent(t *testing.T, ch chan<- string, msg string) {
	t.Helper()
	select {
	case ch <- msg:
	case <-time.After(5 * time.Second):
		t.Fatalf("no listen took %q", msg)
	}
}

// ADR-0036 §10 as amended (#1122): a caller with a client stream open holds one listen to each
// 2026-07-28 HTTP upstream, as the caller, with byward's own params: however many streams it opens,
// one; it ends with the caller's last stream. Each caller holds its own.
func TestACallerHoldsOneUpstreamListenWhileItsStreamsAreOpen(t *testing.T) {
	f := &listenedUpstream{}
	g, srv := listenedGateway(t, f, time.Hour, nil)
	_, closeA1 := opened(t, srv, "alice")
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	_, closeA2 := opened(t, srv, "alice")
	_, closeB := opened(t, srv, "bob")
	waitFor(t, func() bool { _, open := f.state(); return open == 2 })
	if subjects, _ := f.state(); !slices.Equal(subjects, []string{"alice", "bob"}) {
		t.Errorf("listens of %v, want one of alice's, one of bob's", subjects)
	}
	f.mu.Lock()
	for _, b := range f.bodies {
		if b != upstreamListenBody {
			t.Errorf("listen body %s, want %s", b, upstreamListenBody)
		}
	}
	f.mu.Unlock()
	closeA1()
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 2 }) // alice's first stream has ended
	time.Sleep(50 * time.Millisecond)
	if _, open := f.state(); open != 2 {
		t.Errorf("%d listens open after one of alice's two streams closed, want 2", open)
	}
	closeA2()
	waitFor(t, func() bool { _, open := f.state(); return open == 1 }) // bob's
	closeB()
	waitFor(t, func() bool { _, open := f.state(); return open == 0 })
	if subjects, _ := f.state(); len(subjects) != 2 {
		t.Errorf("listens of %v, want no more", subjects)
	}
}

// A 2025-11-25 client's GET stream holds its caller's upstream listens too, and shares them with the
// caller's 2026-07-28 listens.
func TestALegacyClientsGetStreamHoldsItsCallersUpstreamListen(t *testing.T) {
	f := &listenedUpstream{}
	ring := legacyRing(t)
	g, srv := listenedGateway(t, f, time.Hour, func(c *Config) {
		box, err := token.NewBox(ring, token.PurposeGatewaySession, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		c.Sessions = Sessions{Box: box, Lifetime: time.Hour}
	})
	resp := get(t, srv, "alice", initialized(t, g, "alice"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	_, closeL := opened(t, srv, "alice")
	closeL()
	time.Sleep(50 * time.Millisecond)
	if subjects, open := f.state(); open != 1 || !slices.Equal(subjects, []string{"alice"}) {
		t.Errorf("listens of %v, %d open; want the GET stream's one alone, as alice", subjects, open)
	}
	_ = resp.Body.Close()
	waitFor(t, func() bool { _, open := f.state(); return open == 0 })
}

// What a 2026-07-28 upstream sends on a caller's listen is that caller's change (ADR-0036 §10,
// invariant 13): its list_changed reaches the caller's streams, never another caller's; an
// unknown notification is passed over.
func TestAnUpstreamListensChangeReachesItsCallersStreamsOnly(t *testing.T) {
	f := &listenedUpstream{}
	_, srv := listenedGateway(t, f, time.Hour, nil)
	alice, _ := opened(t, srv, "alice")
	bob, _ := opened(t, srv, "bob")
	waitFor(t, func() bool { _, open := f.state(); return open == 2 })
	sent(t, f.to("alice"), `{"jsonrpc":"2.0","method":"notifications/message","params":{}}`)
	sent(t, f.to("alice"), notice("tools"))
	sent(t, f.to("bob"), notice("prompts"))
	if got := next(t, alice); got != listenNotice("tools") {
		t.Errorf("alice: %s, want %s", got, listenNotice("tools"))
	}
	if got := next(t, bob); got != listenNotice("prompts") {
		t.Errorf("bob: %s, want %s", got, listenNotice("prompts"))
	}
}

// A listen the upstream ends is opened again after a backoff, as long as the caller's stream is open.
func TestAnUpstreamListenThatEndsIsOpenedAgain(t *testing.T) {
	f := &listenedUpstream{}
	_, srv := listenedGateway(t, f, time.Hour, nil)
	opened(t, srv, "alice")
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	sent(t, f.to("alice"), "")
	waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && len(subjects) == 2 })
}

// An upstream that refuses a caller's listen, with HTTP 404 or 405 or a JSON-RPC "Method not found",
// as JSON or on the listen's event stream, is not asked again for that caller within EraFor, while a
// stream of its is open: its list changes reach the caller when its lists expire.
func TestACallersRefusedUpstreamListenIsNotAskedAgainWithinEraFor(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *listenedUpstream
	}{
		{"405", &listenedUpstream{refuse: http.StatusMethodNotAllowed}},
		{"404", &listenedUpstream{refuse: http.StatusNotFound}},
		{"Method not found", &listenedUpstream{answer: methodNotFound}},
		{"Method not found on the stream", &listenedUpstream{answer: methodNotFound, onStream: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, srv := listenedGateway(t, c.f, time.Hour, nil)
			opened(t, srv, "alice")
			waitFor(t, func() bool { subjects, _ := c.f.state(); return len(subjects) == 1 })
			opened(t, srv, "alice") // joins the listen waiting it out
			time.Sleep(50 * time.Millisecond)
			if subjects, _ := c.f.state(); len(subjects) != 1 {
				t.Errorf("listens of %v, want one", subjects)
			}
		})
	}
}

// Once EraFor has passed since an upstream refused a listen, it is asked again for the caller's
// streams that stayed open, a stream opened meanwhile among them: it may have learnt to listen.
func TestAnUpstreamThatRefusedAListenIsAskedAgainAfterEraFor(t *testing.T) {
	f := &listenedUpstream{refuse: http.StatusMethodNotAllowed}
	_, srv := listenedGateway(t, f, time.Hour, func(c *Config) { c.EraFor = 100 * time.Millisecond })
	_, closeFirst := opened(t, srv, "alice")
	waitFor(t, func() bool { subjects, _ := f.state(); return len(subjects) >= 1 })
	opened(t, srv, "alice") // within EraFor: it joins the listen waiting it out
	closeFirst()
	// asked again once per EraFor while refused: at least once more, as alice alone
	waitFor(t, func() bool {
		subjects, _ := f.state()
		return len(subjects) >= 2 && !slices.ContainsFunc(subjects, func(s string) bool { return s != "alice" })
	})
}

// A listen that fails otherwise, or that the upstream completes at once, as JSON or on its stream,
// is asked again after a backoff: none of those refuses listens.
func TestAnUpstreamListenThatFailsOrCompletesIsAskedAgain(t *testing.T) {
	complete := `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`
	for _, c := range []struct {
		name string
		f    *listenedUpstream
	}{
		{"503", &listenedUpstream{refuse: http.StatusServiceUnavailable}},
		{"another error", &listenedUpstream{answer: string(answer.Error(json.RawMessage(subID), -32603, "Internal error"))}},
		{"completed", &listenedUpstream{answer: complete}},
		{"completed on the stream", &listenedUpstream{answer: complete, onStream: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, srv := listenedGateway(t, c.f, time.Hour, nil) // EraFor an hour: a refusal would be asked once
			opened(t, srv, "alice")
			waitFor(t, func() bool { subjects, _ := c.f.state(); return len(subjects) >= 3 })
		})
	}
}

// What a gateway's upstream says where it should have said something else is never quoted in the log
// (invariant 2, #1304): its error to a listen, the type of its answer to a listen or to a session's GET,
// and the version it answers initialize with, unless that is a date, as MCP's versions are.
func TestAGatewayUpstreamsUnexpectedAnswerIsLoggedWithoutItsText(t *testing.T) {
	const secret = "canary-op-key"
	typed := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/"+secret)
		w.WriteHeader(http.StatusOK)
	}
	listen := func(f http.Handler) func(*testing.T, *slog.Logger) {
		return func(t *testing.T, log *slog.Logger) {
			_, srv := listenedGateway(t, f, time.Hour, func(c *Config) { c.Log = log })
			opened(t, srv, "alice")
		}
	}
	legacy := func(l http.Handler) func(*testing.T, *slog.Logger) {
		return func(t *testing.T, log *slog.Logger) {
			lifetime, end := context.WithCancel(context.Background()) // ended before Close, which waits for the retry loop
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Changes, c.Log, c.Lifetime = NewHub(), log, lifetime })
			t.Cleanup(func() { end(); _ = g.Close(context.Background()) })
			postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
		}
	}
	for _, c := range []struct {
		name string
		run  func(*testing.T, *slog.Logger)
		want string
	}{
		{"a listen's error", listen(&listenedUpstream{answer: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"` + secret + `","data":"` + secret + `"}}`}), "it answered the listen with a JSON-RPC error -32603"},
		{"the type of a listen's answer", listen(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Mcp-Method") == "subscriptions/listen" {
				typed(w)
				return
			}
			(&listenedUpstream{}).ServeHTTP(w, r)
		})), "its answer is not an event stream"},
		{"the type of a GET's answer", legacy(getAnswer(&fakelegacy.Upstream{}, typed)), "its answer is not an event stream"},
		{"a version that is no date", legacy(&fakelegacy.Upstream{Version: secret}), "it answered initialize with another protocol version, not 2025-11-25"},
		{"a version that is a date", legacy(&fakelegacy.Upstream{Version: "2025-06-18"}), "it answered initialize with protocol version 2025-06-18, not 2025-11-25"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs logsink.Buffer
			defer func() {
				if t.Failed() {
					t.Logf("want an error %q in the log %s", c.want, logs.String())
				}
			}()
			c.run(t, slog.New(slog.NewJSONHandler(&logs, nil)))
			waitFor(t, func() bool { return strings.Contains(logs.String(), `"error":"`+c.want+`"`) })
			if strings.Contains(logs.String(), secret) {
				t.Errorf("log %s; want none of the upstream's %q", logs.String(), secret)
			}
		})
	}
}

// getAnswer is l, but that it answers each GET with 200 and what answer writes.
func getAnswer(l http.Handler, answer func(http.ResponseWriter)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			answer(w)
			return
		}
		l.ServeHTTP(w, r)
	})
}

// methodNotFound is a listen's JSON-RPC "Method not found".
var methodNotFound = string(answer.Error(json.RawMessage(subID), -32601, "Method not found"))

// A listen's context goes through Detach, as a background retry's does (listDetached): what belongs
// to the stream that started it, such as its audit record, is not the listen's.
func TestAnUpstreamListenIsDetachedFromTheStreamThatStartedIt(t *testing.T) {
	type streamOnly struct{}
	var detached, kept atomic.Int32
	f := &listenedUpstream{seen: func(r *http.Request) {
		if r.Context().Value(streamOnly{}) == nil {
			detached.Add(1)
		} else {
			kept.Add(1)
		}
	}}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) {
		c.Detach = func(ctx context.Context) context.Context { return context.WithValue(ctx, streamOnly{}, nil) }
	})
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r = r.WithContext(context.WithValue(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice", PrincipalType: "user"}), streamOnly{}, "the stream's"))
	holdFor(t, g, r, "user\x00alice")
	waitFor(t, func() bool { return detached.Load() == 1 })
	if kept.Load() != 0 {
		t.Error("a listen kept the stream's own value")
	}
}

// A stream that closes as another of its caller's opens leaves one listen: the first one's end never
// forgets the listen that took its place, so the caller's next stream joins it, and a second release
// of one stream ends nothing another stream holds.
func TestAReplacedListensEndKeepsItsReplacement(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, nil)
	first := holdAs(t, g, "alice-1", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	first()
	holdAs(t, g, "alice-2", time.Hour)
	waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && len(subjects) == 2 })
	time.Sleep(50 * time.Millisecond) // the first listen's goroutine has ended by now
	third := holdAs(t, g, "alice-3", time.Hour)
	time.Sleep(50 * time.Millisecond)
	if subjects, open := f.state(); open != 1 || len(subjects) != 2 {
		t.Fatalf("listens of %v, %d open; want alice-2's alone, which alice-3 joined", subjects, open)
	}
	third()
	third()
	time.Sleep(50 * time.Millisecond)
	if subjects, open := f.state(); open != 1 || len(subjects) != 2 {
		t.Errorf("listens of %v, %d open; want alice-2's alone, held by its stream", subjects, open)
	}
}

// No upstream listen is open for a caller whose token is revoked, whether its client stream holds the
// listen or only holdListen does (with no stream): the listen's own check closes it, and none is open
// while the token stays revoked.
func TestNoUpstreamListenIsOpenForARevokedCaller(t *testing.T) {
	for _, c := range []struct {
		name string
		hold func(t *testing.T, g *Gateway, srv *httptest.Server)
	}{
		{"through its stream", func(t *testing.T, _ *Gateway, srv *httptest.Server) { opened(t, srv, "alice") }},
		{"by the listen's own check", func(t *testing.T, g *Gateway, _ *httptest.Server) { holdAs(t, g, "alice", time.Hour) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			var revoked atomic.Bool
			g, srv := listenedGateway(t, f, time.Hour, func(cf *Config) {
				cf.keepAlive = 10 * time.Millisecond
				cf.Revoked = func(resource.Identity) bool { return revoked.Load() }
			})
			c.hold(t, g, srv)
			waitFor(t, func() bool { _, open := f.state(); return open == 1 })
			revoked.Store(true)
			waitFor(t, func() bool { _, open := f.state(); return open == 0 })
			time.Sleep(50 * time.Millisecond)
			if subjects, _ := f.state(); len(subjects) != 1 {
				t.Errorf("listens of %v, want none after the revocation", subjects)
			}
		})
	}
}

// Only a 2026-07-28 HTTP upstream that serves the caller gets its listen: not a stdio one (no URL),
// nor one Serves refuses the caller, nor a 2025-11-25 one, whose sessions' GET listeners hear it.
func TestOnlyAnHTTPUpstreamThatServesTheCallerGetsItsListen(t *testing.T) {
	for _, c := range []struct {
		name   string
		legacy bool
		edit   func(*Config)
	}{
		{"stdio", false, func(c *Config) { c.Upstreams[0].URL = "" }},
		{"not serving the caller", false, func(c *Config) { c.Serves = func(*http.Request, string) bool { return false } }},
		{"2025-11-25", true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{legacy: c.legacy}
			g, srv := listenedGateway(t, f, time.Hour, c.edit)
			opened(t, srv, "alice")
			if c.legacy { // its probe runs before the listen would
				waitFor(t, func() bool { return takenFor2025(g) })
			}
			time.Sleep(50 * time.Millisecond)
			if subjects, _ := f.state(); len(subjects) != 0 {
				t.Errorf("listens of %v, want none", subjects)
			}
		})
	}
}

// Close ends the upstream listens, and returns once they have, though their client streams are open.
func TestCloseEndsTheUpstreamListens(t *testing.T) {
	f := &listenedUpstream{}
	g, srv := listenedGateway(t, f, time.Hour, nil)
	opened(t, srv, "alice")
	opened(t, srv, "bob")
	waitFor(t, func() bool { _, open := f.state(); return open == 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, open := f.state(); open != 0 {
		t.Errorf("%d listens open after Close, want none", open)
	}
}

// No upstream listen is open past its caller's token's expiry: with no client stream to end, the
// listen's own check closes it, and none is opened for the expired token.
func TestNoUpstreamListenIsOpenPastItsCallersTokenExpiry(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.keepAlive = 10 * time.Millisecond })
	holdAs(t, g, "alice", 300*time.Millisecond)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	waitFor(t, func() bool { _, open := f.state(); return open == 0 })
	time.Sleep(50 * time.Millisecond)
	if subjects, _ := f.state(); len(subjects) != 1 {
		t.Errorf("listens of %v, want none after the expiry", subjects)
	}
}

// A caller whose token has expired, but whose requests byward still accepts, has its upstream listen.
func TestAnUpstreamListenGoesOnUntilItsCallersTokenIsRefused(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.keepAlive = 10 * time.Millisecond })
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	now := time.Now()
	id := resource.Identity{Subject: "alice", PrincipalType: "user", ExpiresAt: now.Add(-time.Second), RefusedFrom: now.Add(time.Hour)}
	holdFor(t, g, r.WithContext(resource.WithIdentity(r.Context(), id)), "user\x00alice")
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	time.Sleep(50 * time.Millisecond) // five keepAlives
	if subjects, open := f.state(); open != 1 || len(subjects) != 1 {
		t.Errorf("listens of %v, %d open; want the first one still open", subjects, open)
	}
}

// A caller's newer token keeps its upstream listen past the first token's expiry: the listen, which
// carried the first identity, is opened again as the newer one (holdListen with no client stream, as
// each stream holds it).
func TestAnUpstreamListenGoesOnWithTheCallersNewestToken(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.keepAlive = 10 * time.Millisecond })
	holdAs(t, g, "alice-old", 300*time.Millisecond)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	holdAs(t, g, "alice-new", time.Hour)
	waitFor(t, func() bool {
		subjects, open := f.state()
		return open == 1 && slices.Equal(subjects, []string{"alice-old", "alice-new"})
	})
	time.Sleep(50 * time.Millisecond) // five keepAlives
	if subjects, open := f.state(); open != 1 || len(subjects) != 2 {
		t.Errorf("listens of %v, %d open; want the first token's, then one open of the newer one's", subjects, open)
	}
}

// A stream that joins as its caller's token is found revoked gets a listen: the hold goes on, and
// the next listen carries the stream's identity. Revoked opens that stream, at the moment the listen
// asks about the old token, outside st.mu (acting): between the check and the wait, where a join must
// not be lost, or the stream waits out the backoff.
func TestAStreamThatJoinsAsItsCallersTokenIsFoundRevokedGetsAListen(t *testing.T) {
	for _, c := range []struct {
		name        string
		atOnce      bool // alice-old is revoked before its first listen
		first, most time.Duration
		want        []string
	}{
		{"after a listen ended", false, time.Millisecond, 20 * time.Millisecond, []string{"alice-old", "alice-new"}},
		{"before an hour's backoff", true, time.Hour, time.Hour, []string{"alice-new"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			var armed atomic.Bool
			armed.Store(c.atOnce)
			var joined sync.Once
			var g *Gateway
			g, _ = listenedGateway(t, f, time.Hour, func(cf *Config) {
				cf.keepAlive, cf.RetryFirst, cf.RetryMax = time.Hour, c.first, c.most // only the check before each listen asks Revoked
				cf.Revoked = func(id resource.Identity) bool {
					if !armed.Load() || id.Subject != "alice-old" {
						return false
					}
					joined.Do(func() { holdAs(t, g, "alice-new", 2*time.Hour) }) // the client reconnects with a fresh token
					return true
				}
			})
			holdAs(t, g, "alice-old", time.Hour)
			if !c.atOnce {
				waitFor(t, func() bool { _, open := f.state(); return open == 1 })
				armed.Store(true)
				sent(t, f.to("alice-old"), "") // the upstream ends the listen: the next check finds alice-old revoked
			}
			waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && slices.Equal(subjects, c.want) })
		})
	}
}

// Two clients of one user hold one listen: when one's grant is revoked, the listen goes on for the
// other's, whose token byward still acts for, whichever identity carried it, and is opened again as
// the other's while the revoked stream has yet to end.
func TestAnUpstreamListenGoesOnForItsCallersOtherStreamWhenOnesGrantIsRevoked(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		open                bool // the revoked stream stays open, and the upstream ends the listen
		want                []string
	}{
		{"the revoked stream joined it last", "alice-b", "alice-a", false, []string{"alice-b"}},
		{"the revoked stream's identity carried it", "alice-a", "alice-b", false, []string{"alice-a", "alice-b"}},
		{"the revoked stream is open as it is opened again", "alice-b", "alice-a", true, []string{"alice-b", "alice-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &listenedUpstream{}
			var revoked atomic.Bool
			g, _ := listenedGateway(t, f, time.Hour, func(c *Config) {
				c.keepAlive = 10 * time.Millisecond
				c.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.Subject == "alice-a" }
			})
			releaseFirst := holdAs(t, g, tc.first, time.Hour)
			waitFor(t, func() bool { _, open := f.state(); return open == 1 })
			releaseSecond := holdAs(t, g, tc.second, 2*time.Hour) // the newest token
			revoked.Store(true)
			if tc.open {
				sent(t, f.to("alice-b"), "")
			} else {
				map[string]func(){tc.first: releaseFirst, tc.second: releaseSecond}["alice-a"]() // its stream ends
			}
			held := func() bool { subjects, open := f.state(); return open == 1 && slices.Equal(subjects, tc.want) }
			waitFor(t, held)
			time.Sleep(50 * time.Millisecond) // five keepAlives
			if !held() {
				subjects, open := f.state()
				t.Fatalf("listens of %v, %d open; want %v, 1 open", subjects, open, tc.want)
			}
		})
	}
}

// A deny list that says a caller's token is revoked for a moment, as Revoked does when it cannot be
// read, ends the open listen but not the caller's listening: once byward acts for the token again,
// the stream that still holds it gets a listen, without the client reconnecting. Meanwhile it is asked again
// after each backoff, not in a busy loop.
func TestAnUpstreamListenComesBackAfterADenyListBlip(t *testing.T) {
	f := &listenedUpstream{}
	var blip atomic.Bool
	var asked atomic.Int64
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) {
		c.keepAlive = 10 * time.Millisecond
		c.Revoked = func(resource.Identity) bool { asked.Add(1); return blip.Load() }
	})
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	blip.Store(true)
	waitFor(t, func() bool { _, open := f.state(); return open == 0 })
	before, start := asked.Load(), time.Now()
	time.Sleep(50 * time.Millisecond) // five keepAlives, and the backoff's checks in between
	// At most one per RetryMax (20 ms) once the backoff has grown, and a few while it grows.
	if n, took := asked.Load()-before, time.Since(start); n > int64(took/(20*time.Millisecond))+10 {
		t.Errorf("Revoked asked %d times in %v with no listen open, want about one per backoff", n, took)
	}
	blip.Store(false)
	waitFor(t, func() bool {
		subjects, open := f.state()
		return open == 1 && slices.Equal(subjects, []string{"alice", "alice"})
	})
}

// A listen opened again, while several of its caller's streams hold it, carries the newest of their
// tokens, the one byward acts for longest, whichever stream joined first.
func TestAReopenedUpstreamListenCarriesTheNewestToken(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, nil)
	holdAs(t, g, "alice-old", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	holdAs(t, g, "alice-new", 3*time.Hour)
	holdAs(t, g, "alice-mid", 2*time.Hour)
	sent(t, f.to("alice-old"), "")
	waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && len(subjects) == 2 })
	if subjects, _ := f.state(); !slices.Equal(subjects, []string{"alice-old", "alice-new"}) {
		t.Errorf("listens of %v, want the first one's, then the newest token's", subjects)
	}
}

// Without authentication, a caller's listen carries no identity and asks no deny list: it stays open
// while its stream holds it (a gateway with no auth).
func TestAnUnauthenticatedCallersUpstreamListenStaysOpen(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) {
		c.keepAlive = 10 * time.Millisecond
		c.Revoked = func(resource.Identity) bool { return true }
	})
	holdFor(t, g, httptest.NewRequest(http.MethodPost, "/mcp", nil), "anonymous")
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	time.Sleep(50 * time.Millisecond) // five keepAlives
	if subjects, open := f.state(); open != 1 || !slices.Equal(subjects, []string{""}) {
		t.Errorf("listens of %v, %d open; want one, open, with no identity", subjects, open)
	}
}

// A listen opens once the upstream's era can be told: a probe that fails is no verdict, and the
// listen is asked again after the backoff, not given up while the caller's stream stays open.
func TestAnUpstreamListenIsOpenedAfterAFailedProbe(t *testing.T) {
	f := &listenedUpstream{down: map[string]int{"server/discover": 1}}
	g, _ := listenedGateway(t, f, time.Hour, nil)
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
}

// A listen that keeps failing is asked again once per backoff, never in a busy loop against the
// upstream.
func TestAFailingUpstreamListenIsAskedAtMostOncePerBackoff(t *testing.T) {
	f := &listenedUpstream{refuse: http.StatusServiceUnavailable}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.RetryFirst, c.RetryMax = 20*time.Millisecond, 20*time.Millisecond })
	start := time.Now()
	holdAs(t, g, "alice", time.Hour)
	time.Sleep(200 * time.Millisecond)
	if subjects, _ := f.state(); len(subjects) > int(time.Since(start)/(20*time.Millisecond))+2 {
		t.Errorf("%d listens in %v with a 20 ms backoff", len(subjects), time.Since(start))
	}
}

// A listen passes over an event it cannot use, one that is not JSON or a list change of a kind
// byward does not know, and goes on: the next change still reaches the caller.
func TestAnUpstreamListenPassesOverEventsItCannotUse(t *testing.T) {
	for _, c := range []struct{ name, event string }{
		{"not JSON", "not json"},
		{"an unknown list kind", notice("widgets")},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			_, srv := listenedGateway(t, f, time.Hour, nil)
			data, _ := opened(t, srv, "alice")
			waitFor(t, func() bool { _, open := f.state(); return open == 1 })
			sent(t, f.to("alice"), c.event)
			sent(t, f.to("alice"), notice("tools"))
			if got := next(t, data); got != listenNotice("tools") {
				t.Errorf("the stream got %s, want %s", got, listenNotice("tools"))
			}
			if subjects, open := f.state(); open != 1 || !slices.Equal(subjects, []string{"alice"}) {
				t.Errorf("listens of %v, %d open; want one, kept open", subjects, open)
			}
		})
	}
}

// No listen opens once Close began, for a stream that holds one after it.
func TestNoUpstreamListenOpensAfterClose(t *testing.T) {
	f := &listenedUpstream{}
	g, _ := listenedGateway(t, f, time.Hour, nil)
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	holdAs(t, g, "alice", time.Hour)
	time.Sleep(50 * time.Millisecond)
	if subjects, _ := f.state(); len(subjects) != 0 {
		t.Errorf("listens of %v after Close", subjects)
	}
}

// An upstream that answers a listen with an error on its stream and keeps the stream open is asked
// again: the listen ends with its answer, whatever the upstream does with the connection.
func TestAnUpstreamListenAnsweredWithAnErrorOnItsOpenStreamIsAskedAgain(t *testing.T) {
	var listens atomic.Int32
	f := &listenedUpstream{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"subscriptions/listen"`)) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			f.ServeHTTP(w, r)
			return
		}
		listens.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: " + string(answer.Error(json.RawMessage(subID), -32603, "Internal error")) + "\n\n"))
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	g, _ := listenedGateway(t, h, time.Hour, nil)
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { return listens.Load() >= 3 })
}

// An upstream that refuses one caller's listen, as one that answers a user it does not know 404, is
// asked for another's all the same: the refusal is the caller's alone (found by the #1206 review).
func TestAnUpstreamsRefusalOfOneCallersListenDoesNotStopAnothers(t *testing.T) {
	f := &listenedUpstream{}
	refused := make(chan struct{}, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if id, _ := resource.IdentityFrom(r.Context()); id.Subject == "alice" && bytes.Contains(body, []byte(`"subscriptions/listen"`)) {
			http.NotFound(w, r)
			select {
			case refused <- struct{}{}:
			default:
			}
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.ServeHTTP(w, r)
	})
	_, srv := listenedGateway(t, h, time.Hour, nil)
	opened(t, srv, "alice")
	waitFor(t, func() bool { return len(refused) == 1 })
	time.Sleep(50 * time.Millisecond) // byward has read the refusal
	opened(t, srv, "bob")
	waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && slices.Equal(subjects, []string{"bob"}) })
}

// A listen's era probe goes as the token the listen carries, as the listen does, never as the first
// stream's once that is revoked: an upstream that refuses the revoked grant's requests (as an
// On-Behalf-Of upstream does) still gives the caller's other stream its listen back.
func TestAListensEraProbeGoesAsTheTokenItCarries(t *testing.T) {
	f := &listenedUpstream{}
	var revoked atomic.Bool
	var mu sync.Mutex
	var probes []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := resource.IdentityFrom(r.Context())
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"server/discover"`)) {
			mu.Lock()
			probes = append(probes, id.Subject)
			mu.Unlock()
		}
		if revoked.Load() && id.Subject == "alice-a" {
			http.Error(w, "no downstream token", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.ServeHTTP(w, r)
	})
	g, _ := listenedGateway(t, h, time.Hour, func(c *Config) {
		c.keepAlive = 10 * time.Millisecond
		c.EraFor = 30 * time.Millisecond // the verdict goes stale, so the next listen probes again
		c.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.Subject == "alice-a" }
	})
	releaseA := holdAs(t, g, "alice-a", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	holdAs(t, g, "alice-b", 2*time.Hour)
	time.Sleep(60 * time.Millisecond)
	revoked.Store(true)
	releaseA()
	waitFor(t, func() bool {
		subjects, open := f.state()
		return open == 1 && slices.Equal(subjects, []string{"alice-a", "alice-b"})
	})
	mu.Lock()
	defer mu.Unlock()
	if len(probes) < 2 || slices.Contains(probes[1:], "alice-a") {
		t.Errorf("probes as %v; want the first as alice-a, then none as alice-a once revoked", probes)
	}
}

// A stream open while its upstream is a 2025-11-25 one gets a listen once that upstream speaks 2026-07-28: the
// verdict is asked again once stale, for the stream that stayed open, with no new one.
func TestAStreamHeldAtA2025UpstreamGetsAListenOnceTheUpstreamUpgrades(t *testing.T) {
	var legacy atomic.Bool
	legacy.Store(true)
	modern, old := &listenedUpstream{}, &listenedUpstream{legacy: true}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if legacy.Load() {
			old.ServeHTTP(w, r)
			return
		}
		modern.ServeHTTP(w, r)
	})
	g, _ := listenedGateway(t, h, time.Hour, func(c *Config) { c.EraFor = 100 * time.Millisecond })
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { return takenFor2025(g) })
	legacy.Store(false)
	waitFor(t, func() bool { _, open := modern.state(); return open == 1 })
}

// A listen lost to a brief 404 from in front of a 2026-07-28 upstream (a router during a deploy),
// which a stale verdict's probe reads as 2025-11-25, comes back for the stream that stayed open once
// the upstream is back and the verdict is stale (found by the #1206 review).
func TestAListenLostToABrief404ComesBackForTheStreamThatStayedOpen(t *testing.T) {
	f := &listenedUpstream{}
	var away atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if away.Load() {
			http.Error(w, "no route", http.StatusNotFound)
			return
		}
		f.ServeHTTP(w, r)
	})
	g, _ := listenedGateway(t, h, time.Hour, func(c *Config) { c.EraFor = 50 * time.Millisecond })
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	time.Sleep(80 * time.Millisecond) // the era verdict goes stale
	away.Store(true)
	sent(t, f.to("alice"), "") // the upstream restarts: the listen ends, and the probe meets the 404
	waitFor(t, func() bool { return takenFor2025(g) })
	away.Store(false)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
}

// refusing is f behind byward's own answer to subject's requests with method, marked as byward's own,
// as the relay marks one it can get no downstream token for (relay.Answer). It is "Method not found"
// on HTTP 200, as the relay passes on an upstream 403 with that JSON-RPC body: unmarked, it would
// read as an upstream that refuses listens. asked counts them.
func refusing(f http.Handler, subject, method string, asked *atomic.Int64) http.Handler {
	return bywardAnswers(f, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if id, _ := resource.IdentityFrom(r.Context()); id.Subject != subject || !bytes.Contains(body, []byte(`"`+method+`"`)) {
			return false
		}
		asked.Add(1)
		answer.MarkProxyAnswer(r.Context(), answer.FailedDownstreamToken)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(methodNotFound))
		return true
	})
}

// A token byward itself refuses, as one it can get no downstream token for, is not tried again at
// each step of the backoff, whether the era probe or the listen meets the refusal: each try costs a
// token exchange and an audit record that no client asked for. It does not decide the upstream's
// era, so another caller's listen opens (found by the #1206 review).
func TestATokenBywardRefusesIsNotTriedAtEachBackoffStep(t *testing.T) {
	for _, method := range []string{"server/discover", "subscriptions/listen"} {
		t.Run(method, func(t *testing.T) {
			f := &listenedUpstream{}
			var asked atomic.Int64
			g, srv := listenedGateway(t, refusing(f, "alice", method, &asked), time.Hour, func(c *Config) { c.RetryMax = time.Hour })
			holdAs(t, g, "alice", time.Hour)
			waitFor(t, func() bool { return asked.Load() == 1 })
			time.Sleep(100 * time.Millisecond) // six steps of a backoff from 1 ms
			if n := asked.Load(); n != 1 {
				t.Errorf("asked %d times as the refused token, want once within RetryMax", n)
			}
			opened(t, srv, "bob")
			waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && slices.Equal(subjects, []string{"bob"}) })
		})
	}
}

// When byward refuses one of a caller's streams' tokens, the listen carries another's, even once the
// backoff has grown to RetryMax, as long as the refused token is passed over: it is the newest, so it
// would be the first tried again.
func TestAListenPassesOverATokenBywardRefuses(t *testing.T) {
	for _, c := range []struct {
		name       string
		first, max time.Duration
	}{
		{"at the first step of the backoff", time.Millisecond, time.Hour},
		{"with the backoff at RetryMax", 50 * time.Millisecond, 50 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			var asked atomic.Int64
			refused, both := refusing(f, "alice-new", "subscriptions/listen", &asked), make(chan struct{})
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				<-both // the refusal comes with both tokens held
				refused.ServeHTTP(w, r)
			})
			g, _ := listenedGateway(t, h, time.Hour, func(cf *Config) { cf.RetryFirst, cf.RetryMax = c.first, c.max })
			holdAs(t, g, "alice-new", 2*time.Hour)
			holdAs(t, g, "alice-old", time.Hour)
			close(both)
			waitFor(t, func() bool {
				subjects, open := f.state()
				return open == 1 && slices.Equal(subjects, []string{"alice-old"})
			})
			if n := asked.Load(); n != 1 {
				t.Errorf("asked %d times as the refused token, want once", n)
			}
		})
	}
}

// A token byward refused is tried again, not passed over for good: the refusal may have passed.
func TestATokenBywardRefusedIsTriedAgainAfterRetryMax(t *testing.T) {
	var asked atomic.Int64
	g, _ := listenedGateway(t, refusing(&listenedUpstream{}, "alice", "subscriptions/listen", &asked), time.Hour, nil)
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { return asked.Load() >= 2 })
}

// Streams that share one token share what byward answered it: the token is tried once within RetryMax,
// not once per stream (found by the #1206 review).
func TestATokenBywardRefusesIsTriedOnceHoweverManyStreamsCarryIt(t *testing.T) {
	var asked atomic.Int64
	g, _ := listenedGateway(t, refusing(&listenedUpstream{}, "alice", "subscriptions/listen", &asked), time.Hour, func(c *Config) { c.RetryMax = time.Hour })
	id := resource.Identity{Subject: "alice", PrincipalType: "user", GrantID: "g1", ExpiresAt: time.Now().Add(time.Hour)}
	for range 20 {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		r = r.WithContext(resource.WithIdentity(r.Context(), id))
		holdFor(t, g, r, "user\x00alice")
	}
	waitFor(t, func() bool { return asked.Load() >= 1 })
	time.Sleep(100 * time.Millisecond)
	if n := asked.Load(); n != 1 {
		t.Errorf("one refused token of 20 streams was tried %d times within RetryMax, want once", n)
	}
}

// A stream with a good token that joins while byward refuses the caller's others gets its listen at
// once, not after the backoff the refused ones have grown (found by the #1206 review).
func TestAGoodTokenThatJoinsRefusedOnesIsTriedAtOnce(t *testing.T) {
	f := &listenedUpstream{}
	var asked atomic.Int64
	g, _ := listenedGateway(t, refusing(f, "alice-bad", "subscriptions/listen", &asked), time.Hour, func(c *Config) { c.RetryFirst, c.RetryMax = time.Hour, time.Hour })
	holdAs(t, g, "alice-bad", 2*time.Hour)
	waitFor(t, func() bool { return asked.Load() == 1 })
	time.Sleep(50 * time.Millisecond) // the loop is in its hour's wait
	holdAs(t, g, "alice-good", time.Hour)
	waitFor(t, func() bool {
		subjects, open := f.state()
		return open == 1 && slices.Equal(subjects, []string{"alice-good"})
	})
	if n := asked.Load(); n != 1 {
		t.Errorf("the refused token was tried %d times, want once: a join does not forget the refusal", n)
	}
}

// A token byward refuses holds back no other token of the caller's, one of another grant that expires
// with it or one of the same grant issued later among them.
func TestATokenBywardRefusesHoldsBackNoOther(t *testing.T) {
	exp, issued := time.Now().Add(time.Hour), time.Now()
	for _, c := range []struct {
		name string
		good resource.Identity
	}{
		{"of another grant", resource.Identity{GrantID: "g2", IssuedAt: issued, ExpiresAt: exp}},
		{"of the same grant, issued later", resource.Identity{GrantID: "g1", IssuedAt: issued.Add(time.Second), ExpiresAt: exp}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			var asked atomic.Int64
			g, _ := listenedGateway(t, refusing(f, "alice-bad", "subscriptions/listen", &asked), time.Hour, func(cf *Config) { cf.RetryMax = time.Hour })
			hold := func(subject string, id resource.Identity) {
				id.Subject, id.PrincipalType = subject, "user"
				r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
				holdFor(t, g, r.WithContext(resource.WithIdentity(r.Context(), id)), "user\x00alice")
			}
			hold("alice-bad", resource.Identity{GrantID: "g1", IssuedAt: issued, ExpiresAt: exp})
			waitFor(t, func() bool { return asked.Load() == 1 })
			hold("alice-good", c.good)
			waitFor(t, func() bool {
				subjects, open := f.state()
				return open == 1 && slices.Equal(subjects, []string{"alice-good"})
			})
		})
	}
}

// A stream that joins does not cut short the wait after the upstream itself failed: a client that
// opens streams drives no requests at an upstream that is down.
func TestAJoinDoesNotCutShortTheWaitAfterAFailedListen(t *testing.T) {
	f := &listenedUpstream{refuse: http.StatusServiceUnavailable}
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.RetryFirst, c.RetryMax = time.Hour, time.Hour })
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { subjects, _ := f.state(); return len(subjects) == 1 })
	time.Sleep(50 * time.Millisecond) // the loop is in its hour's wait
	holdAs(t, g, "alice", 2*time.Hour)
	time.Sleep(50 * time.Millisecond)
	if subjects, _ := f.state(); len(subjects) != 1 {
		t.Errorf("%d listens at an upstream that is down, want one", len(subjects))
	}
}

// The query of the stream that started a listen stays off it, a bare "?" included: it is the client's,
// and an upstream may refuse one it does not know with the 404 that refuses listens (found by the
// #1206 review).
func TestAnUpstreamListenCarriesNoQueryOfItsStreams(t *testing.T) {
	for _, target := range []string{"/mcp?zz=1", "/mcp?"} {
		t.Run(target, func(t *testing.T) {
			urls := make(chan string, 1)
			f := &listenedUpstream{seen: func(r *http.Request) { urls <- r.URL.String() }}
			g, _ := listenedGateway(t, f, time.Hour, nil)
			holdFor(t, g, httptest.NewRequest(http.MethodPost, target, nil), "anonymous")
			if got := next(t, urls); strings.Contains(got, "?") {
				t.Errorf("the listen went to %s, want no query", got)
			}
		})
	}
}

// A listen that held for RetryMax was no failure in a row: when it ends, it is opened again after
// RetryFirst, however far the backoff had grown before it.
func TestAListenThatHeldForRetryMaxIsOpenedAgainAfterRetryFirst(t *testing.T) {
	const first, most = 25 * time.Millisecond, 800 * time.Millisecond
	f := &listenedUpstream{down: map[string]int{"subscriptions/listen": 5}} // the next wait is most
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.RetryFirst, c.RetryMax = first, most })
	start := time.Now()
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	if took, grown := time.Since(start), 31*first; took < grown { // 1+2+4+8+16
		t.Errorf("five failures took %v, want at least %v: the backoff did not grow", took, grown)
	}
	time.Sleep(most + 50*time.Millisecond)
	ended := time.Now()
	sent(t, f.to("alice"), "")
	waitFor(t, func() bool { subjects, open := f.state(); return open == 1 && len(subjects) == 2 })
	if took := time.Since(ended); took >= most {
		t.Errorf("opened again after %v, want about RetryFirst (%v), not RetryMax (%v)", took, first, most)
	}
}

// The end of the gateway's Lifetime ends a caller's listen and forgets it, with its stream still open.
func TestTheGatewaysLifetimeEndsAnUpstreamListen(t *testing.T) {
	f := &listenedUpstream{}
	life, end := context.WithCancel(context.Background())
	defer end()
	g, _ := listenedGateway(t, f, time.Hour, func(c *Config) { c.Lifetime = life })
	holdAs(t, g, "alice", time.Hour)
	waitFor(t, func() bool { _, open := f.state(); return open == 1 })
	end()
	st := g.states["a"]
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		_, open := f.state()
		return open == 0 && len(st.listens) == 0
	})
}
