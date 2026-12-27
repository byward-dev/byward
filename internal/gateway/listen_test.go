package gateway

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// Every message on a listen opened with id 7 names its subscription so (2026-07-28 subscriptions).
const (
	subscriptionMeta = `"_meta":{"io.modelcontextprotocol/subscriptionId":7}`
	listenEnd        = `{"id":7,"jsonrpc":"2.0","result":{` + subscriptionMeta + `,"resultType":"complete"}}`
	allLists         = `{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}`
	allListsAck      = `{"promptsListChanged":true,"resourcesListChanged":true,"toolsListChanged":true}` // keys sorted, as answer.Encode writes them
)

// listenNotice is the list_changed of kind on a listen opened with id 7.
func listenNotice(kind string) string { return noticeWith(kind, `,"params":{`+subscriptionMeta+`}`) }

// acknowledged is the acknowledgement of a listen opened with id 7 that honours filter.
func acknowledged(filter string) string {
	return `{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{` + subscriptionMeta + `,"notifications":` + filter + `}}`
}

// listen sends subject's subscriptions/listen with id 7 and filter, its notifications member ("" for
// none).
func listen(t *testing.T, srv *httptest.Server, subject, filter string) *http.Response {
	t.Helper()
	params := meta
	if filter != "" {
		params += `,"notifications":` + filter
	}
	r, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{`+params+`}}`))
	r.Header.Set("Authorization", "Bearer "+subject)
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Mcp-Protocol-Version", Version)
	r.Header.Set("Mcp-Method", mcpmessage.MethodListen)
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// openListen opens subject's listen with filter, checks that its first event acknowledges ack, and
// returns its later events as they come.
func openListen(t *testing.T, srv *httptest.Server, subject, filter, ack string) <-chan string {
	t.Helper()
	data, _ := openedListen(t, srv, subject, filter, ack)
	return data
}

// openedListen is openListen, with the close of the listen's stream.
func openedListen(t *testing.T, srv *httptest.Server, subject, filter, ack string) (data <-chan string, closeIt func()) {
	t.Helper()
	resp := listen(t, srv, subject, filter)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("listen: %d %v", resp.StatusCode, resp.Header)
	}
	data = ssedata.Read(resp.Body)
	if got := next(t, data); got != acknowledged(ack) {
		t.Fatalf("first event %s, want the acknowledgement %s", got, acknowledged(ack))
	}
	return data, func() { _ = resp.Body.Close() }
}

// listenGateway is a gateway with a hub, served to callers whose tokens live for ttl.
func listenGateway(t *testing.T, ttl time.Duration) (*Gateway, *httptest.Server) {
	t.Helper()
	// one upstream: a listen is per caller, and its tests tell callers apart, not upstreams.
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	g.c.Resource, g.c.Changes = "g", NewHub()
	return g, streamServer(t, g, ttl)
}

// The acknowledgement is the listen's first event and names the list kinds the gateway honours of
// those asked for: resourceSubscriptions never, and nothing for a listen that asks for nothing. Only
// those kinds are then heard (2026-07-28 subscriptions: MUST NOT send a type not requested).
func TestAListenIsAcknowledgedWithTheListKindsItHearsAndHearsOnlyThose(t *testing.T) {
	for _, c := range []struct {
		name, filter, ack string
		want              []string // of a tools, a prompts and a resources change, then a change of every list
	}{
		{"every list kind", allLists, allListsAck, []string{"tools", "prompts", "resources", "tools", "prompts", "resources"}},
		{"tools", `{"toolsListChanged":true}`, `{"toolsListChanged":true}`, []string{"tools", "tools"}},
		{"prompts and resources, tools false", `{"toolsListChanged":false,"promptsListChanged":true,"resourcesListChanged":true}`,
			`{"promptsListChanged":true,"resourcesListChanged":true}`, []string{"prompts", "resources", "prompts", "resources"}},
		{"resource subscriptions: not honoured", `{"resourcesListChanged":true,"resourceSubscriptions":["file:///a"]}`, `{"resourcesListChanged":true}`, []string{"resources", "resources"}},
		{"resource subscriptions only", `{"resourceSubscriptions":["file:///a"]}`, `{}`, nil},
		{"an unknown key", `{"futureListChanged":true}`, `{}`, nil},
		{"an empty filter", `{}`, `{}`, nil},
		{"no filter", "", `{}`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, srv := listenGateway(t, time.Hour)
			data := openListen(t, srv, "alice", c.filter, c.ack)
			for _, k := range []*Kind{Tools, Prompts, Resources} {
				g.changed("user\x00alice", "a", k)
			}
			g.c.Changes.Publish(ListChange{Resource: "g", Caller: "user\x00alice"}) // a change of every list, as the hub's coalescing sends
			g.changed("user\x00alice", "a", Tools)                                  // a marker: every event before it has come
			want := append(c.want, "tools")
			if c.ack == `{}` || !strings.Contains(c.ack, "tools") {
				want = c.want // nothing marks the end: wait out the events that would have come
			}
			for _, k := range want {
				if got := next(t, data); got != listenNotice(k) {
					t.Fatalf("%s, want %s", got, listenNotice(k))
				}
			}
			select {
			case d := <-data:
				t.Fatalf("event %s, which the listen did not ask for", d)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// A change made while the acknowledgement is being written reaches the listen: it is subscribed
// before it is acknowledged, so a client that refetches its lists on the acknowledgement misses
// nothing.
func TestAChangeAsTheListenIsAcknowledgedIsHeard(t *testing.T) {
	// one upstream: the race is between the change and the acknowledgement, of one caller's listen.
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	g.c.Resource, g.c.Changes = "g", NewHub()
	changing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ServeHTTP(changeOnAck{w, func() { g.changed("user\x00alice", "a", Tools) }}, r)
	})
	data := openListen(t, streamServer(t, changing, time.Hour), "alice", `{"toolsListChanged":true}`, `{"toolsListChanged":true}`)
	if got := next(t, data); got != listenNotice("tools") {
		t.Fatalf("%s, want %s", got, listenNotice("tools"))
	}
}

// changeOnAck runs change as the acknowledgement of a listen is written, before its bytes go out.
type changeOnAck struct {
	http.ResponseWriter
	change func()
}

func (w changeOnAck) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "notifications/subscriptions/acknowledged") {
		w.change()
	}
	return w.ResponseWriter.Write(b)
}

func (w changeOnAck) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// A filter the gateway cannot read is refused as invalid params, before any stream or subscription.
func TestAListenWithAFilterThatIsNotOneIsRefused(t *testing.T) {
	for name, filter := range map[string]string{
		"null":                 `null`,
		"a string":             `"tools"`,
		"an array":             `["toolsListChanged"]`,
		"a list key, a string": `{"toolsListChanged":"yes"}`,
		"a list key, null":     `{"promptsListChanged":null}`,
		"a list key, a number": `{"resourcesListChanged":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			g, srv := listenGateway(t, time.Hour)
			resp := listen(t, srv, "alice", filter)
			body := answerbody.Read(t, resp) // a listen held open would block here: the test's timeout names it
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(body, `"code":-32602`) {
				t.Fatalf("%d %s, want -32602", resp.StatusCode, body)
			}
			if n := g.c.Changes.subscribers(); n != 0 {
				t.Fatalf("%d subscribers", n)
			}
		})
	}
}

// A gateway without a hub hears no change, so it serves no listen.
func TestAGatewayWithoutAHubServesNoListen(t *testing.T) {
	g, srv := listenGateway(t, time.Hour)
	g.c.Changes = nil
	resp := listen(t, srv, "alice", allLists)
	if body := answerbody.Read(t, resp); !strings.Contains(body, `"code":-32601`) {
		t.Fatalf("%d %s, want -32601", resp.StatusCode, body)
	}
}

// Byward ends a listen with its completion result (2026-07-28 subscriptions: graceful closure) when the
// caller's token expires, when it is revoked (seen at the next change or keep-alive), and at shutdown;
// its subscription ends with it.
func TestAListenBywardEndsGetsItsCompletionResult(t *testing.T) {
	for _, c := range []struct {
		name string
		ttl  time.Duration
		end  func(g *Gateway, revoked *atomic.Bool, shutDown func())
	}{
		{"the token expires", 300 * time.Millisecond, func(*Gateway, *atomic.Bool, func()) {}},
		{"the token is revoked, seen at a change", time.Hour, func(g *Gateway, revoked *atomic.Bool, _ func()) {
			revoked.Store(true)
			g.changed("user\x00alice", "a", Tools)
		}},
		{"the token is revoked, seen at a keep-alive", time.Hour, func(_ *Gateway, revoked *atomic.Bool, _ func()) { revoked.Store(true) }},
		{"byward shuts down", time.Hour, func(_ *Gateway, _ *atomic.Bool, shutDown func()) { shutDown() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			// one upstream: how one caller's listen ends does not depend on the upstreams.
			g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
			g.c.Resource, g.c.Changes = "g", NewHub()
			g.c.keepAlive = 20 * time.Millisecond
			var revoked atomic.Bool
			g.c.Revoked = func(resource.Identity) bool { return revoked.Load() }
			ctx, shutDown := shutdown.WithCancel(context.Background())
			cut := make(chan logging.CutOff, 1)
			srv := httptest.NewUnstartedServer(observed(guarded(g, c.ttl), cut))
			srv.Config.BaseContext = func(net.Listener) context.Context { return ctx }
			srv.Start()
			t.Cleanup(srv.Close)
			data := openListen(t, srv, "alice", allLists, allListsAck)
			c.end(g, &revoked, shutDown)
			if got := next(t, data); got != listenEnd {
				t.Fatalf("%s, want the completion result %s", got, listenEnd)
			}
			if d, open := <-data; open {
				t.Fatalf("event %s after the completion result", d)
			}
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 0 })
			if c := <-cut; c != "" { // a graceful end: not a stream cut off (#533)
				t.Errorf("recorded as cut off %q", c)
			}
		})
	}
}

// A client that closes its listen cancels it (2026-07-28 subscriptions): its subscription ends, and the
// request is recorded as cut off by its client.
func TestAListenItsClientClosesEndsItsSubscription(t *testing.T) {
	g, _ := listenGateway(t, time.Hour)
	cut := make(chan logging.CutOff, 1)
	srv := httptest.NewServer(observed(guarded(g, time.Hour), cut))
	t.Cleanup(srv.Close)
	resp := listen(t, srv, "alice", allLists)
	if got := next(t, ssedata.Read(resp.Body)); got != acknowledged(allListsAck) {
		t.Fatalf("%s, want the acknowledgement", got)
	}
	_ = resp.Body.Close()
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 0 })
	if c := <-cut; c != logging.ClientClosed {
		t.Errorf("recorded as cut off %q, want %q", c, logging.ClientClosed)
	}
}

// A quiet listen gets keep-alive comment lines, which carry no event.
func TestAQuietListenGetsKeepAlives(t *testing.T) {
	g, srv := listenGateway(t, time.Hour)
	g.c.keepAlive = 10 * time.Millisecond
	resp := listen(t, srv, "alice", allLists)
	buf := make([]byte, 0, 1024)
	for deadline := time.Now().Add(5 * time.Second); strings.Count(string(buf), ":\r\n") < 2; {
		if time.Now().After(deadline) {
			t.Fatalf("no keep-alives in %q", buf)
		}
		p := make([]byte, 256)
		n, err := resp.Body.Read(p)
		if err != nil {
			t.Fatal(err)
		}
		buf = append(buf, p[:n]...)
	}
	if !strings.HasPrefix(string(buf), "event: message\ndata: "+acknowledged(allListsAck)+"\n\n:\r\n") {
		t.Fatalf("stream %q, want the acknowledgement, then comment lines", buf)
	}
}

// observed is h, recording on cut how each request it serves was cut off ("" for none), as the
// request line and the audit do (logging.Observe). The stdio bridge's harness records the same way
// (bridgeHarness.observed, internal/upstream/stdio/cutoff_test.go).
func observed(h http.Handler, cut chan<- logging.CutOff) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logging.Observe(w, r, h, func(_ int, c logging.CutOff) { cut <- c })
	})
}

// A gateway's streams get a keep-alive, and their caller's token a deny-list check, every 15 s unless
// a test shortens it: under the idle cut-offs of common intermediaries (60 s), as the how-to says.
func TestAGatewaysStreamsKeepAliveEvery15Seconds(t *testing.T) {
	if got := New(Config{}).c.keepAlive; got != 15*time.Second {
		t.Fatalf("keep-alive every %v, want 15s", got)
	}
}
