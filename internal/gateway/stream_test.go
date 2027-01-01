package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// tokenSubject validates a bearer token as the identity of the user it names, expiring after ttl and
// refused leeway later.
type tokenSubject struct{ ttl, leeway time.Duration }

func (v tokenSubject) Validate(_ context.Context, tok string) (resource.Identity, error) {
	exp := time.Now().Add(v.ttl)
	return resource.Identity{Subject: tok, PrincipalType: "user", ExpiresAt: exp, RefusedFrom: exp.Add(v.leeway)}, nil
}

// streamServer serves g over HTTP, each request as the user its bearer token names, so a GET stream
// is read as it is written.
func streamServer(t *testing.T, g http.Handler, ttl time.Duration) *httptest.Server {
	t.Helper()
	return serveAs(t, g, tokenSubject{ttl: ttl})
}

// serveAs is streamServer with v validating the tokens.
func serveAs(t *testing.T, g http.Handler, v tokenSubject) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(guardedBy(g, v))
	t.Cleanup(srv.Close)
	return srv
}

// guarded is g behind authentication, each request as the user its bearer token names, whose token
// lives for ttl.
func guarded(g http.Handler, ttl time.Duration) http.Handler {
	return guardedBy(g, tokenSubject{ttl: ttl})
}

// guardedBy is guarded with v validating the tokens.
func guardedBy(g http.Handler, v tokenSubject) http.Handler {
	return resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}, v, nil, typed(g))
}

// get sends a GET for subject with session sid ("" for none), its headers changed by edits.
func get(t *testing.T, srv *httptest.Server, subject, sid string, edits ...func(http.Header)) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+subject)
	r.Header.Set("Accept", "text/event-stream")
	if sid != "" {
		r.Header.Set(mcpsession.Header, sid)
		r.Header.Set("MCP-Protocol-Version", LegacyVersion)
	}
	for _, edit := range edits {
		edit(r.Header)
	}
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// openStream opens subject's GET stream in session sid and returns the data of its events as they come, after
// the priming event each starts with; the channel closes when the stream ends.
func openStream(t *testing.T, srv *httptest.Server, subject, sid string) <-chan string {
	t.Helper()
	resp := get(t, srv, subject, sid)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET: %d %v", resp.StatusCode, resp.Header)
	}
	data := ssedata.Read(resp.Body)
	ssedata.Primed(t, data, 5*time.Second)
	return data
}

// next is the next event of data, "" when the stream ended; the test fails after 5 s without one.
func next(t *testing.T, data <-chan string) string {
	t.Helper()
	d, _ := ssedata.Next(t, data, "event", 5*time.Second)
	return d
}

// waitFor waits until cond holds, for at most a few seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	poll.Until(t, "the condition", 5*time.Second, time.Millisecond, cond)
}

func notice(kind string) string { return noticeWith(kind, "") }

// noticeWith is the list_changed of kind with more, its params member (",\"params\":{...}"), if any.
func noticeWith(kind, more string) string {
	return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed"` + more + `}`
}

// ADR-0036 §10, invariant 13: a caller's stream, a 2025-11-25 session's GET stream or a 2026-07-28
// listen, carries the changes of its own caller's lists, and of a public list, never another caller's.
func TestACallersStreamCarriesOnlyItsCallersListChanges(t *testing.T) {
	for _, era := range []struct {
		name   string
		open   func(t *testing.T) (g *Gateway, alice, bob <-chan string)
		notice func(kind string) string
	}{
		{"a 2025-11-25 session's GET stream", func(t *testing.T) (*Gateway, <-chan string, <-chan string) {
			g, _ := legacyGateway(t, legacyRing(t), time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
			g.c.Changes = NewHub()
			srv := streamServer(t, g, time.Hour)
			alice, bob := openStream(t, srv, "alice", initialized(t, g, "alice")), openStream(t, srv, "bob", initialized(t, g, "bob"))
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 2 })
			return g, alice, bob
		}, notice},
		{"a 2026-07-28 listen", func(t *testing.T) (*Gateway, <-chan string, <-chan string) {
			g, srv := listenGateway(t, time.Hour)
			return g, openListen(t, srv, "alice", allLists, allListsAck), openListen(t, srv, "bob", allLists, allListsAck) // subscribed before acknowledged
		}, listenNotice},
	} {
		t.Run(era.name, func(t *testing.T) {
			g, alice, bob := era.open(t)
			g.changed("user\x00alice", "a", Tools)
			g.changed("user\x00bob", "a", Prompts)
			g.changed("", "a", Resources)
			for _, c := range []struct {
				name string
				data <-chan string
				want []string
			}{
				{"alice", alice, []string{era.notice("tools"), era.notice("resources")}},
				{"bob", bob, []string{era.notice("prompts"), era.notice("resources")}},
			} {
				for _, want := range c.want {
					if got := next(t, c.data); got != want {
						t.Errorf("%s: %s, want %s", c.name, got, want)
					}
				}
			}
		})
	}
}

// ADR-0036 §10: a GET opens a stream only in a session of this resource and its caller; any other
// GET, and a DELETE, gets 405 and subscribes to nothing. A refused session ID is audited as a POST's.
func TestAGetWithoutAValidSessionOpensNoStream(t *testing.T) {
	ring := legacyRing(t)
	g, rejected := legacyGateway(t, ring, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	g.c.Changes = NewHub()
	other, _ := legacyGateway(t, ring, time.Now)
	other.c.Resource = "other"
	srv := streamServer(t, g, time.Hour)
	sid := initialized(t, g, "alice")
	for _, c := range []struct {
		name, method, subject, sid, rejected string
	}{
		{"no session", http.MethodGet, "alice", "", ""},
		{"an invalid session", http.MethodGet, "alice", mcpsession.Prefix + "forged", RejectedInvalid},
		{"another caller's session", http.MethodGet, "bob", sid, RejectedOtherCaller},
		{"another resource's session", http.MethodGet, "alice", initialized(t, other, "alice"), RejectedOtherResource},
		{"a DELETE", http.MethodDelete, "alice", sid, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			*rejected = nil
			r, _ := http.NewRequest(c.method, srv.URL+"/mcp", nil)
			r.Header.Set("Authorization", "Bearer "+c.subject)
			if c.sid != "" {
				r.Header.Set(mcpsession.Header, c.sid)
			}
			resp, err := srv.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
				t.Errorf("%d %v, want 405 with Allow: POST", resp.StatusCode, resp.Header)
			}
			if n := g.c.Changes.subscribers(); n != 0 {
				t.Errorf("%d subscriptions, want none", n)
			}
			if want := []string{c.rejected}; c.rejected != "" && !slices.Equal(*rejected, want) || c.rejected == "" && len(*rejected) > 0 {
				t.Errorf("rejected %q, want %q", *rejected, c.rejected)
			}
		})
	}
}

// A replica without a hub opens no stream: a valid session's GET gets 405.
func TestAGatewayWithoutAHubOpensNoStream(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	srv := streamServer(t, g, time.Hour)
	if resp := get(t, srv, "alice", initialized(t, g, "alice")); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("%d, want 405", resp.StatusCode)
	}
}

// A stream ends when its caller's token expires, as a retry for the caller does, and its client
// gets nothing more; its subscription ends with it.
func TestAStreamEndsWhenItsCallersTokenExpires(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	g.c.Changes = NewHub()
	srv := streamServer(t, g, 200*time.Millisecond)
	data := openStream(t, srv, "alice", initialized(t, g, "alice"))
	if d := next(t, data); d != "" {
		t.Fatalf("event %s, want the stream to end", d)
	}
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 0 })
}

// Each stream starts with an event ID of byward's never given before, whether or not its GET names a version
// or the client's last ID: a client that counts ended streams without one as failures keeps its session.
func TestEachStreamStartsWithANewEventID(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	g.c.Changes = NewHub()
	srv := streamServer(t, g, 100*time.Millisecond)
	sid := initialized(t, g, "alice")
	seen, last := map[string]bool{}, ""
	for _, edit := range []func(http.Header){
		func(http.Header) {},
		func(h http.Header) { h.Del("MCP-Protocol-Version") },
		func(h http.Header) { h.Set("Last-Event-ID", last) },
	} {
		body, err := io.ReadAll(get(t, srv, "alice", sid, edit).Body) // to its token's end
		if err != nil {
			t.Fatal(err)
		}
		id, ok := strings.CutPrefix(strings.TrimSuffix(string(body), "\ndata: \n\n"), "id: byw_ev_")
		if !ok || strings.ContainsAny(id, ".\n") || seen[id] {
			t.Fatalf("stream %q after IDs %v, want only a priming event with a new ID", body, seen)
		}
		seen[id], last = true, "byw_ev_"+id
	}
}

// A stream outlives its caller's token's expiry until new requests with the token are refused: ended sooner,
// its client would open another with the same token, and lose that one at once too.
func TestAStreamEndsWhenItsCallersTokenIsRefusedNotAtItsExpiry(t *testing.T) {
	const leeway = 1500 * time.Millisecond
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	g.c.Changes = NewHub()
	sid, start := initialized(t, g, "alice"), time.Now()
	data := openStream(t, serveAs(t, g, tokenSubject{leeway: leeway}), "alice", sid)
	if d := next(t, data); d != "" {
		t.Fatalf("event %s, want the stream to end", d)
	}
	if lasted := time.Since(start); lasted < leeway {
		t.Errorf("the stream ended after %v, while its token was accepted for %v", lasted, leeway)
	}
}

// A stream ends once the caller's token is revoked, at its next event, which it does not get.
func TestAStreamEndsOnceItsCallersTokenIsRevoked(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	g.c.Changes = NewHub()
	var revoked atomic.Bool
	g.c.Revoked = func(resource.Identity) bool { return revoked.Load() }
	srv := streamServer(t, g, time.Hour)
	data := openStream(t, srv, "alice", initialized(t, g, "alice"))
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 })
	g.changed("user\x00alice", "a", Tools)
	if got := next(t, data); got != notice("tools") {
		t.Fatalf("%s, want the tools notice", got)
	}
	revoked.Store(true)
	g.changed("user\x00alice", "a", Prompts)
	if d := next(t, data); d != "" {
		t.Fatalf("event %s after revocation, want the stream to end", d)
	}
}

// A change ready once the caller's token has expired, before the expiry timer fires, is not told: the
// stream ends instead, a listen with its completion result.
func TestAChangeAfterTheTokenHasExpiredEndsTheStreamUntold(t *testing.T) {
	for _, c := range []struct {
		name string
		open func(t *testing.T, g *Gateway, srv *httptest.Server) <-chan string
		end  string // the last event before the stream closes; "" for none
	}{
		{"a 2025-11-25 stream", func(t *testing.T, g *Gateway, srv *httptest.Server) <-chan string {
			data := openStream(t, srv, "alice", initialized(t, g, "alice"))
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 })
			return data
		}, ""},
		{"a listen", func(t *testing.T, _ *Gateway, srv *httptest.Server) <-chan string {
			return openListen(t, srv, "alice", allLists, allListsAck) // subscribed before it is acknowledged
		}, listenEnd},
	} {
		t.Run(c.name, func(t *testing.T) {
			var late atomic.Bool // the clock past the token's expiry, an hour before the timer fires
			g, _ := legacyGateway(t, legacyRing(t), func() time.Time {
				if late.Load() {
					return time.Now().Add(2 * time.Hour)
				}
				return time.Now()
			})
			g.c.Resource, g.c.Changes = "g", NewHub()
			data := c.open(t, g, streamServer(t, g, time.Hour))
			late.Store(true)
			g.changed("user\x00alice", "a", Tools)
			if c.end != "" {
				if got := next(t, data); got != c.end {
					t.Fatalf("%s, want %s", got, c.end)
				}
			}
			if d, open := <-data; open {
				t.Fatalf("event %s after expiry, want the stream to end", d)
			}
		})
	}
}

// A change that stands for every list (the hub's coalescing, when a stream falls behind) tells the
// client of each kind; any other, of its own kind only.
func TestAChangeOfEveryListIsANoticeOfEachKind(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	g.c.Changes = NewHub()
	srv := streamServer(t, g, time.Hour)
	data := openStream(t, srv, "alice", initialized(t, g, "alice"))
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 })
	for _, c := range []struct {
		kind string
		want []string
	}{
		{"tools", []string{notice("tools")}}, // before the every-list row: a notice of another kind would be read there
		{"", []string{notice("tools"), notice("prompts"), notice("resources")}},
		{"prompts", []string{notice("prompts")}},
		{"resources", []string{notice("resources")}},
	} {
		g.c.Changes.Publish(ListChange{Resource: g.c.Resource, Caller: "user\x00alice", Kind: c.kind})
		for _, want := range c.want {
			if got := next(t, data); got != want {
				t.Errorf("kind %q: %s, want %s", c.kind, got, want)
			}
		}
	}
}

// A change that stands for every list (the hub's coalescing) tells the client of each kind it hears;
// any other, of its own kind only, and only if it hears that kind. A listen's notice names its
// subscription; a 2025-11-25 stream's carries no params.
func TestAChangeOfEveryListIsANoticeOfEachKindHeard(t *testing.T) {
	sub := map[string]any{"io.modelcontextprotocol/subscriptionId": json.RawMessage(`"L"`)}
	const meta = `,"params":{"_meta":{"io.modelcontextprotocol/subscriptionId":"L"}}`
	for _, c := range []struct {
		name  string
		kind  string
		kinds []*Kind
		meta  map[string]any
		want  []string
	}{
		{"every list, every kind heard", "", kinds, nil, []string{notice("tools"), notice("prompts"), notice("resources")}},
		{"tools", "tools", kinds, nil, []string{notice("tools")}},
		{"resources", "resources", kinds, nil, []string{notice("resources")}},
		{"every list, prompts heard: a listen", "", []*Kind{Prompts}, sub, []string{noticeWith("prompts", meta)}},
		{"tools, tools and resources heard: a listen", "tools", []*Kind{Tools, Resources}, sub, []string{noticeWith("tools", meta)}},
		{"prompts, not heard", "prompts", []*Kind{Tools, Resources}, sub, nil},
		{"tools, none heard", "tools", nil, sub, nil},
	} {
		var got []string
		for _, b := range notices(ListChange{Kind: c.kind}, c.kinds, c.meta) {
			got = append(got, string(b))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The stdio bridge ends a write its reader has not read by a deadline that has passed
// (mcpstream.WriteUntil). One still to come must not: a parked call reads nothing for as long as its user takes.
func TestOnlyAPassedDeadlineBreaksOffAnAnswerNobodyReads(t *testing.T) {
	w := newStream(100)
	wrote := make(chan error, 1)
	write := func() { _, err := w.Write([]byte("x")); wrote <- err }
	_ = w.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	_ = w.SetWriteDeadline(time.Time{}) // none
	go write()
	select {
	case err := <-wrote:
		t.Fatalf("an unread write ended with %v before the cut", err)
	case <-time.After(50 * time.Millisecond): // past the deadline that was still to come
	}
	_ = w.SetWriteDeadline(time.Unix(1, 0))
	select {
	case err := <-wrote:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the cut write ended with %v, want a deadline error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the cut did not end the write")
	}
}
