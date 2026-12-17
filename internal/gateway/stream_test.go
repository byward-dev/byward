package gateway

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// tokenSubject validates a bearer token as the identity of the user it names, expiring after ttl.
type tokenSubject struct{ ttl time.Duration }

func (v tokenSubject) Validate(_ context.Context, tok string) (resource.Identity, error) {
	return resource.Identity{Subject: tok, PrincipalType: "user", ExpiresAt: time.Now().Add(v.ttl)}, nil
}

// streamServer serves g over HTTP, each request as the user its bearer token names, so a GET stream
// is read as it is written.
func streamServer(t *testing.T, g http.Handler, ttl time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}, tokenSubject{ttl}, nil, g))
	t.Cleanup(srv.Close)
	return srv
}

// get sends a GET for subject with session sid ("" for none).
func get(t *testing.T, srv *httptest.Server, subject, sid string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+subject)
	r.Header.Set("Accept", "text/event-stream")
	if sid != "" {
		r.Header.Set(mcpsession.Header, sid)
		r.Header.Set("MCP-Protocol-Version", LegacyVersion)
	}
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// openStream opens subject's GET stream in session sid and returns the data of its events as they come;
// the channel closes when the stream ends.
func openStream(t *testing.T, srv *httptest.Server, subject, sid string) <-chan string {
	t.Helper()
	resp := get(t, srv, subject, sid)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET: %d %v", resp.StatusCode, resp.Header)
	}
	data := make(chan string, 16)
	go func() {
		defer close(data)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				data <- v
			}
		}
	}()
	return data
}

// next is the next event of data, "" when the stream ended; the test fails after 5 s without one.
func next(t *testing.T, data <-chan string) string {
	t.Helper()
	select {
	case d := <-data:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
		return ""
	}
}

// waitFor waits until cond holds, for at most a few seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	poll.Until(t, "the condition", 5*time.Second, time.Millisecond, cond)
}

func notice(kind string) string {
	return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed"}`
}

// ADR-0036 §10, invariant 13: a 2025-11-25 session's GET stream carries the changes of its own
// caller's lists, and of a public list, never another caller's.
func TestASessionsStreamCarriesOnlyItsCallersListChanges(t *testing.T) {
	g, _ := legacyGateway(t, legacyRing(t), time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	g.c.Changes = NewHub()
	srv := streamServer(t, g, time.Hour)
	alice, bob := openStream(t, srv, "alice", initialized(t, g, "alice")), openStream(t, srv, "bob", initialized(t, g, "bob"))
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 2 })

	g.changed("user\x00alice", "a", Tools)
	g.changed("user\x00bob", "a", Prompts)
	g.changed("", "a", Resources)

	for _, c := range []struct {
		name string
		data <-chan string
		want []string
	}{
		{"alice", alice, []string{notice("tools"), notice("resources")}},
		{"bob", bob, []string{notice("prompts"), notice("resources")}},
	} {
		for _, want := range c.want {
			if got := next(t, c.data); got != want {
				t.Errorf("%s: %s, want %s", c.name, got, want)
			}
		}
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
		{"", []string{notice("tools"), notice("prompts"), notice("resources")}},
		{"tools", []string{notice("tools")}},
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
