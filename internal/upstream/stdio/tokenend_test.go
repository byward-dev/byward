//go:build linux || darwin

package stdio

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

// endsWithToken makes b end its streams with their tokens, checking a quiet one each every, and returns
// what revokes every token.
func (b *bridgeHarness) endsWithToken(t *testing.T, every time.Duration) (revoke func()) {
	t.Helper()
	var revoked atomic.Bool
	b.endsOnce(t, every, revoked.Load)
	return func() { revoked.Store(true) }
}

// endsOnce is endsWithToken with revoked, asked at each check, saying whether alice's token is revoked.
func (b *bridgeHarness) endsOnce(t *testing.T, every time.Duration, revoked func() bool) {
	t.Helper()
	b.bridge.c.TokenEnd = &resource.TokenEnd{Now: time.Now, Every: every, Revoked: func(id resource.Identity) bool { return id.Subject == "alice" && revoked() }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.bridge.ServeHTTP(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice"})))
	}))
	t.Cleanup(b.srv.Close)
}

const (
	often = 10 * time.Millisecond
	never = time.Hour // only a message has the token checked
)

// A 2025-11-25 session's GET stream ends once its token has, found while quiet or at the next message, which it
// does not get; a call in flight on the session finishes.
func TestAGETStreamEndsWithItsTokenAndACallFinishes(t *testing.T) {
	for name, every := range map[string]time.Duration{"quiet": often, "at a message": never} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, nil)
			revoke := b.endsWithToken(t, every)
			s := b.initialize(t, "alice")
			stream := b.listen(t, context.Background(), s)
			readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"announce"}`))
			if got, ok := stream.next(); !ok || !strings.Contains(got, "notifications/message") {
				t.Fatalf("before the token ended the stream got %q, %v", got, ok)
			}
			revoke()
			if every == never {
				readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":2,"method":"announce"}`))
			}
			if got := stream.all(); len(got) != 0 || stream.err != nil {
				t.Fatalf("after the token ended the stream got %q, error %v; want a clean end", got, stream.err)
			}
			held := eventsOf(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"h","method":"hold"}`))
			time.Sleep(10 * often) // many checks, were a call checked
			readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":"r","method":"release"}`))
			if got := held.all(); len(got) != 1 || got[0] != `{"jsonrpc":"2.0","id":"h","result":"released"}` {
				t.Fatalf("the call in flight got %q, want its result", got)
			}
		})
	}
}

// At a direct resource, whose streams outlive their tokens' expiry, a 2025-11-25 client's GET stream starts with
// an event ID and ends at the expiry; one that names no version, as an earlier client may, gets neither.
func TestOnlyAPrimedGETStreamEndsAtItsTokensExpiry(t *testing.T) {
	for name, version := range map[string]string{"2025-11-25": "2025-11-25", "no version": ""} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, nil)
			b.bridge.c.TokenEnd = &resource.TokenEnd{Now: time.Now, Every: often, OutlivesExpiry: true}
			b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && version != "" {
					r.Header.Set("MCP-Protocol-Version", version)
				}
				b.bridge.ServeHTTP(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice", ExpiresAt: time.Now().Add(200 * time.Millisecond)})))
			}))
			t.Cleanup(b.srv.Close)
			s := b.initialize(t, "alice")
			stream := b.listen(t, context.Background(), s)
			if version != "" {
				if got := stream.all(); len(got) != 1 || got[0] != "" || stream.err != nil {
					t.Fatalf("the stream got %q, error %v; want a priming event and a clean end", got, stream.err)
				}
				return
			}
			time.Sleep(400 * time.Millisecond) // past the expiry
			readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"announce"}`))
			if got, ok := stream.next(); !ok || !strings.Contains(got, "notifications/message") {
				t.Fatalf("first event %q, %v; want the message sent past the token's expiry", got, ok)
			}
		})
	}
}

// A 2025-11-25 client's GET stream gets its event ID as it opens, though the upstream sends nothing, and a
// revocation ends it.
func TestAQuietGETStreamIsPrimedAtOnceAndEndsWhenItsTokenIsRevoked(t *testing.T) {
	b := newBridge(t, nil)
	revoke := b.endsWithToken(t, often)
	h := b.srv.Config.Handler
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			r.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(b.srv.Close)
	stream := b.listen(t, context.Background(), b.initialize(t, "alice"))
	if got, ok := stream.next(); !ok || got != "" {
		t.Fatalf("first event %q, %v; want a priming event", got, ok)
	}
	revoke()
	if got := stream.all(); len(got) != 0 || stream.err != nil {
		t.Fatalf("after the revocation the stream got %q, error %v; want a clean end", got, stream.err)
	}
}

// An upstream's request that finds the GET stream's token ended is not passed on, and is answered with an
// error, so the upstream does not wait for an answer.
func TestAnUpstreamsRequestAtTheEndOfAStreamsTokenIsAnsweredWithAnError(t *testing.T) {
	b := newBridge(t, nil)
	revoke := b.endsWithToken(t, never)
	s := b.initialize(t, "alice")
	stream := b.listen(t, context.Background(), s)
	revoke()
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"asklater"}`))
	if got := stream.all(); len(got) != 0 || stream.err != nil {
		t.Fatalf("the stream got %q, error %v; want a clean end", got, stream.err)
	}
	var got string
	eventually(t, "the upstream to receive the error", func() bool { got = b.last(t, s); return got != "null" })
	if !strings.Contains(got, `"id":"srv-later"`) || !strings.Contains(got, `"code":-32603`) {
		t.Fatalf("upstream got %s, want a -32603 error for srv-later", got)
	}
}

// A 2026-07-28 listen ends with its completion result once its token has, and is cancelled on the
// upstream; a call in flight finishes.
func TestAListenEndsWithItsTokenAndACallFinishes(t *testing.T) {
	for name, every := range map[string]time.Duration{"quiet": often, "at a message": never} {
		t.Run(name, func(t *testing.T) {
			b := newModernBridge(t, nil)
			revoke := b.endsWithToken(t, every)
			held := eventsOf(t, b.modern(t, "alice", modernBody(`"h"`, "hold", "", "")))
			ev := b.listenModern(t, context.Background(), `"L"`)
			readEvents(t, b.modern(t, "alice", modernBody(`1`, "notify", "", "")))
			if got, ok := ev.next(); !ok || !strings.Contains(got, "list_changed") {
				t.Fatalf("before the token ended the listen got %q, %v", got, ok)
			}
			revoke()
			if every == never {
				readEvents(t, b.modern(t, "alice", modernBody(`2`, "notify", "", "")))
			}
			want := `{"jsonrpc":"2.0","id":"L","result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":"L"}}}`
			if got := ev.all(); len(got) != 1 || !sameJSON(t, []byte(got[0]), want) || ev.err != nil {
				t.Fatalf("after the token ended the listen got %q, error %v; want its completion result only", got, ev.err)
			}
			if got := b.awaitUpstreamCancellation(t); len(got) != 1 {
				t.Fatalf("the upstream saw cancellations %q, want the listen's only", got)
			}
			readEvents(t, b.modern(t, "alice", modernBody(`3`, "release", "", "")))
			if id, res := lastResult(t, held.all()); id != `"h"` || string(res) != `"released"` {
				t.Fatalf("the call in flight got %s for %s, want its result", res, id)
			}
		})
	}
}

// A listen whose token has ended passes on nothing more, a message already queued for it neither.
func TestAListenWhoseTokenEndedPassesOnNoQueuedMessage(t *testing.T) {
	b := newModernBridge(t, nil)
	var revoked atomic.Bool
	checking, queued := make(chan struct{}), make(chan struct{})
	b.endsOnce(t, never, func() bool {
		if !revoked.Load() {
			return false
		}
		close(checking)
		<-queued
		return true
	})
	ev := b.listenModern(t, context.Background(), `"L"`)
	revoked.Store(true)
	readEvents(t, b.modern(t, "alice", modernBody(`1`, "notify", "", "")))
	select {
	case <-checking:
	case <-time.After(10 * time.Second):
		t.Fatal("the token was not checked at the first message")
	}
	readEvents(t, b.modern(t, "alice", modernBody(`2`, "notify", "", ""))) // its notification is queued before its answer
	close(queued)
	if got := ev.all(); len(got) != 1 || strings.Contains(got[0], "list_changed") {
		t.Fatalf("the listen got %q, want its completion result only", got)
	}
}
