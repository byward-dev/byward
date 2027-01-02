//go:build linux || darwin

package stdio

import (
	"context"
	"log/slog"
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
	b.serveAlice(t, func() time.Time { return time.Time{} })
}

// serveAlice serves b with every request alice's, whose token expires at expires(), asked at each request.
func (b *bridgeHarness) serveAlice(t *testing.T, expires func() time.Time) {
	t.Helper()
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.bridge.ServeHTTP(w, r.WithContext(resource.WithIdentity(r.Context(), resource.Identity{Subject: "alice", ExpiresAt: expires()})))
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
			b.serveAlice(t, func() time.Time { return time.Now().Add(200 * time.Millisecond) })
			s := b.initialize(t, "alice")
			stream := b.listen(t, context.Background(), s, "MCP-Protocol-Version", version)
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
	stream := b.listenPrimed(t, b.initialize(t, "alice"))
	revoke()
	if got := stream.all(); len(got) != 0 || stream.err != nil {
		t.Fatalf("after the revocation the stream got %q, error %v; want a clean end", got, stream.err)
	}
}

// agingToken makes b, a direct resource's, end its 2025-11-25 clients' GET streams with their tokens, found only
// at a message, and returns what says whether alice's are expired and revoked.
func (b *bridgeHarness) agingToken(t *testing.T) (set func(expired, revoked bool)) {
	t.Helper()
	var expired, revoked atomic.Bool
	expiry := time.Now().Add(never)
	now := func() time.Time {
		if expired.Load() {
			return expiry
		}
		return expiry.Add(-never)
	}
	b.bridge.c.TokenEnd = &resource.TokenEnd{Now: now, Every: never, OutlivesExpiry: true, Revoked: func(resource.Identity) bool { return revoked.Load() }}
	b.serveAlice(t, func() time.Time { return expiry })
	return func(e, r bool) { expired.Store(e); revoked.Store(r) }
}

// listenPrimed opens a 2025-11-25 client's GET stream and reads its priming event.
func (b *bridgeHarness) listenPrimed(t *testing.T, session string) *events {
	t.Helper()
	stream := b.listen(t, context.Background(), session, "MCP-Protocol-Version", "2025-11-25")
	if got, ok := stream.next(); !ok || got != "" {
		t.Fatalf("first event %q, %v; want a priming event", got, ok)
	}
	return stream
}

// The notifications a GET stream still held at its token's expiry reach the client's next stream, in order: its
// client is still allowed them, and opens another with a new token.
func TestNotificationsAtAGETStreamsExpiryWaitForTheNextStream(t *testing.T) {
	b := newBridge(t, nil)
	set := b.agingToken(t)
	s := b.initialize(t, "alice")
	first := b.listenPrimed(t, s)
	set(true, false)
	const n = streamBuffer - 1 // so none finds the stream full
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"floodlater","params":{"n":`+itoa(n)+`}}`))
	if got := first.all(); len(got) != 0 || first.err != nil {
		t.Fatalf("after its token expired the stream got %q, error %v; want a clean end", got, first.err)
	}
	set(false, false)
	second := b.listenPrimed(t, s)
	for i := range n {
		want := `{"jsonrpc":"2.0","method":"notifications/message","params":{"i":` + itoa(i) + `}}`
		if got, _ := second.next(); got != want {
			t.Fatalf("the next stream's event %d is %s, want %s", i, got, want)
		}
	}
}

// A notification a GET stream still held when its token was revoked is dropped, though the token had expired too.
func TestANotificationAtAGETStreamsRevocationIsDropped(t *testing.T) {
	b := newBridge(t, nil)
	set := b.agingToken(t)
	s := b.initialize(t, "alice")
	first := b.listenPrimed(t, s)
	set(true, true)
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"announce"}`))
	if got := first.all(); len(got) != 0 || first.err != nil {
		t.Fatalf("after the revocation the stream got %q, error %v; want a clean end", got, first.err)
	}
	set(false, false)
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":2,"method":"floodlater","params":{"n":1}}`))
	if got, _ := b.listenPrimed(t, s).next(); !strings.Contains(got, `"i":0`) {
		t.Fatalf("the next stream got %s, want only the notification sent after the revocation", got)
	}
}

// Notifications a stream gives back go ahead of the queued ones, and the oldest are dropped past the limit.
func TestNotificationsGivenBackKeepTheQueuesOrderAndLimit(t *testing.T) {
	// White-box: a GET stream that ends with its buffer full, and a queue with room for some of it.
	const room = 10
	h := newHarness(t, nil)
	s := &session{log: slog.New(h.log), byID: map[string]*stream{}}
	notify := func(i int) string { return `{"jsonrpc":"2.0","method":"n","params":{"i":` + itoa(i) + `}}` }
	for i := range streamBuffer {
		s.route(&parcel{msg: []byte(notify(1 + i))})
	}
	st := newStream(nil)
	s.setListen(st)
	s.mu.Lock()
	for i := range maxQueued - room {
		s.queue = append(s.queue, &parcel{msg: []byte(notify(1 + streamBuffer + i))})
	}
	s.mu.Unlock()
	s.clearListen(st, &parcel{msg: []byte(notify(0))}, "token_ended", true)
	const over = 1 + streamBuffer - room // the oldest of those given back
	if len(s.queue) != maxQueued {
		t.Fatalf("%d notifications wait, want %d", len(s.queue), maxQueued)
	}
	for i, got := range s.queue {
		if want := notify(over + i); string(got.msg) != want {
			t.Fatalf("notification %d is %s, want %s", i, got.msg, want)
		}
	}
	if got := len(h.log.with("upstream notification dropped")); got != over {
		t.Errorf("%d logged as dropped, want %d", got, over)
	}
}

// Nothing waits for a next stream when a newer one has replaced the stream that ended, whose messages would then
// come out of order, or when the session has ended.
func TestNoNotificationIsGivenBackByAReplacedStreamOrAnEndedSession(t *testing.T) {
	for name, over := range map[string]func(*session){
		"replaced": func(s *session) { s.setListen(newStream(nil)) },
		"ended":    (*session).end,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			s := &session{log: slog.New(h.log), byID: map[string]*stream{}}
			st := newStream(nil)
			s.setListen(st)
			s.route(&parcel{msg: []byte(`{"jsonrpc":"2.0","method":"n"}`)})
			over(s)
			s.clearListen(st, nil, "token_ended", true)
			if len(s.queue) != 0 {
				t.Errorf("%d wait, want none", len(s.queue))
			}
			if got := len(h.log.with("upstream notification dropped")); got != 1 {
				t.Errorf("%d logged as dropped, want 1", got)
			}
		})
	}
}

// An upstream's request that finds the GET stream's token ended is not passed on, and is answered with an
// error, so the upstream does not wait for an answer: at an expiry too, as one is that comes while no stream is open.
func TestAnUpstreamsRequestAtTheEndOfAStreamsTokenIsAnsweredWithAnError(t *testing.T) {
	for name, revoked := range map[string]bool{"revoked": true, "expired": false} {
		t.Run(name, func(t *testing.T) {
			b := newBridge(t, nil)
			set := b.agingToken(t)
			s := b.initialize(t, "alice")
			stream := b.listenPrimed(t, s)
			set(!revoked, revoked)
			readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"asklater"}`))
			if got := stream.all(); len(got) != 0 || stream.err != nil {
				t.Fatalf("the stream got %q, error %v; want a clean end", got, stream.err)
			}
			var got string
			eventually(t, "the upstream to receive the error", func() bool { got = b.last(t, s); return got != "null" })
			if !strings.Contains(got, `"id":"srv-later"`) || !strings.Contains(got, `"code":-32603`) {
				t.Fatalf("upstream got %s, want a -32603 error for srv-later", got)
			}
		})
	}
}

// An upstream's request that can't be written to the GET stream, whose client has gone, is answered with an error
// too.
func TestAnUpstreamsRequestThatCannotBeWrittenToTheGETStreamIsAnsweredWithAnError(t *testing.T) {
	var s string
	b, w, cut := observeStream(t, false, false, func(b *bridgeHarness) *http.Request {
		s = b.initialize(t, "alice")
		return b.request(context.Background(), http.MethodGet, "alice", s, "")
	})
	w.breakIn("write")
	readEvents(t, b.post(t, "alice", s, `{"jsonrpc":"2.0","id":1,"method":"asklater"}`))
	cut() // the stream has ended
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
