package gateway

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// changingUpstream is a gateway resource "g" publishing to events as replica "r1", whose upstream sends
// its list changes with send, for the caller "user\x00u1".
type changingUpstream struct {
	g    *Gateway
	name string
	send func(msg string)
}

// changing are the two ways an upstream's list changes reach the gateway: a 2025-11-25 session's GET
// stream, and byward's listen to a 2026-07-28 upstream.
var changing = map[string]func(t *testing.T, events store.Events, log *slog.Logger) changingUpstream{
	"a 2025-11-25 upstream's GET stream": func(t *testing.T, events store.Events, log *slog.Logger) changingUpstream {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Resource, c.Changes, c.Events, c.Replica, c.Log = "g", NewHub(), events, "r1", log
		})
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
		return changingUpstream{g, "l", func(msg string) { l.Notices <- msg }}
	},
	"a 2026-07-28 upstream's listen": func(t *testing.T, events store.Events, log *slog.Logger) changingUpstream {
		f := &listenedUpstream{}
		g := New(Config{Upstreams: []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: f}}, Resource: "g", Changes: NewHub(),
			Events: events, Replica: "r1", Log: log, ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxListItems: 100})
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		id := resource.Identity{Subject: "u1", PrincipalType: "user", ExpiresAt: time.Now().Add(time.Hour)}
		holdFor(t, g, r.WithContext(resource.WithIdentity(r.Context(), id)), "user\x00u1")
		return changingUpstream{g, "a", func(msg string) { f.to("u1") <- msg }}
	},
}

// eventKinds are the kinds of the events published, in order; each must be u1's, of upstream.
func eventKinds(t *testing.T, events store.Events, upstream string) []string {
	t.Helper()
	es, _, err := events.EventsSince(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{}
	for _, e := range es {
		if e.Resource != "g" || e.Caller != "user\x00u1" || e.Upstream != upstream || e.Replica != "r1" || e.At.IsZero() {
			t.Errorf("event %+v, want u1's of %s", e, upstream)
		}
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

// However many list changes an upstream sends, a caller's streams are told, and the store written, at
// most once per kind in combineFor: the first change at once, those that follow together once it has
// passed, so the last one is never lost (#1312).
func TestAnUpstreamsManyListChangesAreCombined(t *testing.T) {
	for name, start := range changing {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := memstore.New()
				up := start(t, events, slog.New(slog.DiscardHandler))
				defer func() { _ = up.g.Close(context.Background()) }()
				ch, cancel := up.g.c.Changes.Subscribe("g", "user\x00u1")
				defer cancel()
				told := []string{}
				check := func(when string, want ...string) {
					t.Helper()
					synctest.Wait()
					for _, c := range received(ch) {
						told = append(told, c.Kind)
					}
					if got := eventKinds(t, events, up.name); !slices.Equal(got, want) || !slices.Equal(told, want) {
						t.Fatalf("%s: events %q, streams told %q, want %q", when, got, told, want)
					}
				}
				up.send(notice("tools"))
				check("the first change", "tools")
				for range 50 {
					up.send(notice("tools"))
					up.send(notice("prompts"))
				}
				check("a burst right after it", "tools")
				time.Sleep(combineFor)
				check("the burst, combined", "tools", "tools", "prompts")
				up.send(notice("prompts"))
				check("a change within the next wait", "tools", "tools", "prompts")
				time.Sleep(combineFor)
				check("that change", "tools", "tools", "prompts", "prompts")
				time.Sleep(time.Minute)
				check("a quiet minute", "tools", "tools", "prompts", "prompts")
				up.send(notice("resources"))
				check("a change after it", "tools", "tools", "prompts", "prompts", "resources")
			})
		})
	}
}

// One upstream's rounds hold up no other's: while a's changes wait, and while its write to the store is
// under way, b's first change is told at once.
func TestOneUpstreamsListChangesDoNotWaitForAnothers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := slowEvents{Events: memstore.New(), entered: make(chan struct{}, 1), release: make(chan struct{})}
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		g.c.Resource, g.c.Changes, g.c.Events = "g", NewHub(), events
		ch, cancel := g.c.Changes.Subscribe("g", "user\x00alice")
		defer cancel()
		defer close(events.release)
		g.states["a"].heard("user\x00alice", Tools)
		<-events.entered // a's write, held
		g.states["a"].heard("user\x00alice", Tools)
		g.states["b"].heard("user\x00alice", Tools)
		<-events.entered // b's
		var from []string
		for _, c := range received(ch) {
			from = append(from, c.Upstream)
		}
		if !slices.Equal(from, []string{"a", "b"}) {
			t.Errorf("told of changes of %q, want a's first and b's", from)
		}
	})
}

// A change that waits to be combined already makes this replica fetch the caller's list anew (#1312).
func TestAWaitingListChangeFetchesTheCallersListAnewAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &fakeUpstream{name: "a", tools: []string{"x"}}
		g, _ := newGateway(t, time.Now, a, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		callResult(g, "alice", "a_x", time.Time{})
		g.states["a"].heard("user\x00alice", Tools)
		synctest.Wait()
		callResult(g, "alice", "a_x", time.Time{})
		g.states["a"].heard("user\x00alice", Tools) // waits behind the first
		n := toolLists(a)
		callResult(g, "alice", "a_x", time.Time{})
		if got := toolLists(a); got != n+1 {
			t.Errorf("%d tools/list after the waiting change, want %d", got, n+1)
		}
	})
}

// Close publishes the changes that wait to be combined, without waiting combineFor out, and returns
// once they are written, so none is lost and no write reaches the store once the server has closed it.
func TestClosePublishesTheListChangesThatWait(t *testing.T) {
	for name, start := range changing {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := memstore.New()
				up := start(t, events, slog.New(slog.DiscardHandler))
				up.send(notice("tools"))
				synctest.Wait()
				up.send(notice("tools"))
				up.send(notice("prompts"))
				synctest.Wait()
				began := time.Now()
				if err := up.g.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
				if got, want := eventKinds(t, events, up.name), []string{"tools", "tools", "prompts"}; !slices.Equal(got, want) {
					t.Errorf("events %q when Close returned, want %q", got, want)
				}
				if took := time.Since(began); took >= combineFor {
					t.Errorf("Close took %v, want it not to wait %v out", took, combineFor)
				}
			})
		})
	}
}

// Close waits for a combined change still publishing.
func TestCloseWaitsForAListChangeStillPublishing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := slowEvents{Events: memstore.New(), entered: make(chan struct{}), release: make(chan struct{})}
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		g.c.Resource, g.c.Changes, g.c.Events = "g", NewHub(), events
		g.states["a"].heard("user\x00alice", Tools)
		<-events.entered
		closed := make(chan error, 1)
		go func() { closed <- g.Close(context.Background()) }()
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("Close returned (%v) while a list change was still publishing", err)
		default:
		}
		close(events.release)
		if err := <-closed; err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}

// A change an upstream sends while Close runs is told before its listener goes on, which Close waits
// for, so it is neither lost nor written once the store closed.
func TestAListChangeHeardWhileClosingIsToldAtOnce(t *testing.T) {
	events := memstore.New()
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
	g.c.Resource, g.c.Events, g.c.Replica = "g", events, "r1"
	g.stopCombining()
	g.states["a"].heard("user\x00u1", Tools)
	if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"tools"}) {
		t.Errorf("events %q when heard returned, want the tools change", got)
	}
}

// silentEvents is a store that never answers a PublishEvent: each ends with its context. tries counts them.
type silentEvents struct {
	store.Events
	tries int
}

func (s *silentEvents) PublishEvent(ctx context.Context, _ store.Event) (int64, error) {
	s.tries++ // read once the publishing goroutine is idle (synctest.Wait)
	<-ctx.Done()
	return 0, ctx.Err()
}

// A store that doesn't answer holds up the other callers' streams for one publishTimeout at most: a
// round of combined changes tells every caller's streams before its first write, and gives up its
// other writes after one that timed out, which is logged once.
func TestAStoreThatDoesNotAnswerHoldsUpOneWriteOfARound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := &silentEvents{Events: memstore.New()}
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		var logs logsink.Buffer
		g.c.Resource, g.c.Changes, g.c.Events, g.c.Log = "g", NewHub(), events, slog.New(slog.NewJSONHandler(&logs, nil))
		callers := []string{"user\x00alice", "user\x00bob", "user\x00carol"}
		subs := map[string]<-chan ListChange{}
		for _, c := range callers {
			ch, cancel := g.c.Changes.Subscribe("g", c)
			defer cancel()
			subs[c] = ch
		}
		g.states["a"].heard("user\x00dave", Tools) // the first round: dave's alone
		synctest.Wait()
		for _, c := range callers {
			g.states["a"].heard(c, Tools)
		}
		time.Sleep(publishTimeout + combineFor)
		synctest.Wait()
		for _, c := range callers {
			if got := received(subs[c]); len(got) != 1 {
				t.Errorf("%q heard %v while the store was silent, want one change", c, got)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if events.tries != 2 {
			t.Errorf("%d writes tried, want one a round", events.tries)
		}
		if n := strings.Count(logs.String(), "not published to the other replicas"); n != 2 {
			t.Errorf("%d warnings, want one a round: %s", n, logs.String())
		}
		if !strings.Contains(logs.String(), `"upstream":"a","count":2`) {
			t.Errorf("logs %s, want the 2 writes given up counted", logs.String())
		}
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// A panic while one round is told ends neither the process nor the upstream's later changes.
func TestListChangesAreToldAfterAPanicInOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := &panicsOnce{Events: memstore.New()}
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		g.c.Resource, g.c.Events, g.c.Replica = "g", events, "r1"
		g.states["a"].heard("user\x00u1", Tools)
		synctest.Wait()
		g.states["a"].heard("user\x00u1", Prompts)
		time.Sleep(combineFor)
		synctest.Wait()
		if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"prompts"}) {
			t.Errorf("events %q after the panic, want the prompts change", got)
		}
	})
}

// panicsOnce is a store whose first PublishEvent panics.
type panicsOnce struct {
	store.Events
	done bool
}

func (p *panicsOnce) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	if !p.done {
		p.done = true
		panic("publish")
	}
	return p.Events.PublishEvent(ctx, e)
}
