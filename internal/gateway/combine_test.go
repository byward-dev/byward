package gateway

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// changingUpstream is a gateway resource "g" publishing to events as replica "r1", whose upstream sends
// its list changes with send, for the caller "user\x00alice".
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
		postAs(g, "user", "alice", "tools/call", `"name":"l_x"`, time.Time{})
		return changingUpstream{g, "l", func(msg string) { l.Notices <- msg }}
	},
	"a 2026-07-28 upstream's listen": func(t *testing.T, events store.Events, log *slog.Logger) changingUpstream {
		f := &listenedUpstream{}
		g := New(Config{Upstreams: []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: f}}, Resource: "g", Changes: NewHub(),
			Events: events, Replica: "r1", Log: log, ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxListItems: 100})
		holdAs(t, g, "alice", time.Hour)
		return changingUpstream{g, "a", func(msg string) { f.to("alice") <- msg }}
	},
}

// eventKinds are the kinds of the events published, in order; each must be alice's, of upstream.
func eventKinds(t *testing.T, events store.Events, upstream string) []string {
	t.Helper()
	es, _, err := events.EventsSince(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{}
	for _, e := range es {
		if e.Resource != "g" || e.Caller != "user\x00alice" || e.Upstream != upstream || e.Replica != "r1" || e.At.IsZero() {
			t.Errorf("event %+v, want alice's of %s", e, upstream)
		}
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

// However many list changes an upstream sends, a caller's streams are told, and the store written, at
// most once per kind a second, as the docs promise: the first change at once, those that follow together
// once the second has passed, so the last one is never lost (#1312).
func TestAnUpstreamsManyListChangesAreCombined(t *testing.T) {
	for name, start := range changing {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := memstore.New()
				up := start(t, events, slog.New(slog.DiscardHandler))
				defer func() { _ = up.g.Close(context.Background()) }()
				ch, cancel := up.g.c.Changes.Subscribe("g", "user\x00alice")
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
				time.Sleep(time.Second)
				check("the burst, combined", "tools", "tools", "prompts")
				up.send(notice("prompts"))
				check("a change within the next wait", "tools", "tools", "prompts")
				time.Sleep(time.Second)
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

// A round that tells several callers' changes publishes each as its own caller's (invariant 13).
func TestARoundPublishesEachCallersOwnChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := memstore.New()
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		g.c.Resource, g.c.Events = "g", events
		g.states["a"].heard("user\x00dave", Tools) // a round of its own, which the others wait for
		synctest.Wait()
		g.states["a"].heard("user\x00alice", Tools)
		g.states["a"].heard("user\x00bob", Prompts)
		time.Sleep(combineFor)
		synctest.Wait()
		es, _, err := events.EventsSince(context.Background(), 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range es {
			got = append(got, e.Caller+" "+e.Kind)
		}
		if want := []string{"user\x00dave tools", "user\x00alice tools", "user\x00bob prompts"}; !slices.Equal(got, want) {
			t.Errorf("published %q, want %q", got, want)
		}
	})
}

// A change that waits to be combined already makes this replica fetch the caller's list anew, and no
// other caller's (#1312).
func TestAWaitingListChangeFetchesTheCallersListAnewAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &fakeUpstream{name: "a", tools: []string{"x"}}
		g, _ := newGateway(t, time.Now, a, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		callResult(g, "alice", "a_x", time.Time{})
		callResult(g, "bob", "a_x", time.Time{})
		g.states["a"].heard("user\x00alice", Tools)
		synctest.Wait()
		callResult(g, "alice", "a_x", time.Time{})
		g.states["a"].heard("user\x00alice", Tools) // waits behind the first
		n := toolLists(a)
		callResult(g, "bob", "a_x", time.Time{})
		if got := toolLists(a); got != n {
			t.Errorf("%d tools/list after bob's call, want %d: the change is alice's", got, n)
		}
		callResult(g, "alice", "a_x", time.Time{})
		if got := toolLists(a); got != n+1 {
			t.Errorf("%d tools/list after the waiting change, want %d", got, n+1)
		}
	})
}

// Close publishes the changes that wait to be combined, without waiting combineFor out, and returns
// once they are written, so none is lost and no write reaches the store once the server has closed it.
// The server's lifetime has ended by then, which must not end the writes.
func TestClosePublishesTheListChangesThatWait(t *testing.T) {
	for name, start := range changing {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := memstore.New()
				events.AfterCall("PublishEvent", func(ctx context.Context) {
					if err := ctx.Err(); err != nil {
						t.Errorf("a write's context: %v, want it to outlive the server's lifetime", err)
					}
				})
				up := start(t, events, slog.New(slog.DiscardHandler))
				synctest.Wait()
				lifetime, end := context.WithCancel(context.Background())
				defer end()
				up.g.c.Lifetime = lifetime
				up.send(notice("tools"))
				synctest.Wait()
				up.send(notice("tools"))
				up.send(notice("prompts"))
				synctest.Wait()
				end()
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

// A change an upstream sends while Close runs is told before its listener goes on, which Close waits
// for, so it is neither lost nor written once the store closed.
func TestAListChangeHeardWhileClosingIsToldAtOnce(t *testing.T) {
	events := memstore.New()
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
	g.c.Resource, g.c.Events, g.c.Replica = "g", events, "r1"
	g.stopCombining()
	g.states["a"].heard("user\x00alice", Tools)
	if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"tools"}) {
		t.Errorf("events %q when heard returned, want the tools change", got)
	}
}

// write is how a scripted store answers one write: after the given time, or once its caller gives up.
type write struct {
	after time.Duration
	taken bool
}

// scriptedEvents is a store that answers its writes as listed, the last of them for every later one too.
type scriptedEvents struct {
	store.Events
	writes []write
	tries  int // read once the publishing goroutine is idle (synctest.Wait)
}

func (s *scriptedEvents) PublishEvent(ctx context.Context, _ store.Event) (int64, error) {
	w := s.writes[min(s.tries, len(s.writes)-1)]
	s.tries++
	select {
	case <-time.After(w.after):
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	if !w.taken {
		return 0, errors.New("down")
	}
	return int64(s.tries), nil
}

// A store that fails holds up no caller's stream on this replica within a round, and the next round for
// less than twice publishTimeout, however many callers wait: a round gives up its other writes once
// failed ones have together taken publishTimeout, whoever timed them out, and logs how many. Writes
// taken cost none of it, nor do those refused at once. The next round begins a second after the last
// one ended.
func TestAStoreThatDoesNotAnswerHoldsUpARoundForABoundedTime(t *testing.T) {
	callers := []string{"user\x00alice", "user\x00bob", "user\x00carol", "user\x00erin", "user\x00frank"}
	for _, c := range []struct {
		name     string
		writes   []write // the first is another caller's, in the round before
		tries    int     // the writes tried for the 5 callers
		givenUp  string  // in the log; "" for none
		warnings int     // that say so
	}{
		{"silent", []write{{time.Hour, false}}, 1, `"suppressed":4`, 1},
		{"giving up by itself after 2 s", []write{{2 * time.Second, false}}, 3, `"suppressed":2`, 1},
		{"refusing at once", []write{{0, false}}, 5, "", 0},
		{"slow, and failing now and then", []write{{0, true}, {4 * time.Second, true}, {3 * time.Second, false}, {4 * time.Second, true}, {3 * time.Second, false}}, 4, `"suppressed":1`, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := &scriptedEvents{Events: memstore.New(), writes: c.writes}
				g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
				defer func() { _ = g.Close(context.Background()) }()
				var logs logsink.Buffer
				g.c.Resource, g.c.Changes, g.c.Events, g.c.Log = "g", NewHub(), events, logging.New(&logs, "json") // production's, which drops a key it does not know
				subs := map[string]<-chan ListChange{}
				for _, who := range callers {
					ch, cancel := g.c.Changes.Subscribe("g", who)
					defer cancel()
					subs[who] = ch
				}
				g.states["a"].heard("user\x00dave", Tools) // a round of its own, which the others wait for
				synctest.Wait()
				for _, who := range callers {
					g.states["a"].heard(who, Tools)
				}
				time.Sleep(min(c.writes[0].after, publishTimeout) + time.Second - time.Millisecond)
				synctest.Wait()
				for _, who := range callers {
					if got := received(subs[who]); len(got) != 0 {
						t.Errorf("%q heard %v within a second of the last round's end", who, got)
					}
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				for _, who := range callers {
					if got := received(subs[who]); len(got) != 1 {
						t.Errorf("%q heard %v as the round began, want one change", who, got)
					}
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if got := events.tries - 1; got != c.tries {
					t.Errorf("%d of the round's 5 writes tried, want %d", got, c.tries)
				}
				if got := strings.Count(logs.String(), `"suppressed"`); got != c.warnings || !strings.Contains(logs.String(), c.givenUp) {
					t.Errorf("logs %s, want %d warnings of writes given up, with %s", logs.String(), c.warnings, cmp.Or(c.givenUp, "none"))
				}
			})
		})
	}
}

// A panic while one round is told ends neither the process nor the upstream's later changes.
func TestListChangesAreToldAfterAPanicInOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := memstore.New()
		var once sync.Once
		events.AfterCall("PublishEvent", func(context.Context) { once.Do(func() { panic("publish") }) })
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		g.c.Resource, g.c.Events, g.c.Replica = "g", events, "r1"
		g.states["a"].heard("user\x00alice", Tools)
		synctest.Wait()
		g.states["a"].heard("user\x00alice", Prompts)
		time.Sleep(combineFor)
		synctest.Wait()
		if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"tools", "prompts"}) {
			t.Errorf("events %q after the panic, want tools, then prompts", got)
		}
	})
}
