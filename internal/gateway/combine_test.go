package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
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
		c := listenedConfig(f)
		c.Events, c.Replica, c.Log = events, "r1", log
		g := New(c)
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

// Close tells and publishes the changes that wait to be combined, without waiting combineFor out, and returns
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
				streams, cancel := up.g.c.Changes.Subscribe("g", "user\x00alice")
				defer cancel()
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
				if got := received(streams); len(got) != 3 {
					t.Errorf("the caller's stream heard %v when Close returned, want the 3 changes", got)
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
	g.c.Resource, g.c.Changes, g.c.Events, g.c.Replica = "g", NewHub(), events, "r1"
	streams, cancel := g.c.Changes.Subscribe("g", "user\x00alice")
	defer cancel()
	others, cancelOthers := g.c.Changes.Subscribe("g", "user\x00bob")
	defer cancelOthers()
	g.stopCombining()
	var atWrite []ListChange
	events.AfterCall("PublishEvent", func(context.Context) { atWrite = received(streams) })
	g.states["a"].heard("user\x00alice", Tools)
	if len(atWrite) != 1 {
		t.Errorf("the caller's stream had heard %v when the store was written, want the tools change", atWrite)
	}
	if got := received(streams); len(got) != 0 {
		t.Errorf("the caller's stream heard %v after the write, want nothing more", got)
	}
	if got := received(others); len(got) != 0 {
		t.Errorf("another caller's stream heard %v, want nothing", got)
	}
	if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"tools"}) {
		t.Errorf("events %q when heard returned, want the tools change", got)
	}
}

// answerTo is how a scripted store answers one write: after the given time, or once its caller gives up.
type answerTo struct {
	after time.Duration
	taken bool
}

// scriptedEvents is a store that answers its writes as listed, the last of them for every later one too.
// Its fields are read once nothing publishes: after synctest.Wait, or once Close or heard returned.
type scriptedEvents struct {
	store.Events
	mu      sync.Mutex // two upstreams' writes may be under way at once
	answers []answerTo
	panics  bool        // instead of refusing a write
	tried   []time.Time // when each write began
	taken   []string    // the callers whose write was taken
}

func (s *scriptedEvents) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	s.mu.Lock()
	a := s.answers[min(len(s.tried), len(s.answers)-1)]
	s.tried = append(s.tried, time.Now())
	s.mu.Unlock()
	select {
	case <-time.After(a.after):
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	if !a.taken && s.panics {
		panic("publish")
	}
	if !a.taken {
		return 0, errors.New("down")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.taken = append(s.taken, strings.TrimPrefix(e.Caller, "user\x00"))
	return int64(len(s.tried)), nil
}

// scriptedGateway is a gateway resource with upstreams a and b that publishes to a store answering as
// listed. Its log is production's, which drops a key it does not know.
func scriptedGateway(t *testing.T, answers ...answerTo) (*Gateway, *scriptedEvents, *logsink.Buffer) {
	t.Helper()
	events, logs := &scriptedEvents{Events: memstore.New(), answers: answers}, &logsink.Buffer{}
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
	g.c.Resource, g.c.Changes, g.c.Events, g.c.Log = "g", NewHub(), events, logging.New(logs, "json")
	return g, events, logs
}

// moreUnpublishedLine finds the upstream and the count in a log line that says how many more changes of its
// were not published.
var moreUnpublishedLine = regexp.MustCompile(`"upstream":"([^"]*)","suppressed":(\d+)`)

// checkUnpublished checks that the log has one lines that a change was not published, and a line of how many
// more for each of more, "<upstream> <count>".
func checkUnpublished(t *testing.T, logs *logsink.Buffer, one int, more ...string) {
	t.Helper()
	log := logs.String()
	var got []string
	for _, m := range moreUnpublishedLine.FindAllStringSubmatch(log, -1) {
		got = append(got, m[1]+" "+m[2])
	}
	if n := strings.Count(log, `"a list change was not published`); n != one || !slices.Equal(got, more) {
		t.Errorf("%d lines that a change was not published, and %q more, want %d and %q: %s", n, got, one, more, log)
	}
}

// However slow the store is, a caller's streams on this replica are told of a change within a second,
// while other callers' writes wait.
func TestAStoreHoldsUpNoStreamOnItsReplica(t *testing.T) {
	callers := []string{"alice", "bob", "carol", "erin", "frank"}
	for name, answer := range map[string]answerTo{
		"answering after 4 s": {4 * time.Second, true},
		"silent":              {time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, _, _ := scriptedGateway(t, answer)
				defer func() { _ = g.Close(context.Background()) }()
				subs := subscribeEach(t, g, callers...)
				told := func(when string, want int) {
					t.Helper()
					synctest.Wait()
					for _, who := range callers {
						if got := received(subs[who]); len(got) != want {
							t.Errorf("%s: %q heard %v, want %d changes", when, who, got, want)
						}
					}
				}
				g.states["a"].heard("user\x00dave", Tools) // a round of its own, which the others wait for
				synctest.Wait()
				for _, k := range []*Kind{Tools, Prompts} {
					for _, who := range callers {
						g.states["a"].heard("user\x00"+who, k)
					}
					time.Sleep(time.Second - time.Millisecond)
					told("within the second", 0)
					time.Sleep(time.Millisecond)
					told("a second after the last round", 1)
				}
			})
		})
	}
}

// An upstream's changes are written one at a time. While the store fails, one is tried a second, or a
// second after a write that timed out, and the others wait, so those of a short outage still reach the
// other replicas. Of writes that fail in a row, one is logged, then how many more.
func TestListChangesWaitForAStoreThatFails(t *testing.T) {
	const s = time.Second
	for _, c := range []struct {
		name      string
		answers   []answerTo      // the first is for dave's change, told in a round before the others'
		tried     []time.Duration // from dave's
		taken     []string
		unwritten int      // log lines that one was not published
		more      []string // the log's counts of more, as checkUnpublished has them
	}{
		{"slow", []answerTo{{4 * s, true}}, []time.Duration{0, 4 * s, 8 * s, 12 * s}, []string{"dave", "alice", "bob", "carol"}, 0, nil},
		{"silent, then answering", []answerTo{{time.Hour, false}, {time.Hour, false}, {0, true}}, []time.Duration{0, 6 * s, 12 * s, 12 * s}, []string{"bob", "carol"}, 1, []string{"a 1"}},
		{"refusing", []answerTo{{0, true}, {0, false}}, []time.Duration{0, s, 2 * s, 3 * s}, []string{"dave"}, 1, []string{"a 2"}},
		{"refusing now and then", []answerTo{{0, true}, {0, false}, {0, true}, {0, false}}, []time.Duration{0, s, 2 * s, 2 * s}, []string{"dave", "bob"}, 2, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, events, logs := scriptedGateway(t, c.answers...)
				defer func() { _ = g.Close(context.Background()) }()
				began := time.Now()
				g.states["a"].heard("user\x00dave", Tools)
				synctest.Wait()
				for _, who := range []string{"alice", "bob", "carol"} {
					g.states["a"].heard("user\x00"+who, Tools)
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				var tried []time.Duration
				for _, at := range events.tried {
					tried = append(tried, at.Sub(began))
				}
				if !slices.Equal(tried, c.tried) || !slices.Equal(events.taken, c.taken) {
					t.Errorf("tried at %v, taken %q; want %v, %q", tried, events.taken, c.tried, c.taken)
				}
				checkUnpublished(t, logs, c.unwritten, c.more...)
			})
		})
	}
}

// Failures further apart than what waits together are each logged, so an outage is not one line at its start.
func TestListChangesThatFailFurtherApartAreEachLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _, logs := scriptedGateway(t, answerTo{0, false})
		for range 3 {
			g.states["a"].heard("user\x00alice", Tools)
			time.Sleep(time.Minute)
		}
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		checkUnpublished(t, logs, 3)
	})
}

// The queue of writes holds a caller's list once, however many rounds tell it while the store is silent.
func TestAnOutageDoesNotGrowTheQueueOfWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, _ := scriptedGateway(t, answerTo{publishTimeout - time.Millisecond, true}, answerTo{0, true})
		defer func() { _ = g.Close(context.Background()) }()
		g.states["a"].heard("user\x00dave", Tools) // its write holds up the queue
		synctest.Wait()
		for range 4 { // each told in a round of its own within that write
			g.states["a"].heard("user\x00alice", Tools)
			time.Sleep(combineFor)
			synctest.Wait()
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if !slices.Equal(events.taken, []string{"dave", "alice"}) {
			t.Errorf("the store took %q, want dave's and alice's one list", events.taken)
		}
	})
}

// Close waits for one write a silent store does not answer, not for one per change that a listener still
// holds when Close begins, and logs how many it gave up.
func TestCloseGivesUpTheListChangesAListenerStillHolds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events, logs := &scriptedEvents{Events: memstore.New(), answers: []answerTo{{time.Hour, false}}}, &logsink.Buffer{}
		release := make(chan struct{})
		f := modern(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { // the listen: 4 changes in one write, as a reverse proxy does that was copying a chunk when its request was cancelled
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			<-release
			_, _ = w.Write([]byte(strings.Repeat("data: "+notice("tools")+"\n\n", 4)))
		}))
		c := listenedConfig(f)
		c.Events, c.Replica, c.Log = events, "r1", logging.New(logs, "json")
		g := New(c)
		holdAs(t, g, "alice", time.Hour)
		synctest.Wait()
		began := time.Now()
		closed := make(chan error, 1)
		go func() { closed <- g.Close(context.Background()) }()
		synctest.Wait() // the listen is cancelled, and Close waits for its listener
		close(release)
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took != publishTimeout || len(events.tried) != 1 {
			t.Errorf("Close took %v over %d writes, want %v over 1", took, len(events.tried), publishTimeout)
		}
		checkUnpublished(t, logs, 1, "a 3")
	})
}

// Once a write that began after Close had fails, one that waited or one of a listener's, a change of any
// upstream's still reaches its caller's streams on this replica, and no other's, but is not written.
func TestChangesHeardAfterCloseGaveUpReachTheStreamsOnly(t *testing.T) {
	for name, waited := range map[string]bool{"after one that waited": true, "after a listener's": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, events, _ := scriptedGateway(t, answerTo{0, true}, answerTo{time.Hour, false})
				streams, cancel := g.c.Changes.Subscribe("g", "user\x00alice")
				defer cancel()
				others, cancelOthers := g.c.Changes.Subscribe("g", "user\x00bob")
				defer cancelOthers()
				g.states["a"].heard("user\x00dave", Tools) // a round of its own, which the next change waits for
				synctest.Wait()
				if waited {
					g.states["a"].heard("user\x00alice", Tools)
					g.stopCombining()
				} else {
					g.stopCombining()
					g.states["a"].heard("user\x00alice", Tools)
				}
				g.states["a"].heard("user\x00alice", Prompts)
				g.states["b"].heard("user\x00alice", Tools)
				if got := received(streams); len(got) != 3 || len(events.tried) != 2 {
					t.Errorf("the caller's stream heard %v over %d writes, want the 3 changes over 2, dave's and the one that failed", got, len(events.tried))
				}
				if got := received(others); len(got) != 0 {
					t.Errorf("another caller's stream heard %v, want nothing", got)
				}
			})
		})
	}
}

// A write of one upstream's that fails once Close began also drops what waits behind another's write under
// way: that write still ends by itself, and Close returns then and logs how many it gave up.
func TestCloseGivesUpEveryUpstreamsListChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slow = 4 * time.Second
		g, events, logs := scriptedGateway(t, answerTo{slow, true}, answerTo{0, false}, answerTo{0, true})
		began := time.Now()
		for _, who := range []string{"dave", "alice", "bob"} { // dave's write is under way, and the others' wait behind it
			g.states["b"].heard("user\x00"+who, Tools)
			synctest.Wait()
		}
		time.Sleep(combineFor + combineFor/2)
		closed := make(chan error, 1)
		go func() { closed <- g.Close(context.Background()) }()
		synctest.Wait()
		g.states["a"].heard("user\x00carol", Tools) // as a listener Close waits for does; the store refuses it
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took != slow || !slices.Equal(events.taken, []string{"dave"}) || len(events.tried) != 2 {
			t.Errorf("Close returned after %v, the store took %q of %d writes; want %v, dave's of 2", took, events.taken, len(events.tried), slow)
		}
		checkUnpublished(t, logs, 1, "b 2")
	})
}

// A write that failed before Close began does not end the others: Close tries them, as the store may answer
// again. While it still refuses, Close tries one of them only, and counts it with the rest. When that one is the
// first to fail, it has the log line, and only the rest are counted.
func TestCloseTriesTheStoreAgainAfterAnEarlierFailure(t *testing.T) {
	waiting := []string{"bob", "carol", "erin", "frank"}
	for name, c := range map[string]struct {
		answers []answerTo // the first is for dave's change, told in a round before the others'
		taken   []string
		tried   int
		more    []string // the log's counts of more beside the first failure's line
	}{
		"answering again":     {[]answerTo{{0, true}, {0, false}, {0, true}}, append([]string{"dave"}, waiting...), 6, nil},
		"still refusing":      {[]answerTo{{0, true}, {0, false}}, []string{"dave"}, 3, []string{"a 4"}},
		"first refusing then": {[]answerTo{{0, true}, {2 * time.Second, true}, {0, false}}, []string{"dave", "alice"}, 3, []string{"a 3"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, events, logs := scriptedGateway(t, c.answers...)
				g.states["a"].heard("user\x00dave", Tools)
				synctest.Wait()
				for _, who := range append([]string{"alice"}, waiting...) {
					g.states["a"].heard("user\x00"+who, Tools) // told a second later: alice's write fails or is under way then, and the others wait
				}
				time.Sleep(combineFor + combineFor/2)
				synctest.Wait()
				if err := g.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(events.taken, c.taken) || len(events.tried) != c.tried {
					t.Errorf("the store took %q of %d writes, want %q of %d", events.taken, len(events.tried), c.taken, c.tried)
				}
				checkUnpublished(t, logs, 1, c.more...)
			})
		})
	}
}

// Close waits for the write a silent store has under way and for one more, not for one per caller, and logs
// how many it gave up.
func TestCloseGivesUpTheListChangesASilentStoreDoesNotTake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, logs := scriptedGateway(t, answerTo{time.Hour, false})
		for _, who := range []string{"alice", "bob", "carol"} {
			g.states["a"].heard("user\x00"+who, Tools)
			synctest.Wait()
		}
		began := time.Now()
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took != 2*publishTimeout || len(events.tried) != 2 {
			t.Errorf("Close took %v over %d writes, want %v over 2", took, len(events.tried), 2*publishTimeout)
		}
		checkUnpublished(t, logs, 1, "a 2")
	})
}

// An upstream's recovery is told to each caller whose list of it had failed. While the store is silent, Close
// waits for the write under way and for one more, not for one per caller, as for the changes an upstream sends:
// how many were not written is logged (#1420). Every caller's streams here are told before the first write ends (#1430).
func TestCloseGivesUpTheRecoveriesASilentStoreDoesNotTake(t *testing.T) {
	for name, seen := range map[string]func(g *Gateway){
		"seen by a retry":               func(*Gateway) { time.Sleep(time.Second) },
		"seen by another caller's list": func(g *Gateway) { postAs(g, "user", "erin", "tools/list", "", time.Time{}) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events, logs := &scriptedEvents{Events: memstore.New(), answers: []answerTo{{time.Hour, false}}}, &logsink.Buffer{}
				b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 1 << 30}
				g, end := recoveryGateway(t, b, events)
				defer end()
				g.c.Log = logging.New(logs, "json")
				callers := []string{"alice", "bob", "carol", "dave"}
				subs := subscribeEach(t, g, callers...)
				for _, who := range callers {
					postAs(g, "user", who, "tools/list", "", time.Time{})
				}
				b.failNext(0)
				seen(g)
				synctest.Wait() // the first caller's write is under way
				for who, ch := range subs {
					heardRecovery(t, "during the first write", who, ch, 1)
				}
				end()
				began := time.Now()
				if err := g.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(began); took != 2*publishTimeout || len(events.tried) != 2 {
					t.Errorf("Close took %v over %d writes, want %v over 2", took, len(events.tried), 2*publishTimeout)
				}
				for who, ch := range subs {
					heardRecovery(t, "from then until Close returned", who, ch, 0)
				}
				checkUnpublished(t, logs, 2, "b 2")
			})
		})
	}
}

// Changes heard while Close begins are each written by the time it returns: none starts a goroutine
// that Close does not wait for.
func TestListChangesHeardAsCloseBeginsAreWritten(t *testing.T) {
	for i := range 200 {
		events := memstore.New()
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		g.c.Resource, g.c.Events = "g", events
		var listeners sync.WaitGroup
		for j := range 8 {
			listeners.Go(func() {
				time.Sleep(time.Duration((i+j)%8) * 20 * time.Microsecond)
				g.states[[]string{"a", "b"}[j%2]].heard("user\x00"+strconv.Itoa(j), Tools)
			})
		}
		time.Sleep(time.Duration(i%8) * 20 * time.Microsecond)
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		listeners.Wait() // which Close waits for in production (upstreamState.close)
		es, _, err := events.EventsSince(context.Background(), 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(es) != 8 {
			t.Fatalf("run %d: %d events of 8 callers' changes", i, len(es))
		}
	}
}

// A panic in one change's write ends neither the process nor the writes that wait behind it.
func TestAPanicInOneListChangesWriteKeepsTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := memstore.New()
		writes := 0
		events.AfterCall("PublishEvent", func(context.Context) {
			if writes++; writes == 2 {
				panic("publish")
			}
		})
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
		defer func() { _ = g.Close(context.Background()) }()
		g.c.Resource, g.c.Events, g.c.Replica = "g", events, "r1"
		g.states["a"].heard("user\x00alice", Tools)
		synctest.Wait()
		g.states["a"].heard("user\x00alice", Prompts) // its write panics, once stored
		g.states["a"].heard("user\x00alice", Resources)
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := eventKinds(t, events, "a"); !slices.Equal(got, []string{"tools", "prompts", "resources"}) {
			t.Errorf("events %q after the panic, want resources too", got)
		}
	})
}

// A recovery's write that fails, also in a panic, leaves none of the other callers out. While byward serves,
// theirs are tried too; once Close began, they are counted. Their streams here are told either way.
func TestARecoveryWriteThatFailsLeavesNoOtherCallerOut(t *testing.T) {
	for _, c := range []struct {
		name            string
		closing, panics bool
		tried, lines    int
		more            []string
	}{
		{"refused while serving", false, false, 3, 3, nil},
		{"a panic while serving", false, true, 3, 3, nil},
		{"refused while closing", true, false, 1, 1, []string{"b 2"}},
		{"a panic while closing", true, true, 1, 1, []string{"b 2"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, events, logs := scriptedGateway(t, answerTo{0, false})
			events.panics = c.panics
			callers := []string{"alice", "bob", "carol"}
			subs := subscribeEach(t, g, callers...)
			for _, who := range callers {
				g.lists.put(listKey{"user\x00" + who, "b", Tools}, &upstreamList{at: g.c.Now()}) // failed
			}
			if c.closing {
				g.stopCombining()
			}
			g.recovered("", "b", Tools)
			if err := g.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			for who, ch := range subs {
				heardRecovery(t, "by the end", who, ch, 1)
			}
			if len(events.tried) != c.tried {
				t.Errorf("%d writes, want %d", len(events.tried), c.tried)
			}
			checkUnpublished(t, logs, c.lines, c.more...)
		})
	}
}

// A recovery has every failed list fetched anew from before the first write on, whichever caller's that
// write is. Checked in the cache: a call's own answer has the other callers' lists fetched anew too.
func TestARecoveryExpiresEveryFailedListBeforeItsFirstWrite(t *testing.T) {
	events := memstore.New()
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
	g.c.Resource, g.c.Events = "g", events
	callers := []string{"alice", "bob"}
	for _, who := range callers {
		g.lists.put(listKey{"user\x00" + who, "b", Tools}, &upstreamList{at: g.c.Now()}) // failed
	}
	writes := 0
	events.AfterCall("PublishEvent", func(context.Context) {
		if writes++; writes > 1 {
			return
		}
		for _, who := range callers {
			if l := g.lists.get(listKey{"user\x00" + who, "b", Tools}); !l.at.IsZero() {
				t.Errorf("%s's failed list is still used during the first write, want it fetched anew", who)
			}
		}
	})
	g.recovered("", "b", Tools)
	if writes != len(callers) {
		t.Errorf("%d writes, want one for each caller", writes)
	}
}

// Two kinds' recoveries can both have a write under way when the first of them fails: the second failure keeps
// the count of what was dropped in between.
func TestASecondFailedWriteWhileClosingKeepsTheCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, logs := scriptedGateway(t, answerTo{time.Second, false}, answerTo{2 * time.Second, false})
		g.stopCombining()
		first, second := make(chan struct{}), make(chan struct{})
		go func() { defer close(first); g.toStore("user\x00alice", "b", Tools) }()
		synctest.Wait()
		go func() { defer close(second); g.toStore("user\x00alice", "b", Prompts) }()
		<-first
		g.toStore("user\x00bob", "b", Tools)
		<-second
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(events.tried) != 2 {
			t.Errorf("%d writes, want alice's two", len(events.tried))
		}
		checkUnpublished(t, logs, 2, "b 1")
	})
}

// A store that answers takes every change written while closing, not only the first.
func TestAStoreThatAnswersTakesEveryChangeWrittenWhileClosing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, logs := scriptedGateway(t, answerTo{0, true})
		g.stopCombining()
		callers := []string{"alice", "bob", "carol"}
		for _, who := range callers {
			g.toStore("user\x00"+who, "b", Tools)
		}
		if !slices.Equal(events.taken, callers) {
			t.Errorf("the store took %q, want %q", events.taken, callers)
		}
		checkUnpublished(t, logs, 0)
	})
}

// A queued write that panics is a failed one: once Close began, it ends the others, which are counted.
func TestAWriteThatPanicsWhileClosingEndsTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, logs := scriptedGateway(t, answerTo{0, true}, answerTo{0, false})
		events.panics = true
		for _, who := range []string{"dave", "alice", "bob", "carol"} { // dave's is a round of its own, which the others wait for
			g.states["a"].heard("user\x00"+who, Tools)
			synctest.Wait()
		}
		if err := g.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(events.tried) != 2 {
			t.Errorf("%d writes, want dave's and one more", len(events.tried))
		}
		checkUnpublished(t, logs, 1, "a 2") // the one that panicked has the line
	})
}

// A round that hands its change on after another write gave up, while closing, writes nothing more.
func TestARoundsChangeIsNotWrittenOnceCloseGaveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, events, logs := scriptedGateway(t, answerTo{0, false})
		g.stopCombining()
		g.states["b"].heard("user\x00alice", Tools) // a listener's, whose write fails
		g.write("a", callerList{"user\x00bob", Tools})
		g.combined.loops.Wait()
		if len(events.tried) != 1 {
			t.Errorf("%d writes, want alice's only", len(events.tried))
		}
		g.logDropped()
		checkUnpublished(t, logs, 1, "a 1") // bob's is counted
	})
}

// Without a store, no change counts as one that did not reach it.
func TestListChangesWithoutAStoreLogNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _, logs := scriptedGateway(t, answerTo{0, true})
		g.c.Events = nil
		g.states["a"].heard("user\x00alice", Tools)
		synctest.Wait()
		g.stopCombining()
		g.states["a"].heard("user\x00alice", Tools)
		if got := logs.String(); got != "" {
			t.Errorf("logged %s, want nothing", got)
		}
	})
}

// Close ends an upstream's sessions while a silent store still has a write, not after it.
func TestASilentStoreHoldsUpNoSessionsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := memstore.New()
		events.Hang("PublishEvent")
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Resource, c.Changes, c.Events = "g", NewHub(), events
		})
		postAs(g, "user", "alice", "tools/call", `"name":"l_x"`, time.Time{})
		synctest.Wait()
		l.Notices <- notice("tools")
		synctest.Wait()
		closed := make(chan error, 1)
		go func() { closed <- g.Close(context.Background()) }()
		synctest.Wait()
		if _, deletes, _ := l.Record(); len(deletes) != 1 {
			t.Errorf("DELETEs %q while the store is silent, want the session's", deletes)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	})
}
