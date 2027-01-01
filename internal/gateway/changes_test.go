package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// toolLists is how many tools/list requests reached f.
func toolLists(f *fakeUpstream) int {
	_, bodies := f.requests()
	return len(slices.DeleteFunc(bodies, func(b string) bool { return !strings.Contains(b, `"tools/list"`) }))
}

// ADR-0036 §10: a change to a caller's list of an upstream makes that caller's cached list of it be
// fetched anew at its next call, and no other caller's, nor another upstream's that lists the same
// name; a change to a public list, every caller's.
func TestAListChangeFetchesTheListsItConcernsAnew(t *testing.T) {
	for _, c := range []struct {
		name, caller, upstream string
		wantA, wantB           int // a's and b's tools/list requests after the change, alice's call and bob's
	}{
		{"alice's list", "user\x00alice", "a", 3, 2},
		{"a public list", "", "a", 4, 2},
		{"alice's list of another upstream", "user\x00alice", "b", 2, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"x"}}
			g, _ := newGateway(t, time.Now, a, b)
			for _, who := range []string{"alice", "bob"} {
				callResult(g, who, "a_x", time.Time{})
			}
			g.changed(c.caller, c.upstream, Tools)
			for _, who := range []string{"alice", "bob"} {
				if res := callResult(g, who, "a_x", time.Time{}); callText(res) != "a:x:" {
					t.Fatalf("%s's call: %v", who, res)
				}
			}
			if na, nb := toolLists(a), toolLists(b); na != c.wantA || nb != c.wantB {
				t.Errorf("a got %d tools/list and b %d, want %d and %d", na, nb, c.wantA, c.wantB)
			}
		})
	}
}

// A change to a list its upstream left out keeps that upstream's last good list for calls (§5 as
// amended): the call is fetched anew, the upstream is still out, and the call answers it
// unavailable, not unknown.
func TestAListChangeKeepsALeftOutUpstreamsLastGoodListForCalls(t *testing.T) {
	a, b := &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}}
	g, _ := newGateway(t, time.Now, a, b)
	postAs(g, "user", "alice", "tools/list", "", time.Time{})
	b.mu.Lock()
	b.down = true
	b.mu.Unlock()
	postAs(g, "user", "alice", "tools/list", "", time.Time{}) // b left out; its last good list kept
	g.changed("user\x00alice", "b", Tools)
	n := toolLists(b)
	_, out := postAs(g, "user", "alice", "tools/call", `"name":"b_y"`, time.Time{})
	if res, _ := out["result"].(map[string]any); res == nil || !strings.Contains(callText(res), "temporarily unavailable") {
		t.Errorf("a call to b_y after the change: %v, want b unavailable", out)
	}
	if toolLists(b) != n+1 {
		t.Error("the call did not fetch b's list anew")
	}
}

// recoveryGateway is retryGateway as resource "g" with a hub, publishing to events as replica "r1".
func recoveryGateway(t *testing.T, b *recovering, events store.Events) (*Gateway, context.CancelFunc) {
	t.Helper()
	g, _, end := retryGateway(t, b)
	g.c.Resource, g.c.Changes, g.c.Events, g.c.Replica = "g", NewHub(), events, "r1"
	return g, end
}

// ADR-0036 §5: when a left-out upstream answers again, every caller whose list left it out on this
// replica is told its list changed, on this replica's streams and through the store, whether a
// background retry or another caller's list saw it answer; a caller who never found it out is told
// nothing (invariant 13). The upstream's recovery is told once, also when another caller's list sees
// it answer while the retry answers for its own caller (#1096).
func TestEachCallerAnUpstreamWasLeftOutForIsToldWhenItAnswersAgain(t *testing.T) {
	retry := func(*Gateway, *recovering) { time.Sleep(time.Second) }
	carolLists := func(g *Gateway) { postAs(g, "user", "carol", "tools/list", "", time.Time{}) }
	for _, c := range []struct {
		name  string
		after func(g *Gateway, b *recovering)
		// hooks, when set, puts carol's list inside the retry's answer (#1096)
		hooks func(g *Gateway, b *recovering)
	}{
		{"by a retry", retry, nil},
		{"by another caller's list", func(g *Gateway, b *recovering) {
			b.failNext(0)
			carolLists(g)
		}, nil},
		{"by a retry, as another caller lists once the retry has answered", retry, func(g *Gateway, _ *recovering) {
			var first atomic.Bool // not a sync.Once: carol's list calls Listed too, inside it
			g.c.Listed = func(k *Kind, upstream string, _ []string) {
				if k == Tools && upstream == "b" && first.CompareAndSwap(false, true) { // the retry's
					carolLists(g)
				}
			}
		}},
		{"by another caller's list that saw it answer first, its notice starting once the retry answered", retry, func(g *Gateway, b *recovering) {
			answered := make(chan struct{})
			var carolListed atomic.Bool
			retryListed := sync.OnceFunc(func() { close(answered) })
			g.c.Listed = func(k *Kind, upstream string, _ []string) {
				if k == Tools && upstream == "b" && carolListed.Load() { // the retry's, after carol's list
					retryListed()
				}
			}
			b.during = func() { // inside the retry's list: carol's list sees b answer first
				carolLists(g)
				carolListed.Store(true)
			}
			g.c.noticeStarts = func(retried string) {
				if retried == "" { // carol's list's notice
					<-answered
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := memstore.New()
				b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 1 << 30}
				g, end := recoveryGateway(t, b, events)
				defer end()
				if c.hooks != nil {
					c.hooks(g, b)
				}
				subs := map[string]<-chan ListChange{}
				for _, who := range []string{"alice", "bob", "carol"} {
					ch, cancel := g.c.Changes.Subscribe("g", "user\x00"+who)
					defer cancel()
					subs[who] = ch
				}
				postAs(g, "user", "alice", "tools/list", "", time.Time{})
				postAs(g, "user", "bob", "tools/list", "", time.Time{})
				b.failNext(0)
				c.after(g, b)
				synctest.Wait()
				time.Sleep(time.Minute) // no second notice, from a retry or another list
				postAs(g, "user", "alice", "tools/list", "", time.Time{})
				synctest.Wait()
				for who, want := range map[string]int{"alice": 1, "bob": 1, "carol": 0} {
					got := received(subs[who])
					if len(got) != want || want == 1 && got[0] != (ListChange{Resource: "g", Caller: "user\x00" + who, Upstream: "b", Kind: "tools"}) {
						t.Errorf("%s heard %v, want %d change of b's tools", who, got, want)
					}
				}
				es, _, err := events.EventsSince(context.Background(), 0, 10)
				var callers []string
				for _, e := range es {
					if e.Resource != "g" || e.Upstream != "b" || e.Kind != "tools" || e.Replica != "r1" || e.At.IsZero() {
						t.Errorf("event %+v", e)
					}
					callers = append(callers, e.Caller)
				}
				slices.Sort(callers)
				if err != nil || !slices.Equal(callers, []string{"user\x00alice", "user\x00bob"}) {
					t.Errorf("events for %q (%v), want one each for alice and bob", callers, err)
				}
			})
		})
	}
}

// slowEvents is a store whose PublishEvent waits for release once it has entered: a write under way.
type slowEvents struct {
	store.Events
	entered, release chan struct{}
}

func (s slowEvents) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	s.entered <- struct{}{}
	<-s.release
	return s.Events.PublishEvent(ctx, e)
}

// Close waits for a list change still publishing to the store, whether an upstream sent it or a
// background retry or another caller's list saw the upstream answer again, so no write reaches the
// store once the server has closed it, at shutdown.
func TestCloseWaitsForAListChangeStillPublishing(t *testing.T) {
	for _, c := range []struct {
		name string
		seen func(g *Gateway)
	}{
		{"a recovery a retry saw", func(*Gateway) {}}, // 1 s on
		{"a recovery another caller's list saw", func(g *Gateway) { postAs(g, "user", "carol", "tools/list", "", time.Time{}) }},
		{"a list change an upstream sent", func(g *Gateway) { g.states["a"].heard("user\x00alice", Tools) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := slowEvents{Events: memstore.New(), entered: make(chan struct{}), release: make(chan struct{})}
				b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 1 << 30}
				g, end := recoveryGateway(t, b, events)
				postAs(g, "user", "alice", "tools/list", "", time.Time{})
				b.failNext(0)
				c.seen(g)
				<-events.entered // alice's change, on its way to the store
				end()            // the server's lifetime ends, as at shutdown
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
		})
	}
}

// A change the store does not take still reaches this replica's streams, and is logged.
func TestAChangeTheStoreRefusesStillReachesThisReplica(t *testing.T) {
	events := memstore.New()
	events.Fail(errors.New("down"), "PublishEvent")
	g, _ := newGateway(t, time.Now)
	g.c.Resource, g.c.Changes, g.c.Events = "g", NewHub(), events
	var logs strings.Builder
	g.c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) // as gateway_test.go captures them
	ch, cancel := g.c.Changes.Subscribe("g", "user\x00alice")
	defer cancel()
	g.announce("user\x00alice", "a", Prompts)
	if got := received(ch); len(got) != 1 || got[0].Kind != "prompts" {
		t.Errorf("heard %v, want the prompts change", got)
	}
	if !strings.Contains(logs.String(), "a list change was not published to the other replicas") {
		t.Errorf("logs %q, want the failed publish", logs.String())
	}
}

// gatewayReplica is one replica of resource "g": its gateway, publishing to and following the shared events.
type gatewayReplica struct {
	g    *Gateway
	a    *fakeUpstream
	errs []error
	mu   sync.Mutex
}

func newReplica(t *testing.T, ctx context.Context, id string, events store.Events) *gatewayReplica {
	t.Helper()
	r := &gatewayReplica{a: &fakeUpstream{name: "a", tools: []string{"x"}}}
	// one upstream: the instances these tests tell apart are replicas, and #977 builds the two-replica fixtures.
	r.g, _ = newGateway(t, time.Now, r.a)
	r.g.c.Resource, r.g.c.Changes, r.g.c.Events, r.g.c.Replica = "g", NewHub(), events, id
	go Follow(ctx, events, id, map[string]*Gateway{"g": r.g}, time.Second, time.Second, func(err error) {
		r.mu.Lock()
		r.errs = append(r.errs, err)
		r.mu.Unlock()
	})
	return r
}

// ADR-0036 §10: a change one replica announces reaches the other's streams of the same caller, and
// expires that caller's list there; a public change reaches every stream of the resource. A replica
// applies its own change once, and passes over another resource's and an unknown kind's.
func TestAChangeReachesTheOtherReplicaThroughTheStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		events := memstore.New()
		one, two := newReplica(t, ctx, "r1", events), newReplica(t, ctx, "r2", events)
		synctest.Wait() // each follower read its start
		type stream struct {
			at  *gatewayReplica
			who string
			ch  <-chan ListChange
		}
		var streams []stream
		for _, at := range []*gatewayReplica{one, two} {
			for _, who := range []string{"alice", "bob"} {
				ch, cancel := at.g.c.Changes.Subscribe("g", "user\x00"+who)
				defer cancel()
				streams = append(streams, stream{at, who, ch})
			}
		}
		callResult(two.g, "alice", "a_x", time.Time{})
		callResult(two.g, "bob", "a_x", time.Time{})

		one.g.announce("user\x00alice", "a", Tools)
		for _, e := range []store.Event{
			{Resource: "g", Upstream: "a", Kind: "resources", Replica: "r3"},
			{Resource: "other", Caller: "user\x00bob", Upstream: "a", Kind: "tools", Replica: "r3"},
			{Resource: "g", Caller: "user\x00bob", Upstream: "a", Kind: "widgets", Replica: "r3"},
		} {
			e.At = time.Now()
			if _, err := events.PublishEvent(ctx, e); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()

		alice := ListChange{Resource: "g", Caller: "user\x00alice", Upstream: "a", Kind: "tools"}
		public := ListChange{Resource: "g", Upstream: "a", Kind: "resources"}
		for _, s := range streams {
			want := []ListChange{public}
			if s.who == "alice" {
				want = []ListChange{alice, public}
			}
			if got := received(s.ch); !slices.Equal(got, want) {
				t.Errorf("%s at %s heard %v, want %v", s.who, s.at.g.c.Replica, got, want)
			}
		}
		callResult(two.g, "alice", "a_x", time.Time{})
		callResult(two.g, "bob", "a_x", time.Time{})
		if n := toolLists(two.a); n != 3 {
			t.Errorf("%d tools/list at r2, want 3: alice's list fetched anew, bob's cached", n)
		}
	})
}

// A follower that fails to read the events reports it once until a read succeeds again, and reads
// them at its next turn.
func TestAFollowerThatFailsToReadReportsItOnceAndGoesOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		events := memstore.New()
		two := newReplica(t, ctx, "r2", events)
		synctest.Wait()
		ch, cancel := two.g.c.Changes.Subscribe("g", "user\x00alice")
		defer cancel()
		down := errors.New("down")
		events.Fail(down, "EventsSince")
		if _, err := events.PublishEvent(ctx, store.Event{Resource: "g", Caller: "user\x00alice", Upstream: "a", Kind: "tools", Replica: "r1", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		reported := func() []error {
			two.mu.Lock()
			defer two.mu.Unlock()
			return slices.Clone(two.errs)
		}
		time.Sleep(3 * time.Second) // three failed reads
		synctest.Wait()
		if errs := reported(); len(errs) != 1 || !errors.Is(errs[0], down) || len(received(ch)) != 0 {
			t.Fatalf("errors %v, want the failed reads reported once and nothing heard", errs)
		}
		events.Fail(nil, "EventsSince")
		time.Sleep(time.Second)
		synctest.Wait()
		if got := received(ch); len(got) != 1 {
			t.Errorf("heard %v after the store came back, want the change", got)
		}
		events.Fail(down, "EventsSince")
		time.Sleep(time.Second)
		synctest.Wait()
		if errs := reported(); len(errs) != 2 {
			t.Errorf("errors %v, want a failure after a read succeeded reported again", errs)
		}
	})
}

// timedEvents records how long each EventsSince of events took and how it ended.
type timedEvents struct {
	store.Events
	mu    sync.Mutex
	reads []error
	took  []time.Duration
}

func (e *timedEvents) EventsSince(ctx context.Context, after int64, limit int) ([]store.Event, int64, error) {
	start := time.Now()
	es, newest, err := e.Events.EventsSince(ctx, after, limit)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reads, e.took = append(e.reads, err), append(e.took, time.Since(start))
	return es, newest, err
}

// A read of the other replicas' changes on a store that stops answering ends at Follow's bound,
// is logged once, and is made again at a later tick, so a silent store connection does not stop
// this replica hearing them for good (#1180). Fake time in the bubble.
func TestFollowEndsAHungReadAtItsBoundAndReadsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := memstore.New()
		ms.Hang("EventsSince")
		events := &timedEvents{Events: ms}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		var logged []error
		go func() {
			defer close(done)
			Follow(ctx, events, "r1", map[string]*Gateway{}, time.Second, 3*time.Second, func(err error) { logged = append(logged, err) })
		}()
		time.Sleep(2*(time.Second+3*time.Second) + time.Second)
		stop()
		<-done
		if len(events.reads) < 2 {
			t.Fatalf("%d reads, want Follow to read again after a hung read ended", len(events.reads))
		}
		for i := range 2 {
			if !errors.Is(events.reads[i], context.DeadlineExceeded) || events.took[i] != 3*time.Second {
				t.Errorf("read %d: %v after %v, want context.DeadlineExceeded after the bound, 3s", i+1, events.reads[i], events.took[i])
			}
		}
		if len(logged) != 1 || !errors.Is(logged[0], context.DeadlineExceeded) {
			t.Errorf("logged %v, want the first failed read alone", logged)
		}
	})
}
