package gateway

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

// serve makes b's fake serve tools from now on, and answer again if it was down.
func serve(b *recovering, tools ...string) {
	b.up.mu.Lock()
	defer b.up.mu.Unlock()
	b.up.tools, b.up.down = tools, false
}

// lateGateway is retryGateway without its background retries.
func lateGateway(t *testing.T, b *recovering) *Gateway {
	t.Helper()
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}) // one upstream: b, with its own handler, is set next
	setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: b})
	return g
}

// checkNoFetches fails t if g still counts a list as being fetched: it would be kept for ever.
func checkNoFetches(t *testing.T, g *Gateway) {
	t.Helper()
	g.lists.mu.Lock()
	defer g.lists.mu.Unlock()
	if n := len(g.lists.fetching); n != 0 {
		t.Errorf("%d lists still count as being fetched, want none", n)
	}
}

// A list asked for before a change, and answered after it, is not what later calls are decided from (#1413),
// whichever replica heard the change, and also when the client listed again meanwhile.
func TestAListAskedForBeforeAChangeIsNotServedAfterIt(t *testing.T) {
	const alice = "user\x00alice"
	heard := func(g *Gateway) { g.states["b"].heard(alice, Tools) }
	published := func(g *Gateway) { g.changed(alice, "b", Tools) } // as Follow applies another replica's
	for _, c := range []struct {
		name    string
		changed func(*Gateway)
		again   string // when the client lists again, if it does: "before" or "after" the change
		down    bool   // the late answer is a failure
	}{
		{"heard here", heard, "", false},
		{"heard here, and listed again", heard, "after", false},
		{"heard here, with a second fetch running since before it", heard, "before", false},
		{"heard by another replica", published, "", false},
		{"heard by another replica, and listed again", published, "after", false},
		{"every caller's", func(g *Gateway) { g.changed("", "b", Tools) }, "", false},
		{"a late failure", heard, "", true},
		{"a late failure, and listed again", heard, "after", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}, down: c.down}}
			g := lateGateway(t, b)
			b.late = func() {
				if c.again == "before" {
					postAs(g, "user", "alice", "tools/list", "", time.Time{})
				}
				serve(b, "new")
				c.changed(g)
				if c.again == "after" {
					postAs(g, "user", "alice", "tools/list", "", time.Time{})
				}
			}
			if got := callText(callResult(g, "alice", "b_old", time.Time{})); !c.down && got != "b:old:" {
				t.Errorf("the call whose list came late: %q, want b's answer", got)
			}
			for range 2 {
				if got := callText(callResult(g, "alice", "b_new", time.Time{})); got != "b:new:" {
					t.Errorf("a call to the new tool after the change: %q, want b's answer", got)
				}
			}
			want := 2          // the late one, and the client's after the change or one anew at the next call
			if c.again != "" { // nobody knows which of the two is newer
				want = 3
			}
			if n := len(b.listedAt()); n != want {
				t.Errorf("b was listed %d times, want %d", n, want)
			}
			checkNoFetches(t, g)
		})
	}
}

// What the cache holds once a list arrives, for each state it may be in by then (put, #1413). The list that
// arrives is always fetch 2, and a marked one had a change come while it was fetched. Each entry is written as
// the fetch it is from, whether it answered or failed, "old" if it is fetched anew at its next use, and the
// fetch its items are from, 0 for none.
func TestWhatTheCacheHoldsOnceAListArrives(t *testing.T) {
	const (
		good, markedGood, failed, markedFailed = "good", "marked good", "failed", "marked failed"

		none         = "none"
		earlier      = "earlier good"
		during       = "earlier good, come while 2 was fetched"
		laterGood    = "later good"
		laterSame    = "later good, with the same items"
		laterExpired = "later good, changed since"
		laterFailed  = "later failed"
		laterBoth    = "later failed, after a later good"
	)
	key := listKey{"alice", "up", Tools}
	for _, c := range []struct{ arrives, cached, want string }{
		{good, none, "2 good, items 2"},
		{good, earlier, "2 good, items 2"},
		{good, during, "2 good old, items 2"},
		{good, laterGood, "2 good old, items 3"},
		{good, laterSame, "2 good, items 3"},
		{good, laterFailed, "2 good, items 2"},
		{good, laterBoth, "2 good old, items 3"},

		{markedGood, none, "2 good old, items 2"},
		{markedGood, earlier, "2 good old, items 2"},
		{markedGood, during, "2 good old, items 2"},
		{markedGood, laterGood, "2 good old, items 3"},
		{markedGood, laterSame, "2 good old, items 3"},
		{markedGood, laterExpired, "2 good old, items 3"},
		{markedGood, laterFailed, "2 good old, items 2"},
		{markedGood, laterBoth, "2 good old, items 3"},

		{failed, none, "2 failed, items 0"},
		{failed, earlier, "2 failed, items 1"},
		{failed, during, "2 failed, items 1"},
		{failed, laterGood, "2 failed old, items 3"},
		{failed, laterFailed, "3 failed, items 1"},
		{failed, laterBoth, "4 failed, items 3"},

		{markedFailed, none, "2 failed old, items 0"},
		{markedFailed, earlier, "2 failed old, items 1"},
		{markedFailed, during, "2 failed old, items 1"},
		{markedFailed, laterGood, "2 failed old, items 3"},
		{markedFailed, laterExpired, "2 failed old, items 3"},
		{markedFailed, laterFailed, "3 failed, items 1"},
		{markedFailed, laterBoth, "4 failed, items 3"},
	} {
		t.Run(c.arrives+" over "+c.cached, func(t *testing.T) {
			lists := newListCache(time.Now)
			change := func() { lists.expire("alice", "up", Tools) }
			fetches := map[uint64]int{}            // by their number in the cache, 1 for the first
			begin := func(ok bool) *upstreamList { // as fetch: a failed list holds the last good one's items
				l := lists.begin(key)
				fetches[l.began] = len(fetches) + 1
				if cached := lists.get(key); ok {
					l.items = []item{{name: strconv.Itoa(len(fetches))}}
				} else if cached != nil {
					l.items = cached.items
				}
				l.ok = ok
				return l
			}
			end := func(l *upstreamList) {
				l.at = time.Now()
				lists.put(key, l)
				lists.end(l)
			}
			first := begin(true)
			if c.cached == earlier || c.cached == laterFailed || c.cached == laterBoth {
				end(first)
			}
			l := begin(c.arrives == good || c.arrives == markedGood)
			if c.arrives == markedGood || c.arrives == markedFailed {
				change()
			}
			switch c.cached {
			case during:
				end(first)
			case laterSame:
				later := begin(true)
				later.items = []item{{name: l.items[0].name}}
				end(later)
			case laterGood, laterExpired, laterBoth:
				end(begin(true))
			}
			if c.cached == laterFailed || c.cached == laterBoth {
				end(begin(false))
			}
			if c.cached == laterExpired {
				change()
			}
			end(l)

			e := lists.get(key)
			state := map[bool]string{true: "good", false: "failed"}[e.ok]
			if e.at.IsZero() {
				state += " old"
			}
			if got := fmt.Sprintf("%d %s, items %d", fetches[e.began], state, fetches[e.good]); got != c.want {
				t.Errorf("the cache holds %q, want %q", got, c.want)
			}
			if c.cached != laterSame && (e.good == 0) != (len(e.items) == 0) || len(e.items) == 1 && c.cached != laterSame && e.items[0].name != strconv.Itoa(fetches[e.good]) {
				t.Errorf("the items are %v, want fetch %d's", e.items, fetches[e.good])
			}
			if e.kept.IsZero() {
				t.Error("the entry has no age")
			}
		})
	}
}

// An answer that a change came during replaces a later failure though it is fetched anew itself: that costs no
// extra wait for a down upstream, as an answer has every failure from before it fetched anew too (stale, #1413).
func TestAMarkedAnswerOverALaterFailureCostsOneFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}, status: http.StatusBadGateway}
		g := lateGateway(t, b)
		b.late = func() {
			g.changed("user\x00alice", "b", Tools)
			b.failNext(1)
			postAs(g, "user", "alice", "tools/list", "", time.Time{})
		}
		callResult(g, "alice", "b_old", time.Time{})
		synctest.Wait() // for the recovery notice, which has failed lists fetched anew
		b.failNext(1)
		for i, want := range []int{3, 3} { // the late list and the client's came before
			callResult(g, "alice", "a_x", time.Time{})
			if n := len(b.listedAt()); n != want {
				t.Errorf("after call %d to another upstream, b was listed %d times, want %d", i+1, n, want)
			}
		}
	})
}

// Two answers that differ say nothing of another caller's list: one that is being fetched is cached (#1413).
func TestDifferingAnswersLeaveAnotherCallersFetchCached(t *testing.T) {
	c := newListCache(time.Now)
	alice, bob := listKey{"alice", "up", Tools}, listKey{"bob", "up", Tools}
	first, second, others := c.begin(alice), c.begin(alice), c.begin(bob)
	for i, l := range []*upstreamList{first, second, others} {
		l.at, l.ok, l.items = time.Now(), true, []item{{name: strconv.Itoa(i)}}
	}
	c.put(alice, first)
	c.put(alice, second)
	c.put(bob, others)
	if !c.get(alice).at.IsZero() || c.get(bob).at.IsZero() {
		t.Errorf("fetched anew: alice's list %v, bob's %v; want only alice's", c.get(alice).at.IsZero(), c.get(bob).at.IsZero())
	}
}

// A change to another list does not have a list that is being fetched fetched again: another caller's change
// costs this caller nothing (#1413).
func TestAChangeToAnotherListLeavesARunningFetchCached(t *testing.T) {
	for _, c := range []struct {
		name, caller, upstream string
		kind                   *Kind
	}{
		{"another caller's", "user\x00bob", "b", Tools},
		{"another upstream's", "user\x00alice", "a", Tools},
		{"another kind's", "user\x00alice", "b", Prompts},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}}
			g := lateGateway(t, b)
			b.late = func() { g.changed(c.caller, c.upstream, c.kind) }
			for range 2 {
				if got := callText(callResult(g, "alice", "b_y", time.Time{})); got != "b:y:" {
					t.Errorf("a call: %q, want b's answer", got)
				}
			}
			if n := len(b.listedAt()); n != 1 {
				t.Errorf("b was listed %d times, want once: the list is cached", n)
			}
		})
	}
}

// The same holds for a list a background retry fetched: a change that came while it ran has the list
// fetched anew at the next call (#1413).
func TestARetrysListAskedForBeforeAChangeIsNotServedAfterIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}, status: http.StatusBadGateway, fails: 1}
		g, _, end := retryGateway(t, b)
		defer end()
		b.late = func() { // inside the retry's list, the first b serves
			serve(b, "new")
			g.changed("user\x00alice", "b", Tools)
		}
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		time.Sleep(time.Second)
		synctest.Wait()
		if n := len(b.listedAt()); n != 2 {
			t.Fatalf("b was listed %d times, want 2: the client's and the retry's", n)
		}
		checkNoFetches(t, g)
		if got := callText(callResult(g, "alice", "b_new", time.Time{})); got != "b:new:" {
			t.Errorf("a call to the new tool after the retry: %q, want b's answer", got)
		}
	})
}
