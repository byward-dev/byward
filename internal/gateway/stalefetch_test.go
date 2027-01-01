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
			want := 2                // the late one, and the client's after the change or one anew at the next call
			if c.again == "before" { // the change expired that one too
				want = 3
			}
			if n := len(b.listedAt()); n != want {
				t.Errorf("b was listed %d times, want %d", n, want)
			}
			checkNoFetches(t, g)
		})
	}
}

// The late list, or late failure, doesn't replace what the client listed after the change as the last good
// list: when the upstream then goes down, a call to the new tool is answered unavailable, not as an unknown
// tool (#1413, ADR-0036 §5).
func TestAListAskedForBeforeAChangeIsNotTheLastGoodOne(t *testing.T) {
	for _, down := range []bool{false, true} {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}, down: down}}
		g := lateGateway(t, b)
		b.late = func() {
			serve(b, "new")
			g.changed("user\x00alice", "b", Tools)
			postAs(g, "user", "alice", "tools/list", "", time.Time{})
		}
		callResult(g, "alice", "b_old", time.Time{})
		b.up.mu.Lock()
		b.up.down = true
		b.up.mu.Unlock()
		if res := callResult(g, "alice", "b_new", time.Time{}); res == nil || res["isError"] != true {
			t.Errorf("the late answer a failure: %v; a call to the new tool once b is down: %v, want b unavailable", down, res)
		}
	}
}

// A list marked while it was fetched is cached as expire leaves one: at zero, its items, ok and age kept.
func TestAMarkedListIsCachedAsAnExpiredOne(t *testing.T) {
	for _, ok := range []bool{true, false} {
		c := newListCache(time.Now)
		key := listKey{"alice", "up", Tools}
		l := c.begin(key)
		c.expire("alice", "up", Tools)
		l.at, l.items, l.ok = time.Now(), []item{{name: "t"}}, ok
		c.put(key, l)
		c.end(l)
		c.put(listKey{"bob", "up", Tools}, &upstreamList{ok: true}) // drops what is past its age
		if got := c.get(key); got == nil || !got.at.IsZero() || len(got.items) != 1 || got.ok != ok || got.kept.IsZero() {
			t.Errorf("a marked list, ok %v, is cached as %+v; want its items, ok and age, and at zero", ok, got)
		}
	}
}

// What the cache holds once a list arrives, for each list it may hold by then (put, #1413). The list that
// arrives is always fetch 2, and a marked one had a change come while it was fetched. Each entry is written as
// the fetch it is from, whether it answered or failed, "old" if it is fetched anew at its next use, and the
// fetch its items are from, 0 for none.
func TestWhatTheCacheHoldsOnceAListArrives(t *testing.T) {
	const (
		good, markedGood, failed, markedFailed = "good", "marked good", "failed", "marked failed"
		none, earlier, laterGood, laterExpired = "none", "earlier good", "later good", "later good, changed since"
		laterFailed, laterBoth                 = "later failed", "later failed, with later items"
	)
	key := listKey{"alice", "up", Tools}
	for _, c := range []struct{ arrives, cached, want string }{
		{good, none, "2 good, items 2"},
		{good, earlier, "2 good, items 2"},
		{good, laterGood, "3 good, items 3"},
		{good, laterFailed, "2 good, items 2"},
		{good, laterBoth, "4 failed, items 3"},

		{markedGood, none, "2 good old, items 2"},
		{markedGood, earlier, "2 good old, items 2"},
		{markedGood, laterGood, "3 good, items 3"},
		{markedGood, laterExpired, "3 good old, items 3"},
		{markedGood, laterFailed, "2 good old, items 2"},
		{markedGood, laterBoth, "4 failed, items 3"},

		{failed, none, "2 failed, items 0"},
		{failed, earlier, "2 failed, items 1"},
		{failed, laterGood, "3 good, items 3"},
		{failed, laterFailed, "3 failed, items 1"},
		{failed, laterBoth, "4 failed, items 3"},

		{markedFailed, none, "2 failed old, items 0"},
		{markedFailed, earlier, "2 failed old, items 1"},
		{markedFailed, laterGood, "3 good, items 3"},
		{markedFailed, laterExpired, "3 good old, items 3"},
		{markedFailed, laterFailed, "3 failed, items 1"},
		{markedFailed, laterBoth, "4 failed, items 3"},
	} {
		t.Run(c.arrives+" over "+c.cached, func(t *testing.T) {
			lists := newListCache(time.Now)
			change := func() { lists.expire("alice", "up", Tools) }
			begin := func(ok bool) *upstreamList { // as fetch: a failed list holds the last good one's items
				l := lists.begin(key)
				if cached := lists.get(key); ok {
					l.items = []item{{name: strconv.FormatUint(l.began, 10)}}
				} else if cached != nil {
					l.items, l.good = cached.items, cached.good
				}
				l.ok = ok
				return l
			}
			end := func(l *upstreamList) {
				l.at = time.Now()
				lists.put(key, l)
				lists.end(l)
			}
			if first := begin(true); c.cached == earlier || c.cached == laterFailed || c.cached == laterBoth {
				end(first)
			}
			l := begin(c.arrives == good || c.arrives == markedGood)
			if c.arrives == markedGood || c.arrives == markedFailed {
				change()
			}
			if c.cached == laterGood || c.cached == laterExpired || c.cached == laterBoth {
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
			items := "0"
			if len(e.items) == 1 {
				items = e.items[0].name
			}
			if got := fmt.Sprintf("%d %s, items %s", e.began, state, items); got != c.want || strconv.FormatUint(e.good, 10) != items {
				t.Errorf("the cache holds %q, its items' number %d; want %q", got, e.good, c.want)
			}
		})
	}
}

// A client that listed again while an earlier list was still being fetched can call what it was shown, also
// when byward hears of no change: the upstream sends none, or no stream of the caller is open (#1413).
func TestAListFetchedLaterIsServedWithoutAChangeNotice(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}}
	g := lateGateway(t, b)
	b.late = func() {
		serve(b, "new")
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
	}
	callResult(g, "alice", "b_old", time.Time{})
	if got := callText(callResult(g, "alice", "b_new", time.Time{})); got != "b:new:" {
		t.Errorf("a call to the tool the client has just listed: %q, want b's answer", got)
	}
	if n := len(b.listedAt()); n != 2 {
		t.Errorf("b was listed %d times, want 2: the late one and the client's", n)
	}
}

// An answer that a change came during replaces a later failure though it is fetched anew itself: that costs no
// extra wait for a down upstream, as an answer has every failure from before it fetched anew too (stale, #1413).
func TestAMarkedAnswerOverALaterFailureCostsOneFetch(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}, status: http.StatusBadGateway}
	g := lateGateway(t, b)
	b.late = func() {
		g.changed("user\x00alice", "b", Tools)
		b.failNext(1)
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
	}
	callResult(g, "alice", "b_old", time.Time{})
	b.failNext(1)
	for i, want := range []int{3, 3} { // the late list and the client's came before
		callResult(g, "alice", "a_x", time.Time{})
		if n := len(b.listedAt()); n != want {
			t.Errorf("after call %d to another upstream, b was listed %d times, want %d", i+1, n, want)
		}
	}
}

// A failed list keeps the number of the last good list it holds the items of: an answer from before that one
// does not replace it (#1413).
func TestAnAnswerFromBeforeTheLastGoodListIsNotCached(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}, status: http.StatusBadGateway}
	g := lateGateway(t, b)
	b.late = func() {
		serve(b, "new")
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		b.failNext(1)
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
	}
	callResult(g, "alice", "b_old", time.Time{})
	l := g.lists.get(listKey{"user\x00alice", "b", Tools})
	if len(l.items) != 1 || l.items[0].name != "new" {
		t.Errorf("the last good list is %+v, want the later one", l.items)
	}
}

// A retry whose list is not cached, as a later fetch of its caller's failed and holds later items, tells that
// caller of the recovery once, and its failed list is fetched anew (#1413).
func TestARetryWhoseListIsNotCachedTellsItsCallerOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"old"}}, status: http.StatusBadGateway, fails: 1}
		g, _, end := retryGateway(t, b)
		defer end()
		g.c.Resource, g.c.Changes = "g", NewHub()
		ch := subscribeEach(t, g, "alice")["alice"]
		b.late = func() { // inside the retry's list
			key := listKey{"user\x00alice", "b", Tools}
			good := g.lists.begin(key)
			good.at, good.items, good.ok = time.Now(), []item{{name: "new"}}, true
			g.lists.put(key, good)
			g.lists.end(good)
			failed := g.lists.begin(key)
			failed.at, failed.items, failed.good = time.Now(), good.items, good.good
			g.lists.put(key, failed)
			g.lists.end(failed)
		}
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		time.Sleep(time.Second)
		synctest.Wait()
		heardRecovery(t, "after the retry", "alice", ch, 1)
		if l := g.lists.get(listKey{"user\x00alice", "b", Tools}); l.ok || !l.at.IsZero() || l.items[0].name != "new" {
			t.Errorf("cached after the retry: %+v, want the later failure, fetched anew at its next use", l)
		}
	})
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
