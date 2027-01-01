package gateway

import (
	"net/http"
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
			want := 2 // the late one, and one anew at the next call
			if c.again != "" {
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

// A marked list takes the items of the list cached now as the last good ones only if that one is newer, as the
// change left no older one fresh, and good.
func TestAMarkedListTakesOnlyANewerGoodListsItems(t *testing.T) {
	for _, c := range []struct {
		name   string
		cached upstreamList
		want   string
	}{
		{"a newer good list", upstreamList{at: time.Now(), ok: true}, "cached"},
		{"a newer failed list", upstreamList{at: time.Now()}, "fetched"},
		{"a good list from before the change", upstreamList{ok: true}, "fetched"},
	} {
		lists := newListCache(time.Now)
		key := listKey{"alice", "up", Tools}
		l := lists.begin(key)
		lists.expire("alice", "up", Tools)
		c.cached.items = []item{{name: "cached"}}
		lists.put(key, &c.cached)
		l.at, l.items, l.ok = time.Now(), []item{{name: "fetched"}}, true
		lists.put(key, l)
		if got := lists.get(key).items; len(got) != 1 || got[0].name != c.want {
			t.Errorf("%s is cached: the last good list is now %v, want the %s one", c.name, got, c.want)
		}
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
