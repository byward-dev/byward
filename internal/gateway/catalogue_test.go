package gateway

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

// A list kept longer than an hour is dropped by the next put, though the cache is far below its cap
// (#1169): before, lists aged out only past maxCachedLists, so a cache of distinct callers never
// shrank. A list expired by a change notice (changes.go) is kept: its items still resolve calls
// through an upstream that is left out (§5 as amended), though it is fetched anew at its next use. A
// failed list is kept too: failed reads it to tell its caller, perhaps idle on a stream, that the
// upstream answers again.
func TestAListKeptPastItsAgeIsDroppedByAPutBelowTheCap(t *testing.T) {
	clock := fakeclock.New(time.Now())
	c := newListCache(clock.Now)
	key := func(caller string) listKey { return listKey{caller, "up", Tools} }
	list := func() *upstreamList { return &upstreamList{at: clock.Now(), items: []item{{name: "t"}}, ok: true} }

	c.put(key("idle"), list())
	c.put(key("stale"), list()) // expired at 59 min, its age still from this put
	c.put(key("expired"), list())
	c.put(key("failed"), &upstreamList{at: clock.Now(), items: []item{{name: "t"}}})
	clock.Advance(59 * time.Minute)
	c.put(key("active"), list())
	c.put(key("expired"), list())
	c.expire("stale", "up", Tools)
	c.expire("expired", "up", Tools) // its at is zero now: older than any CacheFor, not than its age
	clock.Advance(2 * time.Minute)   // 61 min since idle's put, 2 since active's and expired's
	c.put(key("new"), list())

	for caller, kept := range map[string]bool{"idle": false, "stale": false, "active": true, "expired": true, "failed": true, "new": true} {
		if got := c.get(key(caller)) != nil; got != kept {
			t.Errorf("%s's list kept = %v, want %v", caller, got, kept)
		}
	}
	if l := c.get(key("expired")); l == nil || len(l.items) != 1 || !l.at.IsZero() {
		t.Fatalf("the expired list = %+v; want its items kept and its at zero, so it is fetched anew", l)
	}
	if got := c.failed("up", Tools); len(got) != 1 || got[0] != "failed" {
		t.Fatalf("failed = %v, want the failed caller, to be told of the recovery", got)
	}
}

// A replica warns about at most maxWarnedNames names, each once (#1169): past them, new names share
// the limiter's overflow entry, so one more is warned about and then none, and a kept name is still
// never warned about twice.
func TestTheWarnedNamesStopGrowingAtTheirCap(t *testing.T) {
	names := newWarnedNames(Config{Upstreams: []Upstream{{Name: "a"}}, Now: time.Now})["a"]
	for i := range 1000 { // the documented cap (gateway.md, observability.md)
		k := fmt.Sprint("name", i)
		if !firstTime(names, k) || firstTime(names, k) {
			t.Fatalf("%s: want warned once, then never", k)
		}
	}
	warned := 0
	for i := range 5 {
		for range 2 {
			if firstTime(names, fmt.Sprint("past", i)) {
				warned++
			}
		}
	}
	if warned != 1 {
		t.Fatalf("%d warnings for 5 names past the cap, each seen twice; want 1, the overflow entry's", warned)
	}
	if firstTime(names, "name0") || firstTime(names, fmt.Sprint("name", 999)) {
		t.Fatal("a kept name was warned about again past the cap")
	}
}

// Through New, a gateway resource warns about each upstream's first 1000 hidden names and one more, and never
// again, however long it runs (#1169): a change notice or a later list brings no fresh warnings.
func TestAGatewayWarnsAboutItsFirstHiddenNamesOnceForEver(t *testing.T) {
	var names []string
	for i := range 1002 {
		names = append(names, fmt.Sprint("hidden ", i)) // a space: not a valid tool name (§6)
	}
	clock := fakeclock.New(time.Now())
	g, ev := newGateway(t, clock.Now, &fakeUpstream{name: "a", tools: names}) // one upstream: the names are its own, and its set is the gateway's
	g.c.MaxListItems = len(names)
	for range 2 {
		post(g, "tools/list", "", time.Time{})
		ev.mu.Lock()
		n := len(ev.hidden)
		ev.mu.Unlock()
		if n != 1001 {
			t.Fatalf("%d hidden-name warnings, want 1001: the first 1000 and the overflow entry's, once for ever", n)
		}
		clock.Advance(25 * time.Hour) // past any window, and past every list's age
	}
}

// An upstream that uses up its 1000 names, hidden or long, silences no other upstream of the gateway
// resource (#1307): the other's own first name is still warned about.
func TestOneUpstreamsWarnedNamesDoNotSilenceAnothers(t *testing.T) {
	long := strings.Repeat("n", maxGroupName)
	noisy, quiet := []string{}, []string{"hidden name", long}
	for i := range 1002 {
		noisy = append(noisy, fmt.Sprint("hidden ", i), fmt.Sprint(long, i))
	}
	a, b := &fakeUpstream{name: "a", tools: noisy}, &fakeUpstream{name: "b"}
	g, ev := newGateway(t, time.Now, a, b)
	g.c.MaxListItems = len(noisy)
	var mu sync.Mutex
	warned := map[string]int{} // long names, by upstream
	g.c.LongName = func(up, _ string) { mu.Lock(); warned[up]++; mu.Unlock() }
	post(g, "tools/list", "", time.Time{}) // a's names come first, all of them
	b.mu.Lock()
	b.tools = quiet
	b.mu.Unlock()
	post(g, "tools/list", "", time.Time{})

	ev.mu.Lock()
	defer ev.mu.Unlock()
	if !slices.Contains(ev.hidden, "tool b/hidden name") {
		t.Error("b's hidden tool was not warned about once a had used up its own names")
	}
	if warned["a"] != 1001 || warned["b"] != 1 {
		t.Errorf("long-name warnings %v, want 1001 for a and 1 for b", warned)
	}
}

// Past maxCachedLists, a put drops the list put longest ago (#1169), not the one fetched longest ago:
// a list a change notice expired, its at zero, was put last and stays.
func TestAPutPastTheCapDropsTheListPutLongestAgo(t *testing.T) {
	clock := fakeclock.New(time.Now())
	c := newListCache(clock.Now)
	key := func(i int) listKey { return listKey{fmt.Sprint("caller", i), "up", Tools} }
	for i := range 10000 { // the documented cap, filled as put would, without its scan each time
		c.m[key(i)] = &upstreamList{at: clock.Now(), ok: true, kept: clock.Now()}
		clock.Advance(time.Millisecond)
	}
	c.put(key(0), &upstreamList{at: clock.Now(), ok: true}) // put again: now the newest
	c.expire(key(0).caller, "up", Tools)                    // its at zero, its kept unchanged
	clock.Advance(time.Millisecond)
	c.put(key(10000), &upstreamList{at: clock.Now(), ok: true})
	if len(c.m) != 10000 || c.get(key(0)) == nil || c.get(key(1)) != nil || c.get(key(10000)) == nil {
		t.Fatalf("%d lists; caller0 kept %v, caller1 kept %v, caller10000 kept %v; want 10000, true, false, true",
			len(c.m), c.get(key(0)) != nil, c.get(key(1)) != nil, c.get(key(10000)) != nil)
	}
}

// At an upstream that gets each sign-in's own token, a list that failed for one of the caller's sign-ins,
// whatever the reason, fails no call of another (#1310); each sign-in's own failure is kept for CacheFor.
// At any other upstream the sign-ins share a failure: a down one is asked once for all of them (§5).
func TestAFailedListIsOneSignInsWhereEachHasItsOwnToken(t *testing.T) {
	for _, own := range []bool{true, false} {
		t.Run(fmt.Sprint("own tokens: ", own), func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			up := &fakeUpstream{name: "a", tools: []string{"x"}}
			g, _ := newGateway(t, clock.Now, up, &fakeUpstream{name: "b", tools: []string{"x"}})
			g.c.Upstreams[0].SignInTokens = own
			asked := up.asked
			call := func(grant string) bool {
				out := postID(g, resource.Identity{Subject: "u", PrincipalType: "user", GrantID: grant}, "tools/call", `"name":"a_x"`).Body.String()
				return strings.Contains(out, `"result"`) && !strings.Contains(out, `"isError":true`)
			}
			up.setDown(true)
			if call("one") {
				t.Fatal("a call succeeded at an upstream that is down")
			}
			before := asked()
			if call("one") || asked() != before {
				t.Fatalf("the sign-in's second call asked the upstream %d times more, want its failure kept", asked()-before)
			}
			clock.Advance(g.c.CacheFor)
			call("three") // one's failure is past its time, so the list no longer holds it: the sign-ins it remembers stay few
			want := 0
			if own {
				want = 1
			}
			if l := g.lists.get(listKey{"user\x00u", "a", Tools}); len(l.failedFor) != want {
				t.Errorf("the failed list holds %d sign-ins, want %d", len(l.failedFor), want)
			}
			up.setDown(false)
			if got := call("two"); got != own {
				t.Errorf("another sign-in's call succeeded = %v, want %v", got, own)
			}
		})
	}
}
