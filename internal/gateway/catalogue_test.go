package gateway

import (
	"fmt"
	"testing"
	"time"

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
	c.put(key("expired"), list())
	c.put(key("failed"), &upstreamList{at: clock.Now(), items: []item{{name: "t"}}})
	clock.Advance(59 * time.Minute)
	c.put(key("active"), list())
	c.put(key("expired"), list())
	c.expire("expired", "up", Tools) // its at is zero now: older than any CacheFor, not than its age
	clock.Advance(2 * time.Minute)   // 61 min since idle's put, 2 since active's and expired's
	c.put(key("new"), list())

	for caller, kept := range map[string]bool{"idle": false, "active": true, "expired": true, "failed": true, "new": true} {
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
	names := newWarnedNames(time.Now)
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
