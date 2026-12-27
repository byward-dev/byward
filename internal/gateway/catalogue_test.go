package gateway

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

// A list kept longer than an hour is dropped by the next put, though the cache is far below its cap
// (#1169): before, lists aged out only past maxCachedLists, so a cache of distinct callers never
// shrank. A list expired by a change notice (changes.go) is kept: its items still resolve calls
// through an upstream that is left out (§5 as amended), though it is fetched anew at its next use.
func TestAListKeptPastItsAgeIsDroppedByAPutBelowTheCap(t *testing.T) {
	clock := fakeclock.New(time.Now())
	c := newListCache(clock.Now)
	key := func(caller string) listKey { return listKey{caller, "up", Tools} }
	list := func() *upstreamList { return &upstreamList{at: clock.Now(), items: []item{{name: "t"}}, ok: true} }

	c.put(key("idle"), list())
	c.put(key("expired"), list())
	clock.Advance(59 * time.Minute)
	c.put(key("active"), list())
	c.put(key("expired"), list())
	c.expire("expired", "up", Tools) // its at is zero now: older than any CacheFor, not than its age
	clock.Advance(2 * time.Minute)   // 61 min since idle's put, 2 since active's and expired's
	c.put(key("new"), list())

	for caller, kept := range map[string]bool{"idle": false, "active": true, "expired": true, "new": true} {
		if got := c.get(key(caller)) != nil; got != kept {
			t.Errorf("%s's list kept = %v, want %v", caller, got, kept)
		}
	}
	if l := c.get(key("expired")); l == nil || len(l.items) != 1 || !l.at.IsZero() {
		t.Fatalf("the expired list = %+v; want its items kept and its at zero, so it is fetched anew", l)
	}
}

// A once-set remembers at most maxOnce keys (#1169). Each key it keeps is first once; past the cap
// a new key is never first, so it is never warned about, and the set says once that it is full.
func TestAOnceSetStopsGrowingAtItsCapAndStillReportsEachKeptKeyOnce(t *testing.T) {
	fulls := 0
	s := newOnceSet(func() { fulls++ })
	for i := range maxOnce {
		k := fmt.Sprint("name", i)
		if !s.first(k) || s.first(k) {
			t.Fatalf("%s: want first once, then never", k)
		}
	}
	for i := range 3 {
		k := fmt.Sprint("past", i)
		for range 2 { // neither at its first time nor its second
			if s.first(k) {
				t.Fatalf("%s past the cap was reported first", k)
			}
		}
	}
	if s.first("name0") || s.first(fmt.Sprint("name", maxOnce-1)) {
		t.Fatal("a kept key was reported first again past the cap")
	}
	if len(s.m) != 1000 || s.dropped != 6 || fulls != 1 {
		t.Fatalf("%d keys, %d dropped, told full %d times; want 1000, 6, once", len(s.m), s.dropped, fulls)
	}
}

// The gateway says once, in a WARN line, that a once-set is full and names past it go unwarned.
func TestAGatewaySaysOnceThatItStoppedWarningAboutNewNames(t *testing.T) {
	g, _ := newGateway(t, time.Now)
	var logs bytes.Buffer
	g.c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	for i := range maxOnce + 5 {
		g.hidden.first(fmt.Sprint("tool\x00up\x00name", i))
	}
	g.long.first("up\x00name")
	if n := strings.Count(logs.String(), `"msg":"the gateway warns about no further names of this kind: it holds 1000","reason":"hidden"`); n != 1 {
		t.Fatalf("%d lines, want 1 naming the hidden set and its cap:\n%s", n, logs.String())
	}
}
