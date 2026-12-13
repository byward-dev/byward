package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/ratelimit/ratelimittest"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

func newClock() *fakeclock.Clock { return fakeclock.New(time.Unix(1_800_000_000, 0)) }

func TestABurstOfTheBudgetPassesThenRetryAfterIsExact(t *testing.T) {
	c := newClock()
	var limited []string
	l := New(map[string]int{"authorize": 30}, 100, c.Now, func(ep string) { limited = append(limited, ep) })
	for i := range 30 {
		if ok, _, _ := l.Allow(context.Background(), "authorize", "192.0.2.1"); !ok {
			t.Fatalf("request %d of the 30/min burst was refused", i+1)
		}
	}
	ok, retry, _ := l.Allow(context.Background(), "authorize", "192.0.2.1")
	if ok || retry != 2*time.Second {
		t.Fatalf("31st request: ok=%v retryAfter=%v, want refused with 2s (30/min refills one every 2s)", ok, retry)
	}
	if len(limited) != 1 || limited[0] != "authorize" {
		t.Fatalf("onLimit calls = %v, want one for authorize", limited)
	}
	c.Advance(2 * time.Second)
	if ok, _, _ := l.Allow(context.Background(), "authorize", "192.0.2.1"); !ok {
		t.Fatal("after Retry-After the next request must pass")
	}
	if ok, _, _ := l.Allow(context.Background(), "authorize", "192.0.2.1"); ok {
		t.Fatal("refill is linear: one token per 2s, not a fresh burst")
	}
}

func TestBudgetsArePerAddressAndPerEndpoint(t *testing.T) {
	c := newClock()
	l := New(map[string]int{"authorize": 1, "token": 1}, 100, c.Now, nil)
	_, _, _ = l.Allow(context.Background(), "authorize", "192.0.2.1")
	if ok, _, _ := l.Allow(context.Background(), "authorize", "192.0.2.2"); !ok {
		t.Error("another address shares the first one's budget")
	}
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.1"); !ok {
		t.Error("another endpoint shares authorize's budget")
	}
	if ok, _, _ := l.Allow(context.Background(), "metadata", "192.0.2.1"); !ok {
		t.Error("an endpoint without a budget is limited")
	}
}

// ADR-0018 §8: IPv6 is grouped by /64 (a client controls its whole /64), including IPv4-mapped forms.
func TestIPv6IsGroupedBy64(t *testing.T) {
	cases := map[string]string{
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"fe80::1%eth0":         "fe80::/64",
		"not-an-ip":            "not-an-ip",
	}
	for ip, want := range cases {
		if got := Key(ip); got != want {
			t.Errorf("Key(%q) = %q, want %q", ip, got, want)
		}
	}
	c := newClock()
	l := New(map[string]int{"token": 1}, 100, c.Now, nil)
	_, _, _ = l.Allow(context.Background(), "token", "2001:db8:1:2:aaaa::1")
	if ok, _, _ := l.Allow(context.Background(), "token", "2001:db8:1:2:bbbb::2"); ok {
		t.Error("an address in the same /64 got its own budget")
	}
}

func TestAFullTableSharesOneOverflowBucketUntilIdleBucketsAreDropped(t *testing.T) {
	c := newClock()
	l := New(map[string]int{"token": 1}, 2, c.Now, nil)
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.1")
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.2")
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.3"); !ok {
		t.Fatal("the first address over the key limit must get the overflow bucket's token")
	}
	ok, retry, _ := l.Allow(context.Background(), "token", "192.0.2.4")
	if ok || retry != time.Minute {
		t.Fatalf("a second address over the key limit: ok=%v retry=%v, want the shared overflow bucket to refuse with 1m", ok, retry)
	}
	c.Advance(time.Minute) // every bucket is full again, so idle
	for _, ip := range []string{"192.0.2.6", "192.0.2.7"} {
		if ok, _, _ := l.Allow(context.Background(), "token", ip); !ok {
			t.Fatalf("%s: idle buckets must be dropped so new addresses get their own", ip)
		}
	}
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.7"); ok {
		t.Fatal("192.0.2.7 has its own bucket of 1 now, so its second request must be refused")
	}
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.8"); !ok {
		t.Fatal("the table is full again: a new address shares the overflow bucket, which has refilled")
	}
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.9"); ok {
		t.Fatal("the overflow bucket is shared: a second extra address must be refused")
	}
}

// The O(maxKeys) sweep runs at most once per sweepEvery, so an address-cycling flood cannot make
// every request scan the table.
func TestSweepsRunAtMostOncePerSweepEvery(t *testing.T) {
	c := newClock()
	l := New(map[string]int{"token": 600}, 2, c.Now, nil) // 10 tokens a second
	drainOverflow := func() {
		for ok := true; ok; ok, _, _ = l.Allow(context.Background(), "token", "192.0.2.3") {
		}
	}
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.1") // two buckets, each one token short of full
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.2")
	drainOverflow() // .3 finds the table full: a sweep runs now (nothing idle) and .3 uses the overflow
	c.Advance(200 * time.Millisecond)
	// .1 and .2 are full again (idle), but the last sweep was 200 ms ago.
	drainOverflow()
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.4"); ok {
		t.Fatal("a sweep ran within sweepEvery: .4 got its own bucket instead of the drained overflow")
	}
	c.Advance(800 * time.Millisecond)
	drainOverflow()
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.5"); !ok {
		t.Fatal("after sweepEvery the idle buckets must be swept so .5 gets its own bucket")
	}
}

func TestASweepKeepsBucketsThatAreStillInUse(t *testing.T) {
	c := newClock()
	l := New(map[string]int{"token": 2}, 1, c.Now, nil)
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.1")
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.1")
	c.Advance(2 * time.Second) // a sweep may run, but .1's bucket has refilled only a little
	_, _, _ = l.Allow(context.Background(), "token", "192.0.2.2")
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.1"); ok {
		t.Fatal("192.0.2.1's bucket was swept while still empty, handing it a fresh budget")
	}
}

func TestRetryAfterHasNoFloatDrift(t *testing.T) {
	for _, perMinute := range []int{1, 3, 7, 30, 60, 600} {
		c := newClock()
		l := New(map[string]int{"token": perMinute}, 10, c.Now, nil)
		for range perMinute {
			_, _, _ = l.Allow(context.Background(), "token", "192.0.2.1")
		}
		// Drain in uneven steps so the bucket's float state is not a round number.
		c.Advance(13 * time.Millisecond)
		_, retry, _ := l.Allow(context.Background(), "token", "192.0.2.1")
		want := time.Minute/time.Duration(perMinute) - 13*time.Millisecond
		if d := retry - want; d < -time.Microsecond || d > time.Microsecond {
			t.Errorf("%d/min: retryAfter = %v, want %v within 1µs", perMinute, retry, want)
		}
	}
}

func TestConcurrentRequestsNeverExceedTheBudgets(t *testing.T) {
	c := newClock()
	const maxKeys, budget = 10, 3
	l := New(map[string]int{"token": budget}, maxKeys, c.Now, nil)
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for g := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				if ok, _, _ := l.Allow(context.Background(), "token", fmt.Sprintf("192.0.2.%d", (g*20+i)%40)); ok {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	// The clock does not move and every address is asked 25 times: the first maxKeys addresses drain
	// their own buckets and the rest drain the one shared overflow bucket.
	if n := allowed.Load(); n != (maxKeys+1)*budget {
		t.Fatalf("%d requests allowed, want exactly (maxKeys+1)*budget = %d", n, (maxKeys+1)*budget)
	}
}

// Sweeps, evictions and overflow creation race with requests here; -race must stay quiet and
// the budget must hold for the time that passed.
func TestConcurrentRequestsWhileBucketsAreSweptStayWithinBudget(t *testing.T) {
	c := newClock()
	const maxKeys, budget, rounds = 10, 3, 5
	l := New(map[string]int{"token": budget}, maxKeys, c.Now, nil)
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for g := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				if ok, _, _ := l.Allow(context.Background(), "token", fmt.Sprintf("192.0.2.%d", (g*200+i)%60)); ok {
					allowed.Add(1)
				}
			}
		}()
	}
	for range rounds {
		c.Advance(time.Minute) // each round every bucket refills and may be swept
	}
	wg.Wait()
	// Per minute at most maxKeys own buckets plus the overflow bucket can each spend a full budget.
	if n, ceiling := allowed.Load(), int32((rounds+1)*(maxKeys+1)*budget); n > ceiling {
		t.Fatalf("%d requests allowed over %d minutes, more than the %d the budgets permit", n, rounds, ceiling)
	}
}

func TestEveryEndpointHasADefaultBudget(t *testing.T) {
	d := Defaults()
	for _, ep := range Endpoints {
		if d[ep] < 1 {
			t.Errorf("endpoint %q has no default budget", ep)
		}
	}
	if len(d) != len(Endpoints) {
		t.Errorf("Defaults has %d endpoints, Endpoints lists %d", len(d), len(Endpoints))
	}
	d[Token] = 1
	if Defaults()[Token] == 1 {
		t.Error("Defaults must return a fresh copy each time")
	}
}

func TestNilLimiterAllowsEverything(t *testing.T) {
	var l *Limiter
	if ok, _, _ := l.Allow(context.Background(), "token", "192.0.2.1"); !ok {
		t.Fatal("a nil limiter refused a request")
	}
}

// A /register bucket refills only to its burst of 10, not to its budget of 30, and that counts as
// idle: a full table still drops it, so a new address gets its own burst, not the drained overflow.
func TestANewAddressGetsItsWholeRegisterBurstWhenTheTableIsFull(t *testing.T) {
	c := newClock()
	l := New(map[string]int{Register: 30}, 2, c.Now, nil)
	_, _, _ = l.Allow(context.Background(), Register, "192.0.2.1")
	_, _, _ = l.Allow(context.Background(), Register, "192.0.2.2")
	for range 10 {
		_, _, _ = l.Allow(context.Background(), Register, "192.0.2.3") // the overflow bucket, drained
	}
	c.Advance(3 * time.Second) // the two buckets are back at 10; the overflow has 1.5
	passed := 0
	for range 10 {
		if ok, _, _ := l.Allow(context.Background(), Register, "192.0.2.4"); ok {
			passed++
		}
	}
	if passed != 10 {
		t.Fatalf("a new address after the idle buckets refilled got %d of its burst of 10 (the drained overflow?)", passed)
	}
}

// /register takes at once at most 10 registrations, or its budget if smaller (ADR-0008 §3).
func TestRegisterTakesABurstOfTenOrItsBudgetIfSmaller(t *testing.T) {
	for _, tc := range []struct{ budget, burst int }{{30, 10}, {5, 5}} {
		l := New(map[string]int{Register: tc.budget}, 100, newClock().Now, nil)
		for i := range tc.burst {
			if ok, _, _ := l.Allow(context.Background(), Register, "192.0.2.1"); !ok {
				t.Fatalf("budget %d: registration %d of the burst of %d was refused", tc.budget, i+1, tc.burst)
			}
		}
		if ok, _, _ := l.Allow(context.Background(), Register, "192.0.2.1"); ok {
			t.Fatalf("budget %d: registration %d passed a burst of %d", tc.budget, tc.burst+1, tc.burst)
		}
	}
}

// After its burst, /register refills at its budget and never past the burst.
func TestRegisterRefillsAtItsBudgetUpToItsBurst(t *testing.T) {
	c := newClock()
	l := New(map[string]int{Register: 30}, 100, c.Now, nil)
	for range 10 {
		_, _, _ = l.Allow(context.Background(), Register, "192.0.2.1")
	}
	if ok, retry, _ := l.Allow(context.Background(), Register, "192.0.2.1"); ok || retry != 2*time.Second {
		t.Fatalf("11th registration: ok=%v retryAfter=%v, want refused with 2s (30/min)", ok, retry)
	}
	c.Advance(time.Hour) // a long pause refills to the burst, not to the budget
	passed := 0
	for range 30 {
		if ok, _, _ := l.Allow(context.Background(), Register, "192.0.2.1"); ok {
			passed++
		}
	}
	if passed != 10 {
		t.Fatalf("after a long pause %d registrations passed at once, want the burst of 10", passed)
	}
}

// Every endpoint other than /register takes its whole per-minute budget at once.
func TestOtherEndpointsTakeTheirWholeBudgetAtOnce(t *testing.T) {
	l := New(map[string]int{Token: 30}, 100, newClock().Now, nil)
	for i := range 30 {
		if ok, _, _ := l.Allow(context.Background(), Token, "192.0.2.1"); !ok {
			t.Fatalf("token request %d of its 30/min burst was refused", i+1)
		}
	}
}

// The in-memory buckets answer the shared case table as the PostgreSQL counter does (#902).
func TestTheMemoryBucketsAnswerTheSharedCases(t *testing.T) {
	ratelimittest.Run(t, func(*testing.T) ratelimittest.Take {
		tables := map[[2]float64]*table{}
		return func(at time.Time, key string, perMinute, burst float64) (bool, float64) {
			tb := tables[[2]float64{perMinute, burst}]
			if tb == nil {
				tb = &table{perMinute: perMinute, capacity: burst, maxKeys: 1000, buckets: map[string]*bucket{}}
				tables[[2]float64{perMinute, burst}] = tb
			}
			ok, _, _ := tb.take(key, at)
			return ok, tb.buckets[key].tokens
		}
	})
}
