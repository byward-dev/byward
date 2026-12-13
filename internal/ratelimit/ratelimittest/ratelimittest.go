// Package ratelimittest is the one table of token-bucket cases that the in-memory limiter and the
// shared Counter both run (#902): the same takes at the same times give the same answers, so the
// budget a replica enforces alone is the budget the replicas enforce together.
package ratelimittest

import (
	"math"
	"testing"
	"time"
)

// Take takes one token for key at the time at from a bucket that holds burst tokens and refills
// perMinute a minute, and reports whether it had one and the tokens left.
type Take func(at time.Time, key string, perMinute, burst float64) (ok bool, tokens float64)

// t0 is when every case starts.
var t0 = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

type step struct {
	at     time.Duration // after t0
	key    string
	ok     bool
	tokens float64 // left after the take
}

// cases run in one bucket store; each case's keys are its own (Run prefixes them with its name).
var cases = []struct {
	name             string
	perMinute, burst float64
	steps            []step
}{
	{"a new key takes its burst at once, then is refused", 60, 3, []step{
		{0, "a", true, 2}, {0, "a", true, 1}, {0, "a", true, 0}, {0, "a", false, 0},
	}},
	{"tokens come back at the per-minute rate", 60, 3, []step{
		{0, "a", true, 2}, {0, "a", true, 1}, {0, "a", true, 0},
		{500 * time.Millisecond, "a", false, 0.5}, {time.Second, "a", true, 0},
	}},
	{"a bucket never holds more than its burst", 60, 2, []step{
		{0, "a", true, 1}, {time.Hour, "a", true, 1}, {time.Hour, "a", true, 0},
	}},
	{"a burst smaller than the budget (register)", 30, 10, []step{
		{0, "a", true, 9}, {0, "a", true, 8}, {0, "a", true, 7}, {0, "a", true, 6}, {0, "a", true, 5},
		{0, "a", true, 4}, {0, "a", true, 3}, {0, "a", true, 2}, {0, "a", true, 1}, {0, "a", true, 0},
		{0, "a", false, 0}, {time.Second, "a", false, 0.5}, {2 * time.Second, "a", true, 0},
	}},
	{"a time before the last take refills nothing and moves nothing back", 60, 1, []step{
		{10 * time.Second, "a", true, 0}, {5 * time.Second, "a", false, 0},
		{10*time.Second + 250*time.Millisecond, "a", false, 0.25},
	}},
	{"each key has its own bucket", 60, 1, []step{
		{0, "a", true, 0}, {0, "b", true, 0}, {0, "a", false, 0}, {0, "b", false, 0},
	}},
	{"a refused take spends nothing", 60, 1, []step{
		{0, "a", true, 0}, {250 * time.Millisecond, "a", false, 0.25}, {500 * time.Millisecond, "a", false, 0.5},
		{750 * time.Millisecond, "a", false, 0.75}, {time.Second, "a", true, 0},
	}},
}

// Run runs every case against the bucket store newTake returns, one per test.
func Run(t *testing.T, newTake func(t *testing.T) Take) {
	t.Helper()
	take := newTake(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for i, s := range c.steps {
				ok, tokens := take(t0.Add(s.at), c.name+"/"+s.key, c.perMinute, c.burst)
				if ok != s.ok || math.Abs(tokens-s.tokens) > 1e-9 {
					t.Errorf("take %d (%s at +%v): ok %v, %v tokens left; want ok %v, %v left", i+1, s.key, s.at, ok, tokens, s.ok, s.tokens)
				}
			}
		})
	}
}
