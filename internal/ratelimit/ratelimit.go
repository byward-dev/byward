// Package ratelimit limits requests to the broker's OAuth endpoints per client address (ADR-0018
// §8): a token bucket per endpoint and address, with IPv6 addresses grouped by /64. MCP traffic is
// never rate-limited (ADR-0001). Each replica counts in memory at the full budget first; a shared
// Counter (the PostgreSQL store's, #902) then holds the requests it let through to one budget
// across replicas.
package ratelimit

import (
	"context"
	"math"
	"net/netip"
	"sync"
	"time"
)

// The broker's OAuth endpoints, the names budgets are configured under.
const (
	Authorize = "authorize"
	Consent   = "consent"
	Callback  = "callback"
	Token     = "token"
	Revoke    = "revoke"
	Register  = "register"
)

// Endpoints lists every endpoint name, in the order the docs use.
var Endpoints = []string{Authorize, Consent, Callback, Token, Revoke, Register}

// bursts are the endpoints whose burst is smaller than their per-minute budget: /register, an open
// endpoint anyone can call, takes at most 10 at once (ADR-0008 §3).
var bursts = map[string]int{Register: 10}

// burst is how many requests endpoint takes at once from one address with a per-minute budget:
// the budget itself, or less where bursts says so.
func burst(endpoint string, perMinute int) int {
	if b, ok := bursts[endpoint]; ok && b < perMinute {
		return b
	}
	return perMinute
}

// Defaults returns the per-minute budgets of ADR-0018 §8 and its 2026-11-06 amendment: /consent
// takes the consent answer (with room for a retried answer), the IdP callback one per sign-in.
func Defaults() map[string]int {
	return map[string]int{Authorize: 30, Consent: 60, Callback: 30, Token: 60, Revoke: 30, Register: 30}
}

// sweepEvery bounds how often a full table is scanned for idle buckets.
const sweepEvery = time.Second

// Counter is a budget every replica shares (the PostgreSQL store's, #902). Take takes one token for
// endpoint and key from a bucket that holds burst tokens and refills perMinute a minute, as the
// in-memory buckets do, and reports whether it had one and how many tokens are left.
type Counter interface {
	Take(ctx context.Context, endpoint, key string, perMinute, burst float64) (ok bool, tokens float64, err error)
}

// Limiter holds one table of buckets per endpoint, and optionally a shared Counter. A nil *Limiter
// allows everything.
type Limiter struct {
	tables     map[string]*table
	now        func() time.Time
	onLimit    func(endpoint string)
	shared     Counter
	timeout    time.Duration
	onDegraded func(endpoint string, err error)
}

type table struct {
	perMinute float64
	capacity  float64 // the burst: the most a bucket holds
	maxKeys   int

	mu        sync.Mutex
	buckets   map[string]*bucket
	overflow  *bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New limits each endpoint in budgets to that many requests per minute per address, with a burst of
// burst(endpoint, budget). Each endpoint tracks at most maxKeys addresses: idle buckets (refilled) are dropped
// to make room, and when none is idle new addresses share one overflow bucket, so an
// address-cycling flood degrades to a global limit instead of growing memory or failing open.
// onLimit, if set, is told every refused request.
func New(budgets map[string]int, maxKeys int, now func() time.Time, onLimit func(endpoint string)) *Limiter {
	l := &Limiter{tables: map[string]*table{}, now: now, onLimit: onLimit}
	for ep, n := range budgets {
		l.tables[ep] = &table{perMinute: float64(n), capacity: float64(burst(ep, n)), maxKeys: maxKeys, buckets: map[string]*bucket{}}
	}
	return l
}

// Share makes l hold the requests its own buckets let through to c's budget as well. Each call to c
// gets timeout, past which the replica's own decision stands (ADR-0007, amended for #902).
// onDegraded, if set, is told each request for which c failed or took longer than timeout, unless
// the request itself ended first. Call it before l is used.
func (l *Limiter) Share(c Counter, timeout time.Duration, onDegraded func(endpoint string, err error)) {
	l.shared, l.timeout, l.onDegraded = c, timeout, onDegraded
}

// Allow takes one request for endpoint from ip. When refused, retryAfter is how long until the
// bucket has a token again. Endpoints without a budget are not limited.
//
// The replica's own bucket decides first, at the full budget; only a request it lets through goes
// on to the shared Counter, and never one counted in the overflow bucket, which stays local. When
// the Counter fails, the replica's own decision stands and err says why: ok and retryAfter are
// still the decision to apply, never an opening (ADR-0007, amended for #902).
func (l *Limiter) Allow(ctx context.Context, endpoint, ip string) (ok bool, retryAfter time.Duration, err error) {
	if l == nil {
		return true, 0, nil
	}
	t := l.tables[endpoint]
	if t == nil {
		return true, 0, nil
	}
	key := Key(ip)
	ok, retryAfter, overflow := t.take(key, l.now())
	if ok && !overflow && l.shared != nil {
		if ok, retryAfter, err = l.takeShared(ctx, t, endpoint, key); err != nil {
			return true, 0, err
		}
	}
	if !ok && l.onLimit != nil {
		l.onLimit(endpoint)
	}
	return ok, retryAfter, nil
}

// takeShared takes the request from the shared Counter within l.timeout.
func (l *Limiter) takeShared(ctx context.Context, t *table, endpoint, key string) (bool, time.Duration, error) {
	shared, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	ok, tokens, err := l.shared.Take(shared, endpoint, key, t.perMinute, t.capacity)
	if err != nil {
		if l.onDegraded != nil && ctx.Err() == nil {
			l.onDegraded(endpoint, err)
		}
		return false, 0, err
	}
	if ok {
		return true, 0, nil
	}
	return false, t.wait(tokens), nil
}

// take takes one token for key at now; overflow reports that key shared the overflow bucket.
func (t *table) take(key string, now time.Time) (ok bool, retryAfter time.Duration, overflow bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buckets[key]
	if b == nil {
		if len(t.buckets) >= t.maxKeys && now.Sub(t.lastSweep) >= sweepEvery {
			t.lastSweep = now
			for k, old := range t.buckets {
				if t.refill(old, now) >= t.capacity {
					delete(t.buckets, k)
				}
			}
		}
		switch {
		case len(t.buckets) < t.maxKeys:
			b = &bucket{tokens: t.capacity, last: now}
			t.buckets[key] = b
		default:
			if t.overflow == nil {
				t.overflow = &bucket{tokens: t.capacity, last: now}
			}
			b, overflow = t.overflow, true
		}
	}
	if t.refill(b, now) >= 1 {
		b.tokens--
		return true, 0, overflow
	}
	return false, t.wait(b.tokens), overflow
}

// wait is how long a bucket holding tokens (fewer than 1) takes to earn a whole one.
func (t *table) wait(tokens float64) time.Duration {
	// Rounded to the microsecond first, so float drift cannot push a whole-second wait just past it.
	w := math.Round((1-tokens)*60/t.perMinute*1e6) / 1e6
	return time.Duration(math.Ceil(w * 1e9))
}

// refill adds the tokens earned since the bucket was last used, up to its capacity.
func (t *table) refill(b *bucket, now time.Time) float64 {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(t.capacity, b.tokens+elapsed*t.perMinute/60)
		b.last = now
	}
	return b.tokens
}

// Key is the client address a per-address limit counts against: the IPv4 address, or the IPv6 /64
// (a client can rotate freely within its own /64). Unparseable values are used as they are.
func Key(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
