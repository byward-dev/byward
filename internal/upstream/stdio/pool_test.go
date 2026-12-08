//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"testing"
	"time"
)

// pooled is two upstreams, a and b, of one Pool with these caps (ADR-0035 §7), on a's fake clock,
// each with its own Evicted record; a has maxA processes of its own at most (0: no cap of its own).
type pooled struct {
	a, b     *harness
	evA, evB *evictions
}

func newPooled(t *testing.T, maxProcesses, maxPerUser, maxA int) pooled {
	t.Helper()
	pool := NewPool(maxProcesses, maxPerUser)
	p := pooled{evA: newEvictions(), evB: newEvictions()}
	p.a = newHarness(t, func(c *Config) { c.Pool, c.MaxForUpstream, c.Evicted = pool, maxA, p.evA.record })
	p.b = newHarness(t, func(c *Config) { c.Pool, c.Clock, c.Evicted = pool, p.a.clk, p.evB.record })
	return p
}

// at is h.get on the pool's clock, which then moves on, so processes got earlier are less recently used.
func (p pooled) at(t *testing.T, h *harness, key string, id Identity) *Process {
	t.Helper()
	proc := h.get(t, key, id)
	p.a.clk.Advance(time.Second)
	return proc
}

// noEviction fails t if ev is told of an eviction within a short wait.
func noEviction(t *testing.T, name string, ev *evictions) {
	t.Helper()
	select {
	case <-ev.done:
		t.Fatalf("%s's Evicted was told of %v for %v, want none", name, ev.users, ev.reasons)
	case <-time.After(100 * time.Millisecond):
	}
}

// The overall cap counts both upstreams: a start in a evicts the least recently used process of the
// pool, b's, which b's own Manager stops and reports to b's own Evicted.
func TestTheOverallCapReachedThroughOneUpstreamEvictsAnothersProcessThroughItsOwnManager(t *testing.T) {
	p := newPooled(t, 2, 8, 0)
	bob1 := p.at(t, p.b, "b1", bob)
	alice1 := p.at(t, p.a, "a1", alice)

	p.a.get(t, "a2", alice)
	waitDone(t, bob1)
	if got := p.evB.wait(t, 1); got[0] != bob.Subject || p.evB.reasons[0] != "upstream_cap" {
		t.Fatalf("b evicted %v for %v, want bob's process for upstream_cap", got, p.evB.reasons)
	}
	noEviction(t, "a", p.evA)
	if stops := p.b.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "evicted_upstream_cap" {
		t.Fatalf("b's stop records = %v, want one with reason=evicted_upstream_cap", stops)
	}
	if _, err := p.b.m.leaseKey(context.Background(), "b1", bob, requestLease); !errors.Is(err, errNotFound) {
		t.Fatalf("b's lease of the evicted key = %v, want errNotFound", err)
	}
	if isDone(alice1) || p.a.m.Len() != 2 || p.b.m.Len() != 0 || p.a.m.pool.Len() != 2 {
		t.Fatalf("a has %d, b %d, the pool %d; alice1 done = %v; want 2, 0, 2 and false", p.a.m.Len(), p.b.m.Len(), p.a.m.pool.Len(), isDone(alice1))
	}
	// The evicted key is gone from b's own keys: bob's next session there starts a new process.
	got := make(chan error, 1)
	go func() {
		_, release, err := p.b.m.Get(context.Background(), "b1", bob)
		if err == nil {
			release()
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("b's Get of the evicted key: %v", err)
		}
	case <-time.After(guard):
		t.Fatal("b's Get of the evicted key never returned")
	}
}

// The per-user cap counts the user's processes in every upstream of the pool: alice at her cap
// across a and b evicts her own least recently used process, b's, and nobody else's.
func TestTheUserCapCountsTheUsersProcessesOfEveryUpstream(t *testing.T) {
	p := newPooled(t, 10, 2, 0)
	bob1 := p.at(t, p.a, "b1", bob) // the least recently used of all, but not alice's
	aliceB := p.at(t, p.b, "a1", alice)
	aliceA := p.at(t, p.a, "a1", alice) // the same key in another upstream is another process

	p.a.get(t, "a2", alice)
	waitDone(t, aliceB)
	if got := p.evB.wait(t, 1); got[0] != alice.Subject || p.evB.reasons[0] != "user_cap" {
		t.Fatalf("b evicted %v for %v, want alice's process for user_cap", got, p.evB.reasons)
	}
	noEviction(t, "a", p.evA)
	if isDone(bob1) || isDone(aliceA) {
		t.Fatal("a process other than alice's least recently used one was stopped")
	}
}

// At an upstream's own cap (stdio-max-processes-per-resource) only its own processes are
// candidates: a's least recently used is evicted for resource_cap, though b's is older.
func TestAnUpstreamAtItsOwnCapEvictsOnlyItsOwnProcesses(t *testing.T) {
	p := newPooled(t, 10, 8, 2)
	bob1 := p.at(t, p.b, "b1", bob) // the least recently used of all, but b's
	alice1 := p.at(t, p.a, "a1", alice)
	bob2 := p.at(t, p.a, "b2", bob)

	p.a.get(t, "a3", alice)
	waitDone(t, alice1)
	if got := p.evA.wait(t, 1); got[0] != alice.Subject || p.evA.reasons[0] != "resource_cap" {
		t.Fatalf("a evicted %v for %v, want alice's process for resource_cap", got, p.evA.reasons)
	}
	if stops := p.a.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "evicted_resource_cap" {
		t.Fatalf("a's stop records = %v, want one with reason=evicted_resource_cap", stops)
	}
	noEviction(t, "b", p.evB)
	if isDone(bob1) || isDone(bob2) {
		t.Fatal("a process other than a's least recently used one was stopped")
	}
	// b has no cap of its own: it starts its second process beside a's two, evicting nobody.
	p.b.get(t, "b3", bob)
	noEviction(t, "b", p.evB)
}

// Shutdown and Kill end only their own upstream's processes: the pool's other upstream serves on.
func TestOneUpstreamsShutdownLeavesTheOthersProcesses(t *testing.T) {
	p := newPooled(t, 10, 8, 0)
	a1 := p.a.get(t, "a1", alice)
	b1 := p.b.get(t, "b1", bob)
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	if err := p.a.m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	waitDone(t, a1)
	if isDone(b1) || p.b.m.Len() != 1 {
		t.Fatalf("b's process done = %v, b has %d; want false and 1", isDone(b1), p.b.m.Len())
	}
	if _, _, err := p.b.m.Get(context.Background(), "b2", bob); err != nil {
		t.Fatalf("b after a's shutdown: %v", err)
	}
	p.b.m.Kill()
	waitDone(t, b1)
}

// A process held only by quiet streams is evictable by its own upstream's StreamIdleTimeout, not by
// that of the upstream that needs the room: b's 0 keeps b's stream from a start in a whose timeout
// would allow it, and b's timeout lets a start in a whose own 0 would not.
func TestAQuietStreamIsEvictableByItsOwnUpstreamsStreamIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		idleA, idleB time.Duration
		evicted      bool
	}{
		{"b keeps it", streamIdle, 0, false},
		{"b gives it up", 0, streamIdle, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPooled(t, 1, 8, 0)
			p.a.m.cfg.StreamIdleTimeout, p.b.m.cfg.StreamIdleTimeout = tc.idleA, tc.idleB // before any process
			bob1, _ := p.b.stream(t, "b1", bob)
			p.a.clk.Advance(2 * streamIdle) // quiet for longer than either timeout
			_, release, err := p.a.m.Get(context.Background(), "a1", alice)
			if !tc.evicted {
				if !errors.Is(err, errBusy) || isDone(bob1) {
					t.Fatalf("Get in a = %v, b's stream done = %v; want errBusy and false", err, isDone(bob1))
				}
				return
			}
			if err != nil {
				t.Fatalf("Get in a: %v", err)
			}
			release()
			waitDone(t, bob1)
			if got := p.evB.wait(t, 1); got[0] != bob.Subject || p.evB.streams[0] != 1 {
				t.Fatalf("b evicted %v with %v open streams, want bob's with 1", got, p.evB.streams)
			}
		})
	}
}
