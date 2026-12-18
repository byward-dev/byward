//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"testing"
	"time"
)

// pooled is two upstreams, a and b, of one Pool with these caps (ADR-0035 §7), on one fake clock,
// each with its own Evicted record. newPooled puts each in a resource of its own, a's capped at maxA
// processes (0: no cap of its own).
type pooled struct {
	a, b     *harness
	evA, evB *evictions
}

func newPooled(t *testing.T, maxProcesses, maxPerUser, maxA int) pooled {
	t.Helper()
	p := newPooledWith(t, maxProcesses, maxPerUser, func(c *Config) { c.Resource = "a" }, func(c *Config) { c.Resource = "b" })
	p.a.m.pool.CapResource("a", maxA)
	return p
}

// newPooledWith is newPooled with each upstream's Config edited by editA and editB (either may be nil).
func newPooledWith(t *testing.T, maxProcesses, maxPerUser int, editA, editB func(*Config)) pooled {
	t.Helper()
	pool := NewPool(maxProcesses, maxPerUser)
	p := pooled{evA: newEvictions(), evB: newEvictions()}
	edit := func(ev *evictions, more func(*Config)) func(*Config) {
		return func(c *Config) {
			c.Pool, c.Evicted = pool, ev.record
			if more != nil {
				more(c)
			}
		}
	}
	p.a = newHarness(t, edit(p.evA, editA))
	p.b = newHarness(t, edit(p.evB, func(c *Config) {
		c.Clock = p.a.clk
		if editB != nil {
			editB(c)
		}
	}))
	p.b.clk = p.a.clk // so b's getAt and stream move the clock both Managers read
	return p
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
	bob1 := p.b.getAt(t, "b1", bob)
	alice1 := p.a.getAt(t, "a1", alice)

	p.a.get(t, "a2", alice)
	waitDone(t, bob1)
	if got := p.evB.wait(t, 1); got[0] != bob.Subject || p.evB.reasons[0] != "upstream_cap" {
		t.Fatalf("b evicted %v for %v, want bob's process for upstream_cap", got, p.evB.reasons)
	}
	noEviction(t, "a", p.evA)
	if stops := p.b.log.with("stopping upstream process"); len(stops) != 1 || stops[0].attrs["reason"] != "evicted_upstream_cap" {
		t.Fatalf("b's stop records = %v, want one with reason=evicted_upstream_cap", stops)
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
	bob1 := p.a.getAt(t, "b1", bob) // the least recently used of all, but not alice's
	aliceB := p.b.getAt(t, "a1", alice)
	aliceA := p.a.getAt(t, "a1", alice) // the same key in another upstream is another process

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

// At a resource's cap (stdio-max-processes-per-resource) only its own processes are candidates:
// a's least recently used is evicted for resource_cap, though b's, of another resource, is older.
func TestAResourceAtItsCapEvictsOnlyItsOwnProcesses(t *testing.T) {
	p := newPooled(t, 10, 8, 2)
	bob1 := p.b.getAt(t, "b1", bob) // the least recently used of all, but b's
	alice1 := p.a.getAt(t, "a1", alice)
	bob2 := p.a.getAt(t, "b2", bob)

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

// A gateway resource's cap counts all its upstreams' processes together (ADR-0036 §14): with a and
// b of one resource capped at 2, a start in a evicts b's process, the resource's least recently
// used, which b's own Manager stops and reports for resource_cap.
func TestAResourcesCapCountsTheProcessesOfAllItsUpstreams(t *testing.T) {
	inR := func(c *Config) { c.Resource = "r" }
	p := newPooledWith(t, 10, 8, inR, inR)
	p.a.m.pool.CapResource("r", 2)
	bob1 := p.b.getAt(t, "b1", bob)
	alice1 := p.a.getAt(t, "a1", alice)

	p.a.get(t, "a2", alice)
	waitDone(t, bob1)
	if got := p.evB.wait(t, 1); got[0] != bob.Subject || p.evB.reasons[0] != "resource_cap" {
		t.Fatalf("b evicted %v for %v, want bob's process for resource_cap", got, p.evB.reasons)
	}
	noEviction(t, "a", p.evA)
	if isDone(alice1) || p.a.m.pool.Len() != 2 {
		t.Fatalf("the pool has %d processes, alice1 done = %v; want 2 and false", p.a.m.pool.Len(), isDone(alice1))
	}
}

// Shutdown and Kill each end their own upstream's processes and only those: the pool's other
// upstream serves on. Its own Kill then ends its own.
func TestOneUpstreamsShutdownAndKillLeaveTheOthersProcesses(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(*Manager) error
	}{
		{"shutdown", func(m *Manager) error {
			ctx, cancel := context.WithTimeout(context.Background(), guard)
			defer cancel()
			return m.Shutdown(ctx)
		}},
		{"kill", func(m *Manager) error { m.Kill(); return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPooled(t, 10, 8, 0)
			a1 := p.a.get(t, "a1", alice)
			b1 := p.b.get(t, "b1", bob)
			if err := tc.stop(p.a.m); err != nil {
				t.Fatal(err)
			}
			waitDone(t, a1)
			select { // Kill returns before the exit: give a wrongly stopped b1 the time to show
			case <-b1.Done():
				t.Fatalf("a's %s ended b's process", tc.name)
			case <-time.After(100 * time.Millisecond):
			}
			if p.b.m.Len() != 1 {
				t.Fatalf("b has %d processes, want 1", p.b.m.Len())
			}
			if _, _, err := p.b.m.Get(context.Background(), "b2", bob); err != nil {
				t.Fatalf("b after a's %s: %v", tc.name, err)
			}
			p.b.m.Kill()
			waitDone(t, b1)
		})
	}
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
			p := newPooledWith(t, 1, 8, func(c *Config) { c.StreamIdleTimeout = tc.idleA }, func(c *Config) { c.StreamIdleTimeout = tc.idleB })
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

// With the user's cap and a's own cap both full, one eviction makes the room: the user's own process
// of a, which frees a slot under both, though the user's process of b is less recently used and
// another user's process of a is there too. Only when no process frees both is one evicted per cap.
func TestWhereTheUsersCapAndAnUpstreamsCapAreFullTheUsersOwnProcessOfItGoes(t *testing.T) {
	p := newPooled(t, 10, 2, 2)
	aliceB := p.b.getAt(t, "b1", alice) // the least recently used of all
	bobA := p.a.getAt(t, "a1", bob)
	aliceA := p.a.getAt(t, "a2", alice)

	p.a.get(t, "a3", alice)
	waitDone(t, aliceA)
	if got := p.evA.wait(t, 1); got[0] != alice.Subject || p.evA.reasons[0] != "user_cap" {
		t.Fatalf("a evicted %v for %v, want alice's own process of a for user_cap", got, p.evA.reasons)
	}
	noEviction(t, "b", p.evB)
	noEviction(t, "a", p.evA)
	if isDone(aliceB) || isDone(bobA) {
		t.Fatalf("alice's process of b done = %v, bob's of a = %v: one eviction frees both caps", isDone(aliceB), isDone(bobA))
	}
}

// With a's own cap and the overall cap both full, one eviction makes the room: a's process, though
// b's is less recently used; it is reported for a's own cap.
func TestWhereAnUpstreamsCapAndTheOverallCapAreFullItsOwnProcessGoes(t *testing.T) {
	p := newPooled(t, 2, 8, 1)
	bobB := p.b.getAt(t, "b1", bob) // the least recently used of all
	aliceA := p.a.getAt(t, "a1", alice)

	p.a.get(t, "a2", carol)
	waitDone(t, aliceA)
	if got := p.evA.wait(t, 1); got[0] != alice.Subject || p.evA.reasons[0] != "resource_cap" {
		t.Fatalf("a evicted %v for %v, want alice's process of a for resource_cap", got, p.evA.reasons)
	}
	noEviction(t, "b", p.evB)
	if isDone(bobB) {
		t.Fatal("b's process was stopped: one eviction frees both caps")
	}
}

// When no process frees a slot under both full caps, the first cap's candidates go first, then the
// next cap's: here alice's process of b for her own cap, then bob's of a for a's.
func TestWhereNoProcessFreesBothCapsOneGoesPerCap(t *testing.T) {
	p := newPooled(t, 10, 1, 1)
	aliceB := p.b.getAt(t, "b1", alice)
	bobA := p.a.getAt(t, "a1", bob)

	p.a.get(t, "a2", alice)
	waitDone(t, aliceB)
	waitDone(t, bobA)
	if got := p.evB.wait(t, 1); got[0] != alice.Subject || p.evB.reasons[0] != "user_cap" {
		t.Fatalf("b evicted %v for %v, want alice's process for user_cap", got, p.evB.reasons)
	}
	if got := p.evA.wait(t, 1); got[0] != bob.Subject || p.evA.reasons[0] != "resource_cap" {
		t.Fatalf("a evicted %v for %v, want bob's process for resource_cap", got, p.evA.reasons)
	}
}

// When no process frees both full caps and one of them has nothing to evict or wait for, nothing is
// evicted: a start the other cap would refuse anyway spends no one's process, nor cuts a stream.
func TestWhereOneFullCapHasNothingToFreeNothingIsEvicted(t *testing.T) {
	p := newPooled(t, 10, 1, 1)
	aliceB := p.b.getAt(t, "b1", alice)   // idle, and the only candidate for alice's cap
	_, release := p.a.lease(t, "a1", bob) // busy: a's cap has nothing to free
	defer release()

	if _, _, err := p.a.m.Get(context.Background(), "a2", alice); !errors.Is(err, errBusy) {
		t.Fatalf("Get in a with a's only process busy = %v, want errBusy", err)
	}
	noEviction(t, "b", p.evB)
	noEviction(t, "a", p.evA)
	if isDone(aliceB) {
		t.Fatal("alice's process of b was stopped for a start that was refused")
	}
}

// Two upstreams of one pool may use the same key, even for different users: each key names its own
// upstream's process. An eviction or a Stop through one upstream leaves the other's key and process.
func TestTwoUpstreamsOfOnePoolKeepTheirOwnProcessUnderTheSameKey(t *testing.T) {
	p := newPooled(t, 2, 8, 0)
	ofA := p.a.getAt(t, "k", alice)
	ofB := p.b.getAt(t, "k", bob) // not ErrUserMismatch: the key's process in a is alice's, in b none yet
	if ofA == ofB {
		t.Fatal("a and b got one process for the key")
	}
	if got := p.a.getAt(t, "k", alice); got != ofA {
		t.Fatal("a's key leased another process than a's")
	}
	if got := p.b.getAt(t, "k", bob); got != ofB {
		t.Fatal("b's key leased another process than b's")
	}

	p.b.get(t, "k2", bob) // the pool is full: a's process, the least recently used, goes
	waitDone(t, ofA)
	if got := p.evA.wait(t, 1); got[0] != alice.Subject || p.evA.reasons[0] != "upstream_cap" {
		t.Fatalf("a evicted %v for %v, want alice's process for upstream_cap", got, p.evA.reasons)
	}
	noEviction(t, "b", p.evB)
	if got := p.b.get(t, "k", bob); got != ofB {
		t.Fatal("after a's process under the key was evicted, b's key leased another process than b's")
	}

	p.a.m.Stop("k") // a has no process under the key any more; b's is not a's to stop
	select {
	case <-ofB.Done():
		t.Fatal("a's Stop of the key ended b's process")
	case <-time.After(100 * time.Millisecond):
	}
}
