package gateway

import (
	"context"
	"slices"
	"sync"
	"time"
)

// combineFor is the least time between two rounds of an upstream's list changes (combine).
const combineFor = time.Second

// combined are the list changes the upstreams sent that wait for their upstream's next round, so an
// upstream that sends many costs each caller concerned at most one message per stream and one store
// write, per kind, in combineFor (ADR-0036 §10 as amended, #1312).
type combined struct {
	mu      sync.Mutex
	waiting map[string][]callerList // by upstream name, in the order they came; an entry, also an empty one, while its rounds run
	rounds  sync.WaitGroup          // the upstreams' running rounds, which Close waits for: each may still publish to the store
	closing context.Context         // ended by stop, once Close began: what waits is told at once
	stop    context.CancelFunc
}

// callerList is one caller's list of one kind.
type callerList struct {
	caller string
	kind   *Kind
}

func newCombined() *combined {
	c := &combined{waiting: map[string][]callerList{}}
	c.closing, c.stop = context.WithCancel(context.Background())
	return c
}

// combine is announce for a change upstream sent: the caller's list is fetched anew at its next use
// from now on, and the change is told in upstream's next round. That is at once, or combineFor after
// its last round ended; one that waits already stands for this one too, as a list_changed is
// idempotent.
func (g *Gateway) combine(caller, upstream string, k *Kind) {
	g.lists.expire(caller, upstream, k)
	c := g.combined
	c.mu.Lock()
	if c.closing.Err() != nil { // no new rounds (as upstreamState.later, once shut): told here, in the upstream's listener, which Close waits for
		c.mu.Unlock()
		g.tell(caller, upstream, k)
		return
	}
	defer c.mu.Unlock()
	waiting, running := c.waiting[upstream]
	if l := (callerList{caller, k}); !slices.Contains(waiting, l) {
		c.waiting[upstream] = append(waiting, l)
	}
	if running {
		return
	}
	c.rounds.Go(func() {
		for {
			ls := c.take(upstream)
			if len(ls) == 0 {
				return
			}
			_ = contain(g.c.Lifetime, g.c.Log, upstream, func() { g.round(upstream, ls) }) // after a panic, the next round is still told
			pause(c.closing, combineFor)
		}
	})
}

// take is what waits for upstream's next round. With nothing, its rounds end, and the next change
// starts them again.
func (c *combined) take(upstream string) []callerList {
	c.mu.Lock()
	defer c.mu.Unlock()
	ls := c.waiting[upstream]
	if len(ls) == 0 {
		delete(c.waiting, upstream)
		return nil
	}
	c.waiting[upstream] = nil
	return ls
}

// round tells the changes to upstream's lists ls: first every caller's streams on this replica, then
// the store, one write at a time. Once it has spent publishTimeout on writes that failed, it gives up
// the others, so a store that does not answer holds up the next round for less than twice that, however
// many callers wait and whatever shorter time the store itself gives up after.
func (g *Gateway) round(upstream string, ls []callerList) {
	for _, l := range ls {
		g.toStreams(l.caller, upstream, l.kind)
	}
	var lost time.Duration
	for i, l := range ls {
		began := time.Now()
		if g.publish(l.caller, upstream, l.kind) {
			continue
		}
		if lost += time.Since(began); lost < publishTimeout {
			continue
		}
		if left := len(ls) - i - 1; left > 0 {
			g.c.Log.Warn("more list changes were not published to the other replicas: the store does not answer", "upstream", upstream, "suppressed", left)
		}
		return
	}
}

// stopCombining has the changes that wait told at once, and waits for it, so none writes to the store
// once it closes.
func (g *Gateway) stopCombining() {
	g.combined.mu.Lock()
	g.combined.stop()
	g.combined.mu.Unlock()
	g.combined.rounds.Wait()
}
