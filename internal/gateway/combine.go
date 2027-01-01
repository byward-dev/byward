package gateway

import (
	"context"
	"slices"
	"sync"
	"time"
)

// combineFor is the least time between two rounds of an upstream's list changes (combine), and the wait
// after a write of one that failed.
const combineFor = time.Second

// combined are the list changes the upstreams sent that wait to be told, so an upstream that sends many
// costs each caller concerned at most one message per stream and one store write, per kind and round
// (ADR-0036 §10 as amended, #1312). This replica's streams don't wait for the store: a change is first in
// streams, then in writes.
type combined struct {
	mu      sync.Mutex
	streams waiting         // to be told to this replica's streams, in the upstream's next round
	writes  waiting         // told here, to be written to the store, one at a time per upstream
	loops   sync.WaitGroup  // the goroutines that take them, which Close waits for: each may still publish to the store
	closing context.Context // ended by stop, once Close began: what waits is told at once
	stop    context.CancelFunc
	gaveUp  bool           // a write that began after Close did has failed: no change an upstream sent is written any more
	dropped map[string]int // by upstream, how many changes were not written and have no log line of their own, once gaveUp; Close logs them
}

// waiting are changes by upstream name, in the order they came. An entry, also an empty one, stays while
// a goroutine takes from it, as in stdio's outbox, which holds bytes instead and combines none.
type waiting map[string][]callerList

// callerList is one caller's list of one kind.
type callerList struct {
	caller string
	kind   *Kind
}

func newCombined() *combined {
	c := &combined{streams: waiting{}, writes: waiting{}, dropped: map[string]int{}}
	c.closing, c.stop = context.WithCancel(context.Background())
	return c
}

// add has l wait, and reports whether its caller must start the goroutine that takes it. One that waits
// already stands for this one too, as a list_changed is idempotent. combined.mu is held.
func (w waiting) add(upstream string, l callerList) (start bool) {
	ls, running := w[upstream]
	if !slices.Contains(ls, l) {
		ls = append(ls, l)
	}
	w[upstream] = ls
	return !running
}

// take is the first of what waits in w for upstream, or all of it. With nothing, its goroutine ends, and
// the next change starts another.
func (c *combined) take(w waiting, upstream string, all bool) []callerList {
	c.mu.Lock()
	defer c.mu.Unlock()
	ls := w[upstream]
	switch {
	case len(ls) == 0:
		delete(w, upstream)
		return nil
	case all:
		w[upstream] = nil
		return ls
	}
	w[upstream] = ls[1:]
	return ls[:1]
}

// giveUp drops every change that waits for the store, and counts them and upstream's more, which failed
// without a log line. Each goroutine that writes finds nothing left, and ends.
func (c *combined) giveUp(upstream string, more int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gaveUp = true
	c.dropped[upstream] += more
	for name, ls := range c.writes {
		c.dropped[name] += len(ls)
		c.writes[name] = nil
	}
}

// dropIfGivenUp counts a change upstream sent as dropped when no change is written any more, and reports
// whether it did. combined.mu is held.
func (c *combined) dropIfGivenUp(upstream string) bool {
	if c.gaveUp {
		c.dropped[upstream]++
	}
	return c.gaveUp
}

// combine is announce for a change upstream sent: the caller's list is fetched anew at its next use from
// now on, and the change is told to its streams here in upstream's next round, then written to the store.
// That round is at once, or combineFor after the last one.
func (g *Gateway) combine(caller, upstream string, k *Kind) {
	g.lists.expire(caller, upstream, k)
	c := g.combined
	c.mu.Lock()
	if c.closing.Err() != nil { // no new rounds (as upstreamState.later, once shut): told here, in the upstream's listener, which Close waits for
		dropped := c.dropIfGivenUp(upstream)
		c.mu.Unlock()
		if dropped {
			g.toStreams(caller, upstream, k)
		} else if !g.tell(caller, upstream, k) {
			c.giveUp(upstream, 0)
		}
		return
	}
	defer c.mu.Unlock()
	if !c.streams.add(upstream, callerList{caller, k}) {
		return
	}
	c.loops.Go(func() {
		for {
			ls := c.take(c.streams, upstream, true)
			if len(ls) == 0 {
				return
			}
			for _, l := range ls {
				_ = contain(g.c.Lifetime, g.c.Log, upstream, func() { g.toStreams(l.caller, upstream, l.kind) })
				g.write(upstream, l)
			}
			pause(c.closing, combineFor)
		}
	})
}

// write has l written to the store, after what waits for upstream already. A write that fails is not
// tried again, as the other replicas fetch the list anew within CacheFor regardless; the next one waits
// combineFor. One that began once Close had, and fails, ends every upstream's (giveUp), so Close does not
// wait for a store that does not answer once per change. Of writes that fail in a row, the first is logged,
// then how many more. A row ends with a write that succeeds or when nothing waits, so failures further apart
// are each logged: until Close began, at most one every combineFor for each upstream.
func (g *Gateway) write(upstream string, l callerList) {
	c := g.combined
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dropIfGivenUp(upstream) || !c.writes.add(upstream, l) {
		return
	}
	c.loops.Go(func() {
		failed := 0
		for {
			ls := c.take(c.writes, upstream, false)
			if len(ls) == 0 {
				g.moreUnpublished(upstream, failed-1)
				return
			}
			closing := c.closing.Err() != nil
			var err error
			if p := contain(g.c.Lifetime, g.c.Log, upstream, func() { err = g.publish(ls[0].caller, upstream, ls[0].kind) }); p != nil {
				err = p
			}
			if err == nil {
				g.moreUnpublished(upstream, failed-1)
				failed = 0
				continue
			}
			if failed++; failed == 1 {
				g.unpublished(upstream, ls[0].kind, err)
			}
			if closing {
				c.giveUp(upstream, failed-1)
				failed = 0 // counted there
			}
			pause(c.closing, combineFor)
		}
	})
}

// moreUnpublished logs that n more list changes of upstream's did not reach the store, when any.
func (g *Gateway) moreUnpublished(upstream string, n int) {
	if n > 0 {
		g.c.Log.Warn("more list changes were not published to the other replicas", "upstream", upstream, "suppressed", n)
	}
}

// stopCombining has the changes that wait told at once, and waits for it, so none writes to the store
// once it closes.
func (g *Gateway) stopCombining() {
	g.combined.mu.Lock() // so combine starts no goroutine once Wait began
	g.combined.stop()
	g.combined.mu.Unlock()
	g.combined.loops.Wait()
}

// logDropped logs the changes counted in dropped. Close calls it once nothing tells a change any more.
func (g *Gateway) logDropped() {
	g.combined.mu.Lock()
	defer g.combined.mu.Unlock()
	for upstream, n := range g.combined.dropped {
		g.moreUnpublished(upstream, n)
	}
}
