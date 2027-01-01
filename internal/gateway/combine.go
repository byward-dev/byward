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
}

// waiting are changes by upstream name, in the order they came. An entry, also an empty one, stays while
// a goroutine takes from it.
type waiting map[string][]callerList

// callerList is one caller's list of one kind.
type callerList struct {
	caller string
	kind   *Kind
}

func newCombined() *combined {
	c := &combined{streams: waiting{}, writes: waiting{}}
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

// leave lets go of what waits in w for upstream, and is how many that was. Its goroutine ends, as with take.
func (c *combined) leave(w waiting, upstream string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(w[upstream])
	delete(w, upstream)
	return n
}

// combine is announce for a change upstream sent: the caller's list is fetched anew at its next use from
// now on, and the change is told to its streams here in upstream's next round, then written to the store.
// That round is at once, or combineFor after the last one.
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
// combineFor. Once Close began, one that fails ends the rest too, so Close does not wait for a store that
// does not answer once per caller. Of writes that fail in a row, the first is logged, then how many more.
func (g *Gateway) write(upstream string, l callerList) {
	c := g.combined
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.writes.add(upstream, l) {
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
			if !pause(c.closing, combineFor) {
				g.moreUnpublished(upstream, failed-1+c.leave(c.writes, upstream))
				return
			}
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
