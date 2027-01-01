package gateway

import (
	"context"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
)

// publishTimeout bounds publishing one list change to the store, which no client request waits on.
const publishTimeout = 5 * time.Second

// kindNamed is the kind whose list result's array is name ("tools", "prompts" or "resources"), the
// name a list change carries; nil for any other.
func kindNamed(name string) *Kind {
	for _, k := range kinds {
		if k.field == name {
			return k
		}
	}
	return nil
}

// changed applies a change to upstream's list of k on this replica (ADR-0036 §10): caller's cached
// list, or every caller's when caller is "" (a public list), is fetched anew at its next use, and the
// streams of the caller's sessions, or of every session of the resource, are told.
func (g *Gateway) changed(caller, upstream string, k *Kind) {
	g.lists.expire(caller, upstream, k)
	g.toStreams(caller, upstream, k)
}

// toStreams tells this replica's streams of a change to upstream's list of k: caller's, or every one
// of the resource when caller is "".
func (g *Gateway) toStreams(caller, upstream string, k *Kind) {
	if g.c.Changes != nil {
		g.c.Changes.Publish(ListChange{Resource: g.c.Resource, Caller: caller, Upstream: upstream, Kind: k.field})
	}
}

// announce is changed, then the change published to the store, so every other replica applies it too.
// A change the store does not take reaches this replica's sessions only; the others' lists are fetched
// anew within CacheFor regardless.
func (g *Gateway) announce(caller, upstream string, k *Kind) {
	g.lists.expire(caller, upstream, k)
	g.tell(caller, upstream, k)
}

// tell is announce for a caller whose list on this replica is new already: its streams here, and every
// other replica, are told. Once Close began, the first write begun since that fails is the last one (giveUp): Close
// waits for what tells changes one after another, which would otherwise hold it up for publishTimeout each.
func (g *Gateway) tell(caller, upstream string, k *Kind) {
	g.toStreams(caller, upstream, k)
	c := g.combined
	c.mu.Lock()
	closing, dropped := c.closing.Err() != nil, c.dropIfGivenUp(upstream)
	c.mu.Unlock()
	if dropped {
		return
	}
	if err := g.publish(caller, upstream, k); err != nil {
		g.unpublished(upstream, k, err)
		if closing {
			c.giveUp(upstream, 0)
		}
	}
}

// publish publishes the change to the store, when there is one. A store that panics has failed the write
// (contain), so the changes that wait behind it are still told.
func (g *Gateway) publish(caller, upstream string, k *Kind) error {
	if g.c.Events == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()
	e := store.Event{Resource: g.c.Resource, Caller: caller, Upstream: upstream, Kind: k.field, Replica: g.c.Replica, At: g.c.Now()}
	var err error
	if p := contain(ctx, g.c.Log, upstream, func() { _, err = g.c.Events.PublishEvent(ctx, e) }); p != nil {
		return p
	}
	return err
}

// unpublished logs that a change to upstream's list of k did not reach the store, for err.
func (g *Gateway) unpublished(upstream string, k *Kind, err error) {
	g.c.Log.Warn("a list change was not published to the other replicas", "upstream", upstream, "method", k.list, "error", err)
}

// Follow applies, on this replica, the list changes the other replicas publish to events (ADR-0036
// §10): it reads them every interval until ctx ends. replica is this replica's own ID, whose events it
// has applied already; gateways are this replica's gateway resources, by name. An event of a resource
// or kind this replica does not serve is passed over: another configuration published it. Each read
// is bounded by bound, so a silent store connection fails that read instead of stopping the loop
// (#1180). log is told a failed read once until a read succeeds again.
func Follow(ctx context.Context, events store.Events, replica string, gateways map[string]*Gateway, interval, bound time.Duration, log func(err error)) {
	cursor := store.NewEventCursor(events)
	t := time.NewTicker(interval)
	defer t.Stop()
	var failing logging.Failing
	for {
		readCtx, cancel := context.WithTimeout(ctx, bound)
		es, err := cursor.Next(readCtx)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil && failing.First():
			log(err)
		case err == nil:
			failing.Recovered()
		}
		for _, e := range es {
			g, k := gateways[e.Resource], kindNamed(e.Kind)
			if e.Replica == replica || g == nil || k == nil {
				continue
			}
			g.changed(e.Caller, e.Upstream, k)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
