package gateway

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// publishTimeout bounds publishing one list change to the store, which no client request waits on.
const publishTimeout = 5 * time.Second

// kindNamed is the kind whose list result's array is name ("tools", "prompts" or "resources"), the
// name a list change carries; nil for any other.
func kindNamed(name string) *Kind {
	for _, k := range []*Kind{Tools, Prompts, Resources} {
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
// other replica, are told.
func (g *Gateway) tell(caller, upstream string, k *Kind) {
	if g.c.Changes != nil {
		g.c.Changes.Publish(ListChange{Resource: g.c.Resource, Caller: caller, Upstream: upstream, Kind: k.field})
	}
	if g.c.Events == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), publishTimeout)
	defer cancel()
	e := store.Event{Resource: g.c.Resource, Caller: storedCaller(caller), Upstream: upstream, Kind: k.field, Replica: g.c.Replica, At: g.c.Now()}
	if _, err := g.c.Events.PublishEvent(ctx, e); err != nil {
		g.c.Log.Warn("a list change was not published to the other replicas", "upstream", upstream, "method", k.list, "error", err)
	}
}

// storedCaller is caller as an event carries it, base64url: a caller key holds a NUL (callerOf),
// which PostgreSQL's text refuses. A public list's "" stays "".
func storedCaller(caller string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(caller))
}

// callerStored is the caller key an event carries, and whether it is one storedCaller wrote.
func callerStored(s string) (string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return string(b), err == nil
}

// Follow applies, on this replica, the list changes the other replicas publish to events (ADR-0036
// §10): it reads them every interval until ctx ends. replica is this replica's own ID, whose events it
// has applied already; gateways are this replica's gateway resources, by name. An event of a resource
// or kind this replica does not serve is passed over: another configuration published it.
func Follow(ctx context.Context, events store.Events, replica string, gateways map[string]*Gateway, interval time.Duration, log func(err error)) {
	cursor := store.NewEventCursor(events)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		es, err := cursor.Next(ctx)
		if err != nil && ctx.Err() == nil {
			log(err)
		}
		for _, e := range es {
			g, k := gateways[e.Resource], kindNamed(e.Kind)
			caller, ok := callerStored(e.Caller)
			if e.Replica == replica || g == nil || k == nil || !ok {
				continue
			}
			g.changed(caller, e.Upstream, k)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
