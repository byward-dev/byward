package gateway

import "sync"

// ListChange is one list of a gateway resource that changed (ADR-0036 §10): the store's event
// without its number, replica and time.
type ListChange struct {
	Resource string
	// Caller is the caller key whose list changed (callerOf); "" for a list its upstream marked
	// public, which changed for every caller of the resource.
	Caller string
	// Upstream is the upstream whose list changed, and Kind which list: tools, prompts or resources
	// (Kind.Noun's plural, as the store's event has it). Both are "" for "every list may have
	// changed", which a subscription that fell behind receives in place of what it missed.
	Upstream, Kind string
}

// subscriptionBuffer is how many changes a subscription holds unread; past it, its unread changes
// become one "every list may have changed", as a list_changed is idempotent.
const subscriptionBuffer = 16

// Hub hands each list change to the streams of the sessions it concerns on this replica (ADR-0036
// §10): those of its caller at its resource, or every one of the resource for a public list. Never
// another caller's (invariant 13). One Hub serves every gateway resource of a replica; the
// store's events carry changes between replicas, and the producers publish both.
type Hub struct {
	mu   sync.Mutex
	subs map[hubKey]map[*subscription]struct{}
}

type hubKey struct{ resource, caller string }

type subscription struct {
	ch     chan ListChange
	closed bool
}

// NewHub is an empty Hub.
func NewHub() *Hub { return &Hub{subs: map[hubKey]map[*subscription]struct{}{}} }

// Subscribe registers a stream of caller's at resource. It receives caller's own changes and the
// resource's public ones, never another caller's. Only cancel closes changes; the hub never does.
// cancel unregisters it, and may be called more than once.
func (h *Hub) Subscribe(resource, caller string) (changes <-chan ListChange, cancel func()) {
	s := &subscription{ch: make(chan ListChange, subscriptionBuffer)}
	k := hubKey{resource, caller}
	h.mu.Lock()
	if h.subs[k] == nil {
		h.subs[k] = map[*subscription]struct{}{}
	}
	h.subs[k][s] = struct{}{}
	h.mu.Unlock()
	return s.ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if s.closed {
			return
		}
		s.closed = true
		delete(h.subs[k], s)
		if len(h.subs[k]) == 0 {
			delete(h.subs, k)
		}
		close(s.ch)
	}
}

// Publish hands c to the subscriptions it concerns on this replica, without waiting on any: one
// whose buffer is full drops what it holds for one "every list may have changed".
func (h *Hub) Publish(c ListChange) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.Caller != "" {
		h.deliver(hubKey{c.Resource, c.Caller}, c)
		return
	}
	for k := range h.subs {
		if k.resource == c.Resource {
			h.deliver(k, c)
		}
	}
}

// deliver hands c to k's subscriptions; h.mu is held, so none is closed meanwhile.
func (h *Hub) deliver(k hubKey, c ListChange) {
	for s := range h.subs[k] {
		select {
		case s.ch <- c:
		default: // full: what it holds becomes one change of every list
			drain(s.ch)                                                // its reader may take some meanwhile, so never a blocking receive
			s.ch <- ListChange{Resource: c.Resource, Caller: k.caller} // only a sender holding h.mu fills it
		}
	}
}

// drain empties ch of what it holds now.
func drain(ch chan ListChange) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// subscribers is how many subscriptions the hub holds, for tests.
func (h *Hub) subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, set := range h.subs {
		n += len(set)
	}
	return n
}
