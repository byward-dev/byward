package store

import (
	"context"
	"math"
	"time"
)

// EventRetention is how long events are kept (ADR-0036 §10). Every replica reads them every few
// seconds; one that has not read them for this long has lost nothing it needs, since a list it cached
// that long ago has expired by its ttlMs anyway.
const EventRetention = 10 * time.Minute

// Event is one change to a gateway resource's lists (ADR-0036 §10): a replica heard an upstream's
// list_changed, or listed again an upstream it had left out, and tells the other replicas, which
// drop that list and notify their own sessions.
type Event struct {
	// ID is the event's number, which the store gives at PublishEvent; it is ignored there.
	ID int64
	// Resource is the gateway resource whose list changed.
	Resource string
	// Caller is the caller key whose list changed, the gateway's own (principal type and subject):
	// lists are per caller (§20). Empty for a list its upstream marked public, which changed for
	// every caller of the resource. Any string, a NUL among them: the gateway's key joins its parts
	// with one, so a store that cannot hold one encodes it.
	Caller string
	// Upstream is the upstream whose list changed, and Kind which list: tools, prompts or resources.
	Upstream, Kind string
	// Replica is the replica that published the event, so it can skip its own.
	Replica string
	// At is when the event was published; Collect drops it EventRetention later.
	At time.Time
}

// CheckNew is PublishEvent's ErrInvalid rule: an event needs its resource, its kind and its time.
func (e Event) CheckNew() error {
	if e.Resource == "" || e.Kind == "" || e.At.IsZero() {
		return ErrInvalid
	}
	return nil
}

// Events carries list changes between the replicas of a gateway resource (ADR-0036 §10).
//
// Numbers grow in the order events are published, but a store shared by several replicas may make
// an event readable after one published later with a higher number (PostgreSQL gives the number at
// the insert, and the inserts commit in another order), and numbers can go back: a restore brings
// the events back as they were at the copy, and a crash may empty them. EventCursor reads them so
// that neither loses an event.
type Events interface {
	// PublishEvent stores e under a number above every number it has given before, and returns it.
	// An event without its resource, kind or time is ErrInvalid (Event.CheckNew).
	PublishEvent(ctx context.Context, e Event) (int64, error)
	// EventsSince returns up to limit events numbered above after, lowest number first, and newest,
	// the highest number of an event the store holds (0 for none). limit must be above 0. An event
	// published while it reads may be returned with a number above newest. A number read again holds
	// the same event, every field equal, until the events go back.
	EventsSince(ctx context.Context, after int64, limit int) (events []Event, newest int64, err error)
}

// Bounds of EventCursor: how many numbers behind the highest one read it reads again, for an event
// whose insert committed late, and how many events it asks for at once.
const (
	eventWindow = 1000
	eventPage   = 500
)

// EventCursor reads the events of an Events once each, in the order they become readable
// (ADR-0036 §10, P5-7). Not safe for concurrent use: one replica's reader owns it.
type EventCursor struct {
	events Events
	window int64
	page   int
	last   int64           // the highest number read
	seen   map[int64]Event // the events read within window of last, by number
	ready  bool
}

// NewEventCursor reads events from now on: its first Next reads nothing, and marks every event the
// store holds as read.
func NewEventCursor(events Events) *EventCursor {
	return &EventCursor{events: events, window: eventWindow, page: eventPage, seen: map[int64]Event{}}
}

// Next returns the events that became readable since the last call, lowest number first.
//
// It reads again the window of numbers below the highest it has read, so an event whose insert
// committed after a later one's is still read, once. The events went back (a restore or a crash)
// when the store's newest number is below the highest read, or when a number it read now holds
// another event, given again after a restore by events published before this call: it forgets
// what it read and returns every event the store holds, so none published since is lost, at the
// cost of telling again of events it told of before.
func (c *EventCursor) Next(ctx context.Context) ([]Event, error) {
	if !c.ready {
		_, newest, err := c.events.EventsSince(ctx, math.MaxInt64, 1)
		if err != nil {
			return nil, err
		}
		held, _, err := c.read(ctx, max(newest-c.window, 0))
		if err != nil {
			return nil, err
		}
		c.last = newest
		for _, e := range held {
			c.seen[e.ID] = e
			c.last = max(c.last, e.ID)
		}
		c.ready = true
		return nil, nil
	}
	events, newest, err := c.read(ctx, max(c.last-c.window, 0))
	if err != nil {
		return nil, err
	}
	if newest < c.last || c.numberGivenAgain(events) { // the events went back
		clear(c.seen)
		c.last = 0
		if events, _, err = c.read(ctx, 0); err != nil {
			return nil, err
		}
	}
	var fresh []Event
	for _, e := range events {
		if _, ok := c.seen[e.ID]; !ok {
			c.seen[e.ID] = e
			fresh = append(fresh, e)
		}
		c.last = max(c.last, e.ID)
	}
	for id := range c.seen {
		if id <= c.last-c.window {
			delete(c.seen, id)
		}
	}
	return fresh, nil
}

// numberGivenAgain reports whether one of events carries the number of another event read before.
func (c *EventCursor) numberGivenAgain(events []Event) bool {
	for _, e := range events {
		if was, ok := c.seen[e.ID]; ok && !sameEvent(was, e) {
			return true
		}
	}
	return false
}

// sameEvent reports whether a and b are the same event, read twice: every field equal, their times
// as instants. Comparing the whole struct keeps a field added to Event in the comparison.
func sameEvent(a, b Event) bool {
	a.At, b.At = a.At.UTC(), b.At.UTC()
	return a == b
}

// read is every event numbered above after, a page at a time, and the newest number the last page
// reported.
func (c *EventCursor) read(ctx context.Context, after int64) ([]Event, int64, error) {
	var all []Event
	for {
		page, newest, err := c.events.EventsSince(ctx, after, c.page)
		if err != nil {
			return nil, 0, err
		}
		all = append(all, page...)
		if len(page) < c.page {
			return all, newest, nil
		}
		after = page[len(page)-1].ID
	}
}
