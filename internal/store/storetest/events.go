package storetest

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store"
)

// event is a tools list change of resource for caller ("" for a public list), heard by replica r1.
func event(resource, caller string, at time.Time) store.Event {
	return store.Event{Resource: resource, Caller: caller, Upstream: "a", Kind: "tools", Replica: "r1", At: at}
}

// publish publishes e and returns it as the store holds it, with its number.
func publish(t *testing.T, s store.Store, e store.Event) store.Event {
	t.Helper()
	id, err := s.PublishEvent(ctx, e)
	if err != nil {
		t.Fatalf("PublishEvent(%+v): %v", e, err)
	}
	e.ID = id
	return e
}

// eventsSince is EventsSince's events and newest number, failing the test on an error.
func eventsSince(t *testing.T, s store.Store, after int64, limit int) ([]store.Event, int64) {
	t.Helper()
	events, newest, err := s.EventsSince(ctx, after, limit)
	if err != nil {
		t.Fatalf("EventsSince(%d, %d): %v", after, limit, err)
	}
	return events, newest
}

// eventsEqual compares events, their times as instants; as sameEvent in internal/store/events.go.
func eventsEqual(a, b []store.Event) bool {
	return slices.EqualFunc(a, b, func(x, y store.Event) bool {
		x.At, y.At = x.At.UTC(), y.At.UTC()
		return x == y
	})
}

// Events are numbered in the order they are published and read back whole, lowest number first:
// after a number, up to a limit, with the newest number the store holds. A public list's event has
// no caller; a caller is the gateway's caller key, whose parts a NUL joins, and comes back whole.
func eventsAreNumberedInPublishOrderAndReadBackAfterANumber(t *testing.T, s store.Store) {
	if events, newest := eventsSince(t, s, 0, 10); len(events) != 0 || newest != 0 {
		t.Fatalf("an empty store's events: %v, newest %d; want none, 0", events, newest)
	}
	a := publish(t, s, event("g", "user\x00tid:alice", t0))
	b := publish(t, s, store.Event{Resource: "h", Upstream: "b", Kind: "prompts", Replica: "r2", At: t0.In(otherZone).Add(tick)})
	c := publish(t, s, event("g", `client`+"\x00"+`tid:b\0b\`, t0.Add(2*tick))) // a backslash, and one before a 0, as a subject may hold
	if a.ID >= b.ID || b.ID >= c.ID {
		t.Fatalf("numbers %d, %d, %d; want them growing in publish order", a.ID, b.ID, c.ID)
	}
	for _, tc := range []struct {
		after int64
		limit int
		want  []store.Event
	}{
		{0, 10, []store.Event{a, b, c}},
		{a.ID, 10, []store.Event{b, c}},
		{a.ID, 1, []store.Event{b}},
		{c.ID, 10, nil},
	} {
		if got, newest := eventsSince(t, s, tc.after, tc.limit); !eventsEqual(got, tc.want) || newest != c.ID {
			t.Errorf("EventsSince(%d, %d) = %+v, newest %d; want %+v, newest %d", tc.after, tc.limit, got, newest, tc.want, c.ID)
		}
	}
}

// An event without its resource, its kind or its time is ErrInvalid, and publishes nothing.
func anEventWithoutItsResourceKindOrTimeIsInvalidAndNotPublished(t *testing.T, s store.Store) {
	for _, bad := range []struct {
		name string
		e    store.Event
	}{
		{"no resource", store.Event{Caller: "tid:alice", Upstream: "a", Kind: "tools", Replica: "r1", At: t0}},
		{"no kind", store.Event{Resource: "g", Caller: "tid:alice", Upstream: "a", Replica: "r1", At: t0}},
		{"no time", store.Event{Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools", Replica: "r1"}},
	} {
		if _, err := s.PublishEvent(ctx, bad.e); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("an event with %s: %v, want ErrInvalid", bad.name, err)
		}
	}
	if got, newest := eventsSince(t, s, 0, 10); len(got) != 0 || newest != 0 {
		t.Errorf("events after the invalid ones: %+v, newest %d; want none, 0", got, newest)
	}
}

// Collect drops an event once it is EventRetention old, and keeps a younger one. A number is never
// given twice: once Collect has dropped every event, newest is 0, and the next event is numbered
// above every event before it.
func collectDropsOldEventsAndNumbersNeverGoBack(t *testing.T, s store.Store) {
	old := publish(t, s, event("g", "tid:alice", t0))
	young := publish(t, s, event("g", "tid:alice", t0.Add(time.Minute)))
	must(t, s.Collect(ctx, t0.Add(store.EventRetention-tick)))
	if got, _ := eventsSince(t, s, 0, 10); !eventsEqual(got, []store.Event{old, young}) {
		t.Fatalf("events just before the old one's retention ends: %+v; want both", got)
	}
	must(t, s.Collect(ctx, t0.Add(store.EventRetention)))
	if got, newest := eventsSince(t, s, 0, 10); !eventsEqual(got, []store.Event{young}) || newest != young.ID {
		t.Fatalf("events once the old one's retention ended: %+v, newest %d; want only the young one", got, newest)
	}
	must(t, s.Collect(ctx, t0.Add(time.Minute+store.EventRetention)))
	if got, newest := eventsSince(t, s, 0, 10); len(got) != 0 || newest != 0 {
		t.Fatalf("events once every one is old: %+v, newest %d; want none, 0", got, newest)
	}
	if next := publish(t, s, event("g", "tid:alice", t0.Add(time.Hour))); next.ID <= young.ID {
		t.Errorf("the next event is numbered %d, not above the collected %d", next.ID, young.ID)
	}
}

// Events published at once get one number each.
func concurrentPublishesGetOneNumberEach(t *testing.T, s store.Store) {
	const n = 16
	ids := make([]int64, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			id, err := s.PublishEvent(ctx, event("g", "tid:alice", t0))
			if err != nil {
				t.Errorf("PublishEvent: %v", err)
			}
			ids[i] = id
		})
	}
	wg.Wait()
	slices.Sort(ids)
	if len(slices.Compact(slices.Clone(ids))) != n {
		t.Fatalf("numbers %v; want %d distinct", ids, n)
	}
	if got, _ := eventsSince(t, s, 0, 2*n); len(got) != n {
		t.Fatalf("%d events read, want %d", len(got), n)
	}
}

// A cursor reads each event once: it starts after the events the store holds, reads the ones
// published since, and none of them again. Once the store's events went back (here Collect dropped
// them all; a restore or a crash does the same), it reads every event published after.
func aCursorReadsEachEventOnceAndThosePublishedAfterItsEventsWentBack(t *testing.T, s store.Store) {
	publish(t, s, event("g", "tid:alice", t0))
	c := store.NewEventCursor(s)
	if got, err := c.Next(ctx); err != nil || len(got) != 0 {
		t.Fatalf("a new cursor's first read: %+v, %v; want nothing: it starts after the held events", got, err)
	}
	a := publish(t, s, event("g", "tid:bob", t0.Add(tick)))
	b := publish(t, s, event("h", "", t0.Add(2*tick)))
	if got, err := c.Next(ctx); err != nil || !eventsEqual(got, []store.Event{a, b}) {
		t.Fatalf("after two events: %+v, %v; want them", got, err)
	}
	if got, err := c.Next(ctx); err != nil || len(got) != 0 {
		t.Fatalf("read again: %+v, %v; want nothing", got, err)
	}
	must(t, s.Collect(ctx, t0.Add(time.Hour)))
	if got, err := c.Next(ctx); err != nil || len(got) != 0 {
		t.Fatalf("after the events went back: %+v, %v; want nothing yet", got, err)
	}
	d := publish(t, s, event("g", "tid:alice", t0.Add(2*time.Hour)))
	if got, err := c.Next(ctx); err != nil || !eventsEqual(got, []store.Event{d}) {
		t.Fatalf("an event published after the events went back: %+v, %v; want it", got, err)
	}
}
