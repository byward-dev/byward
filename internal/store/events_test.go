package store

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

// visibleEvents is an Events whose events become readable when a test commits them, in any order,
// as PostgreSQL makes them readable in the order their inserts commit, not their numbers.
type visibleEvents struct {
	readable []Event // committed events, lowest number first
	restores int     // how many times the events went back; an event given a number again is published later
	reads    int     // EventsSince calls
	fail     error   // what EventsSince returns while set: at every call, or only at call failCall
	failCall int
}

func (v *visibleEvents) commit(ids ...int64) {
	for _, id := range ids {
		at := time.Unix(id, 0).Add(time.Duration(v.restores) * time.Hour)
		v.readable = append(v.readable, Event{ID: id, Resource: "g", Kind: "tools", Replica: "r1", At: at})
	}
	slices.SortFunc(v.readable, func(a, b Event) int { return cmp.Compare(a.ID, b.ID) })
}

// restore makes the store hold exactly the events numbered ids, as they were, as a restore of an
// older copy or a crash does. Events committed after it carry numbers given before.
func (v *visibleEvents) restore(ids ...int64) {
	v.readable = slices.DeleteFunc(v.readable, func(e Event) bool { return !slices.Contains(ids, e.ID) })
	v.restores++
}

func (*visibleEvents) PublishEvent(context.Context, Event) (int64, error) { panic("not used") }

func (v *visibleEvents) EventsSince(_ context.Context, after int64, limit int) ([]Event, int64, error) {
	v.reads++
	if v.fail != nil && (v.failCall == 0 || v.reads == v.failCall) {
		return nil, 0, v.fail
	}
	var out []Event
	for _, e := range v.readable {
		if e.ID > after && len(out) < limit {
			out = append(out, e)
		}
	}
	var newest int64
	if n := len(v.readable); n > 0 {
		newest = v.readable[n-1].ID
	}
	return out, newest, nil
}

// ids are the numbers of events.
func ids(events []Event) []int64 {
	var out []int64
	for _, e := range events {
		out = append(out, e.ID)
	}
	return out
}

// next is c.Next's numbers, failing the test on an error.
func next(t *testing.T, c *EventCursor) []int64 {
	t.Helper()
	got, err := c.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ids(got)
}

// The cursor reads each event once, in the order events become readable: one whose insert committed
// after a later-numbered one's is still read (P5-7), as are events in several pages.
func TestTheCursorReadsEachEventOnceInTheOrderTheyCommit(t *testing.T) {
	for _, c := range []struct {
		name  string
		steps [][]int64 // commits before each Next
		want  [][]int64 // what each Next returns
	}{
		{"in order", [][]int64{{1, 2}, {3}, {}}, [][]int64{{1, 2}, {3}, nil}},
		{"a later number commits first", [][]int64{{2}, {1}, {}}, [][]int64{{2}, {1}, nil}},
		{"a gap filled two reads later", [][]int64{{1, 3}, {4}, {2}}, [][]int64{{1, 3}, {4}, {2}}},
		{"more than a page", [][]int64{seq(1, 1200)}, [][]int64{seq(1, 1200)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := &visibleEvents{}
			cur := NewEventCursor(v)
			if got := next(t, cur); len(got) != 0 {
				t.Fatalf("the first read of an empty store: %v, want nothing", got)
			}
			for i, step := range c.steps {
				v.commit(step...)
				if got := next(t, cur); !slices.Equal(got, c.want[i]) {
					t.Errorf("read %d: %v, want %v", i+1, got, c.want[i])
				}
			}
		})
	}
}

// A new cursor reads nothing the store already holds, including an event that committed late
// within the window below the newest: it was published before the cursor began. An event committed
// late after that is still read.
func TestANewCursorStartsAfterEveryHeldEvent(t *testing.T) {
	v := &visibleEvents{}
	v.commit(1, 2, 4)
	cur := NewEventCursor(v)
	if got := next(t, cur); len(got) != 0 {
		t.Fatalf("the first read: %v, want nothing", got)
	}
	if got := next(t, cur); len(got) != 0 {
		t.Fatalf("the second read: %v, want nothing: every held event was read at the first", got)
	}
	v.commit(3, 5)
	if got := next(t, cur); !slices.Equal(got, []int64{3, 5}) {
		t.Fatalf("after 3 committed late and 5: %v, want both", got)
	}
}

// An event whose insert commits up to 999 numbers below the highest one read is still read, and one
// further below is not: the window of 1000 numbers (ADR-0036 §10) bounds how late a commit may be,
// and how much the cursor reads again each time.
func TestAnEventCommittedWithinTheWindowIsReadAndOneFurtherBelowIsNot(t *testing.T) {
	for _, c := range []struct {
		name    string
		highest int64 // events 2 to highest commit first, then 1
		want    []int64
	}{
		{"999 numbers below the highest", 1000, []int64{1}},
		{"1000 numbers below the highest", 1001, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := &visibleEvents{}
			cur := NewEventCursor(v)
			next(t, cur)
			v.commit(seq(2, c.highest)...)
			if got := next(t, cur); len(got) != int(c.highest-1) {
				t.Fatalf("read %d events, want %d", len(got), c.highest-1)
			}
			v.commit(1)
			if got := next(t, cur); !slices.Equal(got, c.want) {
				t.Errorf("event 1, committed after %d: read %v, want %v", c.highest, got, c.want)
			}
		})
	}
}

// When the store's newest number is below the highest read, its events went back (a restore of an
// older copy, or a crash): the cursor reads every event the store holds, and then each new one, so
// none published after is lost, though it tells again of events it read before the restore.
func TestACursorWhoseEventsWentBackReadsEveryHeldEventThenTheNewOnes(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(1, 2, 3, 4, 5)
	next(t, cur)
	v.restore(1, 2, 3) // the copy was taken after event 3
	if got := next(t, cur); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Fatalf("after the restore: %v, want the held 1 to 3 again", got)
	}
	v.commit(4) // a number given again after the restore, for a new event
	if got := next(t, cur); !slices.Equal(got, []int64{4}) {
		t.Fatalf("the new event 4: %v, want it", got)
	}
	v.restore() // a crash emptied the events
	if got := next(t, cur); len(got) != 0 {
		t.Fatalf("after the crash: %v, want nothing", got)
	}
	v.commit(1)
	if got := next(t, cur); !slices.Equal(got, []int64{1}) {
		t.Fatalf("the first event after the crash: %v, want it", got)
	}
}

// When events published after a restore have brought the newest number back up to the highest one
// the cursor read, before it reads, under numbers it read, the newest number is not below the
// highest read; a number that now holds another event tells it the events went back. It reads every
// held event again, and none of the new events is lost.
func TestACursorReadsEveryHeldEventWhenARestoreIsOvertakenBeforeItReads(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(1, 2, 3, 4, 5)
	next(t, cur)
	v.restore(1, 2, 3)
	v.commit(4, 5, 6) // new events, two of them under numbers read before
	if got := next(t, cur); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("after the restore and three new events: %v, want every held event, the new 4 to 6 too", got)
	}
	if got := next(t, cur); len(got) != 0 {
		t.Fatalf("the next read: %v, want nothing", got)
	}
}

// A restore of a store whose numbers have run far past the window, to a copy holding only its first
// events, gives back those events: the cursor reads every held event from the lowest number, not only
// the window below its last.
func TestACursorRestoredFarBelowItsWindowReadsEveryHeldEvent(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(seq(1, 3000)...)
	next(t, cur)
	v.restore(1, 2)
	if got := next(t, cur); !slices.Equal(got, []int64{1, 2}) {
		t.Fatalf("after the restore: %v, want the held 1 and 2", got)
	}
}

// A cursor remembers only the events within its window of 1000 numbers below the highest it read,
// however many it read: what it keeps does not grow with a replica's life.
func TestACursorRemembersOnlyTheEventsWithinItsWindow(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(seq(1, 3000)...)
	next(t, cur)
	if len(cur.seen) != 1000 {
		t.Errorf("after 3000 events the cursor remembers %d, want the window's 1000", len(cur.seen))
	}
}

// A backlog of 1100 events is read a page of 500 at a time, each page after the last one's highest
// number: three reads (a page of 600 would take two).
func TestACursorReadsABacklogAPageAtATime(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(seq(1, 1100)...)
	v.reads = 0
	if got := next(t, cur); !slices.Equal(got, seq(1, 1100)) {
		t.Fatalf("read %d events, want 1 to 1100 in order", len(got))
	}
	if v.reads != 3 {
		t.Errorf("%d reads of the store, want 3", v.reads)
	}
}

// The same event read again is the same, its time compared as an instant whatever its zone, and an
// event given the number of another one read before is not.
func TestAnEventReadAgainIsTheSameAndOneGivenItsNumberAgainIsNot(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	read := Event{ID: 4, Resource: "g", Caller: "tid:alice", Upstream: "a", Kind: "tools", Replica: "r1", At: at}
	for _, c := range []struct {
		name  string
		again func(Event) Event
		same  bool
	}{
		{"the same event, its time in another zone", func(e Event) Event { e.At = e.At.In(time.FixedZone("UTC+5:45", 5*3600+45*60)); return e }, true},
		{"published later", func(e Event) Event { e.At = e.At.Add(time.Microsecond); return e }, false},
		{"by another replica", func(e Event) Event { e.Replica = "r2"; return e }, false},
		{"for another caller", func(e Event) Event { e.Caller = "tid:bob"; return e }, false},
		{"for another resource", func(e Event) Event { e.Resource = "h"; return e }, false},
		{"for another upstream", func(e Event) Event { e.Upstream = "b"; return e }, false},
		{"of another list", func(e Event) Event { e.Kind = "prompts"; return e }, false},
	} {
		if got := sameEvent(read, c.again(read)); got != c.same {
			t.Errorf("%s: same event %v, want %v", c.name, got, c.same)
		}
	}
}

// A failed read of the store is Next's error, at the first read and at a later one, and loses no
// event: the next read returns the events the failed one did not. After a failed first read, the
// next one still starts after the events the store held.
func TestACursorReturnsAFailedReadAndLosesNoEvent(t *testing.T) {
	failed := errors.New("the store is unreachable")
	v := &visibleEvents{fail: failed}
	v.commit(10)
	cur := NewEventCursor(v)
	if _, err := cur.Next(context.Background()); !errors.Is(err, failed) {
		t.Fatalf("the first read: %v, want the store's error", err)
	}
	v.fail = nil
	if got := next(t, cur); len(got) != 0 {
		t.Fatalf("the first read after the failed one: %v, want nothing: event 10 was held before", got)
	}
	v.commit(11, 12)
	v.fail = failed
	if _, err := cur.Next(context.Background()); !errors.Is(err, failed) {
		t.Fatalf("a later read: %v, want the store's error", err)
	}
	v.fail = nil
	if got := next(t, cur); !slices.Equal(got, []int64{11, 12}) {
		t.Fatalf("after the failed read: %v, want 11 and 12", got)
	}
}

// A failed read after one that succeeded within the same Next is its error too, and costs neither an
// event nor a repeated one: the window read of a cursor's first Next, after it found the newest
// number, and the read from the lowest number after the events went back.
func TestACursorReturnsAFailedReadWithinANextAndLosesNoEvent(t *testing.T) {
	failed := errors.New("the store is unreachable")
	t.Run("the window read of the first Next", func(t *testing.T) {
		v := &visibleEvents{}
		v.commit(10)
		cur := NewEventCursor(v)
		v.fail, v.failCall = failed, 2
		if _, err := cur.Next(context.Background()); !errors.Is(err, failed) {
			t.Fatalf("the first Next: %v, want the store's error", err)
		}
		v.fail = nil
		if got := next(t, cur); len(got) != 0 {
			t.Fatalf("the next read: %v, want nothing: event 10 was held before", got)
		}
		v.commit(11)
		if got := next(t, cur); !slices.Equal(got, []int64{11}) {
			t.Fatalf("after event 11: %v, want it", got)
		}
	})
	t.Run("the read from the lowest number after the events went back", func(t *testing.T) {
		v := &visibleEvents{}
		cur := NewEventCursor(v)
		next(t, cur)
		v.commit(1, 2, 3)
		next(t, cur)
		v.restore(1, 2)
		v.reads = 0
		v.fail, v.failCall = failed, 2
		if _, err := cur.Next(context.Background()); !errors.Is(err, failed) {
			t.Fatalf("the Next after the restore: %v, want the store's error", err)
		}
		v.fail = nil
		if got := next(t, cur); !slices.Equal(got, []int64{1, 2}) {
			t.Fatalf("the next read: %v, want the held 1 and 2", got)
		}
	})
}

// A restore that takes away only the highest event read is found at the next read: the newest number
// is one below it.
func TestACursorFindsARestoreThatTookAwayOnlyTheHighestEvent(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(1, 2, 3)
	next(t, cur)
	v.restore(1, 2)
	if got := next(t, cur); !slices.Equal(got, []int64{1, 2}) {
		t.Fatalf("after the restore: %v, want the held 1 and 2", got)
	}
}

// Every field of Event compares by value under ==, which sameEvent and eventsEqual use after setting
// At to UTC: a pointer, an interface or a second time would compare by identity or with its zone,
// and every event read again would look like another one, resetting the cursor at each read.
func TestEveryFieldOfAnEventComparesByValue(t *testing.T) {
	for f := range reflect.TypeFor[Event]().Fields() {
		switch {
		case f.Type.Kind() == reflect.String, f.Type.Kind() == reflect.Int64:
		case f.Name == "At":
		default:
			t.Errorf("Event.%s is a %s: normalise it in sameEvent and eventsEqual, then allow it here", f.Name, f.Type)
		}
	}
}

// seq is from to to, inclusive.
func seq(from, to int64) []int64 {
	var out []int64
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}
