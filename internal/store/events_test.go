package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

// visibleEvents is an Events whose events become readable when a test commits them, in any order,
// as PostgreSQL makes them readable in the order their inserts commit, not their numbers.
type visibleEvents struct {
	readable []int64 // committed numbers, lowest first
	reads    int     // EventsSince calls
}

func (v *visibleEvents) commit(ids ...int64) {
	v.readable = append(v.readable, ids...)
	slices.Sort(v.readable)
}

// restore makes the store hold exactly ids, as a restore of an older copy or a crash does.
func (v *visibleEvents) restore(ids ...int64) { v.readable = slices.Sorted(slices.Values(ids)) }

func (*visibleEvents) PublishEvent(context.Context, Event) (int64, error) { panic("not used") }

func (v *visibleEvents) EventsSince(_ context.Context, after int64, limit int) ([]Event, int64, error) {
	v.reads++
	var out []Event
	for _, id := range v.readable {
		if id > after && len(out) < limit {
			out = append(out, Event{ID: id, Resource: "g", Kind: "tools", At: time.Unix(id, 0)})
		}
	}
	var newest int64
	if n := len(v.readable); n > 0 {
		newest = v.readable[n-1]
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
// after a later-numbered one's is still read (P5-7), as are events in several pages. A first read
// starts after every event already held, those numbered within the window below the newest too.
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

// An event whose insert commits more than the window of numbers after the highest one read is not
// read: the window bounds how late a commit may be, and how much the cursor reads again each time.
func TestAnEventCommittedLaterThanTheWindowIsNotRead(t *testing.T) {
	v := &visibleEvents{}
	cur := NewEventCursor(v)
	next(t, cur)
	v.commit(seq(2, eventWindow+2)...)
	if got := next(t, cur); len(got) != eventWindow+1 {
		t.Fatalf("read %d events, want %d", len(got), eventWindow+1)
	}
	v.commit(1)
	if got := next(t, cur); len(got) != 0 {
		t.Errorf("event 1, committed %d numbers late: read %v, want nothing", eventWindow+1, got)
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

// seq is from to to, inclusive.
func seq(from, to int64) []int64 {
	var out []int64
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}
