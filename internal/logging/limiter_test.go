package logging

import (
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

func TestLimiterAllowsABurstPerSourceThenReportsTheSuppressedCount(t *testing.T) {
	c := fakeclock.New(time.Unix(1_800_000_000, 0))
	l := NewLimiter(2, time.Minute, 100, c.Now)
	for i, want := range []bool{true, true, false, false, false} {
		if ok, n := l.Allow("192.0.2.1"); ok != want || n != 0 {
			t.Fatalf("event %d: ok=%v suppressed=%d, want ok=%v suppressed=0", i, ok, n, want)
		}
	}
	if ok, _ := l.Allow("192.0.2.2"); !ok {
		t.Fatal("another source was limited by the first one")
	}
	c.Advance(time.Minute)
	if ok, n := l.Allow("192.0.2.1"); !ok || n != 3 {
		t.Fatalf("after the window: ok=%v suppressed=%d, want true and 3", ok, n)
	}
	if ok, n := l.Allow("192.0.2.1"); !ok || n != 0 {
		t.Fatalf("the suppressed count was reported twice: ok=%v suppressed=%d", ok, n)
	}
}

// The table never grows past maxKeys: while it is full, new sources share one overflow entry with
// the same limit, whose next event reports what it suppressed; once the table has room again, the
// next new source reports it. A full table is summarised, not silent (#904).
func TestAFullTableSharesOneOverflowEntry(t *testing.T) {
	c := fakeclock.New(time.Unix(1_800_000_000, 0))
	l := NewLimiter(1, time.Minute, 2, c.Now)
	steps := []struct {
		source     string
		advance    time.Duration
		ok         bool
		suppressed int
	}{
		{source: "a", ok: true},
		{source: "b", ok: true},
		{source: "c", advance: 10 * time.Second, ok: true}, // the table is full: c takes the overflow entry's one event
		{source: "d", ok: false},                           // d shares it, and is counted
		{source: "e", ok: false},
		{source: "a", advance: 50 * time.Second, ok: true}, // a and b start new windows, so the table stays full
		{source: "b", ok: true},
		{source: "f", advance: 10 * time.Second, ok: true, suppressed: 2}, // the overflow entry's next window reports d and e
		{source: "g", ok: false},
		{source: "h", advance: time.Minute, ok: true, suppressed: 1}, // a and b are dropped: h is tracked and reports g
		{source: "h", ok: false},
	}
	for i, st := range steps {
		c.Advance(st.advance)
		if ok, n := l.Allow(st.source); ok != st.ok || n != st.suppressed {
			t.Fatalf("step %d (%s): ok=%v suppressed=%d, want ok=%v suppressed=%d", i, st.source, ok, n, st.ok, st.suppressed)
		}
	}
}

// A source dropped from a full table hands its unreported count on: the next new source reports it,
// once (#904).
func TestADroppedSourcesCountIsReportedByTheNextNewSource(t *testing.T) {
	c := fakeclock.New(time.Unix(1_800_000_000, 0))
	l := NewLimiter(1, time.Minute, 1, c.Now)
	l.Allow("a")
	l.Allow("a")
	l.Allow("a") // a has 2 unreported
	c.Advance(time.Minute)
	if ok, n := l.Allow("b"); !ok || n != 2 {
		t.Fatalf("b: ok=%v suppressed=%d, want a's ended window dropped, b tracked, reporting a's 2", ok, n)
	}
	if ok, n := l.Allow("c"); !ok || n != 0 {
		t.Fatalf("c: ok=%v suppressed=%d, want the overflow entry's event, a's count already reported", ok, n)
	}
}

// Every dropped source's count is added to the overflow entry, none overwritten (#904).
func TestDroppedSourcesCountsAddUpInTheOverflowEntry(t *testing.T) {
	c := fakeclock.New(time.Unix(1_800_000_000, 0))
	l := NewLimiter(1, time.Minute, 2, c.Now)
	for _, src := range []string{"a", "a", "a", "b", "b"} { // a has 2 unreported, b has 1
		l.Allow(src)
	}
	c.Advance(time.Minute)
	if ok, n := l.Allow("c"); !ok || n != 3 { // the sweep drops a and b
		t.Fatalf("c: ok=%v suppressed=%d, want c tracked, reporting a's 2 and b's 1", ok, n)
	}
}

// A full table is swept at most once per window, so a flood of new sources does not scan it on
// every event (#904; as internal/ratelimit's sweep).
func TestAFullTableIsSweptAtMostOncePerWindow(t *testing.T) {
	c := fakeclock.New(time.Unix(1_800_000_000, 0))
	l := NewLimiter(1, time.Minute, 1, c.Now)
	l.Allow("a")
	c.Advance(30 * time.Second)
	if ok, _ := l.Allow("b"); !ok { // swept: a's window is open, so b takes the overflow entry
		t.Fatal("b: want the overflow entry's event")
	}
	c.Advance(31 * time.Second) // a's window has ended, but b's sweep was only 31s ago
	if ok, _ := l.Allow("c"); ok {
		t.Fatal("c: the table was swept again within a window; want c to share the spent overflow entry")
	}
	c.Advance(29 * time.Second) // a window since b's sweep
	if ok, n := l.Allow("d"); !ok || n != 1 {
		t.Fatalf("d: ok=%v suppressed=%d; want a dropped by the next sweep, d tracked, reporting c", ok, n)
	}
	if ok, n := l.Allow("e"); !ok || n != 0 { // d took a table slot, not the overflow entry's event
		t.Fatalf("e: ok=%v suppressed=%d; want the overflow entry's event in its next window", ok, n)
	}
}
