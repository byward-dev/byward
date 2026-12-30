package ssedata

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

// The data lines' values come in order, other lines are passed over, and the end of the stream
// is told; a stream that sends nothing in time fails the test, naming what was waited for.
func TestReadGivesEachDataLineAndNextTellsTheEndOrFails(t *testing.T) {
	data := Read(strings.NewReader("event: message\ndata: one\n\n: comment\ndata: two\n\n"))
	var got []string
	for {
		d, ok := Next(t, data, "event", time.Second)
		if !ok {
			break
		}
		got = append(got, d)
	}
	if !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("read %q, want one and two", got)
	}
	rep := recordtb.Run(t, func(tb testing.TB) { Next(tb, make(chan string), "event", 10*time.Millisecond) })
	if !slices.Equal(rep.Fatals, []string{"no event within 10ms"}) {
		t.Errorf("reported %+v, want one fatal naming what was waited for", rep)
	}
}

// Only an event with empty data is a priming event: a message, or the stream's end, in its place fails the test.
func TestPrimedTakesOnlyAnEmptyFirstEvent(t *testing.T) {
	for stream, fatals := range map[string]int{"id: 1\ndata: \n\n": 0, "data: x\n\n": 1, "": 1} {
		rep := recordtb.Run(t, func(tb testing.TB) { Primed(tb, Read(strings.NewReader(stream)), time.Second) })
		if len(rep.Fatals) != fatals {
			t.Errorf("%q reported %+v, want %d fatals", stream, rep, fatals)
		}
	}
}
