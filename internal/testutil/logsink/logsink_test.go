package logsink

import (
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

// Records decodes each JSON line into the caller's type, in order, skipping empty and blank lines.
func TestRecordsDecodesEachLineInOrder(t *testing.T) {
	type rec struct{ Msg string }
	got := Records[rec](t, "{\"msg\":\"a\"}\n\n \t\n{\"msg\":\"b\",\"extra\":1}\n")
	if want := []rec{{"a"}, {"b"}}; !slices.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
}

// A line that is not JSON fails the test, naming the line.
func TestRecordsFailsOnALineThatIsNotJSON(t *testing.T) {
	rep := recordtb.Run(t, func(tb testing.TB) { Records[map[string]any](tb, "{\"msg\":\"a\"}\nnot json\n") })
	if len(rep.Fatals) != 1 || !strings.HasSuffix(rep.Fatals[0], ": not json") {
		t.Fatalf("fatals %q, want one naming the line", rep.Fatals)
	}
}

// A Watch calls do once, after the first matching write has reached the buffer, and keeps every write.
func TestAWatchActsOnceOnTheFirstMatchingWrite(t *testing.T) {
	var w *Watch
	var seen []string
	w = NewWatch(func(p []byte) bool { return strings.Contains(string(p), "ready") }, func() { seen = append(seen, w.String()) })
	for _, line := range []string{"starting\n", "ready 1\n", "ready 2\n"} {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(seen, []string{"starting\nready 1\n"}) || w.String() != "starting\nready 1\nready 2\n" {
		t.Fatalf("do saw %q, buffer %q; want one call after the first match, and every write kept", seen, w.String())
	}
}
