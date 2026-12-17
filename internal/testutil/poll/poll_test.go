package poll

import (
	"slices"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

// Until returns once cond holds, and fails the test, naming what, when it never does.
func TestUntilReturnsOnceTheConditionHoldsAndFailsWhenItNeverDoes(t *testing.T) {
	n := 0
	Until(t, "a third check", time.Second, time.Millisecond, func() bool { n++; return n == 3 })
	if n != 3 {
		t.Errorf("%d checks, want 3", n)
	}
	rep := recordtb.Run(t, func(tb testing.TB) {
		Until(tb, "nothing", 10*time.Millisecond, time.Millisecond, func() bool { return false })
	})
	if len(rep.Errors) > 0 || !slices.Equal(rep.Fatals, []string{"timed out waiting for nothing"}) {
		t.Errorf("reported %+v, want one fatal naming what was waited for", rep)
	}
}
