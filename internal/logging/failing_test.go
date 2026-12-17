package logging

import (
	"slices"
	"testing"
)

// A failure that repeats is logged once until a success; the next failure after it is logged again.
func TestARepeatedFailureIsLoggedOnceUntilASuccess(t *testing.T) {
	var f Failing
	var logged []bool
	for _, ok := range []bool{false, false, false, true, true, false, false} {
		if ok {
			f.Recovered()
			continue
		}
		logged = append(logged, f.First())
	}
	if want := []bool{true, false, false, true, false}; !slices.Equal(logged, want) {
		t.Errorf("failures logged %v, want %v", logged, want)
	}
}
