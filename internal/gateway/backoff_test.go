package gateway

import (
	"slices"
	"testing"
	"time"
)

// A backoff's waits double from first up to most, and start from first again after reset.
func TestABackoffDoublesUpToMostAndResets(t *testing.T) {
	b := newBackoff(time.Second, 5*time.Second)
	var got []time.Duration
	for range 5 {
		got = append(got, b.failed())
	}
	b.reset()
	got = append(got, b.failed(), b.failed())
	if want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second, 1 * time.Second, 2 * time.Second}; !slices.Equal(got, want) {
		t.Errorf("waits %v, want %v", got, want)
	}
}
