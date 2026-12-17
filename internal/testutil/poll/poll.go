// Package poll waits in tests for a condition that background work makes true.
package poll

import (
	"testing"
	"time"
)

// Until checks cond every every until it holds, and fails t, naming what, once within has passed
// without it.
func Until(t testing.TB, what string, within, every time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(every)
	}
}
