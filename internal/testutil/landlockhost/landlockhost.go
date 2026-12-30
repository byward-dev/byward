// Package landlockhost decides what a test that needs Landlock does on a host without it.
package landlockhost

import (
	"os"
	"testing"
)

// Require ends the test when err, isolation.ABI's, says the host has no Landlock: it skips, except on
// CI, whose runner has Landlock, so there the isolation tests must run and not pass by skipping. It
// takes the error, not the package, so that the isolation package's own tests can use it.
func Require(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("Landlock is unavailable on this CI runner (%v); this test needs it", err)
	}
	t.Skipf("Landlock is unavailable here: %v", err)
}
