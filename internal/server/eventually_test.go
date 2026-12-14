package server

import (
	"testing"
	"time"
)

// eventually polls cond until it holds, or fails after three restore checks and deny-list syncs: long
// enough for any background work of the server, such as a gateway's retries, too.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * restoreCheckEvery)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
