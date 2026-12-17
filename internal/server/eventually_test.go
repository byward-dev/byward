package server

import (
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/poll"
)

// eventually polls cond until it holds, or fails after three restore checks and deny-list syncs: long
// enough for any background work of the server, such as a gateway's retries, too.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	poll.Until(t, what, 3*restoreCheckEvery, 100*time.Millisecond, cond)
}
