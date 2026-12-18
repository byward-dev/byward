package sqlite

import (
	"path/filepath"
	"testing"

	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/storetest"
)

// openTemp opens a store in a fresh directory, with the counter file in another one (as it would
// sit next to the keys).
func openTemp(t *testing.T) *Store {
	t.Helper()
	return open(t, t.TempDir(), filepath.Join(t.TempDir(), "store-writes"))
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return openTemp(t) })
}

// The SQLite store has no relay (store.Relay): one replica holds it, and with it every parked call,
// so nothing is relayed. A Relay added here would be one no other replica can reach.
func TestTheStoreHasNoRelay(t *testing.T) {
	if _, ok := any(openTemp(t)).(store.Relay); ok {
		t.Fatal("the SQLite store implements store.Relay; only a store several replicas share does")
	}
}
