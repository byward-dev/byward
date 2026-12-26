package server

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/store"
)

// call is one store call a background loop made: which, how long it took and how it ended.
type call struct {
	method string
	took   time.Duration
	err    error
}

// hungStore is a store that stops answering without closing its connection: each Revocations,
// Collect, CheckRestore and SweepRateLimits blocks until its context ends, and is recorded.
// memstore.Hang covers store.Store's methods; the last two are outside it.
type hungStore struct {
	mu    sync.Mutex
	calls []call
}

func (h *hungStore) hang(ctx context.Context, method string) error {
	start := time.Now()
	<-ctx.Done()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, call{method, time.Since(start), ctx.Err()})
	return ctx.Err()
}

// of returns the calls of method.
func (h *hungStore) of(method string) []call {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(h.calls), func(c call) bool { return c.method != method })
}

func (h *hungStore) Revocations(ctx context.Context) ([]store.Revocation, error) {
	return nil, h.hang(ctx, "Revocations")
}

func (h *hungStore) Collect(ctx context.Context, _ time.Time) error { return h.hang(ctx, "Collect") }

func (h *hungStore) CheckRestore(ctx context.Context) (bool, int64, error) {
	return false, 0, h.hang(ctx, "CheckRestore")
}

func (h *hungStore) SweepRateLimits(ctx context.Context) error { return h.hang(ctx, "SweepRateLimits") }

func (h *hungStore) Take(context.Context, string, string, float64, float64) (bool, float64, error) {
	return true, 0, nil
}

// Each of the server's background store loops bounds every call it makes (#1180): on a store that
// stops answering, a call ends with context.DeadlineExceeded at the bound, and the loop calls again
// at a later tick instead of staying on the silent connection. The bounds are literals, so moving
// broker.StoreCallTimeout or collectTimeout fails here. Fake time in the bubble.
func TestEachBackgroundStoreCallEndsAtItsBound(t *testing.T) {
	for _, c := range []struct {
		name         string
		run          func(context.Context, *hungStore)
		method       string
		every, bound time.Duration
	}{
		// Through runBackground, which passes the deny list its bound.
		{"the deny list's sync", func(ctx context.Context, h *hungStore) {
			runBackground(ctx, h, denylist.New(h, time.Now), discard)
		}, "Revocations", 5 * time.Second, 5 * time.Second},
		{"the collection", func(ctx context.Context, h *hungStore) { collect(ctx, h, discard) }, "Collect", 5 * time.Minute, time.Minute},
		{"the restore check", func(ctx context.Context, h *hungStore) {
			watchRestore(ctx, h, discard, audit.New(discard, nil, time.Now), "BYWARD_STORE_POSTGRES_DSN_FILE", "host=db.example")
		}, "CheckRestore", 5 * time.Second, 5 * time.Second},
		{"the shared rate limits' sweep", func(ctx context.Context, h *hungStore) { sweepRateLimits(ctx, h, discard) }, "SweepRateLimits", time.Second, 5 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &hungStore{}
				ctx, stop := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); c.run(ctx, h) }()
				time.Sleep(2*(c.every+c.bound) + time.Second)
				stop()
				<-done
				calls := h.of(c.method)
				if len(calls) < 2 {
					t.Fatalf("%d calls, want the loop to call again after a hung call ended", len(calls))
				}
				for i, got := range calls[:2] {
					if !errors.Is(got.err, context.DeadlineExceeded) || got.took != c.bound {
						t.Errorf("call %d: %v after %v, want context.DeadlineExceeded after %v", i+1, got.err, got.took, c.bound)
					}
				}
			})
		})
	}
}
