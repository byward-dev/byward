package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
)

// call is one store call a background loop made: how long it took and how it ended.
type call struct {
	took time.Duration
	err  error
}

// hungStore is a store that stops answering without closing its connection: each Collect,
// CheckRestore and SweepRateLimits blocks until its context ends, and is recorded. memstore.Hang
// covers store.Store's methods; these two are outside it.
type hungStore struct {
	mu    sync.Mutex
	calls []call
}

func (h *hungStore) hang(ctx context.Context) error {
	start := time.Now()
	<-ctx.Done()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, call{time.Since(start), ctx.Err()})
	return ctx.Err()
}

func (h *hungStore) Collect(ctx context.Context, _ time.Time) error { return h.hang(ctx) }

func (h *hungStore) CheckRestore(ctx context.Context) (bool, int64, error) {
	return false, 0, h.hang(ctx)
}

func (h *hungStore) SweepRateLimits(ctx context.Context) error { return h.hang(ctx) }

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
		every, bound time.Duration
	}{
		{"the collection", func(ctx context.Context, h *hungStore) { collect(ctx, h, discard) }, 5 * time.Minute, time.Minute},
		{"the restore check", func(ctx context.Context, h *hungStore) {
			watchRestore(ctx, h, discard, audit.New(discard, nil, time.Now), "BYWARD_STORE_POSTGRES_DSN_FILE", "host=db.example")
		}, 5 * time.Second, 5 * time.Second},
		{"the shared rate limits' sweep", func(ctx context.Context, h *hungStore) { sweepRateLimits(ctx, h, discard) }, time.Second, 5 * time.Second},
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
				if len(h.calls) < 2 {
					t.Fatalf("%d calls, want the loop to call again after a hung call ended", len(h.calls))
				}
				for i, got := range h.calls[:2] {
					if !errors.Is(got.err, context.DeadlineExceeded) || got.took != c.bound {
						t.Errorf("call %d: %v after %v, want context.DeadlineExceeded after %v", i+1, got.err, got.took, c.bound)
					}
				}
			})
		})
	}
}
