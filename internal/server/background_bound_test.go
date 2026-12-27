package server

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// call is one store call a background loop made: which, how long it took and how it ended.
type call struct {
	method string
	took   time.Duration
	err    error
}

// hungStore is a store that stops answering without closing its connection: each Revocations,
// EventsSince, Collect, FindRestore, StartEpoch and SweepRateLimits blocks until its context ends, and is
// recorded. memstore.Hang covers store.Store's methods; the last two are outside it.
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

func (h *hungStore) EventsSince(ctx context.Context, _ int64, _ int) ([]store.Event, int64, error) {
	return nil, 0, h.hang(ctx, "EventsSince")
}

func (h *hungStore) PublishEvent(context.Context, store.Event) (int64, error) { return 0, nil }

func (h *hungStore) Collect(ctx context.Context, _ time.Time) error { return h.hang(ctx, "Collect") }

func (h *hungStore) FindRestore(ctx context.Context) (int64, bool, error) {
	return 0, false, h.hang(ctx, "FindRestore")
}

func (h *hungStore) StartEpoch(ctx context.Context, _ int64) (bool, int64, error) {
	return false, 0, h.hang(ctx, "StartEpoch")
}

// restoreFound is a hungStore whose FindRestore finds a restore at once, so watchRestore goes on to
// StartEpoch, which hangs.
type restoreFound struct{ *hungStore }

func (restoreFound) FindRestore(context.Context) (int64, bool, error) { return 1, true, nil }

func (h *hungStore) SweepRateLimits(ctx context.Context) error { return h.hang(ctx, "SweepRateLimits") }

func (h *hungStore) Take(context.Context, string, string, float64, float64) (bool, float64, error) {
	return true, 0, nil
}

// Each of the server's background store loops bounds every call it makes (#1180): on a store that
// stops answering, a call ends with context.DeadlineExceeded at the bound and is logged, and the
// loop calls again at a later tick instead of staying on the silent connection. The bounds are literals, so moving
// broker.StoreCallTimeout, collectTimeout or newEpochTimeout fails here. Fake time in the bubble.
func TestEachBackgroundStoreCallEndsAtItsBound(t *testing.T) {
	// Loaded here: a fixture's t.Fatal must not run on c.run's goroutine.
	gatewayCfg := loadNoAuthResources(t, gatewayFile(t, map[string]any{"name": "a", "upstream-url": "http://127.0.0.1:1/mcp"}))
	for _, c := range []struct {
		name         string
		run          func(*testing.T, context.Context, *hungStore, *slog.Logger)
		method       string
		every, bound time.Duration
		logged       string // the failure the loop logs
	}{
		// Through runBackground, which passes the deny list its bound.
		{"the deny list's sync", func(_ *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) {
			runBackground(ctx, h, denylist.New(h, time.Now), log)
		}, "Revocations", 5 * time.Second, 5 * time.Second, "revocation list sync failed"},
		// Through buildMounts, which passes gateway.Follow its bound.
		{"the gateway's reading of the other replicas' changes", func(t *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) {
			_, up, follow, err := buildMounts(ctx, gatewayCfg, make([]*unit, 1), h, log, Observability{})
			if err != nil {
				t.Error(err) // not Fatal: run is on its own goroutine
				return
			}
			defer up.kill()
			follow(ctx)
		}, "EventsSince", 2 * time.Second, 5 * time.Second, "reading the gateway list changes of the other replicas failed"},
		{"the collection", func(_ *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) { collect(ctx, h, log) },
			"Collect", 5 * time.Minute, time.Minute, "removing expired store rows failed"},
		{"the restore check", func(_ *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) {
			watchRestore(ctx, h, log, audit.New(discard, nil, time.Now), "BYWARD_STORE_POSTGRES_DSN_FILE", "host=db.example")
		}, "FindRestore", 5 * time.Second, 5 * time.Second, "checking the store for a restore failed"},
		// Forgetting every consent can take far longer than the read: a bound of 5 s would roll back
		// each try on a large consents table, so the epoch never started.
		{"starting a new epoch after a restore", func(_ *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) {
			watchRestore(ctx, restoreFound{h}, log, audit.New(discard, nil, time.Now), "BYWARD_STORE_POSTGRES_DSN_FILE", "host=db.example")
		}, "StartEpoch", 5 * time.Second, 30 * time.Second, "checking the store for a restore failed"},
		{"the shared rate limits' sweep", func(_ *testing.T, ctx context.Context, h *hungStore, log *slog.Logger) { sweepRateLimits(ctx, h, log) },
			"SweepRateLimits", time.Second, 5 * time.Second, "sweeping the shared rate limits failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &hungStore{}
				var logs logsink.Buffer
				ctx, stop := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); c.run(t, ctx, h, slog.New(slog.NewTextHandler(&logs, nil))) }()
				time.Sleep(2*(c.every+c.bound) + time.Second)
				stop()
				<-done
				if out := logs.String(); !strings.Contains(out, c.logged) || !strings.Contains(out, context.DeadlineExceeded.Error()) {
					t.Errorf("logs %q, want %q with the deadline", out, c.logged)
				}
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
