package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/ratelimit"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// sharingStore is a store whose replicas share the budgets: Take answers from take, and
// SweepRateLimits counts its calls and answers sweep(n) for the nth. Nothing else of the store is used. The
// ratelimit package's fakeCounter is the other fake Counter (shared_test.go).
type sharingStore struct {
	openedStore
	take  func(ctx context.Context) error
	mu    sync.Mutex
	swept int
	sweep func(n int) error
}

func (s *sharingStore) Take(ctx context.Context, _, _ string, _, _ float64) (bool, float64, error) {
	return true, 0, s.take(ctx)
}

func (s *sharingStore) SweepRateLimits(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swept++
	return s.sweep(s.swept)
}

// A shared budget that fails is counted for every request that fell back, by endpoint, and audited
// at most once a minute, with timeout for a deadline and unavailable for anything else; the
// request keeps the replica's own decision, and the timeout given is the configured one (#902).
func TestADegradedSharedBudgetIsCountedPerRequestAndAuditedOnceAMinute(t *testing.T) {
	var logs logsink.Buffer
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var gotTimeout time.Duration
	failure := context.DeadlineExceeded
	st := &sharingStore{take: func(ctx context.Context) error {
		dl, _ := ctx.Deadline()
		gotTimeout = time.Until(dl)
		return failure
	}}
	m := metrics.New()
	cfg := &config.Config{OAuthRateLimits: map[string]int{ratelimit.Token: 60}, RateLimitStoreTimeout: 750 * time.Millisecond}
	l := rateLimiter(cfg, st, m, audit.New(slog.New(slog.NewJSONHandler(&logs, nil)), nil, clock), clock)
	allow := func(ip string) {
		t.Helper()
		if ok, _, err := l.Allow(context.Background(), ratelimit.Token, ip); !ok || !errors.Is(err, failure) {
			t.Fatalf("Allow: ok %v, err %v; want the local decision and the store's error", ok, err)
		}
	}
	allow("192.0.2.1")
	allow("192.0.2.2")
	now = now.Add(59 * time.Second)
	allow("192.0.2.3")
	failure = errors.New("connection refused")
	now = now.Add(time.Second)
	allow("192.0.2.4")
	if gotTimeout > 750*time.Millisecond || gotTimeout < 650*time.Millisecond {
		t.Errorf("the store had %v; want the configured 750ms", gotTimeout)
	}
	out := logs.String()
	timeout, unavailable := strings.Index(out, `"reason":"timeout"`), strings.Index(out, `"reason":"unavailable"`)
	if n := strings.Count(out, `"event":"rate_limit_degraded"`); n != 2 || strings.Count(out, `"outcome":"failure"`) != 2 || timeout < 0 || unavailable < timeout {
		t.Errorf("want two rate_limit_degraded records a minute apart, timeout then unavailable\n%s", out)
	}
	if scraped := scrapeMetrics(t, m); !strings.Contains(scraped, `byward_rate_limit_degraded_total{endpoint="token"} 4`) {
		t.Errorf("want 4 degraded token requests counted\n%s", scraped)
	}
}

// The shared budgets are swept at once and then every second, and a failing sweep is logged once per run of failures:
// failing, then sweeping again, then failing is logged twice. A store that shares nothing gets no
// sweep (#902).
func TestTheSharedBudgetsAreSweptEverySecond(t *testing.T) {
	if rateLimitSweep(nil, slog.New(slog.NewTextHandler(io.Discard, nil))) != nil {
		t.Fatal("a store that shares no budgets got a sweep")
	}
	synctest.Test(t, func(t *testing.T) {
		var logs logsink.Buffer
		down := errors.New("store down")
		st := &sharingStore{sweep: func(n int) error { // fails, sweeps at 4 to 6, fails again
			if n >= 4 && n <= 6 {
				return nil
			}
			return down
		}}
		sweep := rateLimitSweep(st, slog.New(slog.NewJSONHandler(&logs, nil)))
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			sweep(ctx)
		}()
		time.Sleep(10*time.Second + 500*time.Millisecond)
		stop()
		<-done
		if st.swept != 11 {
			t.Errorf("%d sweeps in 10.5 s; want 11, one at once and one a second", st.swept)
		}
		if n := strings.Count(logs.String(), "sweeping the shared rate limits failed"); n != 2 {
			t.Errorf("%d failure logs for two runs of failures; want 2\n%s", n, logs.String())
		}
	})
}
