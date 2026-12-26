package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/ratelimit"
	"github.com/byward-dev/byward/internal/store/postgres"
)

// maxRateLimitKeys bounds the client addresses each OAuth endpoint tracks (ADR-0018 §8). It also
// bounds the shared budgets' rows (#902): only an address a replica tracks reaches them, never one
// in its overflow bucket, and a row leaves at the sweep after its bucket is full again
// (rateLimitSweepEvery).
const maxRateLimitKeys = 100000

// sharedBudgets is a store whose replicas share the per-address budgets (PostgreSQL, #902); SQLite
// serves one replica, whose memory holds them.
type sharedBudgets interface {
	ratelimit.Counter
	SweepRateLimits(ctx context.Context) error
}

// The PostgreSQL store must keep sharing the budgets: were it to stop matching sharedBudgets, each
// replica would count alone and N replicas allow N times the budget, with no error.
var _ sharedBudgets = (*postgres.Store)(nil)

// rateLimiter is the OAuth endpoints' per-address limiter: each replica's own buckets, then, on a
// store that shares budgets, the shared one too. A shared budget that is slow or down is counted in
// byward_rate_limit_degraded_total for each request and audited at most once a minute.
func rateLimiter(cfg *config.Config, st openedStore, m *metrics.Metrics, rec *audit.Log, now func() time.Time) *ratelimit.Limiter {
	l := ratelimit.New(cfg.OAuthRateLimits, maxRateLimitKeys, now, m.RateLimited)
	if c, ok := st.(sharedBudgets); ok {
		d := &degradedReport{rec: rec, limit: logging.NewLimiter(1, degradedEvery, 1, now)}
		l.Share(c, cfg.RateLimitStoreTimeout, func(endpoint string, err error) {
			m.RateLimitDegraded(endpoint)
			d.report(err)
		})
	}
	return l
}

// degradedEvery is how often a replica audits that the shared budgets were slow or down.
const degradedEvery = time.Minute

// degradedReport audits rate_limit_degraded at most once every degradedEvery, through the audit
// log's own kind of limiter (logging.Limiter).
type degradedReport struct {
	rec   *audit.Log
	limit *logging.Limiter
}

func (d *degradedReport) report(err error) {
	if ok, _ := d.limit.Allow(audit.RateLimitDegraded); !ok {
		return
	}
	reason := "unavailable"
	if errors.Is(err, context.DeadlineExceeded) {
		reason = "timeout"
	}
	d.rec.Record(nil, audit.Event{Name: audit.RateLimitDegraded, Outcome: audit.Failure, Reason: reason})
}

// rateLimitSweepEvery is how often the shared budgets drop the buckets that are full again. A
// replica's own table drops an address once its bucket refills, as soon as 60/budget seconds after a
// single request (1 s at 60 a minute), and a new address can take its place; each such address has a
// row until the sweep after it refills. So the rows of one endpoint from one replica number at most
// 100,000 × (rateLimitSweepEvery + refill) / refill: about 200,000 at the default budgets (#902).
const rateLimitSweepEvery = time.Second

// rateLimitSweep is sweepRateLimits for a store that shares budgets, or nil.
func rateLimitSweep(st openedStore, log *slog.Logger) func(context.Context) {
	sb, ok := st.(sharedBudgets)
	if !ok {
		return nil
	}
	return func(ctx context.Context) { sweepRateLimits(ctx, sb, log) }
}

// sweepRateLimits runs sb.SweepRateLimits every rateLimitSweepEvery, each sweep bounded by
// broker.StoreCallTimeout (#1180), until ctx ends; a failure is
// logged once until a sweep succeeds again (logging.Failing). The loop is watchRestore's (wire_store.go), a second copy.
func sweepRateLimits(ctx context.Context, sb sharedBudgets, log *slog.Logger) {
	t := time.NewTicker(rateLimitSweepEvery)
	defer t.Stop()
	var failing logging.Failing
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sweepCtx, cancel := context.WithTimeout(ctx, broker.StoreCallTimeout)
		err := sb.SweepRateLimits(sweepCtx)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil && failing.First():
			log.ErrorContext(ctx, "sweeping the shared rate limits failed", "error", err.Error())
		case err == nil:
			failing.Recovered()
		}
	}
}
