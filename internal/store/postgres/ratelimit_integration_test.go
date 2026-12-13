//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/ratelimit/ratelimittest"
)

// The shared bucket answers the case table the in-memory limiter answers (#902).
func theSharedBucketAnswersTheSharedCases(t *testing.T, srv *server) {
	s, _ := srv.open(t)
	ratelimittest.Run(t, func(t *testing.T) ratelimittest.Take {
		return func(at time.Time, key string, perMinute, burst float64) (bool, float64) {
			ok, tokens, err := s.take(ctx, "token", key, perMinute, burst, &at)
			must(t, err)
			return ok, tokens
		}
	})
}

// Two replicas taking one key at once lose no count: exactly the burst is let through, with no
// retries and no error, at READ COMMITTED.
func concurrentTakesOnTwoReplicasLoseNoCount(t *testing.T, srv *server) {
	a, db := srv.open(t)
	takeConcurrently(t, a, srv.openOn(t, db))
}

// takeConcurrently takes 80 tokens at once from one bucket of burst 20, alternating between a and b
// as two replicas would, and fails unless exactly 20 are let through with no error.
func takeConcurrently(t *testing.T, a, b *Store) {
	t.Helper()
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) // one instant: nothing refills
	var allowed atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, 80)
	for i := range 80 {
		s := []*Store{a, b}[i%2]
		wg.Go(func() {
			ok, _, err := s.take(ctx, "token", "192.0.2.1", 60, 20, &at)
			if err != nil {
				errs <- err
			}
			if ok {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := allowed.Load(); n != 20 {
		t.Fatalf("%d of 80 concurrent takes let through; want the burst, 20", n)
	}
}

// The sweep drops the buckets that are full again and keeps the others, to the second: at one token
// a minute, a bucket emptied 61 s ago is full, one emptied 30 s ago is not, whether it was new or
// refilled when it was emptied. A sweep that dropped a draining bucket would reset its budget.
func theSweepDropsOnlyFullBuckets(t *testing.T, srv *server) {
	s, db := srv.open(t)
	var now time.Time
	must(t, srv.conn(t, db).QueryRow(ctx, "SELECT now()").Scan(&now))
	at := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	for _, tk := range []struct {
		key string
		at  time.Duration
	}{
		{"full", -61 * time.Second},
		{"draining", -30 * time.Second},                                               // new when emptied
		{"draining-again", -100 * time.Second}, {"draining-again", -30 * time.Second}, // refilled, then emptied
	} {
		ok, _, err := s.take(ctx, "token", tk.key, 1, 1, at(tk.at))
		must(t, err)
		if !ok {
			t.Fatalf("take %s at %v refused; want each take let through", tk.key, tk.at)
		}
	}
	must(t, s.SweepRateLimits(ctx))
	var left [][]byte
	rows, err := srv.conn(t, db).Query(ctx, "SELECT hash FROM rate_limits")
	must(t, err)
	for rows.Next() {
		var h []byte
		must(t, rows.Scan(&h))
		left = append(left, h)
	}
	must(t, rows.Err())
	draining, again := rateLimitHash("token", "draining"), rateLimitHash("token", "draining-again")
	if len(left) != 2 || !slices.ContainsFunc(left, func(h []byte) bool { return bytes.Equal(h, draining[:]) }) ||
		!slices.ContainsFunc(left, func(h []byte) bool { return bytes.Equal(h, again[:]) }) {
		t.Fatalf("%d rows left after the sweep; want only the two draining buckets", len(left))
	}
}

// A take runs at READ COMMITTED even where the database's default is SERIALIZABLE: concurrent takes
// of one bucket on two replicas still let the burst through, every one, with no serialization
// failure (which would fall back to each replica's own budget).
func takesRunAtReadCommittedWhateverTheDefault(t *testing.T, srv *server) {
	_, db := srv.open(t)
	const serializable = "options=-c%20default_transaction_isolation%3Dserializable"
	a, b := srv.openOn(t, db, serializable), srv.openOn(t, db, serializable)
	var isolation string
	must(t, a.pool.QueryRow(ctx, "SELECT current_setting('transaction_isolation')").Scan(&isolation))
	if isolation != "serializable" {
		t.Fatalf("default isolation %q; want serializable", isolation)
	}
	takeConcurrently(t, a, b)
}

// The table is UNLOGGED, and it keeps a hash of the endpoint and address, never the address.
func theTableIsUnloggedAndKeepsNoAddress(t *testing.T, srv *server) {
	s, db := srv.open(t)
	_, _, err := s.Take(ctx, "authorize", "198.51.100.7", 30, 30)
	must(t, err)
	c := srv.conn(t, db)
	var persistence string
	must(t, c.QueryRow(ctx, "SELECT relpersistence FROM pg_class WHERE relname = 'rate_limits'").Scan(&persistence))
	if persistence != "u" {
		t.Errorf("rate_limits persistence %q; want u (UNLOGGED)", persistence)
	}
	var row string
	must(t, c.QueryRow(ctx, "SELECT r::text FROM rate_limits r").Scan(&row))
	const want = "e91f4a77f81fda3f9f15129fd96499c32380ee806304b74007031e8d0b22588f" // SHA-256 of "authorize\x00198.51.100.7"
	if bytes.Contains([]byte(row), []byte("198.51.100.7")) || !bytes.Contains([]byte(row), []byte(want)) {
		t.Fatalf("row %s; want the hash %s and no address", row, want)
	}
}

// A take's deadline covers both waits the replica can meet: for a connection from a pool that has
// none free, and for a row another transaction holds. Past it the take returns DeadlineExceeded at
// once, so the limiter applies the replica's own budget (#902).
func aTakesDeadlineCoversThePoolAndTheQuery(t *testing.T, srv *server) {
	const deadline = 100 * time.Millisecond
	takeWithin := func(t *testing.T, s *Store) {
		t.Helper()
		c, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		start := time.Now()
		_, _, err := s.Take(c, "token", "192.0.2.9", 60, 60)
		if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took > 10*deadline {
			t.Fatalf("take: %v after %v; want DeadlineExceeded within %v", err, took, 10*deadline)
		}
	}
	t.Run("no free connection", func(t *testing.T) {
		_, db := srv.open(t)
		s := srv.openOn(t, db, "pool_max_conns=1")
		held, err := s.pool.Acquire(ctx)
		must(t, err)
		defer held.Release()
		takeWithin(t, s)
	})
	t.Run("a locked row", func(t *testing.T) {
		s, db := srv.open(t)
		_, _, err := s.Take(ctx, "token", "192.0.2.9", 60, 60)
		must(t, err)
		tx, err := srv.conn(t, db).Begin(ctx)
		must(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		h := rateLimitHash("token", "192.0.2.9")
		_, err = tx.Exec(ctx, "SELECT 1 FROM rate_limits WHERE hash = $1 FOR UPDATE", h[:])
		must(t, err)
		takeWithin(t, s)
	})
}

// The sweep deletes in passes of at most a batch, each its own transaction, and runs another pass
// at once after a full one; a replica that finds another sweeping skips (#902).
func theSweepDeletesInBatchesAndSkipsWhileAnotherSweeps(t *testing.T, srv *server) {
	s, db := srv.open(t)
	long := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 7 {
		_, _, err := s.take(ctx, "token", fmt.Sprint("full-", i), 60, 1, &long)
		must(t, err)
	}
	count := func() (n int) {
		must(t, srv.conn(t, db).QueryRow(ctx, "SELECT count(*) FROM rate_limits").Scan(&n))
		return n
	}
	tx, err := srv.conn(t, db).Begin(ctx)
	must(t, err)
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", sweepLock)
	must(t, err)
	passes, err := s.sweepRateLimits(ctx, 3)
	must(t, err)
	if passes != 1 || count() != 7 {
		t.Fatalf("while another replica sweeps: %d passes, %d rows; want 1 pass that deletes nothing, 7 rows", passes, count())
	}
	must(t, tx.Rollback(ctx))
	passes, err = s.sweepRateLimits(ctx, 3)
	must(t, err)
	if passes != 3 || count() != 0 {
		t.Fatalf("%d passes, %d rows left; want 3 passes (3, 3, then 1 row) and none left", passes, count())
	}
	if sweepBatch != 10000 {
		t.Fatalf("sweepBatch %d; want 10000 rows a pass", sweepBatch)
	}
}

// Each endpoint has its own bucket for an address: spending /token's does not spend /authorize's.
func eachEndpointHasItsOwnBucket(t *testing.T, srv *server) {
	s, _ := srv.open(t)
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for _, ep := range []string{"token", "authorize"} {
		ok, _, err := s.take(ctx, ep, "192.0.2.1", 60, 1, &at)
		must(t, err)
		if !ok {
			t.Fatalf("first take on %s refused; want each endpoint's own burst", ep)
		}
	}
}

// A sweep is no store write: it leaves store_writes where it was, so sweeping every second never
// pushes the sequence past a restore before the replicas check for one (ADR-0007 §9).
func theSweepTakesNoStoreWrite(t *testing.T, srv *server) {
	s, db := srv.open(t)
	long := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	_, _, err := s.take(ctx, "token", "full", 60, 1, &long)
	must(t, err)
	c := srv.conn(t, db)
	writes := func() (n int64) {
		// A new sequence's first nextval leaves last_value as it is and sets is_called (restore.go).
		must(t, c.QueryRow(ctx, "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM store_writes").Scan(&n))
		return n
	}
	before := writes()
	must(t, s.SweepRateLimits(ctx))
	var left int
	must(t, c.QueryRow(ctx, "SELECT count(*) FROM rate_limits").Scan(&left))
	if after := writes(); after != before || left != 0 {
		t.Fatalf("store_writes %d before the sweep, %d after, %d rows left; want it unmoved and the full bucket swept", before, after, left)
	}
}
