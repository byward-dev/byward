package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The per-address OAuth rate limits shared by replicas (#902, ADR-0007 as amended). Each replica's
// in-memory limiter decides first, at the full budget; a request it lets through is then taken from
// a bucket in rate_limits, the same token bucket in one statement. The table is UNLOGGED: after a
// crash or a failover the budgets start full again. Rows are keyed by a hash of the endpoint and
// address key, so no address is kept in clear (a hashed IPv4 address is still easy to reverse).

// takeSQL takes one token from the bucket of $1, created full ($3 tokens) on first use and refilled
// at $2 tokens a minute since its last use, at the time $4, or the database's clock when $4 is NULL
// (always in production: Take passes no time). ok says whether it had a token, tokens what is left,
// and full_at when the bucket is full again, for the sweep. ON CONFLICT's UPDATE takes no FROM, so
// the refill and the tokens left are written out where they are used.
var takeSQL = func() string {
	// The bucket refilled since its last use, as ratelimit's refill does: never back in time, never
	// past the burst.
	refilled := "least($3::float8, r.tokens + greatest(0, extract(epoch FROM excluded.last - r.last)::float8) * $2::float8 / 60)"
	left := "(" + refilled + " - CASE WHEN " + refilled + " >= 1 THEN 1 ELSE 0 END)"
	return strings.NewReplacer("REFILLED", refilled, "LEFT", left).Replace(`
INSERT INTO rate_limits AS r (hash, tokens, last, ok, full_at)
SELECT $1, $3::float8 - 1, at, true, at + make_interval(secs => 60 / $2::float8)
FROM (SELECT coalesce($4::timestamptz, now()) AS at) c
ON CONFLICT (hash) DO UPDATE SET
	ok = REFILLED >= 1,
	tokens = LEFT,
	last = greatest(r.last, excluded.last),
	full_at = greatest(r.last, excluded.last) + make_interval(secs => ($3::float8 - LEFT) * 60 / $2::float8)
RETURNING r.ok, r.tokens`)
}()

// Take takes one request for endpoint from the address key, from a bucket that holds burst tokens
// and refills perMinute a minute (ratelimit.Counter). It runs at READ COMMITTED as one statement:
// concurrent takes of one key wait for each other's row lock and lose no count, with no retries
// (postgresql.org/docs/current/sql-insert.html, ON CONFLICT DO UPDATE).
func (s *Store) Take(ctx context.Context, endpoint, key string, perMinute, burst float64) (ok bool, tokens float64, err error) {
	return s.take(ctx, endpoint, key, perMinute, burst, nil)
}

// take is Take at the time at; nil is the database's clock. Only tests pass a time.
func (s *Store) take(ctx context.Context, endpoint, key string, perMinute, burst float64, at *time.Time) (ok bool, tokens float64, err error) {
	h := rateLimitHash(endpoint, key)
	var t any // a typed nil would not be NULL to pgx
	if at != nil {
		t = ts(*at)
	}
	err = s.readCommitted(ctx, func(b *pgx.Batch) {
		b.Queue(takeSQL, h[:], perMinute, burst, t).QueryRow(func(row pgx.Row) error { return row.Scan(&ok, &tokens) })
	})
	if err != nil {
		return false, 0, fmt.Errorf("rate limit: %w", err)
	}
	return ok, tokens, nil
}

// readCommitted sends what queue queues as one READ COMMITTED transaction in one round trip,
// whatever the database's default isolation.
func (s *Store) readCommitted(ctx context.Context, queue func(*pgx.Batch)) error {
	b := &pgx.Batch{}
	b.Queue("BEGIN ISOLATION LEVEL READ COMMITTED")
	queue(b)
	b.Queue("COMMIT")
	return s.pool.SendBatch(ctx, b).Close()
}

// rateLimitHash is the row key of endpoint's bucket for the address key.
func rateLimitHash(endpoint, key string) [sha256.Size]byte {
	return sha256.Sum256([]byte(endpoint + "\x00" + key))
}

// sweepBatch is the most rows one sweep pass deletes, so a flood of addresses never makes one huge
// transaction; a pass that deletes this many is followed at once by another.
const sweepBatch = 10000

// sweepLock is the advisory lock key a sweep pass tries ("byw:rlsw"): one replica sweeps at a time
// and the others skip. It is not Collect's, so a sweep every second never makes Collect skip.
const sweepLock int64 = 0x6279773a726c7377

// SweepRateLimits drops the buckets that are full again: a full bucket counts the same as one never
// used. The delete finds them by the index on full_at, sweepBatch rows a pass.
func (s *Store) SweepRateLimits(ctx context.Context) error {
	_, err := s.sweepRateLimits(ctx, sweepBatch)
	return err
}

// sweepRateLimits deletes the full buckets batch rows a pass, each pass in its own transaction,
// until a pass deletes fewer than batch or another replica holds sweepLock. It reports the passes
// run.
func (s *Store) sweepRateLimits(ctx context.Context, batch int) (passes int, err error) {
	for {
		var deleted int64
		// Not inTx: a pass is no store write. Taking from store_writes every second would push the
		// sequence past a restore before CheckRestore sees it (ADR-0007 §9). The table is UNLOGGED,
		// yet pg_dump on a primary still dumps its rows unless given --no-unlogged-table-data
		// (postgresql.org/docs/current/app-pgdump.html).
		err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			var mine bool
			if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", sweepLock).Scan(&mine); err != nil {
				return err
			}
			if !mine {
				return nil
			}
			tag, err := tx.Exec(ctx, `DELETE FROM rate_limits WHERE hash IN (
				SELECT hash FROM rate_limits WHERE full_at <= now() LIMIT $1 FOR UPDATE SKIP LOCKED)`, batch)
			deleted = tag.RowsAffected()
			return err
		})
		if err != nil {
			return passes, fmt.Errorf("sweep rate limits: %w", err)
		}
		passes++
		if deleted < int64(batch) {
			return passes, nil
		}
	}
}
