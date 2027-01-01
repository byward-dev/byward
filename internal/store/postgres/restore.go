package postgres

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Restore detection (ADR-0007 §9, amended for #227). Every write transaction takes a value from the
// store_writes sequence (writes to UNLOGGED tables skip store_writes: the rate limits', ratelimit.go;
// so do the collection's passes, which only delete expired rows: each Collect takes one value),
// and pg_dump saves the sequence with the data. Each replica keeps the highest
// value of its own transactions that committed: a sequence that reads lower than that came back from
// an older copy. Values of transactions that did not commit are never used: after a crash the
// sequence may lose them (postgresql.org/docs/current/functions-sequence.html), which must not look
// like a restore. Writes made while pg_dump runs are not covered: it reads the sequence outside its
// data snapshot. The heartbeat (heartbeat.go) finds the restores this sequence cannot.
//
// A sequence below the mark proves that writes are lost; one that is not proves nothing. PostgreSQL logs
// it up to 32 values ahead (SEQ_LOG_VALS in its sequence.c), so after a crash or a promotion it can stand
// above the last value taken although writes are gone.

// mark is what this replica has seen: the highest committed store_writes value, and the newest
// epoch.
type mark struct {
	mu     sync.Mutex
	writes int64
	epoch  int64
}

// committed raises the mark to a value of a transaction that committed.
func (m *mark) committed(writes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes = max(m.writes, writes)
}

func (m *mark) get() (writes, epoch int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.writes, m.epoch
}

func (m *mark) sawEpoch(epoch int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.epoch = max(m.epoch, epoch)
}

// reset follows a new epoch: the sequence went back, so the mark goes back with it.
func (m *mark) reset(writes, epoch int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes, m.epoch = writes, epoch
}

// restoreLock is the advisory lock key a new epoch is started under, so replicas that see one
// restore together start one epoch. The bytes spell "byw:rest".
const restoreLock int64 = 0x6279773a72657374

// CheckRestore compares the store_writes sequence with this replica's mark and its heartbeat with the
// one it stored last and, when either went back, starts a new epoch: FindRestore, then StartEpoch,
// under one ctx. Under restoreLock, unless another replica has started a new epoch since this one last
// looked, it starts one, as the SQLite store does at Open. It reports whether this replica started
// one (refresh tokens of older grants stopped working and every remembered consent was forgotten;
// the other replicas adopt the epoch and report false) and the current epoch.
func (s *Store) CheckRestore(ctx context.Context) (restored bool, epoch int64, err error) {
	seen, found, epoch, err := s.findRestore(ctx)
	if err != nil || !found {
		return false, epoch, err
	}
	return s.StartEpoch(ctx, seen)
}

// FindRestore is CheckRestore's look: it reports whether the store_writes sequence went back below
// this replica's mark, or its heartbeat to an older one, and the newest epoch this replica has seen,
// to pass to StartEpoch. When neither did, it stores the next heartbeat. A heartbeat exactly one back
// is logged, not reported: a failover to a standby a moment behind looks so on an idle store, and
// must not sign everyone out. Each look also checks this host's clock (clock.go). The server
// calls it as often as it syncs the deny list, and bounds it apart from StartEpoch, which can take
// far longer (#1180).
func (s *Store) FindRestore(ctx context.Context) (seen int64, found bool, err error) {
	seen, found, _, err = s.findRestore(ctx)
	return seen, found, err
}

// StartEpoch is CheckRestore's write, after FindRestore found a restore: newEpoch for seen.
func (s *Store) StartEpoch(ctx context.Context, seen int64) (restored bool, epoch int64, err error) {
	r, err := s.newEpoch(ctx, seen)
	if err != nil {
		return false, 0, err
	}
	_ = s.beat(ctx, 0, r.now) // the epoch has started whatever becomes of it; the next look stores one
	return r.restored, r.epoch, nil
}

// restore is what a new epoch found.
type restore struct {
	restored bool
	epoch    int64
	now      time.Time // the database's clock
}

// findRestore reads the sequence and the heartbeat: found is true, with the epoch this replica has seen,
// when one of them went back; false, with the current epoch, when neither did, or when the heartbeat is
// one back or gone after days, which proves no restore and is logged.
func (s *Store) findRestore(ctx context.Context) (seen int64, found bool, epoch int64, err error) {
	// The mark first: every value in it was taken from the sequence before the read below, so a
	// sequence that was not restored reads at least as high. Taken after, a write committing in
	// between would look like a restore.
	writes, seen := s.mark.get()
	var last, beat int64
	var called bool
	var now time.Time // the database's clock, which every heartbeat carries (heartbeat.go)
	before := time.Now()
	if err := s.pool.QueryRow(ctx, "SELECT last_value, is_called, "+epochSQL+", coalesce((SELECT value FROM meta WHERE key = $1), 0), clock_timestamp() FROM store_writes", s.heart.key).Scan(&last, &called, &epoch, &beat, &now); err != nil {
		return 0, false, 0, fmt.Errorf("postgres store: restore check: %w", err)
	}
	s.clock.observe(ctx, s.log, before, now)
	if !called {
		last = 0 // a sequence nothing has taken from yet
	}
	if last < writes {
		return seen, true, seen, nil
	}
	switch s.heart.judge(beat, now) {
	case older:
		return seen, true, seen, nil
	case oneLost:
		s.log.WarnContext(ctx, "the store lost this replica's last heartbeat, as after a failover, so writes of the last seconds may be lost too. This replica takes it for no restore and signs nobody out; another may. Repeat the revocations made in that time, or run byward revoke-all --yes when in doubt. If you restored the database, run byward store new-epoch --yes",
			"reason", "store_heartbeat_lost")
	case collected:
		s.log.WarnContext(ctx, "this replica has not checked the store for days, so it cannot tell whether the store was restored meanwhile. If it was, run byward store new-epoch --yes",
			"reason", "store_heartbeat_expired")
	}
	s.mark.sawEpoch(epoch)
	return seen, false, epoch, s.beat(ctx, beat, now)
}

// NewEpoch starts a new epoch whatever the sequence says: `byward store new-epoch`, the step after
// a pg_restore or a point-in-time recovery. It returns the new epoch.
func (s *Store) NewEpoch(ctx context.Context) (int64, error) {
	r, err := s.newEpoch(ctx, -1)
	return r.epoch, err
}

// newEpoch bumps the epoch past both the stored one and seen, and forgets every remembered consent
// (revocations made after the copy are lost with it), unless the stored epoch is already past seen:
// then another replica started it for the same restore, and this one adopts it. A seen of -1 always
// bumps. Either way the mark restarts from this transaction's own, committed, store_writes value.
func (s *Store) newEpoch(ctx context.Context, seen int64) (restore, error) {
	var r restore
	var writes int64
	err := retryLostRaces(ctx, func() error {
		r = restore{}
		return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", restoreLock); err != nil {
				return err
			}
			var epoch int64
			if err := tx.QueryRow(ctx, "SELECT value FROM meta WHERE key = 'epoch' FOR UPDATE").Scan(&epoch); err != nil {
				return err
			}
			r.epoch = epoch
			if seen < 0 || epoch <= seen {
				r.restored, r.epoch = true, max(epoch, seen)+1
				if _, err := tx.Exec(ctx, "UPDATE meta SET value = $1 WHERE key = 'epoch'", r.epoch); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "DELETE FROM consents"); err != nil {
					return err
				}
			}
			// The copy's row of this replica goes with the epoch, to make room for the heartbeat that follows,
			// which replaces no row it did not expect: a second restore is then found too.
			if _, err := tx.Exec(ctx, "DELETE FROM meta WHERE key = $1", s.heart.key); err != nil {
				return err
			}
			return tx.QueryRow(ctx, "SELECT nextval('store_writes'), clock_timestamp()").Scan(&writes, &r.now)
		})
	})
	if err != nil {
		return restore{}, fmt.Errorf("postgres store: new epoch: %w", err)
	}
	s.mark.reset(writes, r.epoch)
	s.heart.forget()
	return r, nil
}
