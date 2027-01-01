package postgres

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The heartbeat (ADR-0007 §9, amended for #1318) finds a restore that the store_writes sequence
// cannot: one that lost only another process's writes, or that enough new writes followed before
// this replica looked. After each look the replica stores a new value in a row of meta of its own,
// and at the next it must find that value again. It takes no store_writes value: a failover that
// loses a heartbeat must not read as lost writes.

// heartbeatPrefix starts the meta key of each replica's heartbeat; the rest is random per start.
const heartbeatPrefix = "heartbeat:"

// heartbeatRetention is how long after its last value Collect removes a heartbeat: the row of a
// replica that stopped.
const heartbeatRetention = 7 * 24 * time.Hour

// heartbeat is this replica's row, and what this replica knows of it. The values are times in
// microseconds by the database's clock, as Collect judges them by it: a replica whose own clock is days off
// keeps its row (#1317). They only grow, for as long as the process runs, and no other process writes the row:
// a value above the last one known is this replica's own, from a commit whose outcome it never learned.
type heartbeat struct {
	key string

	mu    sync.Mutex
	last  int64 // the newest value known to have been stored; 0 for none
	prev  int64 // what the store held before last; 0 for no row, -1 when not known
	tried int64 // the highest value ever sent, stored or not
	floor int64 // tried when the last new epoch removed the row: a value not above it is a copy's
}

func newHeartbeat() *heartbeat { return &heartbeat{key: heartbeatPrefix + rand.Text()} }

// verdict is what a look at the heartbeat found.
type verdict int

const (
	intact    verdict = iota
	oneLost           // the store is exactly one heartbeat back
	collected         // the row is gone, and this replica has not looked for so long that Collect may have removed it
	older             // the store came back from an older copy
)

// judge compares the stored value, 0 for no row, with what this replica knows of it, and takes it
// as the newest one unless the store is older.
func (h *heartbeat) judge(stored int64, now time.Time) verdict {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case stored != 0 && stored <= h.floor:
		return older
	case stored >= h.last:
		h.stored(stored)
		return intact
	case stored == h.prev:
		h.last, h.prev = stored, -1
		return oneLost
	case stored == 0 && now.Sub(time.UnixMicro(h.last)) >= heartbeatRetention/2: // half: the database's clock may have been set, or a failover brought another
		h.last, h.prev = 0, 0
		return collected
	}
	return older
}

// stored records that the store holds v, which is not below last.
func (h *heartbeat) stored(v int64) {
	if v > h.last {
		h.prev, h.last = h.last, v
	}
}

// forget starts over, after a new epoch removed the row. The values go on from the highest one sent, also
// when the clock went back, so one in a copy taken before the epoch is known by not being above it.
func (h *heartbeat) forget() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last, h.prev, h.floor = 0, 0, h.tried
}

// next is the value to store now.
func (h *heartbeat) next(now time.Time) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tried = max(now.UnixMicro(), h.tried+1)
	return h.tried
}

// beat stores this replica's next heartbeat in place of held, the value its look just judged, 0 for no
// row. A row that holds another by now was restored or written late in between: it is left as it is,
// for the next look to judge. READ COMMITTED whatever the database's default: it then takes no
// part in the other writes' serialization and makes none of them retry.
func (s *Store) beat(ctx context.Context, held int64, now time.Time) error {
	v := s.heart.next(now)
	var tag pgconn.CommandTag
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) (err error) {
		if held == 0 {
			tag, err = tx.Exec(ctx, "INSERT INTO meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING", s.heart.key, v)
		} else {
			tag, err = tx.Exec(ctx, "UPDATE meta SET value = $2 WHERE key = $1 AND value = $3", s.heart.key, v, held)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("postgres store: heartbeat: %w", err)
	}
	if tag.RowsAffected() == 1 {
		s.heart.mu.Lock()
		defer s.heart.mu.Unlock()
		s.heart.stored(v)
	}
	return nil
}
