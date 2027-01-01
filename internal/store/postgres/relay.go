package postgres

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/byward-dev/byward/internal/store"
)

// The store relay (store.Relay; ADR-0036 §3 as amended, design D). Each round is a row of
// gateway_relay, keyed by park and round, whose state goes spent (its owner resumed the call) or
// answered, then taken or withdrawn, then outcome and done; one taken may also be withdrawn, when its
// waiter gave it up. One given up or taken back before it was taken stays answered, with no answer, until its
// owner takes it. The table is UNLOGGED, as rate_limits:
// a crash or a failover empties it, which ends the calls parked anyway, and its writes take nothing
// from store_writes (ADR-0007 §9). Each method is one statement at READ COMMITTED: a round's row
// lock orders the racing ones, and a statement that waited for it checks its row again
// (postgresql.org/docs/current/transaction-iso.html, Read Committed), so a take and a take-back of
// one answer have one winner, as a give-up and an outcome have. An answer, a take-back, a give-up and an outcome NOTIFY their addressee's ID (a replica's, or a waiting request's) in the
// same statement, so after the row commits (notify.go).

var _ store.Relay = (*Store)(nil)

// relayChannel is the NOTIFY channel; its payload is the addressee's ID, nothing else.
const relayChannel = "byward_relay"

// spendSQL holds a round, or replaces one expired at $8: a round that has not expired is spent
// (store.Relay.SpendRound, PutAnswer). Each spend takes the next number, so answers are taken in the
// order they were put.
const spendSQL = `INSERT INTO gateway_relay AS r (park, round, n, owner, waiter, state, answer, outcome, expires_at)
	VALUES ($1, $2, nextval('gateway_relay_n'), $3, $4, $5, $6, NULL, $7)
	ON CONFLICT (park, round) DO UPDATE SET n = excluded.n, owner = excluded.owner, waiter = excluded.waiter,
		state = excluded.state, answer = excluded.answer, outcome = NULL, expires_at = excluded.expires_at
	WHERE r.expires_at <= $8
	RETURNING r.owner`

// SpendRound implements store.Relay.
func (s *Store) SpendRound(ctx context.Context, r store.RelayRound, now, expires time.Time) error {
	if err := r.Check(); err != nil {
		return err
	}
	if err := store.CheckSpend(now, expires); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, spendSQL, r.Park, r.Round, "", "", "spent", nil, ts(expires), ts(now))
	if err != nil {
		return fmt.Errorf("postgres store: spend a relay round: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConsumed
	}
	return nil
}

// PutAnswer implements store.Relay.
func (s *Store) PutAnswer(ctx context.Context, a store.RelayAnswer, now time.Time) error {
	if err := a.CheckNew(now); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `WITH put AS (`+spendSQL+`)
		SELECT 1 FROM put, pg_notify('`+relayChannel+`', put.owner)`,
		a.Park, a.Round, a.Owner, a.Waiter, "answered", a.Sealed, ts(a.Expires), ts(now))
	if err != nil {
		return fmt.Errorf("postgres store: put a relay answer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConsumed
	}
	return nil
}

// TakeAnswers implements store.Relay. SKIP LOCKED leaves an answer another take holds to that
// one, and one a take-back or a give-up holds to the next take.
func (s *Store) TakeAnswers(ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
	if limit <= 0 {
		return nil, store.ErrInvalid
	}
	rows, err := s.pool.Query(ctx, `UPDATE gateway_relay r SET state = CASE WHEN p.answer IS NULL THEN 'withdrawn' ELSE 'taken' END, answer = NULL
		FROM (SELECT park, round, n, answer FROM gateway_relay
			WHERE owner = $1 AND state = 'answered' AND expires_at > $2
			ORDER BY n LIMIT $3 FOR UPDATE SKIP LOCKED) p
		WHERE r.park = p.park AND r.round = p.round
		RETURNING r.park, r.round, r.owner, r.waiter, p.answer, r.expires_at, p.n`, owner, ts(now), limit)
	if err != nil {
		return nil, fmt.Errorf("postgres store: take relay answers: %w", err)
	}
	type taken struct {
		a store.RelayAnswer
		n int64
	}
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (taken, error) {
		var t taken
		err := row.Scan(&t.a.Park, &t.a.Round, &t.a.Owner, &t.a.Waiter, &t.a.Sealed, &t.a.Expires, &t.n)
		t.a.Expires = t.a.Expires.UTC()
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("postgres store: take relay answers: %w", err)
	}
	slices.SortFunc(got, func(x, y taken) int { return cmp.Compare(x.n, y.n) }) // RETURNING keeps no order
	var out []store.RelayAnswer
	for _, t := range got {
		out = append(out, t.a)
	}
	return out, nil
}

// TakeBack implements store.Relay.
func (s *Store) TakeBack(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (bool, error) {
	if err := r.Check(); err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `WITH back AS (UPDATE gateway_relay SET answer = NULL
			WHERE park = $1 AND round = $2 AND waiter = $4 AND state = 'answered' AND expires_at > $3 RETURNING owner)
		SELECT 1 FROM back, pg_notify('`+relayChannel+`', back.owner)`, r.Park, r.Round, ts(now), waiter)
	if err != nil {
		return false, fmt.Errorf("postgres store: take back a relay answer: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// GiveUp implements store.Relay.
func (s *Store) GiveUp(ctx context.Context, r store.RelayRound, waiter string, now time.Time) (gaveUp, taken bool, err error) {
	if err := r.Check(); err != nil {
		return false, false, err
	}
	err = s.pool.QueryRow(ctx, `WITH up AS (UPDATE gateway_relay r SET state = CASE o.state WHEN 'taken' THEN 'withdrawn' ELSE o.state END, answer = NULL
			FROM (SELECT park, round, state FROM gateway_relay
				WHERE park = $1 AND round = $2 AND waiter = $4 AND state IN ('answered', 'taken') AND expires_at > $3 FOR UPDATE) o
			WHERE r.park = o.park AND r.round = o.round
			RETURNING r.owner, o.state = 'taken' AS taken)
		SELECT up.taken FROM up, pg_notify('`+relayChannel+`', up.owner)`, r.Park, r.Round, ts(now), waiter).Scan(&taken)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("postgres store: give up a relay round: %w", err)
	}
	return true, taken, nil
}

// GivenUp implements store.Relay.
func (s *Store) GivenUp(ctx context.Context, owner string, rounds []store.RelayRound, now time.Time) ([]store.RelayRound, error) {
	if err := store.CheckGivenUp(rounds); err != nil {
		return nil, err
	}
	parks, ns := make([]string, len(rounds)), make([]int, len(rounds))
	for i, r := range rounds {
		parks[i], ns[i] = r.Park, r.Round
	}
	rows, err := s.pool.Query(ctx, `SELECT r.park, r.round FROM gateway_relay r
		JOIN unnest($1::text[], $2::integer[]) AS q (park, round) ON r.park = q.park AND r.round = q.round
		WHERE r.owner = $3 AND r.state = 'withdrawn' AND r.expires_at > $4`, parks, ns, owner, ts(now))
	if err != nil {
		return nil, fmt.Errorf("postgres store: relay rounds given up: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[store.RelayRound])
	if err != nil {
		return nil, fmt.Errorf("postgres store: relay rounds given up: %w", err)
	}
	return out, nil
}

// PutOutcome implements store.Relay.
func (s *Store) PutOutcome(ctx context.Context, r store.RelayRound, sealed []byte, now time.Time) error {
	if err := store.CheckOutcome(r, sealed); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `WITH put AS (UPDATE gateway_relay SET state = 'outcome', outcome = $3
			WHERE park = $1 AND round = $2 AND state = 'taken' AND expires_at > $4 RETURNING waiter)
		SELECT 1 FROM put, pg_notify('`+relayChannel+`', put.waiter)`, r.Park, r.Round, sealed, ts(now))
	if err != nil {
		return fmt.Errorf("postgres store: put a relay outcome: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// TakeOutcome implements store.Relay.
func (s *Store) TakeOutcome(ctx context.Context, r store.RelayRound, waiter string, now time.Time) ([]byte, bool, error) {
	if err := r.Check(); err != nil {
		return nil, false, err
	}
	var out []byte
	err := s.pool.QueryRow(ctx, `UPDATE gateway_relay r SET state = 'done', outcome = NULL
		FROM (SELECT park, round, outcome FROM gateway_relay
			WHERE park = $1 AND round = $2 AND waiter = $4 AND state = 'outcome' AND expires_at > $3 FOR UPDATE) o
		WHERE r.park = o.park AND r.round = o.round
		RETURNING o.outcome`, r.Park, r.Round, ts(now), waiter).Scan(&out)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("postgres store: take a relay outcome: %w", err)
	}
	return out, true, nil
}
