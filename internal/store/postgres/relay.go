package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/byward-dev/byward/internal/gateway"
)

// relayChannel is the NOTIFY channel of the gateway relay; a notification's payload is the
// addressee's replica name only (phase-5 research Q6: under 8000 bytes, the row stays in the table).
const relayChannel = "byward_gateway_relay"

// relaySchema is the relay's tables: UNLOGGED, since a row lives no longer than a park and a crash
// losing them only makes a client call again. SPIKE (#907): created on open, outside the migrations.
const relaySchema = `
CREATE UNLOGGED TABLE IF NOT EXISTS gateway_relay (
	key        text PRIMARY KEY,
	addressee  text NOT NULL,
	value      bytea,
	expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS gateway_relay_addressee ON gateway_relay (addressee, key);
CREATE UNLOGGED TABLE IF NOT EXISTS gateway_events (
	id   bigserial PRIMARY KEY,
	body bytea NOT NULL,
	at   timestamptz NOT NULL DEFAULT now()
);`

// maxRelayRow bounds one row's value: an answer, or an outcome (a tool's result).
const maxRelayRow = 8 << 20

// Relay is the gateway's store relay on the store's database (ADR-0036 §3, design D). Polling finds
// every row; with Listen, a dedicated connection's LISTEN wakes a waiting replica sooner.
type Relay struct {
	s      *Store
	wakers gateway.Wakers
	listen bool
	stop   context.CancelFunc
}

var _ gateway.Relay = (*Relay)(nil)

// GatewayRelay opens the relay. With listen, it holds one connection of its own, outside the pool,
// for LISTEN: through a transaction-mode pooler LISTEN receives nothing, silently, and the relay
// works at polling speed (phase-5 research Q6).
func (s *Store) GatewayRelay(ctx context.Context, listen bool) (*Relay, error) {
	if _, err := s.pool.Exec(ctx, relaySchema); err != nil {
		return nil, fmt.Errorf("postgres store: gateway relay: %w", err)
	}
	r := &Relay{s: s, listen: listen}
	if listen {
		lctx, stop := context.WithCancel(context.WithoutCancel(ctx))
		r.stop = stop
		go r.listenLoop(lctx)
	}
	return r, nil
}

// Close stops the LISTEN connection.
func (r *Relay) Close() {
	if r.stop != nil {
		r.stop()
	}
}

func (r *Relay) Put(ctx context.Context, key, addressee string, value []byte, expires time.Time) (bool, error) {
	if len(value) > maxRelayRow {
		return false, errors.New("postgres store: gateway relay: row over its bound")
	}
	tx, err := r.s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// An expired row of the same key is replaced; a live one is kept: spent once.
	tag, err := tx.Exec(ctx, `INSERT INTO gateway_relay (key, addressee, value, expires_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (key) DO UPDATE SET addressee = EXCLUDED.addressee, value = EXCLUDED.value, expires_at = EXCLUDED.expires_at
		WHERE gateway_relay.expires_at <= now()`, key, addressee, value, expires)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if addressee != "" { // delivered on commit (phase-5 research Q6)
		if _, err := tx.Exec(ctx, "SELECT pg_notify($1, $2)", relayChannel, addressee); err != nil {
			return false, err
		}
	}
	return true, tx.Commit(ctx)
}

func (r *Relay) Take(ctx context.Context, key string) ([]byte, bool, error) {
	var v []byte
	err := r.s.pool.QueryRow(ctx, "DELETE FROM gateway_relay WHERE key = $1 AND expires_at > now() RETURNING value", key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

func (r *Relay) TakeFor(ctx context.Context, addressee, prefix string) (map[string][]byte, error) {
	if _, err := r.s.pool.Exec(ctx, "DELETE FROM gateway_relay WHERE expires_at <= now()"); err != nil {
		return nil, err
	}
	rows, err := r.s.pool.Query(ctx, `DELETE FROM gateway_relay WHERE addressee = $1 AND starts_with(key, $2) AND expires_at > now()
		RETURNING key, value`, addressee, prefix)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	var k string
	var v []byte
	_, err = pgx.ForEachRow(rows, []any{&k, &v}, func() error {
		out[k] = v
		return nil
	})
	return out, err
}

func (r *Relay) Wait(addressee string) <-chan struct{} {
	if !r.listen {
		return nil
	}
	return r.wakers.Wait(addressee)
}

// Publish appends an event, and drops those older than a minute: a replica reads them every poll.
func (r *Relay) Publish(ctx context.Context, event []byte) error {
	if _, err := r.s.pool.Exec(ctx, "INSERT INTO gateway_events (body) VALUES ($1)", event); err != nil {
		return err
	}
	_, err := r.s.pool.Exec(ctx, "DELETE FROM gateway_events WHERE at < now() - interval '1 minute'")
	return err
}

// Events are the events after the one numbered after. SPIKE (#907): a bigserial is taken at insert
// and committed later, so an event committed after a higher-numbered one is read can be missed: at
// worst one list_changed; production reads a window behind the last number.
func (r *Relay) Events(ctx context.Context, after int64) ([][]byte, int64, error) {
	if after < 0 {
		var last int64
		err := r.s.pool.QueryRow(ctx, "SELECT coalesce(max(id), 0) FROM gateway_events").Scan(&last)
		return nil, last, err
	}
	rows, err := r.s.pool.Query(ctx, "SELECT id, body FROM gateway_events WHERE id > $1 ORDER BY id LIMIT 1000", after)
	if err != nil {
		return nil, after, err
	}
	var out [][]byte
	last := after
	var id int64
	var b []byte
	_, err = pgx.ForEachRow(rows, []any{&id, &b}, func() error {
		out, last = append(out, b), id
		return nil
	})
	return out, last, err
}

// listenLoop holds the LISTEN connection: each notification wakes its addressee's waiters. Any
// error but the wait's own timeout loses the connection, and every notification sent meanwhile:
// every waiter is woken to poll, and the loop connects and listens again.
func (r *Relay) listenLoop(ctx context.Context) {
	for ctx.Err() == nil {
		conn, err := pgx.ConnectConfig(ctx, r.s.pool.Config().ConnConfig.Copy())
		if err == nil {
			_, err = conn.Exec(ctx, "LISTEN "+relayChannel)
		}
		if err == nil {
			r.wakers.WakeAll() // listening now: poll once for what came before
			for ctx.Err() == nil {
				wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				n, werr := conn.WaitForNotification(wctx)
				cancel()
				if werr != nil {
					if wctx.Err() != nil && ctx.Err() == nil && !conn.IsClosed() {
						continue // the wait's own timeout: the connection stays usable
					}
					break
				}
				r.wakers.Wake(n.Payload)
			}
		}
		if conn != nil {
			_ = conn.Close(context.WithoutCancel(ctx))
		}
		r.wakers.WakeAll()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
