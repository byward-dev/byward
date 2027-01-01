// Package postgres is the store adapter for more than one replica (ADR-0007 §2, amended for #227):
// PostgreSQL 15 or later through pgx. Every write is one SERIALIZABLE transaction, retried on a
// serialization failure, a deadlock or a unique violation, so the checks and the writes of each
// method are atomic across replicas without per-key locks. Collect runs READ COMMITTED behind a
// try-lock, so one replica collects at a time.
//
// Every write transaction also takes a value from the store_writes sequence, which restore
// detection reads (ADR-0007 §9); writes to UNLOGGED tables skip store_writes, so the rate limits'
// table is written without one (ratelimit.go). The epoch is read in SQL on every use, never cached, so a bump by
// any replica counts at once on all of them.
package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/byward-dev/byward/internal/store"
)

// Options configure Open.
type Options struct {
	// DSN is the connection string, a URL or key=value pairs as pgx parses them (pool settings such
	// as pool_max_conns included). It holds the password: it is never logged nor quoted in errors.
	DSN string
	// AllowPlaintext accepts a DSN without verify-full TLS, for development mode only; the caller
	// logs it as a relaxation.
	AllowPlaintext bool
	// MustExist is an operator command's open: the database must already hold this binary's
	// schema, or Open fails having created and migrated nothing: store.ErrNoStore when it does not
	// exist or holds none, store.ErrOlderSchema or store.ErrNewerSchema at another version.
	MustExist bool
	// Log takes the warnings that the store relay's LISTEN connection receives no notifications
	// (notify.go), that a lost heartbeat leaves a restore in doubt (FindRestore), and that this host's clock
	// and the database's differ (clock.go); nil discards them.
	Log *slog.Logger
}

// Store is the PostgreSQL adapter.
type Store struct {
	pool   *pgxpool.Pool
	mark   mark       // this replica's view of store_writes and the epoch, for restore detection
	listen *listener  // the relay's LISTEN connection (notify.go)
	heart  *heartbeat // finds the restores mark cannot (heartbeat.go)
	clock  clockWatch // compares this host's clock with the database's (clock.go)
	log    *slog.Logger
}

var _ store.Store = (*Store)(nil)

// Open parses the DSN, refuses anything but verify-full TLS (unless AllowPlaintext), connects and
// migrates the schema, or with MustExist only checks it.
func Open(ctx context.Context, opts Options) (*Store, error) {
	cfg, err := parseDSN(opts.DSN, opts.AllowPlaintext)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres store: %w", err)
	}
	prepare := migrate
	if opts.MustExist {
		prepare = current
	}
	if err := prepare(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Store{pool: pool, listen: newListener(func(ctx context.Context) (*pgx.Conn, error) {
		return pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
	}, func(ctx context.Context) error {
		_, err := pool.Exec(ctx, "SELECT pg_notify('"+relayChannel+"', '')")
		return err
	}, log), log: log, heart: newHeartbeat()}
	// The epoch at Open is the first one this replica has seen: a restore found by its first check
	// starts a new epoch, unless another replica already has.
	var dbNow time.Time
	before := time.Now()
	if err := pool.QueryRow(ctx, "SELECT "+epochSQL+", clock_timestamp()").Scan(&s.mark.epoch, &dbNow); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres store: epoch: %w", err)
	}
	s.clock.observe(ctx, log, before, dbNow)
	return s, nil
}

// Ping checks that the database answers, for the readiness probe (ADR-0021 §10).
func (s *Store) Ping(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("postgres store: ping: %w", err)
	}
	return nil
}

// Describe names the database for the startup log: host, port, database and TLS, never the DSN.
func (s *Store) Describe() string { return describe(s.pool.Config().ConnConfig) }

// describe names the database c connects to, never the DSN.
func describe(c *pgx.ConnConfig) string {
	return fmt.Sprintf("host=%s port=%d dbname=%s tls=%s", c.Host, c.Port, c.Database, tlsMode(&c.Config))
}

// tlsMode is how the first host's connection is protected: verify-full, unverified (encrypted, the
// server not checked; development mode only) or off.
func tlsMode(c *pgconn.Config) string {
	switch {
	case c.TLSConfig == nil:
		return "off"
	case c.TLSConfig.InsecureSkipVerify:
		return "unverified"
	}
	return "verify-full"
}

// Close stops the relay's LISTEN connection and closes the pool, waiting for connections in use to
// be returned. With a server that went silent it ends up to 15 s after the last connection was given up in
// a statement (pgx v5.13.0, pgconn.asyncClose): its caller bounds the wait (server.Run, #1374).
func (s *Store) Close() error {
	s.listen.close()
	s.pool.Close()
	return nil
}

// epochSQL is the store's current epoch, read in each statement that needs it (ADR-0007 §9).
const epochSQL = "(SELECT value FROM meta WHERE key = 'epoch')"

// CreateGrant implements store.Grants. SERIALIZABLE makes the cut-off check, the grant cap and the
// insert one step against a concurrent RevokeSubject, RevokeAll or CreateGrant on any replica
// (store.Grants.CreateGrant): two sign-ins of one subject at the cap each read the other's range,
// so one fails with 40001 and is retried, and counts the other's grant.
func (s *Store) CreateGrant(ctx context.Context, g store.Grant, limit int) (store.Grant, []string, error) {
	if err := g.CheckNew(); err != nil {
		return store.Grant{}, nil, err
	}
	var epoch int64
	var evicted []string
	err := s.write(ctx, func(tx pgx.Tx) error {
		evicted = nil // a retried attempt starts afresh
		if err := mustNotExist(ctx, tx, "SELECT EXISTS (SELECT 1 FROM grants WHERE id = $1)", g.ID); err != nil {
			return err
		}
		var revoked bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM revocations WHERE (subject = $1 OR scope = 'all') AND before > $2)",
			g.Subject, ts(g.CreatedAt)).Scan(&revoked); err != nil {
			return err
		}
		if revoked {
			return store.ErrRevoked
		}
		if limit > 0 && len(g.IdPTokens) > 0 {
			ids, err := capPool(ctx, tx, g.Subject, g.ID, false, g.CreatedAt, limit)
			if err != nil {
				return err
			}
			evicted = ids
		}
		return tx.QueryRow(ctx, `INSERT INTO grants
			(id, client_id, subject, issuer, resource, scopes, idp_tokens, created_at, expires_at, epoch, redeemed)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, `+epochSQL+`, false) RETURNING epoch`,
			g.ID, g.ClientID, g.Subject, g.Issuer, g.Resource, nonNil(g.Scopes), nilIfEmpty(g.IdPTokens),
			ts(g.CreatedAt), ts(g.ExpiresAt)).Scan(&epoch)
	})
	if err != nil {
		return store.Grant{}, nil, err
	}
	g.Epoch, g.Redeemed = epoch, false
	return g.Clone(), evicted, nil
}

// capPool ends subject's oldest live grants holding IdP tokens (by created_at, then id) with
// redeemed as given, other than id, as of at, while subject holds limit or more of them, and
// returns their IDs oldest first (store.Grants.CreateGrant, RedeemGrant). The user's consents stay:
// an eviction is not a security event. sqlite's capPool is its twin.
func capPool(ctx context.Context, tx pgx.Tx, subject, id string, redeemed bool, at time.Time, limit int) ([]string, error) {
	const pool = "FROM grants WHERE subject = $1 AND id <> $2 AND redeemed = $3 AND expires_at > $4 AND octet_length(idp_tokens) > 0"
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) "+pool, subject, id, redeemed, ts(at)).Scan(&n); err != nil {
		return nil, err
	}
	if n < limit {
		return nil, nil
	}
	rows, err := tx.Query(ctx, "SELECT id "+pool+" ORDER BY created_at, id LIMIT $5", subject, id, redeemed, ts(at), n-limit+1)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := endGrant(ctx, tx, id, at); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// Grant implements store.Grants.
func (s *Store) Grant(ctx context.Context, id string) (store.Grant, error) {
	var g store.Grant
	err := s.pool.QueryRow(ctx, `SELECT id, client_id, subject, issuer, resource, scopes, idp_tokens,
		created_at, expires_at, epoch, redeemed FROM grants WHERE id = $1`, id).
		Scan(&g.ID, &g.ClientID, &g.Subject, &g.Issuer, &g.Resource, &g.Scopes, &g.IdPTokens, &g.CreatedAt, &g.ExpiresAt, &g.Epoch, &g.Redeemed)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Grant{}, store.ErrNotFound
	}
	if err != nil {
		return store.Grant{}, fmt.Errorf("postgres store: grant: %w", err)
	}
	g.Scopes = nilIfEmpty(g.Scopes)
	g.CreatedAt, g.ExpiresAt = g.CreatedAt.UTC(), g.ExpiresAt.UTC()
	return g, nil
}

// RevokeGrant implements store.Grants.
func (s *Store) RevokeGrant(ctx context.Context, id string, at time.Time) error {
	return s.write(ctx, func(tx pgx.Tx) error { return revokeGrant(ctx, tx, id, at) })
}

// RedeemGrant implements store.Grants.
func (s *Store) RedeemGrant(ctx context.Context, id string, at, expiresAt time.Time, limit int) ([]string, error) {
	var evicted []string
	err := s.write(ctx, func(tx pgx.Tx) error {
		evicted = nil // a retried attempt starts afresh
		var created time.Time
		var subject string
		var tokens []byte
		err := tx.QueryRow(ctx, "SELECT created_at, subject, idp_tokens FROM grants WHERE id = $1", id).Scan(&created, &subject, &tokens)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !ts(expiresAt).After(created) {
			return store.ErrInvalid
		}
		if limit > 0 && len(tokens) > 0 {
			if evicted, err = capPool(ctx, tx, subject, id, true, at, limit); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE grants SET expires_at = $1, redeemed = true WHERE id = $2", ts(expiresAt), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

// SetIdPTokens implements store.Grants.
func (s *Store) SetIdPTokens(ctx context.Context, id string, held, sealed []byte) error {
	if len(held) == 0 || len(sealed) == 0 {
		return store.ErrInvalid
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE grants SET idp_tokens = $1 WHERE id = $2 AND idp_tokens = $3", sealed, id, held)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

// RevokeSubject implements store.Grants.
func (s *Store) RevokeSubject(ctx context.Context, subject string, before, at time.Time) (grants int, err error) {
	if subject == "" {
		return 0, store.ErrInvalid
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM grants WHERE subject = $1 AND created_at < $2", subject, ts(before))
		if err != nil {
			return err
		}
		grants = int(tag.RowsAffected()) // set anew by a retried attempt
		if _, err := tx.Exec(ctx, "DELETE FROM consents WHERE subject = $1 AND approved_at < $2", subject, ts(before)); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO revocations (grant_id, subject, before, at) VALUES ('', $1, $2, "+revokedAt("$3")+")",
			subject, ts(before), ts(at))
		return err
	})
	if err != nil {
		return 0, err
	}
	return grants, nil
}

// RevokeAll implements store.Grants.
func (s *Store) RevokeAll(ctx context.Context, before, at time.Time) error {
	return s.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM grants WHERE created_at < $1", ts(before)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM consents WHERE approved_at < $1", ts(before)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO revocations (grant_id, subject, scope, before, at) VALUES ('', '', 'all', $1, "+revokedAt("$2")+")",
			ts(before), ts(at))
		return err
	})
}

// PutCode implements store.Codes.
func (s *Store) PutCode(ctx context.Context, c store.PendingCode) error {
	return s.write(ctx, func(tx pgx.Tx) error {
		if err := mustHaveGrant(ctx, tx, c.GrantID); err != nil {
			return err
		}
		if err := mustNotExist(ctx, tx, "SELECT EXISTS (SELECT 1 FROM codes WHERE grant_id = $1)", c.GrantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO codes (grant_id, client_id, redirect_uri, code_challenge, scopes, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, c.GrantID, c.ClientID, c.RedirectURI, c.CodeChallenge, nonNil(c.Scopes), ts(c.ExpiresAt))
		return err
	})
}

// ConsumeCode implements store.Codes.
func (s *Store) ConsumeCode(ctx context.Context, grantID string, now time.Time) (store.PendingCode, error) {
	var c store.PendingCode
	err := s.write(ctx, func(tx pgx.Tx) error {
		var consumed bool
		err := tx.QueryRow(ctx, `SELECT grant_id, client_id, redirect_uri, code_challenge, scopes, expires_at, consumed
			FROM codes WHERE grant_id = $1`, grantID).
			Scan(&c.GrantID, &c.ClientID, &c.RedirectURI, &c.CodeChallenge, &c.Scopes, &c.ExpiresAt, &consumed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !c.ExpiresAt.After(ts(now))) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if consumed {
			return store.ErrConsumed
		}
		_, err = tx.Exec(ctx, "UPDATE codes SET consumed = true WHERE grant_id = $1 AND NOT consumed", grantID)
		return err
	})
	if err != nil {
		return store.PendingCode{}, err
	}
	c.Scopes, c.ExpiresAt = nilIfEmpty(c.Scopes), c.ExpiresAt.UTC()
	return c, nil
}

// PutRefreshToken implements store.RefreshTokens.
func (s *Store) PutRefreshToken(ctx context.Context, t store.RefreshToken) error {
	return s.write(ctx, func(tx pgx.Tx) error {
		if err := mustHaveGrant(ctx, tx, t.GrantID); err != nil {
			return err
		}
		if err := mustNotExist(ctx, tx, "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE hash = $1)", t.Hash[:]); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5)`, t.Hash[:], t.GrantID, t.ClientID, ts(t.CreatedAt), ts(t.IdleExpiresAt))
		return err
	})
}

// RefreshToken implements store.RefreshTokens. A token whose grant was created in an earlier epoch
// is ErrNotFound: the store was restored since (ADR-0007 §9).
func (s *Store) RefreshToken(ctx context.Context, hash [sha256.Size]byte, now time.Time) (store.RefreshToken, error) {
	var t store.RefreshToken
	var rotated *time.Time
	var stale bool
	err := s.pool.QueryRow(ctx, `SELECT r.grant_id, r.client_id, r.created_at, r.idle_expires_at, r.rotated_at,
		g.epoch < `+epochSQL+` FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.hash = $1`, hash[:]).
		Scan(&t.GrantID, &t.ClientID, &t.CreatedAt, &t.IdleExpiresAt, &rotated, &stale)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (!t.IdleExpiresAt.After(ts(now)) || stale)) {
		return store.RefreshToken{}, store.ErrNotFound
	}
	if err != nil {
		return store.RefreshToken{}, fmt.Errorf("postgres store: refresh token: %w", err)
	}
	t.Hash, t.CreatedAt, t.IdleExpiresAt = hash, t.CreatedAt.UTC(), t.IdleExpiresAt.UTC()
	if rotated != nil {
		t.RotatedAt = rotated.UTC()
	}
	return t, nil
}

// RotateRefreshToken implements store.RefreshTokens: one SERIALIZABLE transaction. A reuse commits
// the revocation and still reports ErrReused.
func (s *Store) RotateRefreshToken(ctx context.Context, r store.RotateRequest) error {
	reused := false
	err := s.write(ctx, func(tx pgx.Tx) error {
		reused = false // set again by each attempt
		var grantID string
		var idle time.Time
		var rotated *time.Time
		var successor []byte
		var stale bool
		err := tx.QueryRow(ctx, `SELECT r.grant_id, r.idle_expires_at, r.rotated_at, r.successor, g.epoch < `+epochSQL+`
			FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.hash = $1`, r.Old[:]).
			Scan(&grantID, &idle, &rotated, &successor, &stale)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (!idle.After(ts(r.Now)) || stale)) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if r.Next.GrantID != grantID {
			return store.ErrInvalid
		}
		if err := mustNotExist(ctx, tx, "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE hash = $1)", r.Next.Hash[:]); err != nil {
			return err
		}
		rotating := r.Old[:]
		if rotated != nil {
			// A retry is allowed only for the immediate predecessor of the current token, within
			// Grace of its own rotation.
			var curRotated *time.Time
			err := tx.QueryRow(ctx, "SELECT rotated_at FROM refresh_tokens WHERE hash = $1", successor).Scan(&curRotated)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && (curRotated != nil || !store.WithinGrace(*rotated, ts(r.Now), r.Grace))) {
				reused = true
				return revokeGrant(ctx, tx, grantID, r.Now)
			}
			if err != nil {
				return err
			}
			rotating = successor
			if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET successor = $1 WHERE hash = $2", r.Next.Hash[:], r.Old[:]); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET rotated_at = $1, successor = $2 WHERE hash = $3",
			ts(r.Now), r.Next.Hash[:], rotating); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5)`, r.Next.Hash[:], grantID, r.Next.ClientID, ts(r.Next.CreatedAt), ts(r.Next.IdleExpiresAt)); err != nil {
			return err
		}
		if r.IdPTokens != nil {
			if _, err := tx.Exec(ctx, "UPDATE grants SET idp_tokens = $1 WHERE id = $2", nilIfEmpty(r.IdPTokens), grantID); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && reused {
		return store.ErrReused
	}
	return err
}

// Revocations implements store.Revocations.
func (s *Store) Revocations(ctx context.Context) ([]store.Revocation, error) {
	rows, err := s.pool.Query(ctx, "SELECT grant_id, subject, scope, before, at FROM revocations ORDER BY at, seq")
	if err != nil {
		return nil, fmt.Errorf("postgres store: revocations: %w", err)
	}
	defer rows.Close()
	var out []store.Revocation
	for rows.Next() {
		var r store.Revocation
		var scope string
		if err := rows.Scan(&r.GrantID, &r.Subject, &scope, &r.Before, &r.At); err != nil {
			return nil, fmt.Errorf("postgres store: revocations: %w", err)
		}
		r.All = scope == "all"
		r.Before, r.At = r.Before.UTC(), r.At.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres store: revocations: %w", err)
	}
	return out, nil
}

// collectLock is the advisory lock key Collect tries: one replica collects per tick, the others
// skip. The bytes spell "byw:coll".
const collectLock int64 = 0x6279773a636f6c6c

// collectBatch is the most rows one collection pass deletes from a table, so a backlog, as after an
// outage, never makes one transaction too big to finish within the server's bound (#1180).
const collectBatch = 10000

// Collect implements store.Collector. It runs READ COMMITTED: it deletes only expired rows, which no
// SERIALIZABLE write depends on, so it needs no serialization and never aborts one. When another
// replica holds the try-lock, it returns nil having deleted nothing.
//
// Each call first commits one store_writes value, even when another replica collects: it is the
// mark of a replica that has made no write of its own since it started, so a restore after its
// first collection is still found (ADR-0007 §9). One per call, not one per pass (collect).
//
// What has expired is judged by the earlier of now and the database's clock (#1317): a replica whose clock
// is fast deletes nothing early. With the database's clock behind, rows go later.
func (s *Store) Collect(ctx context.Context, now time.Time) error {
	var upTo time.Time
	if err := s.inTx(ctx, pgx.ReadCommitted, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT least($1::timestamptz, clock_timestamp())", ts(now)).Scan(&upTo)
	}); err != nil {
		return fmt.Errorf("postgres store: collect: %w", err)
	}
	_, err := s.collect(ctx, upTo, collectBatch)
	return err
}

// collect deletes the expired rows of each table batch rows a pass, each pass committed in its own
// transaction, until a pass deletes fewer than batch; so a collection cut short at its bound keeps
// what it deleted, and the next one goes on from there. It stops when another replica holds
// collectLock. It reports the passes run. A pass takes no store_writes value, as the rate limits'
// sweep does not (ratelimit.go): a backlog's many passes would push the sequence past a restore
// before CheckRestore sees it, and an expired row is no write a restore must find. Collect takes
// the one value a collection needs.
func (s *Store) collect(ctx context.Context, now time.Time, batch int) (passes int, err error) {
	n, spent := ts(now), ts(now.Add(-store.ClockMargin))
	for _, q := range []struct {
		table, where string
		arg          any
	}{
		{"grants", "expires_at <= $1", n}, // cascades to codes and refresh tokens
		{"codes", "expires_at <= $1", n},
		{"refresh_tokens", "idle_expires_at <= $1", n},
		{"revocations", "at <= $1 AND grant_id <> ''", ts(now.Add(-store.GrantRevocationRetention))},
		{"revocations", "at <= $1 AND grant_id = ''", ts(now.Add(-store.CutOffRetention))},
		{"consents", "expires_at <= $1", n},
		{"spent_logins", "expires_at <= $1", spent},
		{"spent_assertions", "expires_at <= $1", spent},
		{"consent_answers", "expires_at <= $1", spent},
		{"gateway_events", "at <= $1", ts(now.Add(-store.EventRetention))},
		{"gateway_relay", "expires_at <= $1", n},
		{"clients", "expires_at <= $1", n},
		{"clients", "used_at IS NULL AND created_at <= $1", ts(now.Add(-store.UnusedClientLifetime))},
		{"meta", "key LIKE '" + heartbeatPrefix + "%' AND value <= $1", now.Add(-heartbeatRetention).UnixMicro()},
	} {
		// ctid = ANY(ARRAY(...)) is a TID scan of the rows the subquery locked.
		del := "DELETE FROM " + q.table + " WHERE ctid = ANY(ARRAY(SELECT ctid FROM " + q.table +
			" WHERE " + q.where + " LIMIT $2 FOR UPDATE SKIP LOCKED))"
		for {
			var mine bool
			var deleted int64
			err := retryLostRaces(ctx, func() error {
				return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
					if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", collectLock).Scan(&mine); err != nil || !mine {
						return err
					}
					tag, err := tx.Exec(ctx, del, q.arg, batch)
					deleted = tag.RowsAffected()
					return err
				})
			})
			if err != nil {
				return passes, fmt.Errorf("postgres store: collect: %w", err)
			}
			passes++
			if !mine {
				return passes, nil
			}
			if deleted < int64(batch) {
				break
			}
		}
	}
	return passes, nil
}

// revokedAt is the SQL for a revocation's at, given the placeholder of the caller's time: the later of that
// and the database's clock. Its retention counts from at, so one written by a host whose clock is behind is
// kept as long as any other (#1317). What it revokes, before, stays as the caller gave it.
func revokedAt(at string) string { return "greatest(" + at + "::timestamptz, clock_timestamp())" }

// spentUntil is the SQL for the expiry of a spent record, given the placeholders of the caller's expiry and
// time: at least as long from now by the database's clock as the caller's clock gives it. A replica
// whose clock is behind accepts what it spent for that long, and Collect keeps the record as long (#1317).
func spentUntil(expiresAt, now string) string {
	return "greatest(" + expiresAt + "::timestamptz, clock_timestamp() + (" + expiresAt + "::timestamptz - " + now + "::timestamptz))"
}

// SpendLogin implements store.Logins.
func (s *Store) SpendLogin(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		// One conditional statement (ADR-0007 §2): it inserts, or replaces only an expired record;
		// no row affected means a live one exists.
		tag, err := tx.Exec(ctx, `INSERT INTO spent_logins (hash, expires_at) VALUES ($1, `+spentUntil("$2", "$3")+`)
			ON CONFLICT (hash) DO UPDATE SET expires_at = excluded.expires_at WHERE spent_logins.expires_at <= $3`,
			hash[:], ts(expiresAt), ts(now))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrConsumed
		}
		return nil
	})
}

// SpendAssertion implements store.ClientAssertions, as SpendLogin does for logins.
func (s *Store) SpendAssertion(ctx context.Context, hash [sha256.Size]byte, now, expiresAt time.Time) error {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return err
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO spent_assertions (hash, expires_at) VALUES ($1, `+spentUntil("$2", "$3")+`)
			ON CONFLICT (hash) DO UPDATE SET expires_at = excluded.expires_at WHERE spent_assertions.expires_at <= $3`,
			hash[:], ts(expiresAt), ts(now))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrConsumed
		}
		return nil
	})
}

// PriorAnswer implements store.ConsentAnswers.
func (s *Store) PriorAnswer(ctx context.Context, hash [sha256.Size]byte, now time.Time) (allow, ok bool, err error) {
	err = s.pool.QueryRow(ctx, "SELECT allow FROM consent_answers WHERE hash = $1 AND expires_at > $2",
		hash[:], ts(now)).Scan(&allow)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("postgres store: read consent answer: %w", err)
	}
	return allow, true, nil
}

// PublishEvent implements store.Events.
func (s *Store) PublishEvent(ctx context.Context, e store.Event) (int64, error) {
	if err := e.CheckNew(); err != nil {
		return 0, err
	}
	var id int64
	err := s.write(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO gateway_events (resource, caller, upstream, kind, replica, at)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, e.Resource, storedCaller(e.Caller), e.Upstream, e.Kind, e.Replica, ts(e.At)).Scan(&id)
	})
	if err != nil {
		return 0, fmt.Errorf("postgres store: publish event: %w", err)
	}
	return id, nil
}

// storedCaller is an event's caller as the caller column holds it: each NUL as \0 and each \ as \\,
// since the gateway's caller key joins its parts with a NUL, which PostgreSQL's text refuses
// (store.Event.Caller). A caller with neither is held as it is.
var storedCaller = strings.NewReplacer(`\`, `\\`, "\x00", `\0`).Replace

// callerStored is the caller storedCaller wrote.
func callerStored(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch {
		case i < len(s) && s[i] == '\\':
			b.WriteByte('\\')
		case i < len(s) && s[i] == '0':
			b.WriteByte(0)
		default:
			return "", errors.New("an event's caller holds an escape storedCaller never writes")
		}
	}
	return b.String(), nil
}

// EventsSince implements store.Events.
func (s *Store) EventsSince(ctx context.Context, after int64, limit int) ([]store.Event, int64, error) {
	var newest int64
	if err := s.pool.QueryRow(ctx, "SELECT coalesce(max(id), 0) FROM gateway_events").Scan(&newest); err != nil {
		return nil, 0, fmt.Errorf("postgres store: read events: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT id, resource, caller, upstream, kind, replica, at FROM gateway_events
		WHERE id > $1 ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("postgres store: read events: %w", err)
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.Event, error) {
		var e store.Event
		var caller string
		err := row.Scan(&e.ID, &e.Resource, &caller, &e.Upstream, &e.Kind, &e.Replica, &e.At)
		e.At = e.At.UTC()
		if err == nil {
			if e.Caller, err = callerStored(caller); err != nil {
				err = fmt.Errorf("event %d: %w", e.ID, err)
			}
		}
		return e, err
	})
	if err != nil {
		return nil, 0, fmt.Errorf("postgres store: read events: %w", err)
	}
	return nilIfEmpty(events), newest, nil
}

// AnswerFlow implements store.ConsentAnswers.
func (s *Store) AnswerFlow(ctx context.Context, hash [sha256.Size]byte, allow bool, now, expiresAt time.Time) (answer, first bool, err error) {
	if err := store.CheckSpend(now, expiresAt); err != nil {
		return false, false, err
	}
	err = s.write(ctx, func(tx pgx.Tx) error { // write retries the whole function, so it sets both results each time
		// As SpendLogin: it inserts, or replaces only an expired record; no row affected means a
		// live answer exists, which this transaction then reads.
		tag, err := tx.Exec(ctx, `INSERT INTO consent_answers (hash, allow, expires_at) VALUES ($1, $2, `+spentUntil("$3", "$4")+`)
			ON CONFLICT (hash) DO UPDATE SET allow = excluded.allow, expires_at = excluded.expires_at
			WHERE consent_answers.expires_at <= $4`,
			hash[:], allow, ts(expiresAt), ts(now))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			answer, first = allow, true
			return nil
		}
		first = false
		return tx.QueryRow(ctx, "SELECT allow FROM consent_answers WHERE hash = $1", hash[:]).Scan(&answer)
	})
	if err != nil {
		return false, false, err
	}
	return answer, first, nil
}

// RememberConsent implements store.Consents.
func (s *Store) RememberConsent(ctx context.Context, c store.Consent) error {
	if err := c.CheckNew(); err != nil {
		return err
	}
	k := c.Key
	var marked *time.Time // records_lifetime_at: see migration v3
	if c.RecordsLifetime {
		marked = new(ts(c.ApprovedAt))
	}
	var shown *int64 // see migration v4
	var shownAt *time.Time
	if c.Lifetime != 0 {
		shown, shownAt = new(c.Lifetime.Microseconds()), new(ts(c.ApprovedAt))
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at,
				shown_lifetime, shown_lifetime_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (issuer, subject, client_id, redirect, resource) DO UPDATE SET
				scopes = excluded.scopes, approved_at = excluded.approved_at, expires_at = excluded.expires_at,
				records_lifetime_at = excluded.records_lifetime_at, shown_lifetime = excluded.shown_lifetime, shown_lifetime_at = excluded.shown_lifetime_at`,
			k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource, c.Scopes, ts(c.ApprovedAt), ts(c.ExpiresAt), marked, shown, shownAt)
		return err
	})
}

// Consent implements store.Consents.
func (s *Store) Consent(ctx context.Context, k store.ConsentKey) (store.Consent, error) {
	c := store.Consent{Key: k}
	var shown *int64
	err := s.pool.QueryRow(ctx, `SELECT scopes, approved_at, expires_at, records_lifetime_at IS NOT DISTINCT FROM approved_at,
			CASE WHEN shown_lifetime_at = approved_at THEN shown_lifetime END FROM consents
		WHERE issuer = $1 AND subject = $2 AND client_id = $3 AND redirect = $4 AND resource = $5`,
		k.Issuer, k.Subject, k.ClientID, k.Redirect, k.Resource).Scan(&c.Scopes, &c.ApprovedAt, &c.ExpiresAt, &c.RecordsLifetime, &shown)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Consent{}, store.ErrNotFound
	}
	if err != nil {
		return store.Consent{}, fmt.Errorf("postgres store: consent: %w", err)
	}
	c.ApprovedAt, c.ExpiresAt = c.ApprovedAt.UTC(), c.ExpiresAt.UTC()
	if shown != nil {
		c.Lifetime = time.Duration(*shown) * time.Microsecond
	}
	c.Lifetime = store.LifetimeRead(c.Lifetime)
	return c, nil
}

// CreateClient implements store.Clients. SERIALIZABLE makes the count, the deletion and the insert one
// step, so concurrent registrations on any replica never exceed max, and a client another replica marks
// used meanwhile is not deleted: the deletion fails to serialize, and its retry sees the use.
func (s *Store) CreateClient(ctx context.Context, c store.Client, max int) ([]string, error) {
	if err := c.CheckNew(); err != nil {
		return nil, err
	}
	var evicted []string
	err := s.write(ctx, func(tx pgx.Tx) error {
		evicted = nil // a retried attempt starts afresh
		if err := mustNotExist(ctx, tx, "SELECT EXISTS (SELECT 1 FROM clients WHERE id = $1)", c.ID); err != nil {
			return err
		}
		if max > 0 {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM clients WHERE expires_at > $1", ts(c.CreatedAt)).Scan(&n); err != nil {
				return err
			}
			if over := n - max + 1; over > 0 {
				rows, err := tx.Query(ctx, `DELETE FROM clients WHERE id IN (SELECT id FROM clients
					WHERE used_at IS NULL AND expires_at > $1 ORDER BY expires_at, id LIMIT $2) RETURNING id`, ts(c.CreatedAt), over)
				if err != nil {
					return err
				}
				ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				if len(ids) < over {
					return store.ErrFull // rolls the deletion back
				}
				evicted = ids
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO clients (id, metadata, created_at, expires_at) VALUES ($1, $2, $3, $4)",
			c.ID, c.Metadata, ts(c.CreatedAt), ts(c.ExpiresAt))
		return err
	})
	if err != nil {
		return nil, err
	}
	return evicted, nil
}

// Client implements store.Clients.
func (s *Store) Client(ctx context.Context, id string) (store.Client, error) {
	var c store.Client
	var used *time.Time
	err := s.pool.QueryRow(ctx, "SELECT id, metadata, created_at, used_at, expires_at FROM clients WHERE id = $1", id).
		Scan(&c.ID, &c.Metadata, &c.CreatedAt, &used, &c.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Client{}, store.ErrNotFound
	}
	if err != nil {
		return store.Client{}, fmt.Errorf("postgres store: client: %w", err)
	}
	c.CreatedAt, c.ExpiresAt = c.CreatedAt.UTC(), c.ExpiresAt.UTC()
	if used != nil {
		c.UsedAt = used.UTC()
	}
	return c, nil
}

// UseClient implements store.Clients. A use that changes nothing (already used, and not extending
// by at least minExtension) does not write.
func (s *Store) UseClient(ctx context.Context, id string, now, expires time.Time, minExtension time.Duration) error {
	c, err := s.Client(ctx, id)
	if err != nil {
		return err
	}
	if !c.UsedAt.IsZero() && expires.Before(c.ExpiresAt.Add(minExtension)) {
		return nil
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE clients SET used_at = coalesce(used_at, $1),
			expires_at = CASE WHEN $2 >= expires_at + $3::bigint * interval '1 microsecond' THEN $2 ELSE expires_at END
			WHERE id = $4`, ts(now), ts(expires), minExtension.Microseconds(), id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

// revokeGrant revokes grant id as of at, for RevokeGrant and a reused refresh token alike: its
// user's consents to its client are forgotten, the grant goes with its code and refresh tokens (ON
// DELETE CASCADE), and every token issued up to at is refused. ErrNotFound when there is no such grant.
func revokeGrant(ctx context.Context, tx pgx.Tx, id string, at time.Time) error {
	if err := forgetGrant(ctx, tx, id); err != nil {
		return err
	}
	return endGrant(ctx, tx, id, at)
}

// endGrant deletes grant id with its code and refresh tokens (ON DELETE CASCADE) and refuses every
// token issued up to at; revokeGrant is endGrant after forgetting the consents, and the grant cap
// (CreateGrant) is endGrant alone. ErrNotFound when there is no such grant.
func endGrant(ctx context.Context, tx pgx.Tx, id string, at time.Time) error {
	tag, err := tx.Exec(ctx, "DELETE FROM grants WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	_, err = tx.Exec(ctx, "INSERT INTO revocations (grant_id, subject, before, at) VALUES ($1, '', $2, "+revokedAt("$2")+")", id, ts(at))
	return err
}

// forgetGrant deletes the consents of a grant's user and client, before the grant itself goes.
func forgetGrant(ctx context.Context, tx pgx.Tx, grantID string) error {
	_, err := tx.Exec(ctx, `DELETE FROM consents WHERE (issuer, subject, client_id) IN
		(SELECT issuer, subject, client_id FROM grants WHERE id = $1)`, grantID)
	return err
}

func mustHaveGrant(ctx context.Context, tx pgx.Tx, id string) error {
	var ok bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM grants WHERE id = $1)", id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	return nil
}

// mustNotExist runs an EXISTS query and returns ErrExists when it is true.
func mustNotExist(ctx context.Context, tx pgx.Tx, query string, arg any) error {
	var exists bool
	if err := tx.QueryRow(ctx, query, arg).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return store.ErrExists
	}
	return nil
}

// ts is a time as PostgreSQL keeps it: microseconds (store.go allows it), in UTC. pgx truncates
// on its own; doing it here too makes comparisons in Go agree with the stored value.
func ts(t time.Time) time.Time { return t.Truncate(time.Microsecond).UTC() }

func nonNil(s []string) []string { return append([]string{}, s...) }

// nilIfEmpty: nil and empty are stored alike (an empty bytea is NULL, as SQLite's adapter stores
// it), so scopes and IdP tokens read back as nil when there are none.
func nilIfEmpty[S ~[]E, E any](s S) S {
	if len(s) == 0 {
		return nil
	}
	return s
}
