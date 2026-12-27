package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/byward-dev/byward/internal/store"
)

// migrations are forward-only (ADR-0007): migrations[i] takes the schema from version i to i+1.
// PRAGMA user_version holds the version; it is part of each migration's transaction. Never edit a
// released migration: append a new one, and add its fixture under testdata/schema.
var migrations = []string{
	// v1
	`CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) STRICT;
	INSERT INTO meta (key, value) VALUES ('epoch', 1), ('writes', 0);

	CREATE TABLE grants (
		id         TEXT PRIMARY KEY,
		client_id  TEXT NOT NULL,
		subject    TEXT NOT NULL,
		issuer     TEXT NOT NULL,
		resource   TEXT NOT NULL,
		scopes     TEXT NOT NULL,
		idp_tokens BLOB,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		epoch      INTEGER NOT NULL
	) STRICT;
	CREATE INDEX grants_subject ON grants (subject, created_at);
	CREATE INDEX grants_expires ON grants (expires_at);

	CREATE TABLE codes (
		grant_id       TEXT PRIMARY KEY REFERENCES grants (id) ON DELETE CASCADE,
		client_id      TEXT NOT NULL,
		redirect_uri   TEXT NOT NULL,
		code_challenge TEXT NOT NULL,
		scopes         TEXT NOT NULL,
		expires_at     INTEGER NOT NULL,
		consumed       INTEGER NOT NULL DEFAULT 0
	) STRICT;

	CREATE TABLE refresh_tokens (
		hash            BLOB PRIMARY KEY,
		grant_id        TEXT NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
		client_id       TEXT NOT NULL,
		created_at      INTEGER NOT NULL,
		idle_expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

	CREATE TABLE revocations (
		seq      INTEGER PRIMARY KEY,
		grant_id TEXT NOT NULL,
		subject  TEXT NOT NULL,
		before   INTEGER NOT NULL,
		at       INTEGER NOT NULL
	) STRICT;
	CREATE INDEX revocations_subject ON revocations (subject, before);`,

	// v2: refresh-token rotation (ADR-0006 §4). rotated_at is NULL while the token is current;
	// successor is the hash of the token issued in its place, moved to the newest one when a retry
	// within the grace window issues another.
	`ALTER TABLE refresh_tokens ADD COLUMN rotated_at INTEGER;
	ALTER TABLE refresh_tokens ADD COLUMN successor BLOB;`,

	// v3: revoke-all (ADR-0006 §9). A cut-off for every subject is marked explicitly, never by an
	// empty subject, so a row naming nothing cannot revoke everyone.
	`ALTER TABLE revocations ADD COLUMN scope TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'all'));`,

	// v4: dynamic client registrations (ADR-0008 §2-3). used_at is NULL until the client first
	// redeems a code; never-used clients are collected after store.UnusedClientLifetime.
	`CREATE TABLE clients (
		id         TEXT PRIMARY KEY,
		metadata   BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		used_at    INTEGER,
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX clients_expires ON clients (expires_at);`,

	// v5: remembered consent (ADR-0010 §2-3). One row per user, client, redirect key and resource;
	// scopes is a JSON array like grants.scopes.
	`CREATE TABLE consents (
		issuer      TEXT NOT NULL,
		subject     TEXT NOT NULL,
		client_id   TEXT NOT NULL,
		redirect    TEXT NOT NULL,
		resource    TEXT NOT NULL,
		scopes      TEXT NOT NULL,
		approved_at INTEGER NOT NULL,
		expires_at  INTEGER NOT NULL,
		PRIMARY KEY (issuer, subject, client_id, redirect, resource)
	) STRICT;
	CREATE INDEX consents_subject ON consents (subject, approved_at);
	CREATE INDEX consents_expires ON consents (expires_at);`,
	// v6: spent logins (#150). A login lives in its sealed cookie; this row makes it single use on
	// the server. hash is SHA-256 of the login's IdP state.
	`CREATE TABLE spent_logins (
		hash       BLOB PRIMARY KEY,
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX spent_logins_expires ON spent_logins (expires_at);`,
	// v7: spent client assertions (#227). A private_key_jwt assertion /token accepted; hash is
	// SHA-256 of its replay key, never the jti.
	`CREATE TABLE spent_assertions (
		hash       BLOB PRIMARY KEY,
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX spent_assertions_expires ON spent_assertions (expires_at);`,
	// v8: consents written under the lifetime rule (#363). records_lifetime_at is the approved_at of
	// the write that marked the consent; the mark counts only while it still equals approved_at, so
	// an older binary that re-approves the consent (setting approved_at but not this column) leaves
	// it unmarked. NULL on every row from before this version.
	`ALTER TABLE consents ADD COLUMN records_lifetime_at INTEGER;`,
	// v9: the lifetime the consent page showed (#727), in microseconds. shown_lifetime_at is the
	// approved_at of the write that stored it and counts like records_lifetime_at, so a re-approval
	// by an older binary leaves no stale lifetime. NULL on every row from before this version.
	`ALTER TABLE consents ADD COLUMN shown_lifetime INTEGER;
	ALTER TABLE consents ADD COLUMN shown_lifetime_at INTEGER;`,
	// v10: consent answers (#903), so an answer given at one replica holds at every other. hash is
	// SHA-256 of the flow's ID; allow is 1 for Allow, 0 for Deny. A row lives as long as the flow.
	`CREATE TABLE consent_answers (
		hash       BLOB PRIMARY KEY,
		allow      INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX consent_answers_expires ON consent_answers (expires_at);`,
	// v11: gateway events (ADR-0036 §10, #970): a list change one replica heard, for the others to
	// read. AUTOINCREMENT, so a number is never given twice, even once Collect has dropped the
	// highest; caller is empty for a public list. A row lives EventRetention.
	`CREATE TABLE gateway_events (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		resource TEXT NOT NULL,
		caller   TEXT NOT NULL,
		upstream TEXT NOT NULL,
		kind     TEXT NOT NULL,
		replica  TEXT NOT NULL,
		at       INTEGER NOT NULL
	) STRICT;
	CREATE INDEX gateway_events_at ON gateway_events (at);`,
	// v12: redeemed grants (#1179). redeemed is 1 once the grant's authorization code is redeemed;
	// the cap on a user's grants counts unredeemed and redeemed grants apart, so sign-ins nobody
	// redeems never end a grant in use. Every grant from before this version counts as redeemed, as
	// it did against the one cap then; a grant whose code is still unredeemed lives LoginLifetime.
	`ALTER TABLE grants ADD COLUMN redeemed INTEGER NOT NULL DEFAULT 1 CHECK (redeemed IN (0, 1));`,
}

// schemaVersion is the schema this binary writes.
func schemaVersion() int { return len(migrations) }

// current is migrate for an operator command, which never migrates: the schema must be this
// binary's. Version 0 is a database byward never set up (store.ErrNoStore); another version is
// store.ErrOlderSchema or store.ErrNewerSchema.
func current(ctx context.Context, db *sql.DB) error {
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("sqlite store: read schema version: %w", err)
	}
	return sameSchema(v) // present checked it; another process may have changed it since
}

// sameSchema refuses, for an operator command, a schema version other than this binary's: 0 is a
// database byward never set up (store.ErrNoStore).
func sameSchema(v int) error {
	switch {
	case v == 0:
		return fmt.Errorf("%w: %s holds no byward schema", store.ErrNoStore, fileName)
	case v > schemaVersion():
		return fmt.Errorf("%w: v%d, this byward's v%d", store.ErrNewerSchema, v, schemaVersion())
	case v < schemaVersion():
		return fmt.Errorf("%w: v%d, this byward's v%d", store.ErrOlderSchema, v, schemaVersion())
	}
	return nil
}

// migrate brings db to SchemaVersion. A newer schema is refused: downgrading needs a backup
// (ADR-0007 Consequences).
func migrate(ctx context.Context, db *sql.DB) error {
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("sqlite store: read schema version: %w", err)
	}
	if v > schemaVersion() {
		return fmt.Errorf("sqlite store: database schema v%d is newer than this binary's v%d; downgrading needs the backup taken before the upgrade", v, schemaVersion())
	}
	for ; v < schemaVersion(); v++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite store: migrate to v%d: %w", v+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite store: migrate to v%d: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("sqlite store: migrate to v%d: %w", v+1, err)
		}
	}
	return nil
}
