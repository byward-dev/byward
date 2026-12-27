-- Fixture for schema v12 (v11 plus redeemed grants), frozen when v12 is released. Never edit it: a
-- new schema version gets a new file (vN.sql) built by that version's code. It holds everything
-- v11.sql holds; the fixture grant takes the column's default and reads back redeemed, as every
-- grant from before v12 does (sqlite_test.go).

CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) STRICT;
INSERT INTO meta (key, value) VALUES ('epoch', 1), ('writes', 3);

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
CREATE INDEX revocations_subject ON revocations (subject, before);

-- 2026-11-06T12:00:00Z = 1793966400000000 µs; expiry far in the future (2099-01-01 = 4070908800000000 µs).
INSERT INTO grants VALUES ('fixture-grant', 'fixture-client', 'tid:fixture', 'https://idp.example/v2.0',
	'https://mcp.example.com/mcp', '["mcp"]', X'736561', 1793966400000000, 4070908800000000, 1);
INSERT INTO codes VALUES ('fixture-grant', 'fixture-client', 'http://127.0.0.1:33418/callback',
	'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', '["mcp"]', 4070908800000000, 0);
INSERT INTO refresh_tokens VALUES (X'918b7df4f2e8d18c096db4cdced88cf630a86839288472a5442714be311abb80',
	'fixture-grant', 'fixture-client', 1793966400000000, 4070908800000000);

INSERT INTO revocations (grant_id, subject, before, at) VALUES ('fixture-revoked', '', 1793966400000000, 1793966400000000);
INSERT INTO revocations (grant_id, subject, before, at) VALUES ('', 'tid:fixture-revoked-subject', 1793966400000000, 1793966401000000);

-- Litestream adds this table to databases it replicates (ADR-0007 Consequences).
CREATE TABLE _litestream_lock (id INTEGER);

-- v2: refresh-token rotation. fixture-refresh is current (rotated_at NULL); fixture-refresh-old was
-- rotated to it.
ALTER TABLE refresh_tokens ADD COLUMN rotated_at INTEGER;
ALTER TABLE refresh_tokens ADD COLUMN successor BLOB;

-- A refresh token rotated 1 s after creation; its successor is the current fixture-refresh token.
INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at, rotated_at, successor)
	VALUES (X'f7a621603a17f47a345c2a6e29ac9be70dc860f4904fa9370caf4800a2c7ff3c', 'fixture-grant', 'fixture-client',
	1793966400000000, 4070908800000000, 1793966401000000,
	X'918b7df4f2e8d18c096db4cdced88cf630a86839288472a5442714be311abb80');

-- v3: revoke-all. A cut-off for every subject, recorded 2 s after creation.
ALTER TABLE revocations ADD COLUMN scope TEXT NOT NULL DEFAULT '' CHECK (scope IN ('', 'all'));
INSERT INTO revocations (grant_id, subject, scope, before, at) VALUES ('', '', 'all', 1793966400000000, 1793966402000000);

-- v4: dynamic client registrations. fixture-dcr-client was registered at the fixture time and used
-- 1 s later; its metadata is opaque to the store.
CREATE TABLE clients (
	id         TEXT PRIMARY KEY,
	metadata   BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	used_at    INTEGER,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX clients_expires ON clients (expires_at);
INSERT INTO clients (id, metadata, created_at, used_at, expires_at)
	VALUES ('fixture-dcr-client', CAST('{"client_name":"Fixture"}' AS BLOB), 1793966400000000, 1793966401000000, 4070908800000000);

-- v5: remembered consent. tid:fixture approved fixture-client at the fixture time.
CREATE TABLE consents (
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
CREATE INDEX consents_expires ON consents (expires_at);
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at)
	VALUES ('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'http://127.0.0.1/cb', 'https://mcp.example.com/mcp', '["mcp"]',
		1793966400000000, 4070908800000000);

CREATE TABLE spent_logins (
	hash       BLOB PRIMARY KEY,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX spent_logins_expires ON spent_logins (expires_at);
INSERT INTO spent_logins (hash, expires_at)
	VALUES (X'8ea11d1439a992ef70e530b26454b51ce2fc800bbdf5c390c046c85592134171', 4070908800000000);

CREATE TABLE spent_assertions (
	hash       BLOB PRIMARY KEY,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX spent_assertions_expires ON spent_assertions (expires_at);
INSERT INTO spent_assertions (hash, expires_at)
	VALUES (X'ab60d4b937e2c61ba26c57d2e4e1250d8da2a724c01a40de7255f95f8013b339', 4070908800000000);

-- v8: the consent lifetime mark. The v5 consent above stays unmarked (NULL).
ALTER TABLE consents ADD COLUMN records_lifetime_at INTEGER;
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at)
	VALUES ('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'https://app.example/cb', 'https://mcp.example.com/mcp',
		'["mcp","offline_access"]', 1793966400000000, 4070908800000000, 1793966400000000),
	('https://idp.example/v2.0', 'tid:fixture-reapproved', 'fixture-client', 'https://app.example/cb', 'https://mcp.example.com/mcp',
		'["mcp","offline_access"]', 1793966401000000, 4070908800000000, 1793966400000000);

-- v9: the lifetime the consent page showed, in microseconds. Every consent above stays NULL.
ALTER TABLE consents ADD COLUMN shown_lifetime INTEGER;
ALTER TABLE consents ADD COLUMN shown_lifetime_at INTEGER;
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at, shown_lifetime, shown_lifetime_at)
	VALUES ('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'https://app.example/shown', 'https://mcp.example.com/mcp',
		'["mcp","offline_access"]', 1793966400000000, 4070908800000000, 1793966400000000, 604800000000, 1793966400000000),
	('https://idp.example/v2.0', 'tid:fixture-reapproved', 'fixture-client', 'https://app.example/shown', 'https://mcp.example.com/mcp',
		'["mcp","offline_access"]', 1793966401000000, 4070908800000000, 1793966401000000, 7689600000000, 1793966400000000);

-- v10: consent answers. The flow sha256("fixture-flow") was answered Allow.
CREATE TABLE consent_answers (
	hash       BLOB PRIMARY KEY,
	allow      INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX consent_answers_expires ON consent_answers (expires_at);
INSERT INTO consent_answers (hash, allow, expires_at)
	VALUES (X'38d604ba6ef0c0734a002ed350f225d003d809cc01af2336a171ad146385b977', 1, 4070908800000000);

-- v11: gateway events. Event 7 was published at 2026-11-06T12:00:00Z by replica fixture-replica.
CREATE TABLE gateway_events (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	resource TEXT NOT NULL,
	caller   TEXT NOT NULL,
	upstream TEXT NOT NULL,
	kind     TEXT NOT NULL,
	replica  TEXT NOT NULL,
	at       INTEGER NOT NULL
) STRICT;
CREATE INDEX gateway_events_at ON gateway_events (at);
INSERT INTO gateway_events (id, resource, caller, upstream, kind, replica, at)
	VALUES (7, 'g', 'tid:fixture', 'a', 'tools', 'fixture-replica', 1793966400000000);

-- v12: redeemed grants. The fixture grant above takes the default, redeemed; fixture-pending is a
-- sign-in whose code was never redeemed, 1 s later.
ALTER TABLE grants ADD COLUMN redeemed INTEGER NOT NULL DEFAULT 1 CHECK (redeemed IN (0, 1));
INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, idp_tokens, created_at, expires_at, epoch, redeemed)
	VALUES ('fixture-pending', 'fixture-client', 'tid:fixture', 'https://idp.example/v2.0',
	'https://mcp.example.com/mcp', '["mcp"]', X'70656e', 1793966401000000, 4070908800000000, 1, 0);

PRAGMA user_version = 12;
