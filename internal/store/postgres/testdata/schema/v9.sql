-- Schema v9 (v8 plus redeemed grants, #1179) as released, with data the migration test reads back
-- through the store (postgres_integration_test.go). The fixture grant takes the column's default and
-- reads back redeemed, as every grant from before v9 does; fixture-pending is a sign-in whose code
-- was never redeemed, 1 s later.
-- Times: 2026-11-06 12:00 UTC is fixtureCreated, 2099-01-01 is fixtureExpires.
CREATE TABLE meta (key text PRIMARY KEY, value bigint NOT NULL);
INSERT INTO meta (key, value) VALUES ('epoch', 1);
CREATE SEQUENCE store_writes;

CREATE TABLE grants (
	id         text PRIMARY KEY,
	client_id  text NOT NULL,
	subject    text NOT NULL,
	issuer     text NOT NULL,
	resource   text NOT NULL,
	scopes     text[] NOT NULL,
	idp_tokens bytea,
	created_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	epoch      bigint NOT NULL
);
CREATE INDEX grants_subject ON grants (subject, created_at);
CREATE INDEX grants_created ON grants (created_at);
CREATE INDEX grants_expires ON grants (expires_at);

CREATE TABLE codes (
	grant_id       text PRIMARY KEY REFERENCES grants (id) ON DELETE CASCADE,
	client_id      text NOT NULL,
	redirect_uri   text NOT NULL,
	code_challenge text NOT NULL,
	scopes         text[] NOT NULL,
	expires_at     timestamptz NOT NULL,
	consumed       boolean NOT NULL DEFAULT false
);
CREATE INDEX codes_expires ON codes (expires_at);

-- rotated_at is NULL while the token is current; successor is the hash of the token issued in
-- its place, moved to the newest one when a retry within the grace window issues another.
CREATE TABLE refresh_tokens (
	hash            bytea PRIMARY KEY,
	grant_id        text NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
	client_id       text NOT NULL,
	created_at      timestamptz NOT NULL,
	idle_expires_at timestamptz NOT NULL,
	rotated_at      timestamptz,
	successor       bytea
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);
CREATE INDEX refresh_tokens_idle ON refresh_tokens (idle_expires_at);

-- A cut-off for every subject is marked by scope, never by an empty subject, so a row naming
-- nothing cannot revoke everyone.
CREATE TABLE revocations (
	seq      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	grant_id text NOT NULL,
	subject  text NOT NULL,
	scope    text NOT NULL DEFAULT '' CHECK (scope IN ('', 'all')),
	before   timestamptz NOT NULL,
	at       timestamptz NOT NULL
);
CREATE INDEX revocations_subject ON revocations (subject, before);
CREATE INDEX revocations_at ON revocations (at);

-- used_at is NULL until the client first redeems a code.
CREATE TABLE clients (
	id         text PRIMARY KEY,
	metadata   bytea NOT NULL,
	created_at timestamptz NOT NULL,
	used_at    timestamptz,
	expires_at timestamptz NOT NULL
);
CREATE INDEX clients_expires ON clients (expires_at);

CREATE TABLE consents (
	issuer      text NOT NULL,
	subject     text NOT NULL,
	client_id   text NOT NULL,
	redirect    text NOT NULL,
	resource    text NOT NULL,
	scopes      text[] NOT NULL,
	approved_at timestamptz NOT NULL,
	expires_at  timestamptz NOT NULL,
	PRIMARY KEY (issuer, subject, client_id, redirect, resource),
	records_lifetime_at timestamptz,
	shown_lifetime bigint,
	shown_lifetime_at timestamptz
);
CREATE INDEX consents_subject ON consents (subject, approved_at);
CREATE INDEX consents_approved ON consents (approved_at);
CREATE INDEX consents_expires ON consents (expires_at);

-- hash is SHA-256 of the login's IdP state (#150).
CREATE TABLE spent_logins (
	hash       bytea PRIMARY KEY,
	expires_at timestamptz NOT NULL
);
CREATE INDEX spent_logins_expires ON spent_logins (expires_at);

CREATE TABLE schema_version (version integer NOT NULL);
CREATE TABLE spent_assertions (
	hash       bytea PRIMARY KEY,
	expires_at timestamptz NOT NULL
);
CREATE INDEX spent_assertions_expires ON spent_assertions (expires_at);

CREATE TABLE consent_answers (
	hash       bytea PRIMARY KEY,
	allow      boolean NOT NULL,
	expires_at timestamptz NOT NULL
);
CREATE INDEX consent_answers_expires ON consent_answers (expires_at);

CREATE UNLOGGED TABLE rate_limits (
	hash    bytea PRIMARY KEY,
	tokens  double precision NOT NULL,
	last    timestamptz NOT NULL,
	ok      boolean NOT NULL,
	full_at timestamptz NOT NULL
);
CREATE INDEX rate_limits_full ON rate_limits (full_at);

CREATE TABLE gateway_events (
	id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	resource text NOT NULL,
	caller   text NOT NULL,
	upstream text NOT NULL,
	kind     text NOT NULL,
	replica  text NOT NULL,
	at       timestamptz NOT NULL
);
CREATE INDEX gateway_events_at ON gateway_events (at);

CREATE UNLOGGED SEQUENCE gateway_relay_n;
CREATE UNLOGGED TABLE gateway_relay (
	park       text NOT NULL,
	round      integer NOT NULL,
	n          bigint NOT NULL,
	owner      text NOT NULL,
	waiter     text NOT NULL,
	state      text NOT NULL CHECK (state IN ('spent', 'answered', 'taken', 'withdrawn', 'outcome', 'done')),
	answer     bytea CHECK (octet_length(answer) <= 8392704),
	outcome    bytea CHECK (octet_length(outcome) <= 16781312),
	expires_at timestamptz NOT NULL,
	PRIMARY KEY (park, round)
);
CREATE INDEX gateway_relay_answers ON gateway_relay (owner, n) WHERE state = 'answered';
CREATE INDEX gateway_relay_expires ON gateway_relay (expires_at);
ALTER TABLE grants ADD COLUMN redeemed boolean NOT NULL DEFAULT true;

INSERT INTO schema_version (version) VALUES (9);
SELECT setval('store_writes', 9);

INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, idp_tokens, created_at, expires_at, epoch) VALUES
	('fixture-grant', 'fixture-client', 'tid:fixture', 'https://idp.example/v2.0', 'https://mcp.example.com/mcp', '{mcp}',
	 'sea'::bytea, '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00', 1);
INSERT INTO grants (id, client_id, subject, issuer, resource, scopes, idp_tokens, created_at, expires_at, epoch, redeemed) VALUES
	('fixture-pending', 'fixture-client', 'tid:fixture', 'https://idp.example/v2.0', 'https://mcp.example.com/mcp', '{mcp}',
	 'pen'::bytea, '2026-11-06 12:00:01+00', '2099-01-01 00:00:00+00', 1, false);
INSERT INTO codes (grant_id, client_id, redirect_uri, code_challenge, scopes, expires_at) VALUES
	('fixture-grant', 'fixture-client', 'http://127.0.0.1:33418/callback', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', '{mcp}',
	 '2099-01-01 00:00:00+00');
-- fixture-refresh-old was rotated 1 s after creation to fixture-refresh, the current token.
INSERT INTO refresh_tokens (hash, grant_id, client_id, created_at, idle_expires_at, rotated_at, successor) VALUES
	(sha256('fixture-refresh-old'::bytea), 'fixture-grant', 'fixture-client', '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00',
	 '2026-11-06 12:00:01+00', sha256('fixture-refresh'::bytea)),
	(sha256('fixture-refresh'::bytea), 'fixture-grant', 'fixture-client', '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00',
	 NULL, NULL);
INSERT INTO revocations (grant_id, subject, scope, before, at) VALUES
	('fixture-revoked', '', '', '2026-11-06 12:00:00+00', '2026-11-06 12:00:00+00'),
	('', 'tid:fixture-revoked-subject', '', '2026-11-06 12:00:00+00', '2026-11-06 12:00:01+00'),
	('', '', 'all', '2026-11-06 12:00:00+00', '2026-11-06 12:00:02+00');
INSERT INTO clients (id, metadata, created_at, used_at, expires_at) VALUES
	('fixture-dcr-client', '{"client_name":"Fixture"}'::bytea, '2026-11-06 12:00:00+00', '2026-11-06 12:00:01+00', '2099-01-01 00:00:00+00');
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at) VALUES
	('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'http://127.0.0.1/cb', 'https://mcp.example.com/mcp', '{mcp}',
	 '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00');
-- Marked under the lifetime rule (records_lifetime_at = approved_at), and marked then re-approved 1 s
-- later by an older binary, which sets approved_at but not records_lifetime_at.
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at) VALUES
	('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'https://app.example/cb', 'https://mcp.example.com/mcp', '{mcp,offline_access}',
	 '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00', '2026-11-06 12:00:00+00'),
	('https://idp.example/v2.0', 'tid:fixture-reapproved', 'fixture-client', 'https://app.example/cb', 'https://mcp.example.com/mcp', '{mcp,offline_access}',
	 '2026-11-06 12:00:01+00', '2099-01-01 00:00:00+00', '2026-11-06 12:00:00+00');
-- The lifetime the page showed (shown_lifetime, µs): a 7-day page (shown_lifetime_at = approved_at),
-- and an 89-day page re-approved 1 s later by an older binary, which sets approved_at but not
-- shown_lifetime_at, so it must read as 720 h, never 89 days.
INSERT INTO consents (issuer, subject, client_id, redirect, resource, scopes, approved_at, expires_at, records_lifetime_at, shown_lifetime, shown_lifetime_at) VALUES
	('https://idp.example/v2.0', 'tid:fixture', 'fixture-client', 'https://app.example/shown', 'https://mcp.example.com/mcp', '{mcp,offline_access}',
	 '2026-11-06 12:00:00+00', '2099-01-01 00:00:00+00', '2026-11-06 12:00:00+00', 604800000000, '2026-11-06 12:00:00+00'),
	('https://idp.example/v2.0', 'tid:fixture-reapproved', 'fixture-client', 'https://app.example/shown', 'https://mcp.example.com/mcp', '{mcp,offline_access}',
	 '2026-11-06 12:00:01+00', '2099-01-01 00:00:00+00', '2026-11-06 12:00:01+00', 7689600000000, '2026-11-06 12:00:00+00');
INSERT INTO spent_logins (hash, expires_at) VALUES (sha256('fixture-login'::bytea), '2099-01-01 00:00:00+00');
INSERT INTO spent_assertions (hash, expires_at) VALUES (sha256('fixture-assertion'::bytea), '2099-01-01 00:00:00+00');
INSERT INTO consent_answers (hash, allow, expires_at) VALUES (sha256('fixture-flow'::bytea), true, '2099-01-01 00:00:00+00');
-- Event 7, a tools list change of resource g for caller tid:fixture, restored as pg_dump restores
-- an identity: the row with its number, and the sequence set to it, so the next event is numbered
-- above it.
INSERT INTO gateway_events (id, resource, caller, upstream, kind, replica, at) OVERRIDING SYSTEM VALUE
	VALUES (7, 'g', 'tid:fixture', 'a', 'tools', 'fixture-replica', '2026-11-06 12:00:00+00');
SELECT setval(pg_get_serial_sequence('gateway_events', 'id'), 7);
