# ADR-0007: State and storage — one store interface, embedded SQLite by default

- Status: Accepted; clarified 2026-11-07 (#150); amended 2026-11-13 (#227), 2026-11-14 (#365), 2026-12-27 (#1180); amended by ADR-0035; amended by ADR-0036
- Date: 2026-11-05
- Issue: #6 (F5)

## Context

ADR-0006 needs stored state: single-use authorization codes, grants (refresh-token hashes,
rotation family, encrypted IdP tokens), revocations, and DCR client records that outlive refresh
tokens. A fully stateless design cannot do single-use codes, rotation or revocation; babs calls its
own stateless mode "dev-only" because "codes/refresh [are] replayable within TTL" and requires
Redis in production. Competitors store state in bbolt (sigbit — "multiple processes cannot open
the same database"), memory by default (Pomerium, ToolHive), Redis (babs, ToolHive), or a
pluggable store with signing keys inside it (dex). sigbit defaults its data directory to `./data`
relative to the working directory and keeps its private key there.

Options no competitor ships were surveyed too (2026-11-05): Litestream v0.5.18 gives SQLite
continuous backup (single writer); LiteFS (last release 2025-04, FUSE + Consul), rqlite (a separate
server; no explicit transactions), dqlite and go-libsql (CGO), embedded Raft (quorum and recovery
burden) and Kubernetes CRDs (write-rate and size limits) do not fit. Remote KMS calls per token
cost latency, throttling and money; unwrapping a data key once at startup does not.

A restore brings back refresh tokens rotated after the restore point and erases reuse-detection
history; rotating the sealing key (ADR-0006) does not touch stored refresh tokens.

## Decision

1. **One narrow store interface** split by concern (codes, grants, revocations, clients), with a
   shared conformance test suite every adapter must pass; garbage collection of expired rows and
   in-code migrations are part of the interface (dex patterns).
2. **v0.1 adapter: embedded SQLite** via `modernc.org/sqlite` (pure Go, no CGO): WAL mode, busy
   timeout, file mode `0600`; code consumption and rotation are conditional updates in one
   transaction. **PostgreSQL adapter (`pgx/v5`) in v0.2** for more than one replica; we claim
   PostgreSQL only and keep SQL portable (single-statement conditional updates, retry on
   serialization failures). Postgres connections require TLS unless explicitly disabled.
   _Amended 2026-11-13 (#227):_ the adapter ships in v0.3, for PostgreSQL 15 or later, with TLS
   verify-full only; see the amendment below.
3. **Stateless where possible:** logins in progress are a sealed blob plus a `__Host-` cookie;
   access tokens are sealed (ADR-0006); the legacy `Mcp-Session-Id` binding is a sealed wrapper
   (amends ADR-0004).
   _Clarified 2026-11-07 (#150):_ a login in progress stays in its sealed cookie, but the store
   records each one a callback has used (a hash of its IdP state, until the login lifetime ends),
   so a login is single use on the server too and not only by the browser deleting its cookie.
4. **Several replicas only for HTTP upstreams.** stdio upstream processes live on one replica
   (ADR-0003); a multi-replica store with a stdio upstream is rejected at startup.
   _Amended by ADR-0035:_ with a resources file, the PostgreSQL store is refused when any
   resource is stdio.
   _Amended by ADR-0036 (built after v0.7):_ the rule generalises. Each part of a resource that keeps
   replica-local state declares it, and the PostgreSQL store is refused when any part does: stdio upstreams
   and gateway resources today. A registry walk checks the declarations.
   _Amended by ADR-0036 §10, rewritten at its acceptance (2026-12-13, #907):_ each declaration also says
   how the resource stays correct on several replicas, and gateway resources run on several replicas.
   The PostgreSQL store is refused only for stdio upstreams, a gateway resource's included.
5. **Keys never live in the store.** They come from a file or env with a key ID and a list of
   previous keys; generating and persisting keys is allowed only in an explicit single-node
   development mode, into a separate `0600` key file. A KMS key-unwrapping seam (Azure Key Vault
   first) is v0.2+.
   _Amended 2026-11-14 (#365):_ no mode generates keys, development mode included. The operator
   creates every sealing key and assertion signing key, and a missing or empty key directory stops
   startup, with `--dev` too ([sealing keys](../how-to/sealing-keys.md)). The keys come from a key
   directory, one file per key named by its key ID, not from the environment.
6. **No paths relative to the working directory.** The data directory defaults to the OS state
   directory (`/var/lib/byward` in the container image); its absolute path is logged at
   startup and an unwritable directory fails startup.
7. **Store outages:** readiness depends on the store, liveness does not. Refresh and revoke return
   503; access tokens keep working until the revocation list is 30 s stale, then fail closed
   (ADR-0006).
8. **Backup and restore:** documented Litestream sidecar for the SQLite default (backup and
   disaster recovery, not high availability), with a restore test in CI; `pg_dump` for Postgres.
9. **Store epoch with automatic restore detection.** Each grant records the epoch it was created
   in. The store keeps a write counter mirrored to a small file next to the keys (outside the
   backup); at startup a store behind that file is treated as restored: the epoch is bumped, refresh
   tokens from older epochs are refused (users sign in again), and the event is logged.

## Consequences

- One replica, no external dependency by default; HA needs v0.2's PostgreSQL adapter and is
  limited to HTTP upstreams.
- A store outage longer than 30 s stops the proxy — deliberate (fail safe).
- The schema becomes public interface: migrations are forward-only; downgrading needs a backup.
- Litestream's `_litestream_lock` table appears in the database and must be tolerated.

## Considered options

- Fully stateless — rejected: fails single-use codes, rotation and revocation.
- bbolt — rejected: single process, no SQL parity with PostgreSQL.
- Memory by default with Redis/Valkey optional — rejected: loses state on restart and adds an
  external dependency; a KV adapter only if asked for (Valkey, BSD-3).
- LiteFS, rqlite, dqlite, libSQL/Turso, embedded Raft, Kubernetes CRDs — rejected (see Context).
- Keys stored in the database (dex) — rejected: a leaked backup would leak the keys.
- Manual epoch bump only — rejected: an operator restoring by file copy forgets it.

## Amendment 2026-11-13 (#227): the PostgreSQL adapter

Approved on #227 on 2026-11-08; built in three PRs (the adapter; the JTI replay cache in the store;
wiring, restore detection and docs).

1. **Version and driver.** PostgreSQL 15 or later (15 is supported until 2027-11-11,
   postgresql.org/support/versioning), through `github.com/jackc/pgx/v5` (MIT). CI runs the
   conformance suite on 15 and on the newest major, with TLS.
2. **Writes.** Every write is one SERIALIZABLE transaction, retried (bounded, with jitter) on a
   serialization failure (40001), a deadlock (40P01) or a unique violation (23505). That covers the
   write skew between CreateGrant and RevokeSubject or RevokeAll, and the client cap, without
   per-key locks. Collect runs READ COMMITTED behind `pg_try_advisory_xact_lock`, so one replica
   collects per tick. Times are `timestamptz` (microseconds) and come back in UTC.
3. **Migrations.** Forward-only, run at startup under `pg_advisory_lock`, one transaction per
   migration, the version in `schema_version`. A newer schema is refused. Within a minor release,
   migrations only add, so replicas still on the older binary keep working during a rolling
   upgrade.
4. **TLS: verify-full only.** After pgx parses the DSN (its PG* environment variables, service file
   and `~/.pgpass` included), the connection and every fallback must have a TLS config with host
   name and chain verification. Plaintext, a Unix socket, and `require`, `verify-ca`, `allow` and
   `prefer` (pgx's default) are refused; only development mode accepts plaintext. The DSN is a
   secret: it is never logged nor quoted in an error. A database proxy on a Unix socket or
   plaintext localhost (a cloud SQL sidecar) is not allowed either (maintainer, 2026-11-13): it
   would need verify-full itself.
5. **Restore detection (§9).** A `store_writes` sequence replaces the counter: every write
   transaction takes a value from it, and pg_dump saves it. Each replica keeps a high-water mark,
   taken only from values of transactions that committed: an uncommitted `nextval` may be lost in
   a crash (postgresql.org/docs/current/functions-sequence.html). A sequence below the mark means a
   restore: under an advisory lock, one replica bumps the epoch, forgets every consent and records
   `store_restored`. The others adopt that epoch: each replica remembers the newest epoch it has
   seen since it opened the store, and a stored epoch past it means another replica already started
   one for this restore. The epoch is read in SQL on every use, never cached per replica. A failover to
   an asynchronous standby that lost committed transactions is detected as a restore (users sign in
   again, the fail-safe outcome). Writes made while pg_dump runs are not covered: the dump reads the
   sequence outside its data snapshot. `byward store new-epoch --yes` is the manual step after a
   restore, recorded with the reason `operator new-epoch`; it also covers replicas that were not
   running during the restore. A per-replica counter file (`BYWARD_STORE_COUNTER_FILE`) for
   PostgreSQL was considered optional and is not built.
   _Amended 2026-12-27 (#1180):_ not every transaction takes a `store_writes` value. A collection
   deletes expired rows 10000 at a time, each pass committed on its own, and takes one value per
   collection, not per pass. The shared rate limits' sweep (#902), which runs every second, and the
   gateway relay's writes take none.
   A backlog runs many passes between two restore checks, and taking a value in each could push the
   sequence back above a replica's mark after a restore, so the check would miss it. The one value per
   collection stays: it is the mark of a replica that has made no write of its own since it started.
6. **Several replicas.** All replicas share the sealing and assertion keys (§5 still holds: keys
   never live in the store). The JTI replay cache moves into the store. A stdio upstream with the
   PostgreSQL store is refused at startup (§4). Per-IP rate limits, and the On-Behalf-Of and CIMD
   caches, stay per replica. (The rate limits are shared since #902: see the amendment below.)

## Amendment 2026-12-13 (#902): shared rate limits

The per-address OAuth rate limits (ADR-0018 §8) are shared through the PostgreSQL store, no longer per
replica as §6 of the #227 amendment had them.

1. **Local first.** Each replica's own buckets decide first, at the full budget. Only a request they
   let through goes on to the shared bucket, and never one counted in the overflow bucket, which stays
   local.
2. **One statement.** The shared bucket is one `INSERT … ON CONFLICT DO UPDATE` at READ COMMITTED,
   sent with its `BEGIN` and `COMMIT` in one round trip, on the database's clock. Concurrent takes of
   one key wait for the row lock and lose no count.
3. **A PostgreSQL capability.** SQLite serves one replica and keeps the budgets in memory. The
   capability is checked in `internal/server`, not added to `store.Store`.
4. **Never fail open.** A take that fails, or takes longer than `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT`
   (default 200 ms, 10 ms to 2 s; the wait for a pooled connection included), leaves the replica's own
   decision. Each such request is counted in `byward_rate_limit_degraded_total`; each replica audits
   `rate_limit_degraded` at most once a minute.
5. **The table.** `rate_limits` is `UNLOGGED`: a crash or failover empties it, and the budgets start
   full again. Its key is SHA-256 of the endpoint and the address, which keeps addresses out of plain
   sight but does not hide an IPv4 address. A sweep every second, under its own advisory lock and in
   passes of at most 10,000 rows, deletes the buckets that are full again, found by an index on the
   time each is full. Rows per endpoint per replica stay below `100,000 × (1 s + refill) / refill`.

## Amendment 2027-01-01 (#1318): restores the counters missed, and crashes they took for one

1. **SQLite: two counter files.** One file written before the commit made a crash between the two look like a
   restore, and signed everyone out. Each write now puts its number in `<counter file>.next` before the commit and
   in the counter file after it, both under SQLite's write lock. At Open, only the next-counter file ahead, by
   one, is a write cut off: byward starts normally and warns. Anything else ahead is a restore. A copy
   exactly one write old after a stop between the commit and the counter file looks the same as a cut-off
   write; a warning is the price of not signing everyone out after a crash. Once committed, a write is a success even
   when the counter file cannot be written, which is logged: the next-counter file has its number, so only a
   copy exactly one write old is then missed, with the same warning.
2. **SQLite: after a restore the counter goes on from the highest number seen,** not from the copy's, so a second
   restore, from a newer copy than the first, is found too.
3. **PostgreSQL: a heartbeat per replica, beside the sequence.** The sequence misses a restore that lost only
   another process's writes (an operator command), or that enough new writes followed. Each replica keeps a row
   in `meta` with a new value after each look, every 5 s, and must find its last value again. It takes no
   `store_writes` value. Exactly one value back is logged, not taken for a restore: an asynchronous failover of an
   idle store loses that much, and must not sign everyone out. That includes no row after a single heartbeat, in the first 5 s after a
   start. A sequence behind the replica's own writes stays a restore in each case. It corrects §5 of the amendment of
   2026-11-13: a failover that lost committed writes is not always seen in the sequence, since PostgreSQL logs it up
   to 32 values ahead. The row of a replica gone for 7 days is collected, by times from the database's clock (#1317).
   Operator commands store none.
4. **No schema change.** v0.10 ignores the next-counter file and the heartbeats, so either version runs on the other's
   store, with the detection of the version that runs. A backup restored while v0.10 runs leaves a next-counter
   file that is too high: it must be deleted, or the next upgrade takes it for a restore.
5. **`new-epoch` stays PostgreSQL's.** For a restore SQLite cannot find, `revoke-all` does the same and also ends
   access tokens; its refusal says so.

## Amendment 2027-01-01 (#1317): wrong clocks

**Problem.** Every time in the store came from the clock of the host that wrote or collected it. A replica with a fast
clock deleted the records of spent sign-ins and assertions, and revocations, while other replicas still accepted
what they cover. A revocation written by a host with a slow clock could be deleted at the next collection. Nothing said
that a clock was wrong.

1. **byward compares its clock with the database's and only warns,** above 15 s (`store.ClockLimit`), half of the leeway of
   token checks. The queries of Open and of the look for a restore read `clock_timestamp()` too, so it costs no round trip
   and covers the operator commands. Only what lies outside the query's own duration counts. While the
   difference lasts, the warning is repeated once an hour.
2. **Records outlive what they cover by 5 minutes more** (`store.ClockMargin`), in every store: spent sign-ins, spent
   assertions, consent answers and revocations.
3. **PostgreSQL: what is deleted goes by the earlier of the collecting replica's clock and the database's,** in every
   table. The database's clock behind means rows go later, which is the safe side.
4. **PostgreSQL: what is kept counts from the later of the writer's clock and the database's.** That is a revocation's
   `at`, and a spent record's expiry, which keeps the time it had left on the writer's clock. A revocation's cut-off
   (`before`) stays the writer's: moving it would revoke sign-ins the command did not mean.
5. **PostgreSQL: a heartbeat carries the database's time,** so a replica days behind no longer loses it and
   starts epoch after epoch. The price: when a restore loses a replica's heartbeat and the restored database's clock is
   3.5 days or more ahead of it, that replica takes the row for a collected one and only warns
   (`store_heartbeat_expired`). Judging by the earlier of the two clocks was rejected: a replica days
   behind whose row really was collected would then start an epoch and sign everyone out.
6. **A used sign-in is recorded until its cookie's own expiry,** in every store, or for the sign-in's lifetime from its use
   when that is later. A replica with a fast clock seals a cookie that opens for longer, and the record used to end before it.

**Considered.** Refusing to start, or failing `/readyz`: rejected, the database's clock may be the wrong one, and then every
replica would stop at once. Only the margin: rejected, it does nothing against a clock that is hours off. A metric: not
yet, the log line is enough to alert on. Comparing clocks with SQLite: there is no second clock.
