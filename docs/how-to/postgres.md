# How to run several replicas on PostgreSQL

The default store is an embedded SQLite database ([state.md](state.md)): one replica. To run more
than one replica of the proxy behind a load balancer, give them a shared PostgreSQL store
([ADR-0007](../adr/0007-state-and-storage.md), amended for [#227](https://github.com/byward-dev/byward/issues/227)).

> Needs byward v0.3.0 or later.

Requirements:

- **PostgreSQL 15 or later.** It is tested on 15 and on the newest major (`mise run test:postgres`).
- **An HTTP upstream.** A stdio upstream's processes live on one replica (ADR-0007 §4), so the proxy
  refuses to start with a stdio upstream and the PostgreSQL store.
- **The same keys on every replica.** Keys never live in the store. Each replica needs the same
  sealing keys (`BYWARD_KEYS_DIR`, [sealing-keys.md](sealing-keys.md)) and assertion keys
  (`BYWARD_ASSERTION_KEYS_DIR`); otherwise a token one replica sealed is refused by the next.
  `byward check --offline` and `byward doctor` remind you of this. On Kubernetes, mount the keys from
  one Secret into every replica. Rotate them as [sealing keys](sealing-keys.md#rotating) and
  [the assertion key](identity-assertion.md#5-rotate-the-signing-key) describe, on every replica.

## 1. Create the database and a role

```sql
CREATE ROLE byward LOGIN PASSWORD '<a generated password>';
CREATE DATABASE byward OWNER byward;
```

The proxy creates and migrates its tables at startup. It needs no other privileges: owning the
database is enough.

## 2. Give the proxy the connection string

Write the connection string to a file that only the proxy's user can read, and point
`BYWARD_STORE_POSTGRES_DSN_FILE` at it. Setting it selects PostgreSQL. Do not also set the SQLite
store's `BYWARD_STORE_DIR` or `BYWARD_STORE_COUNTER_FILE`: the proxy refuses them beside it.

```sh
# /run/secrets/byward-postgres, mode 0600
postgres://byward:<password>@db.internal.example:5432/byward?sslmode=verify-full&sslrootcert=/etc/byward/db-ca.pem
```

```sh
BYWARD_STORE_POSTGRES_DSN_FILE=/run/secrets/byward-postgres
```

- **TLS must be `sslmode=verify-full`.** The proxy checks the host name and the certificate chain
  for every host in the string. It refuses plaintext, a Unix socket, `prefer` (the default), `allow`,
  `require` and `verify-ca` at startup. `sslrootcert` names the CA that signed the server's
  certificate; without it, the system's roots apply (`sslrootcert=system` also works). Only
  `--dev` accepts less, and logs it as a relaxation.
- **The key exchange is the server's choice.** PostgreSQL 18 offers only classical groups by
  default; add `X25519MLKEM768` to `ssl_groups` for a hybrid post-quantum connection
  ([post-quantum key exchange](harden-a-deployment.md#post-quantum-key-exchange)).
- **The `PG*` environment variables, a service file and `~/.pgpass` are read too.** The TLS rule is
  checked on the result, so none of them can weaken it.
- **The files that hold a secret must be private.** These are the client key (`sslkey`), the
  password file (`passfile`, `~/.pgpass` by default, read only when no password is given) and the
  service file (`servicefile`, `~/.pg_service.conf` by default, read only when a service is named).
  Each counts wherever it is named: in the string, by a `PG*` variable, by the service's section,
  or by default under the proxy's `HOME`. One with any permission for its group or others refuses
  to start, unless `--dev` is set or it is on a read-only mount; the message names the file and where it was
  named. Client and root certificates (`sslcert`, `sslrootcert`) are public and not checked.
- **Pool settings go in the string:** `pool_max_conns` (default: 4, or the number of CPUs if that
  is larger), `pool_max_conn_lifetime` and so on.
- **`pool_ping_timeout` is 2s unless the string sets another.** Before it hands out a connection
  idle for over a second, a new one included, the pool pings it; one that does not answer within
  the timeout is dropped, and the next is tried. After a failover, the pool's silent connections
  are given up two or three per call instead of one, so the revocation list is fresh again within
  its 30 seconds (#1180). A database whose ping takes 2 seconds or more then fails every call, and
  byward fails at startup. A longer timeout, or `pool_ping_timeout=-1s` for none (0 is taken as unset),
  lifts only this limit. Each sync of the revocation list still has 5 seconds: when they keep failing, the log
  has the warning `revocation list sync failed` for each, and after 30 seconds byward refuses every access
  token. So a database that takes 2 seconds for each answer is too slow for byward, whatever the setting
  ([measured](upgrade.md#v010-the-postgresql-pool-pings-within-2-s)).
- **The string is never logged.** The startup log names the host, port, database and TLS mode, and
  an error about the string never repeats it.

`byward check --offline` parses the string and applies the TLS rule without connecting, and it and
`byward doctor` refuse the same secret files as startup.

## 3. Start the replicas

Start as many replicas as you need, all with the same settings and keys. On their first start
they migrate the schema one at a time, under a lock.

What is shared and what is not:

| Shared through the store | Per replica |
|---|---|
| Grants, codes, refresh tokens, revocations, client registrations, remembered consent | The On-Behalf-Of token cache and the CIMD document cache |
| Spent logins and spent client assertions, each single use across replicas; consent answers, the first of which holds at every replica | The deny list, rebuilt from the store every 5 s |
| The store epoch | |
| The per-address rate limits: one budget across replicas ([several replicas](../reference/rate-limits.md#several-replicas)) | |
| A parked gateway call's answer and its outcome, when the answer reaches a replica that does not hold the call ([below](#parked-gateway-calls)) | The parked calls themselves, and each replica's sessions with 2025-11-25 upstreams |

A revocation on one replica, or with `byward revoke-user` / `byward revoke-all`, reaches every
replica at its next deny-list sync, within seconds.

- **Rate limits:** `BYWARD_OAUTH_RATE_LIMITS` is one budget for all replicas. When PostgreSQL does not
  answer within `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` (200 ms), each replica applies the budget alone
  until it does ([several replicas](../reference/rate-limits.md#several-replicas)).
- **Metrics and the audit stream** are per replica too: each serves its own `/metrics` and writes its
  own log. Scrape every replica and collect every replica's log. So are the hidden names and the
  allowed names' lists `byward doctor` reads: it reports those of the replica it reaches.
- **No session affinity needed:** a legacy MCP session ID is sealed, so any replica can check it. The
  upstream may still need affinity if it keeps session state per instance.

### Parked gateway calls

A gateway resource's call that waits for its client's answer to a 2025-11-25 upstream's question
stays on the replica that started it. Its client may send the answer to any replica: one that does
not hold the call puts the answer in the store (the UNLOGGED table `gateway_relay`), the replica
holding the call takes it, resumes the call and puts back the outcome, which the first replica
answers with. Each answer is used once across replicas, and the tool permissions decide it at the
replica it reached.

- **LISTEN needs a direct or session-mode connection.** Each replica holds one connection of its
  own, outside the pool, that LISTENs, so a replica learns of an answer or an outcome for it at
  once. Every replica also polls the store every 250 ms, so the relay works without it, only
  slower. A pooler in transaction mode loses LISTEN: PgBouncer lists LISTEN as never supported in
  transaction pooling ([PgBouncer features](https://www.pgbouncer.org/features.html)). Azure
  Database for PostgreSQL's built-in PgBouncer runs in transaction mode by default, on port 6432;
  the server itself is on port 5432 ([Microsoft Learn: PgBouncer in Azure Database for PostgreSQL](https://learn.microsoft.com/en-us/azure/postgresql/flexible-server/concepts-pgbouncer)).
  Point the connection string at the server's own port for prompt hand-overs. Each time a replica
  starts listening, it sends a notification with no payload through its pool, and when
  none arrives within 5 seconds it logs, once, at WARN with `"reason":"listen_no_notifications"`:
  "the store relay's LISTEN connection receives no notifications (a transaction-mode pooler?);
  hand-overs fall back to the 250 ms poll".
- **A replica that does not take the answer within 5 seconds is gone:** the answer is taken back,
  and the client is told to call the tool again (`-32602`, reason `expired`). If that replica was only
  unresponsive, or cut off from the store, it cancels the call at the upstream once it reads the store again (from v0.11).
  During the upgrade from v0.10, an answer that a v0.10 replica takes back still leaves the call parked for its 10 minutes.
- **A relayed call may run on for 10 minutes after its round** (the 10 minutes the call waits for
  its answer): the answer is accepted only within the round, and the replica holding the call gives
  it until then to finish. A call resumed at its own replica has no such bound.
- **A client that leaves ends its call** (from v0.11), as at one replica. The replica the answer reached marks it in
  the store as given up, when its client leaves or when it shuts down itself, and the replica holding
  the call cancels the call at the upstream within one poll (250 ms). An answer that replica had not
  taken yet is withdrawn and reaches no upstream; its call is cancelled too. A client still connected gets `-32602`, reason
  `expired`, and the hint says whether to call the tool again or to check first, as the call may have
  run. When the store is down, or the replica the answer reached is killed, nothing is marked: the call
  runs until it ends, at most until those 10 minutes after the round are over, or, when the upstream
  asks again, until that question's own 10 minutes are. A call whose upstream asks again just as the
  client leaves (within one poll) can also stay parked for that question's 10 minutes.
- **The replica holding the call shuts down while the resumed call runs:** the call is cancelled at the
  upstream, and the client is told that the upstream is unavailable and that the call may have run.
- **A replica that stops after it took the answer** (a crash, or a kill)
  never sends the outcome. The client waits until those 10 minutes after the round are over, then
  gets `-32602`, reason `expired`, with a hint that the call may have run: check before calling the
  tool again, as the upstream may already have acted on the answer. After a stream cut in the middle of
  a direct resource's call, the upstream may likewise have acted.
- **The relay's rows live at most 20 minutes** after their call parked (its round, then 10 minutes
  more): one row per answer given at another replica or round spent, holding the sealed answer (at
  most 8 MiB) and then its outcome (at most 16 MiB). Past that none is returned, and the store's
  cleanup deletes them.

## Clocks

**Synchronize the clocks of every replica, of the hosts that run operator commands and of the database (NTP).** Since
v0.11.0, byward compares its own clock with the database's when it opens the store, operator commands included, and
every 5 s while it runs. Above 15 s it warns (`"reason":"store_clock_difference"`), at most once an hour while
that lasts, and says so when the clocks agree again (`"reason":"store_clock_agrees"`). Token checks allow 30 s
between two clocks; two replicas within 15 s of the database stay inside that.

byward never refuses to start or to serve for it, and `/readyz` stays ready: the database's clock may be the wrong one.
`byward doctor` doesn't check it, since it never opens the store.

| Wrong clock | What happens |
|---|---|
| A replica's, fast | It refuses tokens and sign-ins early, and a refresh retried after a lost answer can sign the user out. The other replicas refuse the tokens it issues until their own clocks reach the issue time. A `revoke-user` or `revoke-all` can miss a sign-in made there just before, up to the difference: it keeps working, refreshes included. Correct the clock, wait as long as it was fast, then repeat the command; repeated sooner, it misses that sign-in again. More than 5 minutes fast, its tokens can outlast their revocation. It deletes nothing early: expired rows go by the earlier of its clock and the database's |
| A replica's, slow | It accepts tokens, and a rotated refresh token, for that much too long. More than 5 minutes slow, it can also accept a revoked access token again, or a used sign-in or client assertion that another replica had recorded, once that record is deleted |
| The host's of `revoke-user` or `revoke-all`, slow | Sign-ins made in the last moments before the command can survive it, up to the difference: repeat it once the clocks agree. The revocation is kept as long as any other |
| The same host's, fast | Everyone the command covers is refused a new sign-in until the other clocks reach its time; after `revoke-all`, that is everyone |
| The database's, slow | Expired rows are deleted that much later, so the store grows meanwhile. Nothing is lost |
| The database's, fast | The replicas warn. Nothing is deleted early. After a restore onto a database whose clock is 3.5 days or more ahead, a replica can log only `store_heartbeat_expired` and not find the restore: run `byward store new-epoch --yes` after every restore. A proxy that restarts soon after a `revoke-user` or `revoke-all` can audit it again |

## Backup and restore

Back up with `pg_dump`, or with your database service's backups and point-in-time recovery.

A restored database is older than what the replicas have seen. Refresh tokens rotated after the
backup and revocations made after it are lost with the restore. The proxy deals with this through
the store epoch, as for SQLite ([state.md](state.md#restore-detection)): refresh tokens from before
the new epoch are refused, so those users sign in again, and every remembered consent is forgotten.

**While the replicas run, they find a restore themselves.** Every write takes a value from a
sequence that `pg_dump` saves, and each replica remembers the highest value it saw committed. A
sequence below that means the database came back from an older copy. Since v0.11.0, each replica also
stores a heartbeat of its own every 5 s, and must find it again at its next look: that shows a restore that lost
only an operator command's revocation, or that many new writes followed. Within about 5 s, one replica
starts a new epoch and logs it (`"reason":"store_restore"`, and the `store_restored` audit event);
the others adopt it.

**After a restore, run `byward store new-epoch --yes`** with the proxy's settings. It starts a new
epoch whatever the replicas found, and it is the only way to cover these cases:

- the replicas were stopped during the restore, or have restarted since: a replica remembers only
  what it saw since its own start;
- a copy taken up to about 10 s before the restore. The replicas then only warn (`"reason":"store_heartbeat_lost"`),
  since a failover looks the same, or log nothing when none stored a heartbeat in between;
- a restore in the first 5 s after a replica's start, unless it lost one of that replica's own writes or another
  replica has run for longer: the new replica has stored one heartbeat, and only warns in the same way;
- a replica that hasn't looked for over three days, such as on a suspended machine: it warns
  (`"reason":"store_heartbeat_expired"`) when its heartbeat is gone.

**After a failover to an asynchronous standby, repeat the revocations of the last seconds.** It can lose the last
committed transactions, a `revoke-user` or `revoke-all` among them, and byward can't always tell:

| The failover lost | What byward does |
|---|---|
| two or more of any replica's heartbeats (5 s or more) | handles it as a restore: those users sign in again |
| one heartbeat | that replica signs nobody out, and warns with `"reason":"store_heartbeat_lost"`: writes of the last seconds may be lost too |
| less than that | usually nothing, and logs nothing |

When in doubt, run `byward revoke-all --yes`.

**Synchronous replication avoids the loss:** name the standby in `synchronous_standby_names`, keep
`synchronous_commit` at `on` (the default), and fail over only to a synchronous standby. Each commit then waits until
that standby has it on disk ([PostgreSQL: synchronous replication](https://www.postgresql.org/docs/current/warm-standby.html#SYNCHRONOUS-REPLICATION)).

A lost write can also show as a restore by itself, but don't rely on it: PostgreSQL logs a sequence up to 32 values
ahead, so a standby can stand at a higher value than the primary did.

## Upgrades

Migrations run at startup, forward only, one replica at a time under a lock. Within a minor version
they only add, so replicas still on the older version keep working during a rolling upgrade. Across
minor versions, follow the [upgrade guide](upgrade.md): v0.10 needs every v0.9 replica stopped
before its first replica starts. A
database migrated by a newer version is refused by an older one: downgrading needs the backup taken
before the upgrade, restored only once every newer replica is stopped ([roll back](upgrade.md#roll-back)).
