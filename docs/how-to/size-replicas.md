# Size a replica

How much CPU and memory one byward replica spends, measured, so you can size replicas and set
container requests and limits. The figures come from the commands in
[measure on your machine](#measure-on-your-machine), which you can run on your own hardware.

The figures were measured on one shared machine (see [the machine](#the-machine)). Treat them as an
order of magnitude, and measure on your own hardware before you set tight limits.

## In short

| What | Cost on the measured machine | Grows with |
|---|---|---|
| MCP requests, HTTP upstream | 262–481 µs of CPU each: **2,100–3,800 requests a second per core** | request rate |
| Memory at idle | 4.2 MiB with 50 users and their MCP sessions | users and sessions |
| Memory under load | At most 1.8 MiB more, up to 1,000 requests a second: close to noise | requests in flight |
| A stdio upstream | 136 KiB of byward's memory per upstream process, plus the MCP server's own | upstream processes (at most `BYWARD_STDIO_MAX_PROCESSES`, default 64) |
| A refresh at `/token` | 1.3 ms of CPU, 9 ms at the median (SQLite) | active clients: one per access-token lifetime |
| The deny list's rebuild, every 5 s | 9.6 ms of CPU for 11,000 revocations: 0.2 % of a core | grants revoked in the last 61 minutes, and `revoke-user` runs in the last 29 hours |
| The OAuth endpoints' rate limit | 49–53 ns a request; a 1.3 ms sweep of a full table at most once a second per endpoint | addresses seen |
| The in-flight cap | 64 MCP requests at once per replica: the ceiling when the upstream is slow ([below](#the-in-flight-cap)) | the upstream's latency |
| The PostgreSQL database | About 115 KiB per active user, with three clients each refreshing 8 times a day ([below](#postgresql-size)) | users, clients and refreshes |

**A starting point:** for an HTTP upstream, give each replica one core per 2,000 MCP requests a
second at peak and a memory limit of 128 MiB, which leaves a wide margin over what was measured.
128 MiB is not enough for a [gateway resource](gateway.md) whose tools give answers of several MiB: see
[large answers](#large-answers-through-a-gateway-resource).
Then check the [in-flight cap](#the-in-flight-cap) against your upstream's latency. With a stdio
upstream, give byward itself 512 MiB, as [large answers](#a-stdio-upstream) need, and add the MCP server's own memory times the number
of processes, and its own CPU.

## MCP requests through an HTTP upstream

The sizing run sends a fixed mix of MCP requests, open loop at a fixed rate, once to the upstream
directly and once through the proxy, in alternating rounds of 10 s (3 measured pairs per rate). The
mix is the [load test](../maintainers/load-test.md)'s: 20 % `initialize`, 60 % tool calls with a
2 KB result, 20 % streamed tool calls of 10 events, from 50 users, each with a sealed proxy token
and an MCP session, with the identity assertion on. The proxy's share is the proxied round minus the
direct one, so it includes its own hop to the upstream.

| Rate (requests a second) | Proxy CPU a request | Requests a second per core | Cores used | Proxied p50 | Proxied p99 |
|---|---|---|---|---|---|
| 250 | 481 µs | 2,080 | 0.12 | 0.81 ms | 2.3 ms |
| 500 | 368 µs | 2,710 | 0.18 | 0.50 ms | 1.6 ms |
| 1,000 | 262 µs | 3,810 | 0.26 | 0.42 ms | 2.5 ms |

- **CPU grows with the rate**, at 260–480 µs a request. The cost per request falls at higher
  rates, as connections and buffers are reused more.
- **The p99s** come from a machine doing other work. The [load test](../maintainers/load-test.md)
  gates the latency byward adds, on a GitHub-hosted runner.
- **What a request costs depends on it.** Signing the identity assertion is the largest of the hot
  paths the benchmarks measure: 27 µs of about 29 µs (`BenchmarkMint`, in the
  [benchmarks' baseline](../maintainers/benchmarks.md#baseline) of 2026-12-05). A token with 200
  groups costs 23 µs more to open than one with a few roles. Large or long-streamed responses cost
  more to relay than this mix's 2 KB.

## The in-flight cap

Each replica lets at most 64 MCP requests reach the upstream at once, and 256 long-lived streams
([in-flight caps](../reference/rate-limits.md#mcp-in-flight-caps)). The caps are fixed, not settings.
Over a cap, the request gets `503` with `Retry-After: 1`, and `byward_upstream_busy_total` counts it.

The cap, not the CPU, sets how many requests a second a replica takes when the upstream is slow.
The requests in flight are the rate times the time each one takes, most of which is the upstream's
answer:

| The upstream answers in | One replica's ceiling (64 in flight) |
|---|---|
| 10 ms | about 6,400 requests a second: a one-core replica's CPU runs out first |
| 100 ms | about 640 requests a second |
| 1 s | about 64 requests a second |

- **Size by the larger of the two:** the replicas the CPU figure gives, and your peak rate times
  your upstream's p99 latency in seconds, divided by 64. Leave room, since bursts reach the cap before the
  average does.
- **Watch `byward_upstream_in_flight`** against 64. A replica that often reaches the cap needs
  another replica or a faster upstream, not more CPU.
- The sizing run's upstream answers at once, so it measures the CPU, not this cap. On a busy
  machine it can still reach the cap: one run, at a load average of 44, got `503`s at 500
  requests a second and failed. Run it on an otherwise idle machine.

## Memory

- **At idle**, the proxy held 4.2 MiB more than the harness without it, with 50 users and an MCP
  session each, after a garbage collection that returned free memory to the operating system.
  That is Go's memory taken from the operating system and not given back, close to resident
  memory.
- **Under load**, the proxied round's peak memory, sampled every 20 ms, was −0.3 to +1.8 MiB from
  the direct round's at 250 to 1,000 requests a second. Other runs gave different values in that
  range: with requests this fast, few are in flight at once, so the rise is close to noise. Memory
  is returned to the operating system before each round, so one round's peak does not carry into
  the next.
- **The FIPS 140-3 variant** adds about 33 MiB of resident memory: its module's jitter entropy
  source ([run the FIPS 140-3 variant](fips.md#3-what-changes-in-fips-140-3-mode)). The figures on
  this page are for the standard build.
- **What grows:** each request in flight holds its buffers, and each user's MCP session, rate-limit
  bucket and cached tokens hold a little. The tables that track client addresses are bounded:
  100,000 addresses for each OAuth endpoint's rate limit and 10,000 sources for the audit stream's
  limit.

### Large answers through a gateway resource

A gateway resource holds a call's whole answer, up to 16 MiB, before it passes it on, and needs about six
times the answer's size for a moment. Nothing limits the sum over several calls yet
([known gap](../security-posture.md#known-gaps), [#1418](https://github.com/byward-dev/byward/issues/1418)).
Measured with v0.10.0 and one HTTP upstream, in a container limited to 512 MiB without swap, with answers
of 15 MiB. These figures come from a run of their own (arm64, sign-in off), not from the commands below:

| Calls at once | Peak memory, 6 runs each |
|---|---|
| 1 | 104–112 MiB |
| 4 | 312–398 MiB |
| 8 | out of memory: byward was killed in every run |

- **Clients that read their answers don't prevent it.** 4 calls peaked at 336 MiB with clients that read,
  and at 398 MiB with clients that didn't; 8 calls got byward killed either way.
- **When byward is killed, every user and resource of that replica is cut off**, not only the caller.
- **What to do:** have the tools return less at a time, for example in pages, or give the replica more
  memory. For answers of 15 MiB, plan for about 100 MiB for each call you expect at once. This is a guide,
  not a limit: a user can ask for more at once.
- **A stdio upstream in a gateway resource** has the same problem: 4 calls peaked at
  351–389 MiB, and 8 got byward killed (measured with `stdio-isolation` off).
- **A direct resource with an HTTP upstream isn't affected.** It passes an answer on as it arrives.

## A stdio upstream

A stdio upstream runs one process for each MCP session, or for each user with the 2026-07-28 MCP
revision ([stdio](stdio-upstream.md)). A stdio upstream runs on one replica only: the proxy
refuses to start with a stdio upstream and PostgreSQL ([deploy](deploy.md#1-choose-one-replica-or-several)).

| What | Measured |
|---|---|
| byward's memory per upstream process | 136 KiB |
| The fake upstream's own resident memory per process | 5.4 MiB (a small Go program; your MCP server's differs) |
| byward's CPU per request through stdio, at 250 requests a second | 182 µs |

- **Memory is the MCP server's.** At the default `BYWARD_STDIO_MAX_PROCESSES` of 64, plan for 64
  times your server's resident memory, plus byward's own. Measure your server's with
  `ps -o rss= -p <pid>` while it serves a session.
- **Large answers need byward's memory too.** byward holds a message until its client has read it: one of up to 64 MiB, or up to
  48 MiB of them together ([limits](stdio-upstream.md#5-what-clients-see)). Its real memory is several times that
  for a moment: with 60 MiB answers and clients that don't read, byward's resident memory peaked at 330 MiB in ten runs, and the container's,
  the server processes included, at 350 MiB without the page cache (`mise run test:memory`, 512 MiB, 2027-01-02). These limits are fixed, so with much less than 512 MiB such answers can get byward killed.
- **CPU is the MCP server's too**, in its own processes, which the figure above does not count.
  The run compares the stdio round with the HTTP upstream's direct round, which also spends CPU on
  the in-process HTTP upstream and sends a different mix, so byward's figure is a lower bound: by
  how much was not measured.
- The stdio run sends 2 KB echoes and requests answered after two progress notifications, all in
  each user's open session: the fake upstream serves no other tools.

## The OAuth endpoints

- **A refresh** at `/token` cost 1.3 ms of CPU and took 9.0 ms at the median (p99 18 ms), 2,000
  in a row, on the SQLite store, with an IdP adapter that answers at once. A real refresh also waits for the IdP's token endpoint. A
  client that refreshes only when its token runs out does so about once per access-token lifetime
  (`BYWARD_ACCESS_TOKEN_LIFETIME`, default 1 hour): 10,000 such active users make about 3 refreshes a second, a few thousandths of a core.
  Some clients refresh far more often. ChatGPT refreshed 8 times in under 4 minutes (v0.9.0-rc.1). At a lifetime of 5 minutes, Claude Code 2.1.311 refreshed
  before nearly every request (30 refreshes for about 35 requests, on v0.10.0-rc.2). The cause is not
  verified, and it was not measured at 1 hour.
- **A sign-in** (`/authorize`, the IdP's callback, the consent page and the code's redemption) was
  not measured. A user who stays active signs in about once per refresh-token lifetime (default 30
  days), far less often than they refresh.
- **The rate limit** on every OAuth request costs 49–52 ns, or 53 ns for a new address once the
  table is full (`BenchmarkAllow` in `internal/ratelimit`). When an endpoint's table is full, a new
  address starts a sweep of the whole table at most once a second: 1.3 ms of CPU, so at most 8 ms
  a second over the six endpoints. With the PostgreSQL store, each request the replica lets
  through also waits for the shared count
  ([several replicas](../reference/rate-limits.md#several-replicas)), which was not measured here.
- **The audit stream's limit** on unauthenticated events costs 14–20 ns a source, also once its
  table holds 10,000 sources and a new one arrives: those share one overflow entry. A full table
  is swept for ended minutes at most once a minute, at 107 µs (`BenchmarkAllow` in
  `internal/logging`).

## The deny list

Every replica rebuilds its deny list from the store every 5 s. The rebuild reads every revocation
it keeps: a revoked grant's for 61 minutes, and the cut-off each `revoke-user` or `revoke-all` run records for 29 hours
and 1 minute. With 10,000 revoked grants and 1,000 user cut-offs on the SQLite store, it
cost 9.6 ms of CPU and took 7.0 ms: 0.2 % of one core, whatever the request rate. It grows with the
revocations kept, not with traffic. Checking a token against the list costs 12–21 ns
(`BenchmarkDenied`, in the [benchmarks' baseline](../maintainers/benchmarks.md#baseline) of
2026-12-05).

Cut-offs add up when automation runs `revoke-user`: every run adds a row, also for a user already cut off.
The CPU is scaled from the row above (about 0.9 µs a revocation), not measured. The memory of the 290,000 is
measured on the list alone, about 215 bytes a cut-off; that of the 1,200 is scaled from it:

| `revoke-user` runs | Cut-offs kept, and read from the store every 5 s | CPU per rebuild | Memory held |
|---|---|---|---|
| 1,000 a day | about 1,200 | about 1 ms | under 1 MiB |
| 10,000 an hour, such as every disabled user again each hour | about 290,000 | about 250 ms, 5 % of a core | about 60 MiB |

Every replica pays this. Each rebuild of the 290,000 also allocates about 50 MiB for a moment, before what the
store's driver needs.

So revoke a user once, when they are disabled, not on every run of a sync job.

## PostgreSQL size

The PostgreSQL store doesn't grow with time: `Collect` runs every 5 minutes on one replica and
deletes every expired row, so the database follows the number of active users. These are the bytes
each row takes, table and indexes together (`pg_total_relation_size`), measured on PostgreSQL 15 and
18, which gave the same figures:

| Table | Bytes per row | Rows | Kept until |
|---|---|---|---|
| `grants` | 6,164 for a sign-in, with a 4 KiB sealed IdP token set; 614 for an ID-JAG exchange, which holds none | one per sign-in, at most 100 redeemed and 20 unredeemed live per user; one per ID-JAG exchange | the refresh-token lifetime (30 days by default) for a sign-in; one access lifetime (1 h) for an ID-JAG exchange |
| `refresh_tokens` | 286 | one per refresh, rotated ones included | their idle expiry (14 days by default), kept to detect reuse |
| `consents` | 876 | one per user, client, redirect and resource | 30 days after the Allow |
| `clients` | 434; 30,597 for the largest registration byward takes (28 KiB) | one per registered client | 90 days after its last use; at most 10,000 |
| `revocations` | 159 | one per revoked grant; one per `revoke-user` or `revoke-all` run | 61 minutes for a grant; 29 hours and 1 minute for a run |
| `gateway_events` | 221 | one per list change at a gateway resource: of those an upstream sends, on average at most one a second per caller, upstream and kind (tools, prompts, resources) at each replica; and one per caller told that an upstream answers again | 10 minutes |

A sign-in's grant holds its user's IdP tokens, sealed. Their size depends on your IdP and its
tokens, so the table measures a 4 KiB set; ciphertext doesn't compress. Read your own average with
`SELECT avg(octet_length(idp_tokens)) FROM grants WHERE idp_tokens IS NOT NULL;` and add about 1.35
bytes per byte above 4 KiB.

An [ID-JAG](../adr/0034-enterprise-managed-authorization-id-jag.md) exchange's grant holds no IdP tokens and is not
capped: the `/token` budget, 60 a minute per client address by default, bounds it at about 3,600 live per
address, about 2.2 MB, which `Collect` removes within 5 minutes of their expiry.

**Estimate the size** from the two tables that dominate:

- grants ≈ users × clients per user × sign-ins per refresh-token lifetime;
- refresh-token rows ≈ grants × refreshes a day × the idle lifetime in days. A client in use refreshes
  about once per access-token lifetime (1 h by default).

For example, with three clients per user, each signed in once a month and refreshing 8 times a day
(8 hours of use), a user holds 3 grants, 336 refresh-token rows and 3 consents: about 18.5 KB +
96 KB + 2.6 KB, 115 KiB in all.

| Active users | Grants | Refresh-token rows | Database size |
|---|---|---|---|
| 100 | 300 | 33,600 | 11 MiB |
| 1,000 | 3,000 | 336,000 | 112 MiB |
| 10,000 | 30,000 | 3,360,000 | 1.1 GiB |

Add up to 4.1 MiB for 10,000 registered clients. Anyone who can reach `/register` can fill that table with
registrations of the largest size, about 292 MiB, so leave room for it. A user who refreshes all day, 24 times, triples
their refresh-token rows. A user who scripts sign-ins holds at most 100 sign-in grants, about 600 KB.

**Keep autovacuum on.** `Collect` deletes rows; PostgreSQL reclaims their space only when it
vacuums. `refresh_tokens` and `gateway_events` see the most inserts and deletes, so without
autovacuum they grow past the figures above. It is on by default; check with `SHOW autovacuum;`.

`SizeOfEachRow` in `internal/store/postgres/size_integration_test.go` measures these figures with
`mise run test:postgres` (needs Docker), and fails when one moves more than a quarter from this
page.

## The machine

Measured on 2026-12-13 on `main` at 81c95efa (after #942) plus this page's harness, with
go1.27.5 darwin/arm64, on an Apple M4 Pro with 14 cores and 48 GB, running macOS 26.6.2, with the
SQLite store on its internal SSD. The machine was shared with other work: the load average was 9
when the sizing run started and 3 when it ended, and 7 and 11 around the benchmarks. The `BenchmarkAllow` figures ran 10
rounds; the figures are their medians. `BenchmarkMint`, `BenchmarkOpen` and `BenchmarkDenied` are
the benchmarks' baseline of 2026-12-05.

Not measured: the PostgreSQL store's CPU and latency (its [size](#postgresql-size) is), TLS at the proxy (`BYWARD_TLS_CERT_FILE`), a full sign-in, and
Linux. Expect TLS at the proxy to add the cost of each TLS handshake and of encrypting the
responses.

## Measure on your machine

```sh
mise run sizing                                      # about 10 minutes; build/sizing/results.json
BENCH_PKGS="./internal/ratelimit/ ./internal/logging/" mise run bench   # the limits' benchmarks
```

`mise run sizing` runs `TestSizingCPUAndMemory` (`internal/server/sizing_test.go`, behind the `load`
build tag). About half of its time goes to the measured rounds, and much of the rest to seeding
the 11,000 revocations into SQLite, about 21,000 writes one after another, so a slow disk makes
it longer. Flags, after `-args` when you run `go test` directly:

- `-sizing.rates`: the MCP request rates, default `250,500,1000`;
- `-sizing.pairs`: measured round pairs per rate, default 3;
- `-sizing.duration`: one round, default 10 s;
- `-sizing.stdio-rate`: the rate through the stdio upstream, default 250;
- `-sizing.refreshes`: refreshes measured, default 2,000;
- `-sizing.out`: the results file, default `build/sizing/results.json`.

Everything runs in one process, so each figure is a difference: the proxied round minus the direct
round at the same rate, or the proxy's memory minus the harness's. Run it on an otherwise idle
machine for steadier figures.
