# Rate limits and caps

The OAuth endpoints are rate-limited per client address ([budgets](#budgets)). MCP traffic is never rate-limited,
only capped in flight ([MCP in-flight caps](#mcp-in-flight-caps);
[ADR-0001](../adr/0001-scope-auth-only-proxy-entra-first-class.md)). Decisions:
[ADR-0018](../adr/0018-hardening.md) §6–§8.

## Budgets

Requests per minute per client address. A token bucket per endpoint and address: a full minute's budget may arrive
at once, then it refills evenly (30/min means one more request every 2 s). `/register` is the exception: at most 10
may arrive at once ([ADR-0008](../adr/0008-client-registration.md) §3).

| Endpoint | Default | Response when over |
|---|---|---|
| `/authorize` | 30 | a redirect to the MCP client with `error=temporarily_unavailable`, `state` and `iss` (RFC 6749 §4.1.2.1) when the client and redirect URI are valid; otherwise a 429 page |
| `/consent` | 60 (the consent answer; the page is shown by `/authorize`) | 429 page; the answer is not read |
| `/callback/{idp}` | 30 | 429 page; the IdP is not called |
| `/token` | 60 | 429 with JSON `{"error":"temporarily_unavailable",…}` and `Cache-Control: no-store`; the body is not read |
| `/revoke` | 30 | as `/token` |
| `/register` | 30, burst 10 | as `/token`; also audited as `client_registered` with `reason` = `rate_limited` |

Every refusal carries `Retry-After` in whole seconds (RFC 6585 §4), is counted in `byward_rate_limited_total`,
and is audited as `rate_limited` ([observability](observability.md)). Metadata and JWKS are not limited.

Raise a budget with `BYWARD_OAUTH_RATE_LIMITS`, for example `authorize=120,callback=120`. Each value is 1 to
10,000 per minute. There is no way to turn the limits off.

## Client address

- IPv4 addresses are limited one by one; **IPv6 addresses are grouped by /64**, because a client controls its whole
  /64.
- Without `BYWARD_TRUSTED_PROXIES` (the default) the client address is the TCP peer and `X-Forwarded-For` is
  ignored.
- **Behind a reverse proxy or ingress,** list its addresses or CIDRs in `BYWARD_TRUSTED_PROXIES`. Otherwise
  every user shares the proxy's budget. The client address is then the rightmost `X-Forwarded-For` entry that is not
  a trusted proxy, so a client cannot choose its own address by adding entries on the left. `Forwarded` (RFC 7239)
  is not read.
- **byward warns when the setting looks missing** (from v0.10). The first request with an `X-Forwarded-For`,
  `Forwarded` or `X-Real-IP` header from an address that isn't trusted is logged as a warning that names the setting and,
  as `remote_ip`, that address. It is logged once per start, and never the header's value. A client that connects to
  byward directly can send such a header and cause the warning too, so list the address only if it is your
  proxy's.
- **Before you list a proxy, make sure that it appends the client's address to `X-Forwarded-For`, or, if it is the only
  proxy, replaces the header.** byward reads no other. With a listed proxy that passes the client's own `X-Forwarded-For` on, each client
  chooses its address, for the rate limits and in the audit records. With one that sends only `Forwarded` or
  `X-Real-IP`, all users still share the proxy's address, and byward no longer warns.
- **Behind several proxies,** such as a CDN before your ingress, list every one of them, the CDN's published
  address ranges included, and have each append to the `X-Forwarded-For` it receives instead of replacing it.
  Otherwise the client address can be the CDN's. Anyone who can send requests from a listed range can choose
  their own address.
- **`0.0.0.0/0` or `::/0` trusts every client** of that address family: any such client then chooses, by its own
  `X-Forwarded-For`, the address it is rate-limited by and the `remote_ip` that is logged and audited. Byward
  accepts it, for a proxy whose addresses cannot be named, but warns at startup and in `byward check --offline`.

## Things to know

- **Shared addresses:** an office or VPN behind one public address shares one budget, so 30 sign-ins a minute by
  default. If many users there sign in at the same time (Monday morning), raise `authorize` and `callback`. A hostile
  web page that someone there has open can spend that budget too: sign-ins and token refreshes from that address are
  then refused for a while, until shortly after the page is closed.
- **Several replicas:** with the PostgreSQL store, every replica draws on one budget per endpoint and address
  ([several replicas](#several-replicas)). With SQLite there is one replica, and its memory holds the budgets.
- **Memory:** each endpoint tracks up to 100,000 addresses. Idle ones are dropped. When that many are active, new
  addresses share one bucket, so a flood from changing addresses becomes a global limit instead of using unbounded
  memory.
- **Not limited:** failed client authentication per `client_id` at `/token`. Only static confidential clients
  have a secret to fail with; DCR clients get none.

## MCP in-flight caps

Each proxy process lets at most **64 requests** and **256 long-lived streams** (a `GET` stream, or a request with
`Mcp-Method: subscriptions/listen`) reach the upstream at once ([ADR-0018](../adr/0018-hardening.md) §7). Streams
have their own cap, so open streams never use up the slots for tool calls. The caps are fixed, not settings.
A [gateway resource](../how-to/gateway.md) applies both caps to each of its upstreams, and the stream cap also to the
streams its clients open, which end at byward: a 2025-11-25 session's `GET` stream and a `subscriptions/listen`, 256
at once per gateway resource. While a caller has such a stream open, byward holds one `subscriptions/listen` of its
own to each 2026-07-28 HTTP upstream that serves the caller, and that one counts against the upstream's stream cap.

- Over a cap, the request is refused with `503`, `Retry-After: 1` and the body `upstream busy`, and counted in
  `byward_upstream_busy_total` by `kind` (`request` or `stream`). `byward_upstream_in_flight` shows how full each cap
  is ([metrics](observability.md#metrics)). What to do when they fill up:
  [respond to alerts](../how-to/respond-to-alerts.md#upstream-busy).
- The caps count per process. For a request-rate limit on MCP traffic, use your ingress.
- A [gateway resource](../how-to/gateway.md) has both caps for each of its upstreams. Its clients' own `GET`
  streams, on which 2025-11-25 clients hear list changes, count against a stream cap of 256 for the resource,
  apart from its upstreams' caps, and are counted with an empty `upstream` label
  ([ADR-0036](../adr/0036-resource-modes.md) §10).

## Several replicas

With the PostgreSQL store ([several replicas](../how-to/postgres.md)), the budgets above are shared: three
replicas behind a load balancer allow the budget once, not three times (#902). Each request is checked twice:

1. **This replica's own bucket, at the full budget.** A request it refuses never reaches the store.
2. **The shared bucket in PostgreSQL,** one statement in one round trip. The database's clock refills it, so
   replicas whose clocks disagree still count the same budget.

**How many rows.** Addresses past the 100,000 this replica tracks share its overflow bucket
([things to know](#things-to-know)), and that bucket never reaches the store. A replica drops an address once its
bucket has refilled, as soon as `60 / budget` seconds after a single request (2 s at 30 a minute), and a new
address can take its place. Each address has a row until the sweep after its bucket refills; one replica at a
time sweeps, every second. So one endpoint's rows from one replica number at most
`100,000 × (1 s + refill) / refill`: about 150,000 at 30 a minute and 200,000 at 60. A flood of new addresses
still writes to the store: every request a replica lets through is one upsert, as with any shared counter. If
that makes the store slow, the fallback below caps what the flood gets.

**When the store is slow or down.** A request waits for the shared bucket at most
`BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` (default 200 ms, 10 ms to 2 s), the wait for a free pooled connection
included. Past that, the replica's own decision stands: each replica applies the full budget alone, so N
replicas allow at most N times the budget until the store answers again. The limits never switch off. Each such
request is counted in `byward_rate_limit_degraded_total`, and each replica audits `rate_limit_degraded` at most
once a minute ([observability](observability.md)). `byward doctor` says where the budgets are counted.

**What the store keeps.** The table `rate_limits` is `UNLOGGED`: it is not written to the write-ahead log, so a
PostgreSQL crash or a failover to a replica empties it, and every budget starts full again. A row holds a
SHA-256 hash of the endpoint and the address, never the address. The hash only keeps addresses out of plain
sight: there are few enough IPv4 addresses to hash them all, so a reader of the table can reverse one.
