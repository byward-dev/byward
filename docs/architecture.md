# Architecture

How byward is built: its components, the trust boundaries between them and the parties around it,
and how a sign-in and an MCP request flow through it. This page names the parts and links the
decisions; the reasons are in the [ADRs](adr/README.md), the guarantees in the
[security posture](security-posture.md), and the words (in **bold** on first use) in
[CONTEXT.md](../CONTEXT.md).

byward is one Go binary ([ADR-0002](adr/0002-repo-structure-for-agents.md)) in front of one
**upstream** MCP server ([ADR-0001](adr/0001-scope-auth-only-proxy-entra-first-class.md)). To MCP
clients it is two things: a **protected resource** that guards the MCP endpoint, and an OAuth 2.1
authorization server, the **broker**, that signs users in at one **IdP**
([ADR-0005](adr/0005-auth-modes-broker-only.md)).

## Overview

```mermaid
flowchart LR
  subgraph outside["Untrusted"]
    client["MCP client"]
    browser["User's browser"]
    cimd["Client-supplied URLs<br/>(CIMD documents, jwks_uri)"]
  end
  subgraph byward["byward process"]
    edge["Host and Origin checks<br/>internal/origin"]
    guard["Resource guard<br/>internal/resource, internal/token"]
    broker["Broker<br/>internal/broker"]
    gate["Access gate<br/>internal/gate"]
    up["Upstream adapter<br/>internal/upstream/relay or stdio"]
    store[("Store<br/>internal/store")]
  end
  idp["IdP<br/>internal/idp"]
  upstream["Upstream MCP server"]
  ops["Operator: settings, keys,<br/>internal listener, commands"]

  client -- "MCP + proxy token" --> edge --> guard --> up
  up -- "identity assertion,<br/>never the client's token" --> upstream
  client -- "OAuth 2.1" --> edge --> broker
  browser -- "consent, sign-in" --> broker
  broker -- "OIDC" --> idp
  broker --> gate
  broker --> store
  broker -- "SSRF guard" --> cimd
  ops --> byward
```

## Components

Each component is one package under `internal/`. Adapters sit behind an interface, and
[`internal/server`](../internal/server/) is the only package that wires concrete ones
([AGENTS.md layout rules](../AGENTS.md#layout-rules)).

### The request path

| Component | Package | What it does | Decision |
|---|---|---|---|
| Wiring | [`cmd/byward`](../cmd/byward/), [`internal/server`](../internal/server/) | `cmd/byward` reads the settings and runs; `internal/server` builds every part, the route table and the listeners | [ADR-0002](adr/0002-repo-structure-for-agents.md) |
| Host and Origin checks | [`internal/origin`](../internal/origin/), [`internal/host`](../internal/host/) | A wrong `Host` gets 421 on every route; a disallowed `Origin` gets 403 on the MCP endpoint, both before authentication | [ADR-0018](adr/0018-hardening.md), [ADR-0032](adr/0032-one-host-rule.md) |
| Resource guard | [`internal/resource`](../internal/resource/) | Serves the protected resource metadata (RFC 9728) and admits an MCP request only with a valid token from the `Authorization` header | [ADR-0014](adr/0014-token-validation.md) |
| Proxy tokens | [`internal/token`](../internal/token/) | Mints and opens the broker's sealed **proxy tokens**; the validator checks them without the store | [ADR-0006](adr/0006-token-model.md), [ADR-0014](adr/0014-token-validation.md) |
| Deny list | [`internal/denylist`](../internal/denylist/) | The in-memory list of revoked **grants** and per-user cut-offs, read on every request and refreshed from the store | [ADR-0006 §3](adr/0006-token-model.md) |
| App-only tokens | [`internal/apptoken`](../internal/apptoken/) | Admits headless callers' IdP-issued tokens, when the operator turns it on | [ADR-0022](adr/0022-machine-to-machine.md) |
| MCP sessions | [`internal/mcpsession`](../internal/mcpsession/), [`internal/mcpheader`](../internal/mcpheader/) | Binds a legacy-era MCP session to the user who opened it; reads the MCP headers that mirror the body | [ADR-0004](adr/0004-spec-revisions-pass-through.md) |
| Identity assertion | [`internal/assertion`](../internal/assertion/) | Mints the short-lived, signed **identity assertion** that tells an HTTP upstream who the user is | [ADR-0016](adr/0016-identity-propagation.md) |
| Downstream tokens | [`internal/downstream`](../internal/downstream/) | Gets the user's **downstream token** for a downstream API at the IdP (On-Behalf-Of or token exchange), when configured | [ADR-0017](adr/0017-delegation-obo.md), [ADR-0033](adr/0033-downstream-tokens-token-exchange.md) |
| HTTP upstream | [`internal/upstream/relay`](../internal/upstream/relay/) | A byte-transparent reverse proxy: strips the client's credentials and the proxy's own headers, then sets the assertion and the **upstream credential** | [ADR-0003](adr/0003-upstream-kinds.md), [ADR-0018](adr/0018-hardening.md) |
| stdio upstream | [`internal/upstream/stdio`](../internal/upstream/stdio/), [`internal/tokensocket`](../internal/tokensocket/), [`internal/isolation`](../internal/isolation/) | Spawns **upstream processes**, never one for two users, and relays JSON-RPC to them; a process gets its downstream token from its **token socket**. On Linux with Landlock, each process starts confined through byward's own launcher (`BYWARD_STDIO_ISOLATION`) | [ADR-0003](adr/0003-upstream-kinds.md), [ADR-0029](adr/0029-stdio-downstream-token-socket.md) |
| Proxy answers | [`internal/upstream/answer`](../internal/upstream/answer/) | The JSON-RPC response the proxy sends in its own name for an **upstream refusal** or timeout | [ADR-0025](adr/0025-upstream-refusal.md) |

### The broker

| Component | Package | What it does | Decision |
|---|---|---|---|
| Broker | [`internal/broker`](../internal/broker/) | Authorization server metadata, `/authorize`, the **consent** page, the IdP callback, `/token`, `/revoke` and, with DCR, `/register` | [ADR-0005](adr/0005-auth-modes-broker-only.md), [ADR-0010](adr/0010-consent-screen.md), [ADR-0013](adr/0013-discovery-and-errors.md) |
| Client registration | [`internal/registration`](../internal/registration/) | Static clients, CIMD and DCR; the redirect URI policy; client authentication at `/token` | [ADR-0008](adr/0008-client-registration.md), [ADR-0009](adr/0009-redirect-uri-policy.md) |
| SSRF guard | [`internal/ssrfguard`](../internal/ssrfguard/) | Fetches client-supplied URLs (CIMD documents, `jwks_uri`) so that they reach only public HTTPS servers | [ADR-0008 §4](adr/0008-client-registration.md) |
| Access gate | [`internal/gate`](../internal/gate/) | The operator's allowlists of who may use the proxy, checked when a grant is created and at every refresh, never per MCP request | [ADR-0015](adr/0015-access-gate.md) |
| Rate limits | [`internal/ratelimit`](../internal/ratelimit/) | A token bucket per OAuth endpoint and client address | [ADR-0018 §8](adr/0018-hardening.md) |
| IdP adapters | [`internal/idp`](../internal/idp/), [`internal/idp/entra`](../internal/idp/entra/), [`internal/idp/oidc`](../internal/idp/oidc/) | The broker's view of the IdP: the login URL, the callback, refresh. Entra's endpoints are derived from the tenant; a generic OIDC IdP's come from its discovery document | [ADR-0011](adr/0011-idp-adapters.md), [ADR-0012](adr/0012-entra-specifics.md), [ADR-0026](adr/0026-idp-adapters-go-jose-only.md) |
| Store | [`internal/store`](../internal/store/), [`sqlite`](../internal/store/sqlite/), [`postgres`](../internal/store/postgres/), [`memory`](../internal/store/memory/) | The broker's persistent state behind one interface: SQLite by default, PostgreSQL for more than one replica, in-memory for tests and single-node development | [ADR-0007](adr/0007-state-and-storage.md) |

### Around them

| Component | Package | What it does | Decision |
|---|---|---|---|
| Settings | [`internal/config`](../internal/config/), [`internal/secretfile`](../internal/secretfile/) | Flags, `BYWARD_*` variables and defaults from one registry, which also drives validation and redaction; checks the files secrets are read from | [ADR-0020](adr/0020-configuration.md), [ADR-0031](adr/0031-setting-shapes.md) |
| Logs and audit | [`internal/logging`](../internal/logging/), [`internal/audit`](../internal/audit/), [`internal/invisible`](../internal/invisible/) | A logger with an attribute allowlist and redaction; the audit stream of security events | [ADR-0021](adr/0021-observability.md) |
| Metrics, health, traces | [`internal/metrics`](../internal/metrics/), [`internal/health`](../internal/health/), [`internal/tracing`](../internal/tracing/) | Prometheus metrics and `/livez`, `/readyz` on the **internal listener**; OpenTelemetry traces only when the operator turns them on | [ADR-0021](adr/0021-observability.md) |
| Doctor | [`internal/doctor`](../internal/doctor/) | The operator's online check: discovery as a client does it, and the IdP adapter's checks | [ADR-0020 §7](adr/0020-configuration.md) |
| Outbound HTTP | [`internal/envproxy`](../internal/envproxy/) | The **environment proxy** that the relay, IdP calls, doctor and trace export go through | — |
| TLS and shutdown | [`internal/servingcert`](../internal/servingcert/), [`internal/shutdown`](../internal/shutdown/) | The **serving certificate**, re-read when it changes; how stopping reaches requests in flight | [ADR-0019](adr/0019-packaging.md) |

`cmd/byward` also has operator commands (`check`, `doctor`, `init`, `jwks`, `revoke-user`,
`revoke-all`, `store`, `downstream-token`; [commands.go](../cmd/byward/commands.go)).
`downstream-token` is the one client of the token socket ([`internal/tokensocket`](../internal/tokensocket/)). `main` hands the hidden
`__stdio-launch` subcommand to `internal/isolation` before anything else: it is the launcher that
confines each stdio process.

## Trust boundaries

| Boundary | Who is on the far side | What byward trusts there | What enforces it |
|---|---|---|---|
| Public listener | MCP clients, browsers, anyone who reaches the address | Nothing until a proxy token or an app-only token checks out | `internal/origin`, `internal/ratelimit`, request size and time limits (`internal/server`), `internal/resource`, `internal/token` |
| Browser at the broker | The user, and any page that can make their browser send a request | Only a consent answer from the browser the sign-in flow is bound to (a per-browser cookie) | `internal/broker` (consent, sealed state, cookies) |
| Client-supplied URLs | Servers named by a client: CIMD documents, `jwks_uri` | Only what a public HTTPS server returns, within size and time limits | `internal/ssrfguard` |
| IdP | The operator's IdP | Its signed ID token and tokens, from endpoints the configuration names | `internal/idp/entra`, `internal/idp/oidc`; issuer matched exactly |
| HTTP upstream | The MCP server | Its responses, passed through as bytes; it gets no token the client sent | `internal/upstream/relay` (strip, then inject), `internal/assertion` |
| stdio upstream | Processes byward starts | Each process serves one user, and its token socket answers that user's process only. With Landlock isolation, a process reaches only its own session directory, the system's read-only paths and the operator's extra paths: not another process's, nor byward's keys, store or secret files | `internal/upstream/stdio` (one process per key), `internal/tokensocket` (the peer check on the socket), `internal/isolation` (the Landlock launcher), `internal/server` (the isolation plan, which keeps byward's own paths out of every rule) |
| Store | SQLite file or PostgreSQL | Rows byward wrote; IdP tokens in them are sealed | `internal/store/*`, sealing in `internal/token` |
| Operator | Whoever sets the settings, keys and secret files, and reaches the internal listener | Full trust: the operator configures the proxy | `internal/config` (every relaxation is a named setting, logged at start), `internal/secretfile` |

Who each boundary defends against, and what is out of scope, is in the
[threat model](security-posture.md#threat-model). Each guarantee these boundaries rest on is a
numbered [security invariant](security-posture.md#security-invariants), with where it is enforced
and tested.

## Data flows

### Signing in

1. The client finds the protected resource metadata and then the broker's metadata
   ([ADR-0013](adr/0013-discovery-and-errors.md)).
2. The client is looked up or registered: static, CIMD through the SSRF guard, or DCR
   ([ADR-0008](adr/0008-client-registration.md)).
3. `/authorize` checks the redirect URI and PKCE, then shows the consent page before any redirect to
   the IdP ([ADR-0010](adr/0010-consent-screen.md)).
4. After Allow, the browser signs in at the IdP and comes back to `/callback/<idp>`. The IdP adapter
   turns the callback into an identity and IdP tokens ([ADR-0011](adr/0011-idp-adapters.md)).
5. The access gate decides. A user it denies gets an error page and no code
   ([ADR-0015](adr/0015-access-gate.md)).
6. The broker stores the grant, with the IdP refresh token sealed, and redirects with a single-use
   code. `/token` redeems it for a proxy access token and a refresh token
   ([ADR-0006](adr/0006-token-model.md)).

A refresh at `/token` rotates the refresh token, refreshes at the IdP and runs the access gate
again; an old refresh token used after the grace window revokes the grant. `/revoke` and the `revoke-user` and `revoke-all` commands write to the store; every replica's
deny list picks the change up.

### An MCP request

Outer to inner, as [`Handler`](../internal/server/server.go) builds it:

1. HSTS, the client address, the request log, the trace span, metrics and panic recovery.
2. The `Host` check (421), then the route.
3. On the MCP endpoint: the `Origin` check (403), the allowed methods (405), and the resource guard,
   which opens the proxy token and checks the deny list (401). No store read is on this path
   ([ADR-0014](adr/0014-token-validation.md)).
4. The audit record, the body limit and the cap on requests in flight (413, 503).
5. The MCP session check (legacy era).
6. The upstream adapter:
   - **HTTP:** fetch the downstream token if configured, mint the identity assertion, strip the
     client's `Authorization` and every header the proxy sets, then inject the proxy's own and relay
     ([ADR-0016](adr/0016-identity-propagation.md)).
   - **stdio:** pick or start the user's process and relay the JSON-RPC lines
     ([ADR-0003](adr/0003-upstream-kinds.md)).

An upstream that refuses or times out gets a proxy answer to the client
([ADR-0025](adr/0025-upstream-refusal.md)).

### State and keys

- **Store:** clients, grants, codes, consents and revocations
  ([ADR-0007](adr/0007-state-and-storage.md)). A background task refreshes the deny list and removes
  expired rows.
- **Keys:** the **sealing keys** for proxy tokens and sealed state, and the assertion's signing
  keys, come from files the operator provides. The assertion's public keys are served at
  `/.well-known/jwks.json` on the public listener and, when it is on, the internal listener ([ADR-0006](adr/0006-token-model.md),
  [ADR-0016](adr/0016-identity-propagation.md)).
- **No authentication mode:** with `--insecure-no-auth`, on loopback only, the broker, the guard and
  the store are not built ([ADR-0027](adr/0027-insecure-no-auth.md)).
