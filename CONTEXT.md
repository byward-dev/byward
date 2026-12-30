# byward

An auth-only proxy between **MCP clients** and an **upstream** MCP server. It makes the
upstream look like a spec-compliant OAuth-protected MCP server, delegating user
authentication to an **IdP**.

## Language

**MCP client**:
The application speaking MCP to us on the user's behalf (Claude, VS Code, Cursor, ChatGPT, MCP Inspector).
_Avoid_: client (alone), agent, consumer

**Client registration**:
How an **MCP client** obtains a client identity at the **broker**: Dynamic Client Registration (DCR, RFC 7591), a Client ID Metadata Document (CIMD), or a static pre-registered client.
_Avoid_: DCR (when meaning any of the three), app registration

**Client trust level**:
How far the **broker** vouches for an **MCP client**'s identity on the **consent** page: verified (CIMD host trusted by the **operator**), domain (any other CIMD host, shown as-is) or not verified (DCR).
_Avoid_: verified app, trusted client (alone)

**IdP**:
The external identity provider that authenticates the **user** (Entra ID, Keycloak, Okta, Google, …), reached through the **environment proxy** when one applies. Always the IdP — never "upstream".
_Avoid_: upstream, auth server (ambiguous), provider (alone, except in code as `idp.Provider`)

**IdP app**:
Our own static OAuth client registration at the **IdP** (e.g. an Entra app registration), configured by the **operator**.
_Avoid_: client, app (alone)

**IdP preset**:
A named set of defaults for the generic OIDC **IdP** adapter (`google`, `okta`, `auth0`, `keycloak`); data, not code. Entra is an adapter of its own, not a preset.
_Avoid_: provider type, connector

**Rate limit**:
A per-minute budget of requests to one of the **broker**'s OAuth endpoints from one client address (IPv6 grouped by /64). Never applied to MCP traffic.
_Avoid_: throttle (alone), quota

**Upstream**:
The MCP server behind the proxy — reached over HTTP (through the **environment proxy** when one applies) or spawned as a stdio process. Always the MCP server.
_Avoid_: backend, target, origin, downstream

**Upstream process**:
The OS process of a stdio **upstream**; it never serves more than one **user** (ADR-0003).
_Avoid_: child, backend process, worker

**Era**:
The family of MCP spec revisions a request belongs to: legacy (`initialize` handshake, 2025-11-25 and earlier) or modern (stateless, 2026-07-28 and later).
_Avoid_: protocol mode, version (when meaning the family)

**MCP session**:
A legacy-era session of an **MCP client**, identified by `Mcp-Session-Id` and bound to one **user**: in **direct mode** a sealed ID that carries the **upstream**'s own and binds it to the user and the upstream (ADR-0004 §2); in **gateway mode** byward's own session with the client, its state sealed for the caller and the resource so any replica serves it (ADR-0036 §3, §10).
_Avoid_: session (alone — ambiguous with login/browser sessions), connection

**Broker**:
The proxy's authorization-server role toward **MCP clients**: it serves AS metadata, handles **client registration**, consent, `/authorize`, `/token`, and itself acts as an OAuth client of the **IdP** using the **IdP app**.
_Avoid_: proxy AS, OAuth proxy, authorization server (alone)

**Protected resource**:
The proxy's resource-server role toward **MCP clients**: it serves protected resource metadata (RFC 9728) and admits MCP requests only with a valid **proxy token** (ADR-0013, ADR-0014). One proxy may front several, each at its own path with its own **upstream** (one or more in **gateway mode**), scope and **consent**, from a **resources file**; without one, it fronts one, at the **public URL** (ADR-0035).
_Avoid_: RS (alone), gateway (alone; see **gateway mode**), resource (alone)

**Direct mode** (ADR-0036):
How a **protected resource** serves one **upstream**, HTTP or stdio, relaying each request's body unchanged; the default.
_Avoid_: relay mode, passthrough

**Gateway mode** (ADR-0036):
How a **protected resource** serves several **upstreams** at once: it reads the MCP messages, merges the upstreams' lists under **prefixed names**, routes each call to its upstream, fans lists out to every upstream, and may apply **tool permissions**.
_Avoid_: gateway (alone), aggregator, virtual server, mux

**Prefixed name** (ADR-0036):
How a resource in **gateway mode** names an **upstream**'s tools and prompts (`<upstream>_<name>`) and resources (`<upstream>+<uri>`), even with one upstream, so names from different upstreams never clash and none changes when an upstream is added. A tool or prompt whose prefixed name is over 128 characters or outside `A-Z a-z 0-9 _ . -` (ADR-0036 §6), or a resource whose URI is not absolute, is hidden, with a warning and an audit record. **Tool permissions** name tools without the prefix.
_Avoid_: namespaced name

**IdP token**:
A token issued by the **IdP** (ID token, access token, refresh token).
_Avoid_: upstream token, access token (alone)

**Proxy token**:
A token issued by the **broker** to an **MCP client**, bound to one **protected resource**'s URL: it opens at that resource only (security invariants 6 and 21).
_Avoid_: access token (alone), session token

**Resources file**:
The JSON file (`BYWARD_RESOURCES_FILE`) that lists several **protected resources**, each with a `name`, a `path` and its own per-resource settings; with it, the **public URL** is the origin only and no per-resource setting is given as a flag or variable (ADR-0035 §2).
_Avoid_: config file (alone), resources config, routes file

**Identity assertion**:
The short-lived JWT (RFC 9068 `at+jwt`) the proxy signs and sends an HTTP **upstream** on every request, saying which **user** and **MCP client** it is for; never the client's token (ADR-0016).
_Avoid_: forwarded token, identity header (alone), passthrough

**Plain identity headers**:
The opt-in `X-Byward-*` headers that repeat the **identity assertion**'s values, unsigned, for an HTTP **upstream** that cannot verify a JWT; safe only when the upstream is reachable through the proxy alone (ADR-0016 §5).
_Avoid_: identity header (alone), trusted headers, forwarded user

**App-only token**:
An **IdP token** that a headless caller (CI job, managed identity, agent) got with its own credential, with no **user** behind it, and sends the MCP endpoint instead of a **proxy token**; accepted only from Entra, opt-in, with a required app role (ADR-0022), and beside a **resources file** only at a resource in **gateway mode** whose gate names its **caller set** (ADR-0036 §7). Its caller is a client principal (see **principal type**).
_Avoid_: service token, machine token, M2M token (alone)

**ID-JAG**:
An Identity Assertion JWT Authorization Grant: a JWT the **IdP** issues an **MCP client** for a **user**, by token exchange of the user's ID token, naming the **broker** as its audience. The client redeems it at `/token` with the jwt-bearer grant for one **proxy token**, without a sign-in at byward; opt-in (`BYWARD_ID_JAG`), OIDC IdPs only (ADR-0034). Each redemption creates a **grant** with no refresh token.
_Avoid_: assertion (alone), JAG, enterprise token

**Upstream credential**:
The operator's own header value (e.g. an API key) the proxy sends an HTTP **upstream** on every request, read from a secret file or an environment variable (ADR-0036 §2), in a header the **identity assertion** does not use; never a **user**'s or **MCP client**'s token (ADR-0016 §7).
_Avoid_: upstream token, service token, passthrough

**Grant**:
One **user**'s authorization of one **MCP client** at the **broker**; it owns the refresh-token family and the stored **IdP tokens**, and revoking it ends every **proxy token** issued under it.
_Avoid_: session, authorization (alone)

**Downstream API**:
An API the **upstream** calls on the **user**'s behalf (e.g. Microsoft Graph); the MCP spec calls it an "upstream API".
_Avoid_: upstream API, backend

**Downstream token**:
A token for a **downstream API**, obtained by the proxy for the **user** by On-Behalf-Of (Entra) or token exchange (RFC 8693, an OIDC IdP such as Keycloak) and sent to an HTTP **upstream** in a configured header, or given to a stdio **upstream process** through its **token socket**; never stored or logged (ADR-0017, ADR-0033).
_Avoid_: OBO token, delegated token

**Exchange client**:
The client of the **IdP** that makes the token exchange for a **downstream token** when that is not byward's sign-in client: Auth0's Custom API client of byward's own API (`BYWARD_OBO_CLIENT_ID`, ADR-0033 §4).
_Avoid_: OBO client, second app

**Access gate**:
The **operator**'s rule for which **users** may use the proxy at all (tenant, app roles, groups, email domain, Google's hosted domain `hd`; the roles and groups claims are configurable for an OIDC **IdP**), checked when a **grant** is created and at every refresh — never per MCP request (ADR-0015). A **protected resource** in a **resources file** may add its own rules, which only narrow the gate for that resource (ADR-0035 §6). Which tools a **user** may use within a resource in **gateway mode** is a **tool permission**, not the gate.
_Avoid_: policy, ACL, authorization rules (alone)

**Tool permission** (ADR-0036):
A rule, per **upstream** of a resource in **gateway mode**, saying which **caller sets** may see and use which of its tools, prompts and resources; decided on every MCP request from the roles and groups in the **proxy token** (or an **app-only token**'s app roles or client ID), and what it refuses is hidden.
_Avoid_: policy, ACL, RBAC (alone), scope

**Caller set** (ADR-0036):
A named set of IdP roles, groups or app identities, defined once in the resources file (`callers`) and named by **tool permissions**, and by a resource's gate to admit **app-only token** callers.
_Avoid_: principal (collides with **principal type**), role or group (alone)

**Tools view** (ADR-0036):
How a resource in **gateway mode** presents its tools, set per resource (`tools-view`): **merged**, every **upstream**'s tools under prefixed names (the default), or **search**, three fixed meta-tools that find and call them. Prompts and resources are merged in both.
_Avoid_: routing mode, profile

**Add-on** (ADR-0036):
A step of the merged **tools view** that changes how the caller's visible tools are presented (methods, `_meta`, serialization, or where a tool is placed for a client that opts in), never which tools: its output is a subset of the caller's flat `tools/list`, the tools it moves out of `tools/list` are exactly the ones it serves instead, and it never routes a call.
_Avoid_: plugin, middleware

**Tool group** (ADR-0036):
A named subset of a caller's tools, for discovery only (the draft MCP groups extension; one per **upstream** by default). A tool group is never a permission unit: what a caller may use is decided only by **tool permissions**.
_Avoid_: group (alone; it means an IdP group in the **access gate** and **caller sets**), category, tag

**Toolset** (ADR-0036):
A named list of an **upstream**'s exact tool names, defined per upstream and used by its **tool permissions**. Unlike a **tool group**, it decides access.
_Avoid_: tool group, bundle

**Parked call** (ADR-0036 §3):
A call to a 2025-11-25 **upstream** in **gateway mode** that waits for its 2026-07-28 client's answer to the upstream's elicitation: the client gets `input_required` with a sealed `requestState`, and its retry carries the answer back to the waiting call, round after round, for at most the park time.
_Avoid_: suspended call, pending call, held request

**Store relay** (ADR-0036 §3):
The **store**'s table through which a **parked call**'s answer that reached another replica goes to the replica holding the call, and the call's outcome comes back; PostgreSQL only, outside `store.Store` (`store.Relay`). Not the HTTP relay to an **upstream** (`internal/upstream/relay`).
_Avoid_: relay (alone), relay mode, message queue

**Consent**:
The **user**'s explicit, per-**MCP client** approval recorded by the **broker** before it forwards an authorization request to the **IdP** (required by the MCP security best practices against the confused-deputy problem).
_Avoid_: approval, authorization (alone)

**Environment proxy**:
The HTTP proxy `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` name, which the relay to an HTTP **upstream**, calls to the **IdP**, doctor's self-probe and trace export go through; never byward itself (`internal/envproxy`).
_Avoid_: proxy (alone), egress proxy, forward proxy

**User**:
The human who signs in at the **IdP** and on whose behalf the **MCP client** acts.
_Avoid_: client, operator

**Operator**:
The person who deploys and configures the proxy (IdP app, upstream, access gate).
_Avoid_: user, admin

**User key**:
The stable ID of a **user**, or of an app-only caller, at the **IdP**: `tid:oid` for Entra, the subject claim's value for an OIDC IdP. It is `sub` in the **identity assertion** and `user_key` in audit records.
_Avoid_: user ID (alone), email, username

**Principal type**:
Who a request acts for: `user`, or `client` for an app-only caller (a client principal, with no **user** behind it); sent as `principal_type` in the **identity assertion** and as `BYWARD_PRINCIPAL_TYPE` to an **upstream process** (ADR-0022 §5).
_Avoid_: caller type, actor

**Public URL**:
The MCP endpoint's URL as **MCP clients** reach it (`BYWARD_PUBLIC_URL`); its origin is the **broker**'s issuer, the `iss` of every **identity assertion**. With a **resources file** it is the origin only, and each **protected resource**'s URL is that origin plus its `path`.
_Avoid_: base URL, external URL

**Store**:
The **broker**'s persistent state: **grants**, codes, refresh-token hashes, revocations, **client registrations**, remembered **consents**, consent answers, spent logins, client assertions and ID-JAGs; the gateway's events, the list changes its replicas tell each other (ADR-0036 §10); and on PostgreSQL the **store relay**. SQLite by default, PostgreSQL for several replicas; keys never live in it (ADR-0007).
_Avoid_: database (alone), cache

**Replica** (ADR-0036 §10):
One byward process among several that run the same configuration and share one PostgreSQL **store**. What a replica holds only for itself is replica-local: open streams, cached tool lists, **upstream processes**, and parked calls on SQLite. byward stays right whichever replica a request reaches, or, where it cannot, as with stdio **upstream processes**, refuses the PostgreSQL store (ADR-0007 §4).
_Avoid_: instance, node, pod

**Store epoch**:
A number in the **store** that a restore from an older copy moves on; refresh tokens of **grants** from an older epoch are refused, so their **users** sign in again (ADR-0007 §9).
_Avoid_: generation, version

**Sealing key**:
A key from `BYWARD_KEYS_DIR` from which byward derives one AES-256-GCM key per purpose: **proxy tokens**, codes, stored **IdP tokens**, login and consent state, and MCP session IDs. Only the derived keys seal and open, each for its own purpose; the key file that sorts last seals, and every key file opens (ADR-0006 §8). Not the key that signs the **identity assertion**.
_Avoid_: signing key, secret

**Deny list**:
The in-memory list of revoked **grants** and subject cut-offs that each replica rebuilds from the **store** every 5 s; a **proxy token** or **app-only token** it covers is refused, and every token once the list is too stale (ADR-0006 §3).
_Avoid_: blocklist, revocation cache

**Relaxation**:
A protection turned off by an explicit setting (development mode, `BYWARD_INSECURE_NO_AUTH`), always logged at startup (security invariant 12).
_Avoid_: insecure mode (alone), override

**IdP alert**:
An **IdP** error that will not clear without the **operator**, such as the IdP refusing the **IdP app**'s credential; counted in `byward_idp_alerts_total` and logged once at error level (#204; [observability](docs/reference/observability.md)).
_Avoid_: IdP error (alone), outage

**Upstream refusal**:
An **upstream**'s 401 or 403, which refuses the proxy (its **upstream credential** or **identity assertion**), not the **MCP client**: answered as a JSON-RPC response, never as a sign-in challenge (ADR-0025).
_Avoid_: upstream 403 (alone), auth error

**Proxy answer**:
The JSON-RPC response the proxy sends in its own name when the **upstream**'s answer cannot or did not come: after an **upstream refusal**, or when the upstream did not answer in time. A `tools/call` gets a tool result with `isError`; any other request a JSON-RPC error `-32603` with `data` saying why (ADR-0025, ADR-0018 §7).
_Avoid_: synthetic response, fake answer

**Token socket**:
The Unix socket the proxy gives a stdio **upstream process** (`BYWARD_DOWNSTREAM_TOKEN_SOCKET`) to ask for its **user**'s **downstream token**; only that process and its descendants are answered (ADR-0017, #141).
_Avoid_: token file, credential endpoint

**Internal listener**:
The second listener (`BYWARD_INTERNAL_LISTEN`, `127.0.0.1:9090` by default) for `/metrics`, `/livez`, `/readyz`, the assertion keys and the names a **gateway mode** resource hid (`/doctor/hidden-names`, for `byward doctor`); plain http, never exposed like the public one (ADR-0018 §10).
_Avoid_: admin port, management API

**SSRF guard**:
The only way the proxy fetches a URL an **MCP client** supplied (a CIMD document, a client's `jwks_uri`): `https` on port 443, public addresses checked when dialling, no redirects, size and time limits (ADR-0008 §4; `internal/ssrfguard`).
_Avoid_: URL filter, safe fetcher

**Serving certificate**:
The **operator**'s TLS certificate and key that byward serves on its public listener when it terminates TLS (`BYWARD_TLS_CERT_FILE`, `BYWARD_TLS_KEY_FILE`); a replaced file is served from the next connection on (ADR-0019 §9 as amended, #183).
_Avoid_: TLS cert (alone), ingress certificate

**Shutdown**:
The proxy stopping. A request still waiting on its **upstream** is answered 503 "the proxy is shutting down" on a connection that closes, so its **MCP client** can retry; an open subscription is ended with its completion result. A request whose **MCP client** went away gets nothing and records 499. A stream already started keeps the status it sent and records why it was cut off (`error_type`, #533). Neither is logged as a failure (#527, #529; [observability](docs/reference/observability.md)).
_Avoid_: stop (alone), drain (alone)

## Flagged ambiguities

- "Proxy" alone is byward. The HTTP proxy the process environment names is the **environment
  proxy**.

- The MCP spec says "upstream API" (security considerations, token passthrough) for what we call a
  **downstream API**; in this repo **upstream** is always the MCP server behind the proxy. When
  quoting the spec, keep its words and add the mapping.

- "Assertion" alone means four things; say which. The **identity assertion** is the JWT the proxy
  signs for an HTTP **upstream**. A client assertion is the RFC 7523 JWT a client authenticates
  with (`private_key_jwt`): an **MCP client**'s at the **broker**, or the proxy's own at the **IdP**.
  The On-Behalf-Of request sends the **user**'s **IdP token** in a parameter the protocol names
  `assertion`; in prose and code it is the IdP token. The jwt-bearer grant sends an **ID-JAG** in
  `assertion`; call it the ID-JAG. Keep `assertion` only where a protocol names it.

- "Issuer" alone is the **broker**'s: the origin of `BYWARD_PUBLIC_URL`, the `iss` of every
  **identity assertion**. The IdP's is the **IdP issuer**, the `iss` of its ID tokens.
