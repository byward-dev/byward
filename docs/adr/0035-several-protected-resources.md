# ADR-0035: Several protected resources on one byward — a resources file, one upstream per resource

- Status: Accepted; built for v0.7 (#859 to #865), resources told apart by path. §11 amended 2026-12-08 (#872, #863) and 2026-12-12 (#883). Amends ADR-0001 (§4), ADR-0003 (§2, §5, amendment §5, §7), ADR-0005 (§4), ADR-0007 (§4),
  ADR-0013 (§1), ADR-0015, ADR-0020 (§3), ADR-0022 and ADR-0029. Amended by ADR-0036 (proposed).
- Date: 2026-12-07
- Issue: #859 to #865, one per slice below

## Context

**Today one byward fronts one protected resource.** The public URL (`BYWARD_PUBLIC_URL`) is both the
issuer's origin and the resource; one upstream, HTTP or stdio, sits behind it. An operator with three MCP
servers runs three byward instances: three IdP app registrations or clients, three sets of keys, three
stores, three consent histories for the same users.

**What the code already assumes.** Much of byward is already keyed by resource; the rest assumes there is
one:

| Already per resource | Assumes one resource |
|---|---|
| The proxy token's AEAD binds the resource URL as associated data (`token.NewSealer`, invariant 6) | The broker holds one `Resource` (`internal/broker/broker.go`); `foreignResource` refuses any other (`token.go`, `refresh.go`, `authorize.go`) |
| `store.ConsentKey` has a `Resource` field; grants and consents store it | A refresh mints for the configured resource and does not read `grant.Resource` back (`refresh.go`) |
| Assertions carry `aud` = the upstream (ADR-0016) | The MCP endpoint is one exact `ServeMux` pattern, `cfg.PublicURL.Path` (`internal/server/server.go`) |
| | Protected resource metadata is served at the root and the path-inserted URI, identical (ADR-0013 §1) |
| | A missing `resource` means the one resource (ADR-0005 §4) |
| | Configuration is flat flags and env, one value per setting (ADR-0020) |

**Why not route at a gateway in front.** A gateway (agentgateway, mcpproxy-go) can merge several MCP servers
behind one byward resource: `docs/how-to/behind-byward/` shows how. That suits tool aggregation, but every
server then shares one resource, one audience, one consent and one gate. When each MCP server is a separate
trust boundary (its own data, its own downstream API, its own On-Behalf-Of audience), the user should consent
to each, and a token for one must not open another. That is an auth question, not routing.

**Clients.** RFC 9728 and RFC 8707 already let one authorization server serve several resources: each
resource names its metadata, the client sends `resource` at `/authorize` and `/token`, and the token's
audience is that resource. What clients actually do differs:

- **Open-source clients keep resources apart.** VS Code, Claude Code, Gemini CLI and Codex each keep tokens per
  connector, do their own discovery and send their own `resource` (read in their source, December 2026).
  Cursor's documentation names RFC 9728 and RFC 8707; its per-path behaviour is not verified.
- **A parent resource would merge them.** The TypeScript and Python SDKs and Claude Code accept protected
  resource metadata whose `resource` is a prefix of the server URL. If the root metadata named the origin,
  such a client would ask for `resource=` the origin for every server, and one token would carry every
  audience.
- **claude.ai was the open risk.** In anthropics/claude-ai-mcp#878, a setup like this fails for every
  path except `/mcp`. A live run on 2026-12-09 did not show it (§3).
- **A missing `resource`.** ADR-0005 §4 reads a request without `resource` as the one resource, because
  Claude Code omitted it (#90497). With several resources there is no one resource to default to.

## Decision

1. **Several protected resources, each a fixed mount, each its own upstream.** A byward may front several
   **protected resources**. Each has its own MCP endpoint, its own upstream (HTTP or stdio), its own
   resource URL, metadata, scope and consent. Requests are still byte-transparent: byward relays each
   resource's traffic to that resource's upstream only. There is no aggregation, no merged `tools/list`,
   no routing by method or tool, and no policy language. Without a resources file byward behaves as today:
   one resource at the public URL.
   _Amended by ADR-0036 (proposed, built after v0.7):_ this describes a resource in direct mode. A resource in gateway
   mode merges several upstreams' lists and routes by name (ADR-0036 §1).

2. **A resources file, `--resources-file` / `BYWARD_RESOURCES_FILE` (JSON).** It is exclusive: with the
   file, every per-resource setting comes from it, and the same setting given flat (flag or env) is refused
   with a hint naming the resource key to use. Global settings stay flat. Nothing is inherited: a key a
   resource leaves out takes the registry's default, never the flat value.
   - **One registry.** Each per-resource key is a registry `Setting` marked per resource, parsed by the
     same parser and shown through the same shape (ADR-0031) as its flat form. A JSON Schema for the file is
     generated from the registry.
   - **Secrets only from files:** a per-resource secret is given only by its `*-file` key; an inline
     secret is refused, `--dev` included.
     _Amended by ADR-0036 (proposed, built after v0.7):_ or by its `-env` key, which names an environment
     variable; exactly one of the two. An inline secret is still refused.
   - **Secret files may be relative:** a relative `*-file` path resolves against the resources file's own
     directory, as the static clients file already does for its secret files
     (`internal/registration/static.go`). The resources file's own path is absolute, so no path is relative
     to the working directory (ADR-0007 §6). Every other path, such as `stdio-isolation-paths`, stays
     absolute only, as today.
   - **Strict:** an unknown key is refused with a did-you-mean; `""` and `null` are refused; a list is a
     JSON array of strings, joined with its shape's separator; an entry that holds the separator is
     refused (ADR-0031 §3: no entry holds a comma). Every refusal names its place as
     `--resources-file: resource <name>: <key>` and follows invariant 2's one format.
   - **Per resource:** `name` and `path` (§3); `upstream-url`, `upstream-header-timeout`,
     `upstream-credential` (from its file), `upstream-credential-header`, `upstream-strip-headers`; or
     `upstream-command`, `upstream-env`, the stdio timeouts, `stdio-isolation`, `stdio-isolation-paths` and a
     per-resource process cap (§7); `scope`, `scope-description`, `resource-name`, `resource-documentation`;
     `assertion-header`, `assertion-claims`, `assertion-unverified-email`, `identity-headers`; `obo-scopes`,
     `obo-audience`, `obo-header`, `obo-header-value`; and optional gate rules (§6).
   - **Global, everything else**, among it: `public-url` (the origin only, §3), the IdP and its client, the On-Behalf-Of exchange
     client (`obo-client-*`), keys and assertion keys, the store, listeners, hosts and origins, rate limits,
     logging, metrics and tracing, the global gate, `stdio-max-processes` and
     `stdio-max-processes-per-user`; client registration (static clients, DCR, CIMD, the client denylist);
     token lifetimes and `refresh-grace`; `operator-name`; `audit-mcp-methods`; `insecure-no-auth`; and
     `--dev`.

3. **Naming and mounting.**
   - **`name`** is required: `[a-z0-9-]`, 1 to 32 characters, unique. It is what audit records, metrics,
     logs, errors and `--print-config` use. The display name stays `resource-name`.
   - **`path`** is required: absolute, no trailing slash, unique. It is mounted as one exact `ServeMux`
     pattern, as today's endpoint is, so `/mcp` and `/mcp/a` may both be resources. It may not equal or sit
     under a path byward serves itself: `/.well-known/`, `/authorize`, `/consent`, the stylesheet, the
     callback, `/token`, `/revoke`, `/register`, the JWKS path, and `/metrics`, which today is served on the internal listener only and is reserved so
     the two never collide.
   - **`public-url`** is the origin only when a resources file is set; a path in it is refused with a hint.
     The issuer and the callback derive from it as today. A resource's URL is the origin plus its `path`.
   - **Resources are told apart by path** (`path`), as built. claude.ai was verified at a path other
     than `/mcp` (run, 2026-12-09, claude.ai web with CIMD, byward at `<origin>/mcp/a`): it fetched the
     path-inserted protected resource metadata, not the root; `/authorize` and `/token` both carried
     `resource=<origin>/mcp/a`; it then called `server/discover`, the lists and a tool at `/mcp/a`,
     all answered, on protocol 2026-07-28; the anthropics/claude-ai-mcp#878 symptom did not occur.
     Two resources from one resources file were not part of that run. Telling resources apart by host
     (`host`, with the same rules) or an issuer per resource stays a fallback, if a client needs it later.

4. **Tokens, grants and consent are per resource.**
   - A proxy token is sealed for one resource and opens at that resource only (new invariant 21).
   - **Consent** is remembered per (user, client, redirect URI, resource). The consent page names the
     resource by its `resource-name` and URL.
   - **A grant belongs to one resource.** A refresh mints for the grant's stored resource, read back from
     the store; a refresh naming another resource gets `invalid_target`.
   - **A missing `resource`** (this narrows ADR-0005 §4 when a resources file is set): at `/authorize`,
     byward infers the resource from the requested scope when exactly one resource has that scope, and
     otherwise answers `invalid_target`, never a default resource. At `/token` and at refresh, a missing
     `resource` means the grant's resource; a different one gets `invalid_target`.

5. **Discovery** (amends ADR-0013 §1 when a resources file is set). Each resource serves its own
   path-inserted protected resource metadata and names it in its 401's `resource_metadata`. The root
   `/.well-known/oauth-protected-resource` answers 404, since no one resource owns it. If a client
   that cannot be changed needs the root later, the fallback is an issuer per resource, as in §3. Authorization-server
   metadata is unchanged: one issuer. Without a file, both stay as today.

6. **The gate.** The global gate (ADR-0015) still applies at login and refresh. A resource may add its own
   gate rules, with the same keys as the global ones; a user must pass both (AND). There are no
   per-request denials.

7. **stdio resources.** One stdio process manager serves every stdio resource.
   - **One process per user per resource:** the process key includes the resource. A process never serves
     another user (ADR-0003) or another resource.
   - **Caps, in order:** per user, counted across every resource (`stdio-max-processes-per-user`); then per
     resource, a new tier with the audit reason `resource_cap`; then overall (`stdio-max-processes`). Each
     uses today's least-recently-used and quiet-stream eviction.
   - **Per resource:** the timeouts, the isolation mode and the isolation paths.
   - **The token socket** (ADR-0029) answers only its own resource's downstream token.
   - **Landlock** (ADR-0003 amendment, #182): byward's own paths that a process may not reach cover every
     resource's secret files and session directories, so with isolation in effect a process of one
     resource reaches no other resource's secrets or token. Without Landlock (`stdio-isolation=auto` on a
     kernel without it, or `off`), processes share byward's uid, as today's known gap says. A
     cross-resource test runs in Linux CI.
   - **The PostgreSQL store** is refused when any resource is stdio (ADR-0007 §4).
   _Amended by ADR-0036 (proposed, built after v0.7):_ in gateway mode one level finer: the process key adds the
   upstream and the principal type; timeouts, isolation and the token socket are per upstream; a
   gateway resource's stdio upstreams may not outnumber `stdio-max-processes-per-user` (ADR-0036 §14).

8. **App-only callers are refused with a resources file in v0.7.** Startup refuses `BYWARD_APP_TOKENS`
   other than `off` beside a resources file. App roles per resource can be added later without breaking.
   _Amended by ADR-0036 (proposed, built after v0.7):_ app-only callers are admitted by a resource whose gate names an
   app caller set (`callers`); the flat app settings are refused beside a resources file (ADR-0036 §7).

9. **Operations.**
   - **Audit:** request and grant events carry `resource` (the `name`); server-wide events do not. The
     audit golden and the logging allowlist gain the field.
   - **Metrics:** request, On-Behalf-Of, upstream and stdio metrics gain a `resource` label, bounded by the
     configured names. Authorization-server metrics do not.
   - **Revocation** (`revoke-user`, `revoke-all`) and the client denylist stay global. A `--resource` flag
     is deferred past v0.7.
   - **`doctor` and `check --offline`** check each resource: its metadata, its 401 challenge, its upstream
     or command, On-Behalf-Of and secret files. They fail if any resource fails, and `doctor` expects 404 at
     the root metadata path.
   - **`--print-config` and the startup log** show the globals, then one section per resource. Each value's
     source is `--resources-file: resource <name>: <key>`, shown through its shape.

10. **Opt-in.** Nothing changes for a deployment without a resources file. The upgrade guide gets a
    migration example, and `check --offline` names the flat settings to move into the file.

11. **Module boundaries.** Every slice builds to this one shape.
    - **One code path.** `internal/config` always produces `Config.Resources []Resource`, never empty.
      Without a resources file the flat settings become exactly one `Resource`; a file gives one per entry.
      Outside `internal/config` no code asks whether a file was given, and none special-cases
      `len(Resources) > 1`: one resource runs the code N resources run. Where the two forms differ, config
      decides once and hands the result over as data: `Config.DefaultResource` is the flat settings' one
      resource and is unset with a file. The broker uses it for a missing `resource` (§4), and discovery and
      `doctor` serve and expect the root metadata only for it (§5). A one-entry file has no default resource.
    - **The unnamed resource.** The flat settings' one `Resource` has `Name` `""`. An unnamed resource
      adds no `resource` audit field. A metric's label names are fixed when it is defined
      (`client_golang`), so the metrics wiring defines the `resource` label only when the configured
      resources are named, which it reads from the config once at startup. A deployment without a
      resources file thus keeps today's audit records and metrics exactly. A file's names are required (§3),
      so `""` never comes from a file.
    - **`config.Resource` holds only per-resource fields:** the upstream and its credential, scope and
      names, assertion, On-Behalf-Of, gate rules and stdio settings. It never points to the whole `Config`;
      global settings stay on `Config`.
    - **The authorization server and the resource unit, composed in `internal/server`.** Wiring splits in
      two. Today `buildAuth` and its `auth` struct (`internal/server/wire.go`) build both halves: the
      broker and its store, keys, IdP and rate limits, and also the validator, the MCP session binder, the
      assertion minter and downstream tokens; `Handler` adds the host checks. They are split. One build
      makes what the whole authorization server shares: the store, keys and JWKS, the IdP, the broker, the
      registrar, the deny list, rate limits and host checks. Then `buildResource(config.Resource, *authServer)` runs once
      per resource and returns a plain struct: the mount path, metadata and challenge, the validator (with
      its own sealer), the MCP session binder, the relay or stdio handler, downstream tokens, the assertion
      minter (its own `aud`, the shared keys), gate rules and admission. Admission (`MaxInFlight` 64,
      `MaxStreams` 256) is per unit, as ADR-0018 §7 already caps in-flight requests per upstream: a shared
      limit would let one stuck upstream hold every slot and stall the other resources. The total is N times
      each cap, and N is fixed in config. The in-flight and stream metrics gain the `resource` label (named
      resources only) in slice 6. `Handler`
      (`internal/server/server.go`), which today mounts one endpoint from `cfg.PublicURL`, loops over the
      units. There are no base types and no new package for "several": existing packages are instantiated
      once per resource (`token.Sealer`, `assertion.Minter`, the downstream token cache, the relay).
    - **The broker stays authorization-server-wide.** Its one `Resource`, `Scope` and `Gate`
      (`broker.Config`, `internal/broker/broker.go`) become a lookup over the configured resources, by
      resource URL or by scope. The lookup gives every per-resource field the broker reads today: the name,
      display name, scope text, sealer (access tokens and codes), gate, assertion claims, the access-token
      lifetime cap On-Behalf-Of sets (`CapAccessToIdPToken`) and the JWKS URI. It takes the narrowest
      interface slice 2 needs.
    - **The resource travels in the request context.** The unit's first middleware attaches the resource
      name, as the server already does for the identity, the assertion and the downstream token. Audit,
      metrics and the error log read it from there; no signature grows a resource parameter only to pass it
      along.
    - **stdio: one `stdio.Manager`.** Today a `Manager` holds one command, environment, isolation and
      `DownstreamToken` func (`stdio.Config`, `internal/upstream/stdio/stdio.go`), and a `Bridge` holds the
      request timeout. The `Manager` stays one instance, so the per-user and overall caps count every
      resource; it gains the per-resource process settings, the resource is part of the process key and of
      the caps (§7), and each resource's `DownstreamToken` func is bound to that resource, so the token
      socket answers only its own resource's token. Each resource gets its own `Bridge`.
      _Amended 2026-12-08 (#863):_ the caps and the live processes are one shared `stdio.Pool`, and each
      stdio resource has its own `Manager` (its command, environment, timeouts, isolation and
      `DownstreamToken` func) and its own `Bridge`. The per-user and overall caps count every
      `Manager` of the pool, so the accounting is still one; a `Manager`'s own key map makes the
      resource part of the process key. A cap reached through one resource may evict another's
      process, which that resource's own `Manager` stops and audits. The resource cap is
      `stdio-max-processes-per-resource`, unset by default (no resource tier), at most
      `stdio-max-processes`.
      _Amended 2026-12-12 (#883):_ the key table is the `Pool`'s, keyed by `Manager` and key, so two
      resources still may use the same key; the admission rules are the `Pool`'s too. One step decides which
      cap is full and which process to wait for or evict, another evicts it; the victim's own
      `Manager`'s `Evicted` still reports it.
    - **The gate.** The global gate and a resource's rules compose into one value that implements the
      broker's existing `Gate` interface (an AND). The broker sees one gate per grant. This adds an
      implementation, not an interface.
    - _Amended 2026-12-08 (#872):_ two seams in the resource unit. Both are data and composition only; no
      behaviour changes.
      - **S1, each mount's request pipeline is a list,** built in #860. Today `Handler`
        (`internal/server/server.go`) nests the MCP route's middleware in one fixed expression:
        `noStore`, `origin.Origins`, `mcpMethods`, the guard, `auditRequests`, `limitBody`, `admit`,
        then the session binder and the upstream. One function in `internal/server` builds each
        mount's pipeline as an ordered list of steps of the type the code already uses,
        `func(http.Handler) http.Handler`, each closed over its arguments as the guard already is,
        the first entry outermost. `Handler` applies it per mount, with authentication and without it
        (`BYWARD_INSECURE_NO_AUTH`) alike; without it, the guard step passes the request through, as
        it does today. The order and behaviour stay as they are. A later step is one more entry in
        the list. No new interface.
      - **S2, one upstream is one value,** built in #860. A struct `config.Upstream`, held in the
        named field `Resource.Upstream` (`internal/config/resources.go`), groups the fields of one
        upstream: the URL and its header timeout, or the command with its environment and stdio
        settings; the upstream credential and its header; the header strips; the assertion settings
        and identity headers; and On-Behalf-Of. The upstream adapter is built from that value, and
        `buildResource` takes the assertion minter and downstream tokens from it. Scope and its
        description, the names and documentation stay on `Resource`, and so will gate rules when
        slice 4 adds them. This is a grouping of fields only. A resource in gateway mode, planned in a
        later ADR, would hold several `Upstream` values; that ADR decides routing and the
        per-upstream lookups.
      - **Later directions.** A resource may later run in gateway mode instead: several upstreams
        behind one protected resource, MCP-aware, with optional per-user tool permissions. A later
        ADR decides it. It would amend ADR-0001 §4, ADR-0003 §1 (byte-transparent relay) and
        ADR-0004, and, for tool permissions, ADR-0015 §1 and §6 (and must meet §6's bar). Until
        then each resource relays to its one upstream (§1). These seams prepare for it only through
        the S2 grouping, and nothing is built for it.
    - **Each slice:**
      - adds a new interface or abstraction only at its third caller (AGENTS.md);
      - keeps the single-resource tests' assertions unchanged and green. Tests that set flat settings stay
        as they are. Tests that build or assign `Config` fields by hand (`config.Config{` literals in
        `internal/server`, `Config{` literals and field assignments in `internal/config` and elsewhere)
        move the per-resource fields into the one `Resource`, and keep their assertions;
      - keeps each package named after a `CONTEXT.md` concept;
      - updates `CONTEXT.md` in slice 7, or in the first slice that needs the terms. **Protected
        resource** becomes one of several per proxy (the glossary keeps "resource" alone as a term to
        avoid), **proxy token** is bound to its protected resource, and **resources file** is added.

## Consequences

- **ADR-0001 §4 is narrowed, not dropped.** "Routing/aggregation of multiple upstreams" stays a non-goal except in
  this form: fixed mounts, each its own protected resource, byte-transparent. Aggregation, merged tools,
  routing by content and a policy language stay gateways' work.
  _Amended by ADR-0036 (proposed, built after v0.7):_ a resource in gateway mode aggregates several upstreams, with
  merged, prefixed names and routing by name, and may apply tool permissions. A policy language stays a
  non-goal.
- **New security invariants** (`docs/security-posture.md`, #21 to #24, and #25 for §6's gate rules):
  - a token for one resource is refused at every other;
  - each upstream gets only its own resource's credential, assertion and downstream token;
  - a refresh stays on its grant's resource;
  - with stdio isolation in effect, a stdio process reaches only its own resource's secrets and token.
- **Later, if an operator asks:** an access-token lifetime per resource, shorter than the proxy's
  only, and `revoke-user --resource`. Until then the lifetimes and revocation are the proxy's (§9).
- **One IdP registration serves every resource.** On-Behalf-Of audiences differ per resource; the exchange
  client is shared.
- **ADR-0020 §1 still holds:** there is no general config file. Like the static clients file, the resources
  file holds one structured setting, here the per-resource settings, and every global stays a flag or env.
- **More configuration surface:** one more file, its schema, and a refusal for every flat per-resource
  setting beside it.
- **Slices**, in this order. "Full" is AGENTS.md's sweep tier for code behind the security invariants.

  | # | Slice | Tier |
  |---|---|---|
  | 1 | Resources file: parsing, refusals, the generated schema, `--print-config`; the `parseURL` refusal that drops its `From` is fixed, and the static clients file gains did-you-mean | Full (security settings, redaction) |
  | 2 | Per-resource tokens and broker, two HTTP resources: mounts, metadata, consent, refresh, `invalid_target`, the root 404 | Full |
  | 3 | On-Behalf-Of per resource | Full |
  | 4 | Gate rules per resource | Full |
  | 5 | stdio resources: process key, caps, token socket, Landlock paths, PostgreSQL refusal | Full |
  | 6 | Operations: audit, metrics, `doctor`, `check --offline` | Standard; Full where it prints a value (redaction) |
  | 7 | Docs: a how-to, the upgrade guide, `CONTEXT.md`, the security posture's planned rows become built | None |

## Considered options

- **Several byward instances (today).** Works, and stays supported. Rejected as the only answer: an IdP
  registration, keys, a store and consent per MCP server, for what is one deployment.
- **A gateway behind one byward resource** (`docs/how-to/behind-byward/`). Kept for aggregation. Rejected
  for separate trust boundaries: one audience, one consent and one gate for every server.
- **Flat settings with a resource suffix or index** (`BYWARD_UPSTREAM_URL_A`). Rejected: Go's
  `flag` package cannot declare flags per resource, the registry holds fixed names, the unknown-variable
  check would need a pattern grammar, and a typo in the suffix silently creates a new resource.
- **Per-resource settings inheriting the flat values.** Rejected: a forgotten key would silently take
  another resource's upstream credential or scope.
- **A default resource when `resource` is missing.** Rejected: a client that omits it would be signed in
  to whichever resource is the default, and consent would name the wrong one.
- **Root protected resource metadata naming one of the resources.** Rejected: a client falling back to
  the root would discover the wrong resource. 404 makes it use the 401's `resource_metadata`.
- **An issuer per resource** (one authorization server per resource, on one process). Kept as the
  fallback if a client later refuses paths other than `/mcp` (§3) or needs the root metadata (§5);
  otherwise more metadata and keys per resource than needed.
