# ADR-0036: Resource modes — direct mode, and gateway mode over several upstreams with optional tool permissions

- Status: Proposed; built after v0.7. It is accepted only when the prototype in §17 passes. Amends ADR-0001 (§4),
  ADR-0003 (§1, §3), ADR-0007 (§4), ADR-0015 (§1, §6, Context), ADR-0020 (§2, §3) and ADR-0035 (§1, §2,
  §7, §8, Consequences); supersedes ADR-0004 for resources in gateway mode.
- Date: 2026-12-08
- Issue: #871 (direction)

## Context

**Where byward stands.** ADR-0035 lets one byward front several protected resources, each a fixed
mount with one upstream, byte-transparent; its resources file is built (#866), and per-resource tokens,
consent and refresh are in progress (#860). ADR-0035 §11, as amended by #872, adds two seams built in
#860: **S1**, each mount's request pipeline is an ordered list of steps; **S2**, one upstream's settings
are one value, `config.Upstream`, held by the resource.

**The direction widened (2026-12-08, #871).** byward should support four shapes of deployment:

1. one MCP server (no resources file, as today);
2. several protected resources, each with one upstream (ADR-0035);
3. one protected resource in front of several MCP servers, MCP-aware;
4. several resources, each of either kind, with optional per-user tool permissions on the MCP-aware
   kind.

Shapes 3 and 4 contradict decisions in force: ADR-0001 §4 ("routing/aggregation of multiple upstreams,
a policy language" are permanent non-goals), ADR-0003 §1 and ADR-0004 (byte-transparent, "never
translate"), ADR-0015 §1 and §6 (the gate is "never per MCP request"; per-tool rules "not in v0.1") and
ADR-0035's Consequences ("Aggregation, merged tools, routing by content and a policy language stay
gateways' work"). Today's documented answer for shape 3 is a gateway behind byward
(`docs/how-to/behind-byward/`).

**Evidence** (research of 2026-12-08, outside the repository; each finding is summarised where it
decides something):

- **The MCP spec.** 2026-07-28 is the current revision. Tool names SHOULD be 1 to 128 characters
  of `[A-Za-z0-9_.-]`; aggregating proxies "SHOULD implement a disambiguation strategy such as
  prefixing", and `serverInfo.name` "SHOULD NOT be relied upon". Lists carry `ttlMs` and
  `cacheScope`, and a `private` list "MUST NOT" be shared across authorization contexts. Mirrored
  `Mcp-Method`/`Mcp-Name` headers are not trusted input (SEP-2243); an intermediary that enforces
  policy on them should check them against the body. JSON-RPC batching was removed in 2025-06-18.
- **Peers** (agentgateway 1.8.1, ToolHive, ContextForge, Docker MCP Gateway, Microsoft MCP Gateway,
  Obot, LiteLLM, read from source at their tags). Every one either pins a session to one process or
  is stateless; none moves live upstream sessions between replicas. The failures to avoid: an empty
  policy that allows everything, rules that hide a tool but leave it callable, silent partial lists,
  one timeout for discovery and calls (one dead server breaks every client's discovery), unbound
  session IDs, and server-to-client request IDs not namespaced per upstream.
- **A paper spike of a modern-era core with older-protocol adapters at the edges.** The boundary
  holds for the message model (no `if legacy` in the core), with two exceptions that are properties,
  not code: legacy in-flight state is replica-local, and a legacy client to a legacy upstream loses
  some fidelity against today's pass-through. Its verification found that, of the clients checked, only VS Code
  re-initializes after a session 404 (the TypeScript, Python and Go SDKs do not; Claude Code is not
  verified); that the only unsolicited server-to-client request in 13 surveyed sources (17 servers) is `roots/list`, sent only when the client declares
  roots; and that in-call elicitation is common (GitHub, Kubernetes, Terraform, Azure, AWS servers).
- **Config.** Comments and trailing commas through `github.com/tailscale/hujson`'s `Standardize`, then
  today's strict reader: `Standardize` blanks comment bytes and trailing commas to spaces and keeps
  newlines, so byte offsets and lines are unchanged.
- **Secrets.** PaaS and CI systems often offer secrets only as environment variables, and peers'
  Kubernetes charts commonly default to environment variables from `secretKeyRef`. byward
  already gives stdio upstream processes an explicit environment (invariant 1), and on Linux no
  process of its uid can read its environment (invariant 20); a probe showed the protection is the
  non-dumpable flag, not unsetting the variable. Go's crash output did not include environment values.

## Decision

1. **The model: one authorization server, resources 1..N, each in one of two modes.**
   - **Direct mode** (the default): one upstream, HTTP or stdio; the request body is relayed unchanged.
     This is every resource today, and ADR-0003, ADR-0004 and ADR-0035 keep applying to it, except as
     §2, §7 and §9 amend them for every resources file.
   - **Gateway mode:** 1..M upstreams, each HTTP or stdio, behind one protected resource. byward reads
     the MCP messages: it merges the lists under prefixed names (§6), routes each call to its one
     upstream, fans lists out to every upstream, and may apply **tool permissions** (§4). A gateway resource is still one protected
     resource: one resource URL, one audience, one consent, one gate.
   - **Tool permissions are optional and exist only in gateway mode.** To permission the tools of one
     server, run it as a gateway resource with one upstream.
   - **An upstream is one `config.Upstream` value** (S2): a direct resource holds one, a gateway resource
     a list. Its URL or command, credential, header strips, assertion settings and On-Behalf-Of are per
     upstream (§15).
   - **The pipeline is ordered steps** (S1). Gateway mode adds steps and an upstream handler that routes
     and fans out; a direct resource's list is unchanged.
   - **Gateway mode is configured in the resources file only.** The flat settings describe one upstream.
   - _Why:_ one model covers all four shapes, and direct mode keeps its full fidelity and its smaller
     attack surface where it is enough.
   - _Rejected:_ gateway mode for every resource (it would put every deployment behind body parsing and
     era translation); a separate gateway product beside byward (the auth and the tool decision would sit
     in two processes with two configs); tool permissions in direct mode (needs the body parsing that is
     gateway mode's whole cost).

2. **Secrets: from a file or an environment variable, exactly one source each** (amends ADR-0020 §2
   and ADR-0035 §2). Two forms, each where it fits:
   - **Flat settings:** the setting's own variable holds the secret directly, such as
     `BYWARD_ENTRA_CLIENT_SECRET=<value>`, as Kubernetes `secretKeyRef` and PaaS platforms produce it.
     This is the secrets research's recommendation C: one fixed, named variable per scalar secret. The
     `…_FILE` form stays the preferred one.
   - **The resources file:** a `…-env` key names the variable that holds the secret (Dex's `secretEnv`),
     because a per-upstream secret has no fixed variable name.
   - **Both:** exactly one source per secret, the same guardrails, and only the variable's name is ever
     logged. Files stay the documented default; the docs steer Docker to Compose `secrets:` and systemd to `LoadCredential=`.
   - Never `${VAR}` expansion; never a secret inline in the resources file.
   - File-only stay: the key directories, TLS and other PEM keys, the OTLP client key, the static clients
     file and `upstream-env` (given by its file, `BYWARD_UPSTREAM_ENV_FILE`).
   - **Guardrails:** the registry marks each secret that may come from the environment, and a registry
     walk checks it;
     the variable is read once and then unset; a source scan checks that no child process starts with an
     inherited environment; a secret read from the environment is a relaxation, logged at startup by the
     variable's name, never its value (invariants 2 and 12); `doctor` hints at the file form.
   - A secret in byward's environment stays out of stdio upstream
     processes (invariants 1 and 20), so each process still reaches only its own upstream's secrets
     (§14).
   - _Why:_ platforms that offer secrets only as variables can run byward without `--dev`, and the leak
     ADR-0020 cited (into child processes) is already closed by invariants 1 and 20. A fixed variable
     per flat secret is what those platforms produce and what the registry already names; a key that
     names the variable is the only form that works for per-upstream secrets.
   - _Rejected:_ a `…-env` key for flat settings too (one more setting per secret, where the setting's
     own variable already serves); fixed variable names for per-upstream secrets (the registry would
     need a name per upstream); `${VAR}` expansion (a second grammar, and `$` inside a secret breaks it); an in-process
     vault client (dependency and outage surface; sidecars that write files do the same); stdin or a
     socket (no platform convention); auto-discovering systemd's credentials directory (`%d` in a
     `-file` setting does the same in one line).

3. **Protocol eras: a modern core with adapters at the edges** (supersedes ADR-0004 for gateway
   resources).
   - Gateway mode serves 2025-11-25 and 2026-07-28 on both sides. The core works in 2026-07-28
     terms; a client adapter and an upstream adapter per era translate at the edges.
   - **Legacy upstream sessions** live in memory, keyed by the principal type (ADR-0022's rule: MCP sessions
     and stdio processes are keyed by it, so a user and an app never share one), the user (issuer and
     subject), the resource, the upstream and the client's capabilities. They are never shared across
     users, and in v1 never put in the client's session ID (§10 may seal them there later).
   - **A legacy client session this byward does not hold** (after a restart) gets 404, as the
     2025-11-25 transport requires. Of the clients checked, only VS Code re-initializes on its own;
     SDK-based clients fail the call and need a reconnect; Claude Code is not verified. This is documented.
   - **Toward legacy upstreams,** byward does not offer roots or sampling by default, so none of the
     surveyed servers sends an unsolicited request. Sampling's `includeContext` is forced to `"none"`,
     so one upstream cannot pull another's context. The cost, documented: the reference filesystem server
     refuses to run without client roots unless it is started with directory arguments.
   - **Build order:** the core and the modern adapters; the legacy client adapter; legacy upstreams
     without server-to-client requests; then parked calls (a legacy upstream's in-call elicitation held
     for a modern client), only on demand.
   - Direct mode keeps ADR-0004's pass-through, for full fidelity.
   - _Why:_ era logic stays out of the core, so the core is written once in the current revision's terms
     and later revisions add an adapter.
   - _Rejected:_ era-matched pass-through per pair with an era flag threaded through the core
     (agentgateway's model; older-protocol behaviour then leaks everywhere); modern-era only (most
     deployed clients still speak 2025-11-25); legacy upstream sessions sealed into the client's session
     ID in v1 (their in-flight state cannot be sealed anyway).

4. **Tool permissions: rules per upstream that name caller sets** (amends ADR-0015 §1 and §6).
   - A top-level `callers` object names **caller sets**: name → roles, groups or app identities (§7).
   - Each upstream may have `tools`, `prompts` and `resources` rules:
     `[{"callers": [...], "allow": [exact names, or "*"]}]`. A caller may use a name when some rule of
     that upstream lists one of its caller sets and the name, or `"*"`.
   - **Deny by default once rules exist:** an upstream with any rule denies every tool, prompt and
     resource no rule allows. An upstream with no rules exposes everything to everyone the gate admits,
     as a direct resource does today. Why one default for all three kinds: per-kind defaults would leave
     resources open in silence after a rule that names only tools.
   - **Lists are filtered by the same rule as calls,** and a hidden name answers exactly as a missing one
     (§11).
   - A caller set a rule names but `callers` does not define refuses startup; one that no rule uses
     gives a warning. An error while evaluating denies.
   - `check --offline` and `--print-config` print the effective access, by caller set and by upstream.
   - It meets ADR-0015 §6's bar: batches are refused (removed from MCP in 2025-06-18); the decision
     reads the body, and a modern request's `Mcp-Method` and `Mcp-Name` must match it (400, `-32020`);
     names are exact and case-sensitive; every list is filtered, streamed ones included; deny by default;
     never fail open; plain allow lists, no policy language.
   - _Why:_ a rule sits next to the server it governs, and naming a set once keeps role and group IDs out
     of every rule. Precedents: Tailscale's named groups, Pomerium's per-route policy (without its
     pitfalls).
   - _Rejected:_ a policy language such as CEL or Cedar (ADR-0001 §4; agentgateway's CEL deny rules fail
     open on evaluation errors); rules keyed by role (cannot say "anyone"); prefix wildcards such as `get_*` (a tool an
     upstream adds later is allowed in silence); rules on an upstream's own `readOnlyHint` (the spec calls
     annotations untrusted).

5. **When an upstream fails, the resource degrades.**
   - A failed or slow upstream is left out of the lists. While a list is partial its `ttlMs` is 0; like every
     list in gateway mode, it is `private` (§12).
   - A call that byward resolves to a left-out upstream gets a tool result with `isError`, naming that
     upstream as temporarily unavailable (a **proxy answer**, ADR-0025). A name byward cannot resolve, or
     one the caller may not use, gets `-32602`, with the spec's
     message for an unknown tool, prompt or resource.
   - Discovery and lists have their own short timeouts, apart from the call timeout. byward retries in
     the background with backoff, always advertises `listChanged`, and sends it when the upstream
     recovers.
   - Each omission is audited and counted, with the resource and the upstream.
   - An On-Behalf-Of exchange the IdP refuses affects only that user.
   - No "required upstream" flag, since no one has asked for one; the docs say clearly that a resource
     degrades by default. A resource-wide strict switch is added only if asked.
   - _Why:_ one dead server must not break every client's discovery (agentgateway #4652, #4572).
   - _Rejected:_ failing the whole list or session (agentgateway's `failClosed`, Obot); silent omission
     with no signal (ToolHive #6164).

6. **Names: always prefixed.**
   - Tools and prompts are `<upstream>_<name>`; resources are `<upstream>+<uri>`. This holds even with
     one upstream, so names do not change when a second is added.
   - Upstream names are `[a-z0-9-]`, so they hold neither `_` nor `+`.
   - byward resolves a name by exact lookup in a table, never by splitting it.
   - A prefixed tool or prompt name longer than 128 characters, or outside `[A-Za-z0-9_.-]`, is hidden, with a warning at startup
     and in `check`, and an audit record.
   - Tool rules use the unprefixed names, inside each upstream's block.
   - A per-upstream `prefix` key comes later, only if asked.
   - _Why:_ stable, reversible names that follow the spec's advice.
   - _Rejected:_ a prefix only on a clash (names change when an upstream adds a tool); no prefix with
     clashes refused (one upstream's new tool stops the resource); `serverInfo.name` as the prefix (the
     spec says not to rely on it).

7. **App-only callers.**
   - A caller set may be of the app kind: `app-roles`, `app-client-ids`.
   - A resource admits app-only callers only when its gate names an app caller set; otherwise they get
     403.
   - Tool permissions apply to them as to users.
   - Without a resources file, the flat `BYWARD_APP_*` settings stay as they are. With one, the flat app
     settings are refused, with a hint to move them into `callers`. `gate-tenants` still applies. Whether
     `app-tokens` stays the global switch that turns app-only tokens on is settled when this is built.
   - Upstreams that need On-Behalf-Of are hidden from app-only callers, since Entra's On-Behalf-Of flow
     serves user principals only (Microsoft Learn, "v2 OAuth2 On-Behalf-Of flow", client limitations).
     Upstreams with an identity assertion only, or a static credential, work.
   - `check --offline` lists the upstreams an app caller set cannot reach.
   - This is the later, additive step ADR-0035 §8 leaves room for; its refusal holds until then.
   - _Why:_ headless callers are among the uses gateway mode is for, and a caller set describes them the
     same way as users.
   - _Rejected:_ keeping app-only callers refused with a resources file (a permanent gap); per-resource
     flat app settings (a second vocabulary beside `callers`).

8. **Third-party sign-in stays the upstream's.** Credential vaulting stays a non-goal (ADR-0001 §4).
   - An upstream that needs a user's sign-in at a third party does its own OAuth through URL-mode
     elicitation (SEP-1036, 2025-11-25), and byward carries it. In direct mode that is pass-through
     today. In gateway mode, a legacy upstream's in-call `elicitation/create` reaches a modern client only
     through parked calls (§3); its `-32042` `URLElicitationRequiredError` needs no parking, since the
     call has already ended: 2025-11-25's elicitation page (§URL Elicitation Required Error) defines it as
     an error that lists the URL elicitations to complete "before the original can be retried".
   - The upstream checks that the user who opens the URL is the one it asked, from the identity
     assertion, or by the stdio process being that user's alone.
   - Clients differ. VS Code 1.107 or later, Claude Code 2.1.281 or later (2.1.287 in the record's second
     source) and the MCP Inspector support URL mode. claude.ai chat, ChatGPT and Cursor publish only form
     mode.
   - _Why:_ byward never holds third-party credentials, and the spec already defines the flow.
   - _Rejected:_ a token vault in byward (ADR-0001 §4); passing a user's token through (invariant 1).

9. **Config format: JSON with comments and trailing commas** (amends ADR-0020 §3).
   - The resources file accepts comments and trailing commas through `github.com/tailscale/hujson`
     (BSD-3-Clause, no runtime dependencies, used by tailscale/tailscale). `Standardize` runs first, then
     today's strict reader, unchanged.
   - hujson has no tagged release, so a pseudo-version is pinned.
   - Errors give a line, a column and the path of keys, never text from the file, and never hujson's own
     message (it quotes a character). Columns are byte-based, so they are converted if errors count runes.
   - The top level accepts `"$schema"`.
   - One example file per deployment shape is loaded by a test. `byward init resources` writes a starting
     file. The effective access is printed (§4).
   - _Why:_ comments let an operator say why a rule exists, with no second decoder: the registry, the
     generated schema and every walk stay as they are.
   - _Rejected:_ strict JSON (no comments); YAML (implicit typing, a second reader, library messages that
     quote the file); TOML (deep arrays of tables read poorly); a `"description"` key as a comment field
     (clumsier than comments for the same result).

10. **Replicas: gateway mode runs on one replica in v1** (amends ADR-0007 §4).
    - **The general rule:** each part of a resource that keeps replica-local state declares it. The
      multi-replica (PostgreSQL) store is refused at startup when any part does, which today means stdio
      upstreams and gateway resources. A registry walk tests the declarations.
    - **Lifted later per client-and-upstream era pair, without breaking anything:** modern client and
      modern upstream (stateless) first; legacy client and legacy upstream next, with the per-upstream
      sessions sealed into the client's `Mcp-Session-Id` (agentgateway's model, and direct mode's sealing,
      ADR-0004 §2); modern client and legacy upstream last, only on demand, with the state loss documented.
      A parked elicitation needs replica affinity.
    - **Pairs with a legacy client** (with a legacy or a modern upstream) are lifted by sealing the
      resumable part of the client session in its `Mcp-Session-Id`: the user, the protocol version, the
      capabilities, the log level and the subscriptions. Its open streams stay replica-local. Where the
      legacy-client, modern-upstream pair falls in the order above is open (Consequences).
    - Sealing the client session does not lose `list_changed` for legacy clients: they hold one GET
      stream, through whichever replica serves it.
    - _Why:_ no peer moves live upstream sessions between replicas; owner pinning (ContextForge, Obot),
      client-IP affinity (ToolHive), a sealed ID (agentgateway), statelessness (Microsoft) and a single
      process (Docker) are the choices made. One replica is the smallest honest start.
    - _Rejected:_ multi-replica in v1 with sticky routing recommended (an SDK client on a replica miss
      fails, and only VS Code recovers); upstream sessions in the store (state that cannot be sealed stays
      replica-local anyway).

11. **Tool permissions decide on claims, never on scopes; refused means unknown.**
    - The decision reads, per request, the roles and groups in the proxy token (`rol`, `grp`), or an
      app-only token's app roles and client ID (§7).
    - **What the proxy token carries.** The broker always seals into the proxy token the roles and groups
      that some caller set in the configuration names, and only those: the intersection of the user's
      claims with the configured values, whatever `assertion-claims` says. Following from an existing rule
      (ADR-0015 §1: overage denies), with Entra group overage the token carries no groups, so a rule by
      group denies.
      - _Why:_ up to 200 Entra groups are about 8 KB of GUIDs, about 10 to 11 KB once sealed and
        base64-encoded in the `Authorization` header. Ingress header buffers of 8 KB are common, so a
        token of every group risks being refused before it reaches byward. The intersection also leaks
        less.
      - _Cost, documented:_ a role or group added to a caller set takes effect at each user's next
        refresh, within one access-token lifetime, as §12 describes.
      - Following from existing rules, not decided here: the identity assertion sent to upstreams still
        follows `assertion-claims`, unchanged.
      - _Note for the slice (architecture review, #870):_ today the token holds only what
        `assertion-claims` opts in to, because the broker filters claims and nothing else does:
        `claimsOf` (`internal/broker/assert.go:36`) picks them when the grant is sealed. `Mint`
        (`internal/assertion/mint.go:74`) asserts every role and group the admitted identity carries
        (line 91). Once the token carries the caller-set intersection instead, the assertion has no
        filter of its own. Roles and groups that `assertion-claims` leaves out would then reach the
        upstream. So §11's slice moves the claim filter into the minter, with a test that pins it: a
        role or group in the token but not opted in by `assertion-claims` is absent from the assertion.
        This is a note, not a design change.
    - A refused name is hidden from every list. A call to it answers JSON-RPC `-32602` "Unknown tool:
      <name>", as 2026-07-28's tools page defines for an unknown tool (and the spec's
      own message for a prompt or resource). Never a 403.
    - Consent scopes with step-up are a separate, later direction (least privilege for the agent), not
      tool permissions. The rule shape stays open to a scope condition, added without breaking.
    - **ADR-0015's client evidence is outdated.** VS Code (`extHostMcp.ts`) now re-authorizes on a 403
      scope challenge, but replaces the scopes instead of adding to them, and then forces a new
      registration. The TypeScript SDK steps up by itself (SEP-2350: the union of scopes, with
      `maxStepUpRetries`). The Python, Go and C# SDKs handle `insufficient_scope`. Claude Code is not
      verified (closed source).
    - _Why:_ claims are already in the token, so a decision needs no store read and no round trip, and
      an unknown-tool answer neither loops a client nor tells it the tool exists.
    - _Rejected:_ a per-tool 403 `insufficient_scope` (scopes replaced in VS Code; a denial is not "more
      scope will fix it"); an HTTP 403 for a refused call (clients re-authorize).

12. **A permission change in an open session.**
    - Calls are decided per request from the token's claims, so a change applies from the next proxy
      token on.
    - Lists are `cacheScope: "private"`, with `ttlMs` capped at the token's remaining life. The cap is
      required: SDK cache partitions are supplied by the application and may not change at a refresh.
    - No push on a permission change in v1. Sending `list_changed` when a caller's claims change can come
      later, without breaking.
    - The spec allows this: a tools list MAY vary by authorization; `private` is per authorization
      context, and the hints are required on lists; a client MAY re-fetch after an unknown-tool error.
      The TypeScript and Python SDKs implement scope partitions.
    - **Gap, documented:** VS Code (2025-11-25 only) caches without these hints, so a newly allowed tool
      stays invisible until it reconnects. Calls are still enforced.
    - _Why:_ enforcement never waits for a list to refresh, and the list cannot outlive the token's claims.
    - _Rejected:_ `list_changed` on every claim change in v1 (state per session for a rare event); a fixed
      short `ttlMs` (either too short to cache or longer than the token).

13. **Words** (`CONTEXT.md`, marked proposed until this ADR is accepted).
    - New entries: **Direct mode**, **Gateway mode**, **Tool permission** and **Caller set** (config key
      `callers`).
    - **Protected resource** avoids "gateway" alone and points to gateway mode; **Access gate** points to
      tool permission; **Upstream** is unchanged, and "target" stays a word to avoid.
    - _Why:_ "relay" already names the HTTP adapter (`internal/upstream/relay`, ADR-0003), and
      "principal" the **principal type** (`PrincipalType` in code).
    - _Rejected:_ "relay mode" and "passthrough" for direct mode; "principals" for caller sets;
      "aggregator", "virtual server" and "mux" for gateway mode.

14. **stdio upstreams in gateway mode.** ADR-0035 §7, one level finer.
    - **The process key** is the principal type, the user, the resource and the upstream. A process never
      serves another user, resource or upstream. A legacy-era stdio upstream's session is its process
      (ADR-0003 §3), so its key also holds §3's client capabilities.
    - Timeouts, the isolation mode and the isolation paths are per upstream, in `config.Upstream`.
    - **The token socket** is per upstream, and answers only that upstream's downstream token.
    - **Landlock** keeps every other upstream's secret files and session directories out of reach, those
      of the same resource included.
    - **Caps** keep their three tiers; the per-resource tier counts all of the resource's upstreams.
      Processes start lazily. A cap refusal leaves the upstream out as in §5, with the cap's audit reason.
    - **A startup check:** a gateway resource's stdio upstreams may not outnumber
      `stdio-max-processes-per-user` (default 8); otherwise startup is refused, naming the resource, the
      count and the setting, since the user's own processes would evict each other. The docs size
      `stdio-max-processes` (default 64) at concurrent users times stdio upstreams, and `check --offline`
      prints that product. One user whose clients declare different capabilities can hold one process
      per variant per legacy-era stdio upstream, so the check assumes one variant; there is no code
      rule for it.
    - _Why:_ ADR-0003's one user per process, and its isolation, carry over unchanged.
    - _Rejected:_ one shared process per upstream serving every user (ADR-0003); tool lists declared in
      config to avoid starting a process (only if asked).

15. **Defaults that follow from existing rules.**
    - **Audit:** in gateway mode `mcp_request_handled` takes `mcp_name` from the body, the prefixed name as
      the client sent it (mirrored headers are not trusted input, SEP-2243). It gains `upstream`, the unprefixed name
      and the tool permission's decision. A call to a hidden tool is audited as refused. A fan-out request
      (a list) mints one assertion per upstream, so the single `assertion_id` field is left out of it;
      each upstream left out already has §5's event. A call to one upstream keeps `assertion_id`.
    - **Metrics:** an `upstream` label, bounded by the configuration, as ADR-0035 bounds `resource`.
    - **Per upstream, in `config.Upstream`:** On-Behalf-Of, the identity assertion's audience, and the
      upstream credential. The exchange client stays shared (ADR-0035).

16. **One gateway at today's URL.** A resources file with one gateway-mode resource at `path` `"/mcp"`
    serves the same URL as today's single resource in direct mode; ADR-0035 §3 allows `/mcp` as a path.
    - It is also the safe choice while anthropics/claude-ai-mcp#878 (claude.ai and MCP URLs whose path is
      not `/mcp`) is open; the Bundle A sitting tests it (ADR-0035 §3).
    - Gateway mode needs the resources file: there is no gateway in flat settings, since per-resource
      settings come from flat settings or the file, never both (ADR-0035 §2).
    - `path` stays required. `byward init resources` writes `"/mcp"` for the first resource.
    - **Moving from direct mode to one gateway at the same URL:**
      - the URL and the token audience stay the same;
      - `public-url` becomes the origin only, and its path moves to the resource's `path` (ADR-0035 §3
        refuses a path in `public-url`, with a hint);
      - tool names gain the upstream prefix (§6), so clients see new names on their next list;
      - protocol fidelity follows the gateway's adapters (§3) instead of pass-through.
    - The upgrade guide states each of these as an upgrade note.
    - _Why:_ an operator who wants tool permissions on today's one server keeps its URL, and the path most
      clients are known to accept.
    - _Rejected:_ a gateway from flat settings (a second way to write a gateway, and flat settings hold one
      upstream); a default `path` (ADR-0035 §3 makes it required, so a missing key is never a guess).

17. **Acceptance condition: a code prototype.** This ADR is accepted, and the build sliced, only when a
    prototype of the core and the legacy upstream adapter, with one parked elicitation, shows:
    - [ ] the core and a legacy upstream adapter carrying one parked elicitation end to end (§3);
    - [ ] the scenarios of the Bundle A sitting (ADR-0035 §3) written as resources files in the rule shape
      (§4), as the last readability check;
    - [ ] the hujson pseudo-version pinned, and an offset test: a line comment, a block comment, a
      trailing comma and a non-ASCII comment each leave lines and offsets unchanged (§9);
    - [ ] the replica-local state declarations checked by a registry walk (§10);
    - [ ] a test that `list_changed` reaches every session, before the modern-client, legacy-upstream pair
      is lifted to several replicas (§10);
    - [ ] a `tools/list` over N stdio upstreams, timed (§14);
    - [ ] a cross-upstream Landlock test in Linux CI (§14).

## Consequences

- **ADR-0001 §4 is narrowed again.** Routing and aggregation of several upstreams behind one resource,
  and plain allow lists of tools, are in scope in gateway mode. A policy language, rate limiting of MCP
  traffic and credential vaulting stay non-goals.
- **Two request paths.** Direct mode keeps the byte-transparent relay; gateway mode parses, rewrites and
  routes MCP bodies in code behind the security invariants (AGENTS.md's Full tier).
- **New security invariants,** planned and numbered in `docs/security-posture.md` when built:
  - one upstream's credential, assertion and downstream token never reach another upstream of the same
    resource (ADR-0035's planned invariant 22, per upstream);
  - a name a tool permission refuses is missing from every list, and a call to it is refused as unknown;
  - a legacy upstream session is never shared across users and never reaches the MCP client unsealed;
  - with stdio isolation in effect, a stdio process reaches only its own upstream's secrets and token
    (ADR-0035's planned invariant 24, per upstream).
- **The Bundle A sitting's table gains two columns:** the negotiated protocol revision, and whether
  URL-mode elicitation works.
- **More configuration:** `callers`, rules per upstream, `-env` keys, and comments in the resources file.
- **Gateway mode is single-replica in v1;** deployments with several replicas keep their gateway
  resources on one, or wait for §10's lifts.
- **Open:**
  - how a permission change reaches an open session beyond §12 (agentgateway #4569);
  - whether `--dev`'s inline secret (ADR-0020 §2) stays beside the `-env` form (§2);
  - whether `app-tokens` stays the global switch that turns app-only tokens on (§7);
  - where the legacy-client, modern-upstream pair falls in §10's order of lifts (modern-modern first,
    legacy-legacy next and modern client with legacy upstream last are decided).

## Considered options

- **Keep the non-goals and document a gateway behind byward** (`docs/how-to/behind-byward/`). Kept
  for operators who already run one. Rejected as the only answer: the tool decision then sits in a second
  product, which cannot see byward's claims without a second token check.
- **Tool permissions without gateway mode** (per-tool rules on a direct resource). Rejected: it needs
  the same body parsing, so it would be gateway mode without its naming and failure rules.
- **A gateway mode with no translation** (modern-era clients and upstreams only). Rejected: most deployed
  clients still speak 2025-11-25.
