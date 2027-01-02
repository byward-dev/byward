# ADR-0036: Resource modes — direct mode, and gateway mode over several upstreams with optional tool permissions

- Status: Accepted 2026-12-13, after the §17 prototype (#907, phases 1–5); built after v0.7. Amends ADR-0001 (§4),
  ADR-0003 (§1, §3), ADR-0007 (§4), ADR-0015 (§1, §6, Context), ADR-0020 (§2, §3), ADR-0021 (§1, §3)
  and ADR-0035 (§1, §2, §7, §8, Consequences); supersedes ADR-0004 for resources in gateway mode.
- Date: 2026-12-08; amended 2026-12-12 (§§18–25: tool views, tool groups and the tool-permission shape);
  amended 2026-12-12 (#917: §20, one visible catalogue per caller; §15, the in-flight cap per upstream;
  §§6, 23, when the name-length warning fires); amended 2026-12-13 (#907, the §17 prototype's
  phases 1 and 2: §§3, 5, 10, 15); amended 2026-12-13 (#907, the prototype's phase 3: §§4, 11, 24);
  amended 2026-12-13 (#907, the prototype's phases 4 and 5: §§3, 5, 9, 10, 14, 17, 22, 23,
  Consequences; §10 rewritten for several replicas); accepted 2026-12-13; amended 2026-12-14 (#968: §3;
  #1004: §6, where `doctor` reads the hidden names); amended 2026-12-15 (#971: §14, the per-resource
  cap's startup check, and stdio upstream sessions never sealed); amended 2026-12-17 (#980: §§22, 23,
  where tool groups place a tool, the instructions, the name-length warning); amended 2026-12-18
  (#971, after #970: §14, no GET listener in a stdio upstream's session); amended 2026-12-18 (#1011:
  §6, resource URIs inside results); amended 2026-12-18 (#978: §3, the last build step); amended
  2026-12-27 (#1053: §14, a cap refusal's reason is `busy`); amended 2026-12-27 (#1122: §10, the
  core's listens to 2026-07-28 upstreams); amended 2026-12-28 (#1184: §15, a refused
  `requestState` is audited as a failure); amended 2026-12-29 (#1252, #1261: §15, a call
  that is answered unavailable, or by byward in its upstream's place, is audited as a failure); amended
  2026-12-30 (#1299: §§3, 4, a key given twice or in another case); amended 2026-12-31 (#1366: §5, an
  upstream's error with HTTP 400 or 404); amended 2027-01-01 (#1307: §§15, 23, what the audit
  records of a request, and the name-length warnings' limit per upstream; §3, whose answer a
  relayed outcome is); amended 2027-01-01 (#1207: §3, an upstream's `requestState` in the form of
  byward's); amended 2027-01-02 (#1409: §3, which errors to `initialize` tell a 2026-07-28
  upstream); amended 2027-01-02 (#1204: §3, a probe refused with an unsupported version);
  amended 2027-01-02 (#1413: §10, a list that changes while it is fetched)
- Issue: #871 (direction); #907 (the §17 prototype)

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
   - _Amended 2026-12-13 (#907):_ the §17 prototype added five rules. Its findings are cited by ID
     from its research notes `907-prototype/phase-1.md` and `phase-2.md`, kept outside the repository.
     - **The era of an upstream** is found by a `server/discover` probe (F7, P3). A probe that gets no
       answer, or an HTTP 5xx, gives no verdict. A verdict is kept only for a bounded time. _Why:_ in the
       prototype, an upstream that was down at its first probe was taken for 2025-11-25 and kept so, and
       its background retries (§5) then spoke the wrong era to it.
       _Amended 2026-12-27 (#1168):_ the probe carries byward's own `_meta` (the protocol version, its
       client info and no client capabilities), never the caller's. A 2025-11-25 verdict whose
       `initialize` gets an answer a 2026-07-28 server gives (HTTP 400 or 404; defensively also 405, a
       JSON-RPC method-not-found or invalid-params error, or the 2026-07-28 version) is dropped, so the next
       request probes again; a failure that says nothing of the era (the caller giving up, no answer,
       another status or error, another version) keeps it. _Why:_ the caller's `_meta`
       went to the probe, so one caller whose `_meta` a strict upstream refused had it taken for
       2025-11-25 by every caller for the verdict's lifetime (spoken to as 2025-11-25 when it serves
       both eras, its tools hidden when it serves only 2026-07-28); and dropping the
       verdict on any failure would let one caller giving up make every caller's next request probe.
       _Amended 2026-12-28 (#1205):_ one probe runs at a time: a request that finds no verdict while
       it runs waits for it and takes its verdict. A probe that failed is no other caller's answer:
       it goes through its own caller's admission and token exchange, so each request waiting for
       it probes on its own. A refused `initialize` comes through its own caller's admission and
       token exchange, and the verdict is every caller's: the request whose `initialize` was answered
       as a 2026-07-28 server answers one is sent as 2026-07-28 instead, within that request, which
       runs nothing twice: it was not sent yet, or once in a session the upstream answered 404 for, as
       ended, and it would then have been sent again in the reopened session too; and the verdict is
       dropped at once the first time, then at most once per floor of 30 seconds. The probe carries no
       query of its caller's, since an upstream refusing one would be taken for 2025-11-25 by every
       caller; the `initialize` keeps it, being the caller's own session. An answer byward gives in the upstream's place
       (an On-Behalf-Of refusal of the caller, its 200 for an upstream's 401 or 403 (ADR-0025), its
       timeout answer, its answer for a stdio process that exited) decides no era and is no refusal of
       an `initialize` (the Fable review of #1206). The stdio bridge's 400 for a process its own probe
       found to be 2025-11-25 does tell the era.
       A session sealed for a 2025-11-25 client declares each elicitation mode its
       client declared as `{}`, never the client's value. _Why:_ a caller declaring an elicitation value a strict upstream refused made
       its `initialize` fail and so drop the verdict for every caller, an upstream that refused every
       `initialize` was probed again at each request, and concurrent requests each probed. A floor that
       only kept the verdict against drops pinned a mistaken one for every caller: an upstream
       that refuses one caller alone, or refuses for a moment, made every caller's `initialize` fail
       for the floor (the Fable review of #1220); and a per-caller record of refused callers, set
       aside by each new verdict, failed a caller slower than the floor beside a refused one that
       polls: 38 of 58 lists at one per 31 seconds, every one at one per 60 seconds (the second Fable
       review). With the request retried, those cases fail none. _Cost:_ while the verdict stands,
       such a request costs the upstream a refused `initialize` and then the request, every time, and a
       `DELETE` between them when the refusal, answered 200, carried a session ID; one caller's
       concurrent requests open their session one at a time, so each waits for the refusals before it.
       _Amended 2026-12-31 (#1323):_ a stdio upstream's verdict, its drops and its running probe are each
       caller's own. An HTTP upstream's stay every caller's. _Why:_ an HTTP upstream is one server, but a
       stdio process serves one user (ADR-0003), who may decide what it answers.
       _Amended 2027-01-02 (#1409):_ `-32022` (unsupported protocol version) to `initialize` is such an
       answer too, and over stdio any JSON-RPC error is. _Why:_ 2026-07-28 calls the code for a stdio
       server "implementation-defined", and the stdio bridge answers 200 whatever it is, so a server
       updated to 2026-07-28 that used another code stayed unavailable for the rest of the 10 minutes. A
       2025-11-25 server that refuses one `initialize` for another reason is asked again and found
       2025-11-25, since only a `DiscoverResult` tells 2026-07-28. An HTTP upstream's other codes still
       keep the verdict, which is every caller's. Within the stdio bridge's own 30 seconds (ADR-0003
       decision 4, #1409) the request sent again is refused there, and is unavailable.
       _Amended 2027-01-02 (#1204):_ **a probe refused with HTTP 400 still says 2025-11-25,** whatever the
       error in it. _A deviation:_ 2026-07-28 has a client read that error, and take `-32020`, `-32021` and
       `-32022` for a modern server. byward sends `initialize` instead, since a wrong 2025-11-25 verdict can
       be corrected within the request, and a wrong 2026-07-28 one can't: go-sdk's server, when it speaks no
       version before 2026-07-28, answers that `initialize` with `-32022`. So a server of 2025-11-25 and a later
       version is spoken to as 2025-11-25, the version byward has in common with it, and a server of later
       versions only is unavailable in a gateway resource. Look at this again with 2027-03-30 (#1067). For
       what a stdio process answers the bridge's own probe, see ADR-0003 §4.
     - **Legacy upstream sessions held by the core, and their GET listeners, expire when idle,** and get
       a `DELETE` at shutdown (F7, P2). The core holds one GET listener per legacy upstream session, to
       hear its `list_changed` (§10), and each holds one of that upstream's stream slots. A request the
       upstream sends on that GET is answered in the session (amended 2026-12-18, #1089; before, it was
       passed over and the upstream waited for its own timeout): a `ping` with its empty result, an
       `elicitation/create` with `-32602` (`no_call`: no call waits on the GET to route it to, though
       the session may have declared elicitation), and any other request with `-32601`. The answer
       travels on the GET's stream slot, so it needs no in-flight slot parked calls may hold.
     - **Parked calls** (P1):
       - the `requestState` given to the client is byward's own, random, and bound to the caller and
         the tool;
       - a `requestState` byward does not hold passes through as a fresh call, since a 2026-07-28
         upstream's own state must pass through untouched. So another caller's state never resumes a
         parked call; it starts a new one;
       - only `elicitation/create` is parked; any other upstream request on a call's stream gets
         `-32601`;
       - a parked call holds its upstream's in-flight slot (§15), and its stdio process, until it is
         resumed or its park time ends.
     - **The build order gains a last step** (P1): a legacy client with a legacy upstream that sends
       requests during a call. Those requests pass through on the client's POST stream, with request IDs
       namespaced per upstream. Until that step is built, such a request is refused.
   - _Amended 2026-12-13 (#907, phase 5, at acceptance):_ several replicas (§10 as rewritten). Findings
     are cited by ID from the research notes `907-prototype/phase-5.md` and `phase-5-research.md`, kept
     outside the repository.
     - **A legacy client's legacy upstream sessions** are opened at its `initialize` and sealed into its
       `Mcp-Session-Id` with the rest of the session's resumable part. Any replica adopts them, with a
       GET listener of its own (P5-1, P5-2). A stdio upstream's never are (§14 as amended). This replaces "never put in the client's session ID"
       above, and the last _Rejected_ entry below no longer holds. A modern client's legacy upstream
       sessions are each replica's own, keyed as above.
     - **Toward a legacy upstream,** `elicitation` is declared only for a modern client, whose answers a
       parked call carries. An `elicitation/create` the declared capabilities do not cover gets
       `-32602`, as 2025-11-25 tells a client to answer. Servers built on mcp-go, the Python SDK or
       FastMCP send one anyway (research Q4, Q5).
     - **Parked calls,** design D. This replaces P1's rule above that a `requestState` byward does not
       hold passes through as a fresh call (P5-11):
       - the `requestState` is byward's own, sealed with the token keyring, and names the gateway
         resource that parked the call (#1167), the caller, the tool, the round and the replica holding
         the call. A state without byward's prefix passes
         through untouched, as a 2026-07-28 upstream's own;
       - byward's own state that does not open or names another gateway resource, or names another
         caller or another tool, gets `-32602`
         "Invalid or expired requestState", with `data.reason` and a hint to call the tool again, over
         HTTP 200. Never `-32020`, which makes the SDKs restart the call and ask the user again, and
         never a 5xx or a 429, which the Go SDK's client reduces to its own `-32005` (research Q1);
       - an answer at the replica holding the call resumes it there. Elsewhere it goes through the
         **store relay**: the answer is spent once, so a second one is refused; the sealed answer row
         goes to the replica holding the call, which resumes it and writes back the outcome or the next
         round, over as many rounds as the upstream asks;
       - relay rows are UNLOGGED, sealed with the token keyring (an elicitation answer can be
         sensitive), bound to the caller and the tool, size-capped, and expire with the park;
       - polling (every 250 ms in the prototype) is the correctness path. LISTEN/NOTIFY on a dedicated
         connection only wakes a waiting replica sooner, and its payload is the row's addressee alone
         (research Q6);
       - when the replica holding the call does not pick the answer up within a bound, it is gone: the
         answer is taken back, and the client gets the same `-32602` with the hint to call again;
       - until the relay is built, byward declares no `elicitation` to legacy upstreams for modern
         clients (interim E). E never ships in a release.
   - _Amended 2026-12-14 (#968, the legacy upstream adapter):_ two rules of 2025-11-25 that 2026-07-28
     has no word for.
     - **A `ping` a legacy upstream sends during a call gets its empty result,** not `-32601`: "The
       receiver MUST respond promptly with an empty response" (2025-11-25, ping). A stdio upstream's
       ping gets it from the stdio bridge, also while its call is parked or none is in flight (amended
       2026-12-29, #1272; ADR-0003): the core reads no parked call's stream.
     - **A call its caller gave up on is cancelled at a legacy upstream with
       `notifications/cancelled`.** Under 2026-07-28 a closed stream is the cancellation; under
       2025-11-25 "Disconnection SHOULD NOT be interpreted as the client cancelling its request", so the
       adapter sends it, as the stdio bridge does (ADR-0018 §7).
   - _Amended 2026-12-15 (#969, a legacy client with legacy upstreams):_ how a sealed upstream session
     is used.
     - **Each sealed session names its upstream and a hash of its URL,** and is sent only to the
       upstream of that name whose URL matches. A mismatch, after a rename or a new URL, falls back to a
       session of the replica's own, so a server never gets another server's session ID (invariant 21).
     - **A replica numbers its requests in an adopted session under a random prefix drawn each time it
       adopts it,** as JSON-RPC string IDs: replicas share the session, a replica forgets an idle one
       without ending it, and 2025-11-25 forbids reusing an ID in a session.
     - **An upstream that ends a sealed session (404)** is served in a session of the replica's own
       from then on: the client's session ID, and so the sealed one, cannot be replaced.
     - **No replica sends an adopted session a `DELETE`,** idle or at shutdown: another may be using
       it. It lives until the upstream expires it (P5-5, a Known gap).
     - **The opens at `initialize` run at once, within the list timeout;** an upstream that has not
       answered by then is left out of the session.
   - _Amended 2026-12-17 (#970, list changes):_ **one GET listener per adopted session at a time,** not
     one per replica (P5-2 as written). A server lets one GET stream be open per session: the go-sdk
     (v1.9.0, `mcp/streamable.go`) answers a second, concurrent GET with `409`. Each replica that
     holds or adopts a session still tries to listen in it. A replica whose GET gets `409` counts it
     (`byward_gateway_listener_contended_total`), logs it only at debug, and asks again each retry
     maximum (30 s), so it takes over once the holder's GET ends. The other replicas hear the change
     through the store (§10). Measured with the go-sdk: after the holding process is killed, the next
     GET gets `200` at once, because the holder's connection is closed with the process. A holder
     whose host or network fails holds the GET until the upstream's connection times out. Changes the
     upstream sends meanwhile are not heard, and reach clients when their lists expire (Known gap).
   - _Amended 2026-12-15 (#976, parked calls on one replica):_ design D without the store relay.
     - **Interim E narrows to a shared store:** with the SQLite store, which only one replica uses, a
       call parks at the replica that holds it, and every answer reaches it there. With the PostgreSQL
       store, no `elicitation` is declared to legacy upstreams until the store relay is built (#977).
       E still never ships in a release.
     - **A caller has up to two sessions with a legacy upstream:** one that declares `elicitation`,
       for requests whose client declares form elicitation in its `clientCapabilities`, and one that
       does not. A client that cannot answer is never sent `input_required`. One whose session
       declares nothing still gets `-32602` for an `elicitation/create` the upstream sends anyway.
     - **The park time is 10 minutes,** a constant (`gateway.ParkTime`). Past it the call is cancelled
       at the upstream with `notifications/cancelled`, its in-flight slot and session are freed, and
       its `requestState` is answered as expired. Shutdown ends every parked call the same way, before
       the sessions get their `DELETE`.
     - **The `requestState` is sealed under a purpose of its own** (`request-state`), and expires
       with the park. A state is spent once: its round is taken when it resumes the call, so a replay
       gets `-32602` with reason `expired` and reaches no upstream.
     - **A caller parks at most 16 calls on one upstream** (`max(1, MaxInFlight/4)`, a derived
       constant, not a setting). A parked call holds its in-flight slot, so without the cap one caller
       who never answers would hold all 64 for the park time, and lock every other caller out of that
       upstream. Past the cap, the upstream's ask gets `-32602`, and its call goes on or fails as the
       upstream decides. The refusal is logged at WARN, audited and counted (`park_cap`).
     - **A parked call's answer travels on the call's own in-flight slot,** which the call holds while
       it is parked. Else, with every slot held by parked calls, no answer could reach its upstream.
     - **Only a form elicitation parks:** the session declares `elicitation` empty, which 2025-11-25
       reads as form. An ask in URL mode gets `-32602`, as 2025-11-25 tells a client to answer a mode it
       did not declare.
     - **A resume is a request:** the tool permissions (§11) decide it again from the caller's current
       token, though its call is found off the catalogue path. Withdrawn while the call was parked, it is
       answered as a hidden name, audited as refused, and the call is cancelled at the upstream.
     - **Every request of an upstream's that byward refuses during a call is audited and counted**
       (`upstream_request_refused`): `not_declared`, `park_cap`, or `unsupported` for sampling, roots
       and any other method. One it sends on a session's GET listener is audited and counted alike,
       with `no_call` for an elicitation (amended 2026-12-18, #1089). One during a call that the client
       could read otherwise than byward gets `-32600`, reason `ambiguous` (amended 2026-12-30, #1299; §4).
     - _Amended 2027-01-01 (#1389):_ **a 2025-11-25 upstream's result that says `input_required` is
       refused.** 2025-11-25 has no such result, so it would ask the client past every check above. The call
       is over, so there is nothing to answer the upstream: the client gets byward's answer that the call
       failed, whatever it declared, and the refusal is audited and counted (`not_declared`, no method).
       Without `input_required`, the members that ask for input are dropped and the result stands.
   - _Amended 2026-12-17 (#978, the last build step: requests of a legacy upstream to a legacy
     client)._
     - **In a sealed session, the upstream is offered `elicitation` as the client declared it** (its
       `form` and `url` keys), and never roots or sampling. This narrows phase 5's rule above, which
       declared it only for a modern client.
     - **An `elicitation/create` during a call goes to the client on that call's POST stream,** its ID
       rewritten as `<upstream>.<base64url of the raw ID>`. Upstream names hold no `.`, so the name is
       read back exactly, and the raw ID returns with its JSON type.
     - **The client's answer is posted straight into the sealed session** at whichever replica it
       reaches, adopted from the caller's own state. There is no store relay, since the session is
       already in the client's session ID, and no new sealed purpose. byward answers `202` once the
       upstream takes the answer and `502` when it does not, never `404`, which a 2025-11-25 client
       reads as its session gone. An answer whose ID names no upstream sealed in the caller's state,
       one whose URL has changed, or one that no longer serves the caller (§7), gets `400` and is
       sent nowhere.
     - **Refused with `-32602`** when the client declared no elicitation, or not the ask's mode (an
       upstream that keeps to its session's capabilities never sends one), the call did not accept an
       event stream, or the session is the replica's own: its answer could reach a replica that does
       not hold it (a Known gap). The refusal is audited and counted (`not_declared`). The answer's
       content is never logged or audited.
     - **One rule for what a session with a legacy upstream declares, and its key carries it,** with
       #976's amendment above. A session of the replica's own declares `elicitation` empty (form)
       only with parks on and for a request whose client declares form elicitation, and is keyed by
       the caller and that variant: none or form. Its asks park; none passes on. A sealed session
       declares the legacy client's own modes, `form`, `url` or both, and is keyed by the caller and
       its own sealed ID. Its asks pass on; none parks. So a legacy client's form-and-url session and
       a modern client's form-only session never share a key, and no URL-mode `elicitation/create`
       reaches a client that cannot show it (a `-32042` error still passes, §8).
     - **A call waiting on a passed-on ask counts toward its caller's cap of parked calls** (16 on
       one upstream), until the call ends: it holds its in-flight slot, as a parked call does. Past
       the cap, the upstream's ask gets `-32602` (`park_cap`, logged at WARN, audited and counted),
       and the call goes on as the upstream decides: byward does not fail it. The client's answer is
       a POST of its own, which may reach any replica, so it takes an in-flight slot there like any
       request.
   - _Amended 2027-01-01 (#1207):_ **an upstream's own `requestState` that starts with byward's prefix**
     is no longer taken for this gateway's. The upstream may be another byward's gateway resource with a
     call parked. The gateway seals that state in one of its own, with the claims of a parked call's
     but no park, round or replica: nothing waits here. The retry is a call like any other. It is
     decided from the caller's catalogue and current token (invariant 26), and gives the upstream its
     state back as it wrote it. If the name now resolves to another upstream or item, the state is
     refused as another call's. A state no byward issued goes back too, and that upstream refuses
     it. It expires a park time after the answer that brought it, so never before the inner call. A
     state without the prefix still passes through untouched. A retry refused here doesn't cancel the
     inner call, which stays parked until its park time ends: this gateway holds nothing of it to cancel.
     - _Rejected:_ to pass on every state of byward's form that does not open here. A tampered state
       of this gateway's own would then reach an upstream (invariant 27), and be refused there in words
       about another gateway.
   - _Amended 2026-12-18 (#977, the store relay):_ design D on several replicas. Interim E is gone:
     calls park on every store.
     - **The `requestState` also names the upstream, the item's own name there, and the round's
       expiry,** so the replica a resume reaches decides it and audits it without the replica holding
       the call.
     - **At every replica the order is: open the state, ask the tool permissions, spend, then resume
       or relay** (invariant 26). The replica holding the call spends the round in the store before
       it resumes it, so a resume there and an answer relayed elsewhere never both go through. A
       resume the permissions refuse elsewhere puts a refusal in the relay, which spends the round,
       and the replica holding the call cancels it at the upstream.
     - **Relay rows are sealed under a purpose of their own** (`gateway-relay`): a `requestState` never
       opens as one, nor the reverse. The outcome is the whole JSON-RPC answer, and the waiting
       replica answers with its own request's ID.
     - **The pick-up bound is 5 seconds** (`gateway.PickupWait`); past it the answer is taken back and
       the client gets `-32602` expired. An answer taken whose outcome never comes (the replica holding
       the call died after it took it, P5-10) ends when its rows expire, with the same code and
       reason; the upstream may have acted on it, so the hint says that the call may have run, not to call
       again at once (#1370). A replica that no longer holds the call answers expired at once.
     - **Relay rows outlive their round by a park time** (the round's expiry plus `gateway.ParkTime`,
       so at most 20 minutes after the call parked; #1100). An answer is put only before its round's
       expiry, which its `requestState` and the owner's own spend keep. The call it resumes may then
       run on past the round, as a call resumed at its own replica does, and its outcome still comes
       back; the owner gives it until the rows expire. _Why:_ with rows that expired with the round,
       a call answered late at another replica was cancelled mid-work and its client told to call
       again, which asks the user again and repeats the action.
     - **Every read and write of the relay is detached from its request,** with a timeout of its own:
       a take its request gave up on after it committed would lose the row.
     - **Only the PostgreSQL store has the relay;** `internal/server` requires it there. SQLite has
       one replica, which holds every parked call. Without authentication a `requestState` opens on
       its own replica only (its key ring is made at start), so there is no relay.
   - _Amended 2026-12-31 (#1370, a relayed round nobody waits for):_
     - **A round its waiting replica stops waiting for is given up in the store.** When the request that
       relayed an answer ends, as its client leaves or its replica shuts down, that replica marks the
       round's row withdrawn. The replica holding the call asks for such rows at each poll, while a call
       it resumed for a relayed answer runs, and cancels the call at the upstream. The mark is a state of
       the row, not a message: a lost notification delays it by one poll, and it names one round, so it
       never ends a later one. A call that asked its client again meanwhile is ended, since nobody has
       the new `requestState`; one whose next question reached the store before the give-up stays parked
       for that question's 10 minutes, a known gap. Each request that relays an answer waits under an ID of
       its own, the row's `waiter`, so the same `requestState` sent again never gives up the round, or takes
       the outcome, of the request before it.
     - **An answer not yet taken is withdrawn,** and reaches no upstream. Before, it was still delivered
       and the call ran to its end with nobody to take its result. The replica holding the call takes the
       round without its answer, at its usual poll, and ends the call: its round is spent, so nobody could
       answer it.
     - _Amended 2027-01-01 (#1414):_ **an answer taken back after the pick-up bound ends its call the same way.**
       The round stays held for the replica holding the call, without its answer, and that replica ends the call
       when it takes it. Before, the round was marked withdrawn and nobody told that replica, so a replica that
       had only been unresponsive kept the call until its park time. An answer already taken is left alone: its
       call goes on. A v0.10 replica takes such a round too: it can't open the missing answer, logs that, and ends the call.
       An answer that a v0.10 replica takes back still leaves the call parked until its park time.
     - **At shutdown, a call resumed for a relayed answer is cancelled before its session ends,** as a
       parked one is; the sessions do not wait for the store to take its outcome.
     - **No answer says to call again while the call may still run.** The hint of `-32602` says to call
       again only when the answer is known to have reached no upstream; to check first when the round is
       spent; and both, depending on whether the client answered, when byward cannot tell, as after a
       crash or failover of PostgreSQL emptied the table. A request that ended before its answer was
       taken is no failure in the audit (§15). `data.reason` is unchanged. A
       resumed call that fails after its answer was sent, or may have been, is answered unavailable with
       "the call may have run", no longer "try again later".
     - _Rejected:_ a message to the replica holding the call (it can be lost, or come after a later round
       began); a heartbeat from the waiting replica, which would also find a killed one, at a write per
       second and call. A replica killed while it waits leaves the call running until its rows expire, or
       until its next round does.
   - _Amended 2027-01-01 (#1307, whose answer a relayed outcome is):_ the outcome says it in a member of its
     own, `from`: `upstream`, or byward's own `expired`, `unavailable` or `unavailable_ran`. Before, the
     waiting replica told byward's refusal by its text, so an upstream that ended a call in the same words had it
     recorded as one that failed or reached no upstream (§15). byward alone writes the member: an upstream's answer is
     rebuilt from its result or error, and the client never gets it. _Rejected:_ a structure around the answer: a
     v0.10 replica can't read one, so every relayed call that finished during a rolling upgrade would lose its
     result. It ignores a member it doesn't know. An outcome without `from` is v0.10's, still told by its text
     until v0.12; one with another value is answered unavailable, as a call that may have run.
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
   - **A value byward decides on is never guessed at** (amended 2026-12-30, #1299). JSON readers differ on
     a key given twice, and on one given in another case. A message with either, on the way to a value the
     gateway decides on, is refused before anything is decided, by one rule
     (`mcpmessage.Unambiguous`) for both protocol versions and both directions. A client's gets HTTP
     400 and `-32600`; an upstream's request during a call gets `-32600` and never reaches the client; a
     listed item whose name or URI is given so is left out of the list. Keys byward does not decide on,
     such as those inside a tool's arguments, are no reason to refuse. The mirrored-header check of a
     2026-07-28 call stays stricter: it refuses any key repeated beside the name, with `-32020`.
   - **Lists are filtered by the same rule as calls,** and a hidden name answers exactly as a missing one
     (§11). Both read the caller's visible catalogue (§20).
   - A caller set a rule names but `callers` does not define refuses startup; one that no rule uses
     gives a warning. An error while evaluating denies.
   - _Amended 2026-12-13 (#907, phase 3, finding T3; the phase's findings are in the research note
     `907-prototype/phase-3.md`, kept outside the repository):_ `callers` and tool-permission rules
     are refused when authentication is off. No request would carry claims, and no rule would be compiled, so the
     gateway would serve every tool: a rule that fails open.
   - `check --offline` and `--print-config` print the effective access, by caller set and by upstream.
   - It meets ADR-0015 §6's bar: batches are refused (removed from MCP in 2025-06-18); the decision
     reads the body, and a modern request's `Mcp-Method` and `Mcp-Name` must match it (400, `-32020`);
     names are exact and case-sensitive; every list is filtered, streamed ones included; deny by default;
     never fail open; plain allow lists, no policy language.
   - §24 makes the shape exact: one key per kind, how kinds combine, and toolsets.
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
   - _Amended 2026-12-12 (#917):_ availability is checked after the name is found in the caller's
     visible catalogue (§20), so a refused tool on a left-out upstream answers `-32602`, not "temporarily
     unavailable", which would reveal it.
   - _Amended 2027-01-01 (#1373):_ a `tools/call` its upstream may have run is answered "temporarily
     unavailable; the call may have run: check before calling again", since a tool may act and calling it
     again may act twice. Only one known not to have run says "try again later": its upstream was left out
     of the list, byward's own cap refused it, its upstream's era could not be probed, no connection,
     process, session, downstream token or identity assertion could be had for it, the upstream refused it
     (401 or 403, or `-32022` naming the versions it supports: it refused the one byward chose), or answered
     404 for a session it had ended (for a stdio upstream byward answers it, and only for a call its process
     got no part of, #1403). What byward cannot tell counts as run. `prompts/get` and `resources/read` only
     read, so they always say "try again later", a resumed one (§3 as amended) included. `data` and the
     audit's reason (§15) do not change.
   - Discovery and lists have their own short timeouts, apart from the call timeout. byward retries in
     the background with backoff, always advertises `listChanged`, and sends it when the upstream
     recovers.
   - Each omission is audited and counted, with the resource and the upstream.
   - _Amended 2026-12-13 (#907, finding F9):_ a call to a left-out upstream resolves its name from the
     caller's last good list of that upstream, which is kept for calls only and never served as a list.
     With no good list, the name is unknown (`-32602`).
   - _Amended 2026-12-13 (#907, phase 4, finding Q4):_ a stdio upstream whose process is still starting
     is a slow upstream: §14 as amended.
   - _Amended 2026-12-31 (#1366):_ a 2026-07-28 upstream's JSON-RPC error with the HTTP status MCP
     requires for it is its answer, not a failure: `-32020`, `-32021` and `-32602` with 400, `-32601` with
     404. A 2026-07-28 client gets the error with that status. That includes `-32020`: the upstream
     refused the call before running it, and the Go, Python and TypeScript SDKs list the tools again and
     resend once at most, which is how a client that had not listed the tool recovers. `-32020` and
     `-32021` that came with 200, as every error of a stdio upstream does, get their 400. A 2025-11-25
     client gets 200, since 404 ends its session, and for `-32021`, and a tool's `-32020`, which it can do
     nothing about, a message in words. Any other error with 400 or 404 stays a failure: passed on, a 400
     without a modern error could make a client take the whole gateway for a 2025-11-25 server. So does
     `-32022`, with any status: it refuses the version byward chose, not the client's. An error that came
     with 401 or 403 is byward's answer in the upstream's place (`upstream_refused`, §15): it keeps its 200,
     whatever its code.
   - An On-Behalf-Of exchange the IdP refuses affects only that user.
   - No "required upstream" flag, since no one has asked for one; the docs say clearly that a resource
     degrades by default. A resource-wide strict switch is added only if asked.
   - _Why:_ one dead server must not break every client's discovery (agentgateway #4652, #4572).
   - _Rejected:_ failing the whole list or session (agentgateway's `failClosed`, Obot); silent omission
     with no signal (ToolHive #6164).

6. **Names: always prefixed.**
   - Tools and prompts are `<upstream>_<name>`; resources are `<upstream>+<uri>`. This holds even with
     one upstream, so names do not change when a second is added.
   - Upstream names are `[a-z0-9-]`, so they hold neither `_` nor `+`. §23 narrows them to the draft
     group-name rule.
   - byward resolves a name by exact lookup in a table, never by splitting it.
   - A prefixed tool or prompt name longer than 128 characters, or outside `[A-Za-z0-9_.-]`, is hidden, with a warning
     and an audit record.
   - _Amended 2026-12-12 (#917):_ the warning is a log line and the audit record, given when a catalogue
     holding the name is first built (§20), and `doctor` gives it too. Tool names are known only once
     an upstream answers its list, and stdio processes start lazily (§14), so neither startup nor
     `check --offline` can know them.
   - _Amended 2026-12-14 (#1004):_ `doctor` reports the names the running proxy has already hidden,
     never lists an upstream itself, so it needs no principal of its own and makes no call to an
     upstream. Each replica keeps the names it hid, each once and up to 1,000, shown by the log's
     rules, and serves them read-only at `GET /doctor/hidden-names` on the internal listener, beside
     `/metrics`. `doctor` reads them there and gives one warning per name, with its resource and
     upstream; it skips the check when the internal listener is off, does not answer, or answers
     anything but this configuration's hidden names. Its output states the limits: only names some
     caller's list has held, on the replica it reaches, since that replica started. The audit stream
     was the other candidate; `doctor` cannot read it back.
   - _Amended 2026-12-18 (#1011, decided by the coordinating session):_ **a resource URI inside a
     result is prefixed when the caller's resources list holds it.** The typed fields only: a
     `resources/read`'s `contents[].uri`, and a `resource_link`'s `uri` and an embedded resource's
     `resource.uri` in a `tools/call`'s `content[]` or a `prompts/get`'s `messages[].content`. Each
     is looked up by its upstream and its own URI in the caller's resources catalogue, the one a
     `resources/read` resolves in, with the same freshness, and becomes `<upstream>+<uri>`. Nothing
     else in a result is searched for URIs (`structuredContent`, text, `_meta`). The catalogue is read
     only when a result holds such a field, so a call with none asks no upstream for a list. A URI the
     catalogue lacks is left as the upstream gave it: another upstream's, one the caller's tool
     permissions hide (§4), so the prefixed form is shown only for what the caller may read, and one
     of a resource the upstream does not list. The spec says a tool's resource links need not appear
     in `resources/list`, so such a link cannot be followed through byward: a known gap.
     _Amended 2026-12-30 (#1321):_ a URI that is another upstream's resource as the caller's catalogue names it,
     `<other>+<uri>`, gets the answering upstream's name in front, so following it reads nothing at the other.
     One the catalogue does not hold yet is left as it is, a known gap: prefixing every URI that starts with an
     upstream's name and `+` would break ordinary ones, such as `git+https://…` beside an upstream named `git`.
     _Rejected for now:_ prefixing every absolute URI and routing a `resources/read` of an unlisted
     `<upstream>+<uri>` by its prefix, which would route by splitting a name and read URIs no list
     held; and leaving results as they are, which leaves every link unfollowable.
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
   - _Amended 2026-12-17 (#975, built):_
     - **The key.** A gateway resource's gate names the app caller sets it admits in
       `gate-app-callers`, one key per kind, as §24 point 1 has the rule shape. Its sets must be
       defined in `callers` and be of the app kind.
     - **Gateway resources only.** A direct resource with `gate-app-callers` refuses startup, with the
       hint "run it as a gateway resource with one upstream". An app-only token at a direct resource
       beside a resources file gets 403. Flat mode relays an app caller to an On-Behalf-Of upstream
       with no downstream token; gateway mode hides such an upstream instead, and one rule is enough.
     - **Every app caller set holds `app-roles`; `app-client-ids` only narrows it.** A set without
       app roles refuses startup, naming the set, whether a gate names it or not: an app-only token
       says only that a service principal of the tenant got it (ADR-0022 §4, invariant 19).
     - **`app-tokens` stays the one global switch.** Beside a resources file, startup refuses
       `app-tokens=entra` when no resource's gate names an app set, since nobody could call. It also
       refuses `gate-app-callers` while `app-tokens` is off. `BYWARD_APP_ROLES` and
       `BYWARD_APP_CLIENT_IDS` are refused beside the file, with the hint to move them into a caller
       set.
     - **Issuer and audience stay pinned (invariant 19).** In v2.0 tokens the audience "is always the
       client ID of the API" (Microsoft Learn, "Access token claims reference", `aud`). An app-only
       token is therefore not bound to one resource, as a proxy token is (invariant 21): every
       resource shares one audience.
       - Only each resource's gate separates resources. Every app-only token reaches every
         resource's app validator, and a resource whose gate does not admit it answers 403.
       - This is a design fact, not a known gap.
       - Entra issues an app-only token with no `roles` claim to an app with no role assigned
         (ADR-0022's runtime check, 2026-11-06). No such token passes, since every set needs an app
         role.
     - **The tenant.** An app must be in the proxy's `gate-tenants` and in the resource's own, when
       each is given, as invariant 25 narrows the gate for users (`gate.NewAppSets`).
     - **Tool permissions.** An app set matches only an app-only caller: by one of its app roles,
       compared exactly as the app gate compares them, and by its client ID when the set gives any.
       The principal type is checked first, both ways.
     - **`check --offline`** lists, as `info` lines, each resource's upstreams that its app callers
       never reach. Its effective access (§24 point 6) gives app-only callers a line per set the gate
       names and per app set a rule names, none at an upstream that needs On-Behalf-Of, so
       `--no-new-access` sees a set newly named.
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
   - _Amended 2026-12-13 (#907, phase 4, finding Q1; research notes `907-prototype/phase-4.md`, kept
     outside the repository):_ hujson gives no typed error. A refusal gives the line and the character
     column read from its message's prefix (`hujson: line L, column C:`), never the message's cause,
     which can quote the file. A test pins the prefix against the pinned version, so an update that
     changes it fails a test instead of leaking text.
   - One example file per deployment shape is loaded by a test. `byward init resources` writes a starting
     file. The effective access is printed (§4).
   - _Why:_ comments let an operator say why a rule exists, with no second decoder: the registry, the
     generated schema and every walk stay as they are.
   - _Rejected:_ strict JSON (no comments); YAML (implicit typing, a second reader, library messages that
     quote the file); TOML (deep arrays of tables read poorly); a `"description"` key as a comment field
     (clumsier than comments for the same result).

10. **Replicas: gateway mode runs on several replicas** (amends ADR-0007 §4).
    - _Rewritten 2026-12-13 (#907, phase 5, at acceptance), by the maintainer's decision for v0.9:_ the
      first text ran gateway mode on one replica in v1 and lifted the era pairs later, with replica
      affinity for a parked elicitation. The prototype's phase 5 built every lift. Findings are cited
      by ID from the research notes `907-prototype/phase-4.md`, `phase-5.md` and
      `phase-5-research.md`, kept outside the repository.
    - **The general rule:** each part of a resource that keeps replica-local state declares it, and
      says how the resource stays correct on several replicas regardless. A registry walk tests both.
      The PostgreSQL store is refused only where a part cannot: stdio upstreams, a gateway resource's
      included, since their processes live on one replica (ADR-0007 §4).
      - _From phase 4 (Q3):_ one declaration per part. The gateway's fields and stdio's processes
        declare the same way, and one walk checks both; the slice folds stdio's own refusal into it.
    - **Every client-and-upstream era pair runs on several replicas, with no affinity:**
      - modern client, modern upstream: stateless;
      - legacy client, legacy upstream: the upstream sessions are sealed into the client's
        `Mcp-Session-Id` (agentgateway's model, and direct mode's sealing, ADR-0004 §2; §3 as amended),
        an HTTP upstream's only (§14 as amended);
      - legacy client, modern upstream: the resumable part of the client session is sealed in its
        `Mcp-Session-Id`: the user, the protocol version, the client's info and capabilities, and,
        once built, the log level and the subscriptions;
      - modern client, legacy upstream: each replica holds its own upstream sessions, and a parked
        call crosses replicas through the store relay (§3 as amended).
    - **Open streams stay replica-local:** a legacy client's GET stream, through whichever replica
      serves it, and the core's GET listeners to legacy upstreams, one per session at a time, held by
      a replica that opened or adopted it (P5-2, §3 as amended 2026-12-17). A legacy client's GET
      streams, and a modern client's listens (#979), count against the resource's own stream cap,
      256 per replica as a direct resource's (ADR-0018 §7), and take none of its upstreams' slots
      (2026-12-17, #970).
    - **`list_changed` reaches every replica.** A legacy upstream sends a message on one of a session's
      streams only, so the replica that hears it drops its list, tells its own sessions and publishes
      an event through the relay; every other replica drops its list and tells its own sessions.
      - "Every session" means every session of the caller whose list changed, since lists are per
        caller (§20); for a list its upstream marks `cacheScope: "public"`, every session of the
        resource (finding P2, phase 2).
      - A modern client hears `list_changed` through `subscriptions/listen`, which the prototype does
        not serve. (Status: served since #979.)
      - _Amended 2026-12-27 (#1122):_ **the core holds a `subscriptions/listen` to each modern HTTP
        upstream per caller with a client stream open on the replica,** a legacy client's GET stream
        or a modern client's listen, to hear that upstream's `list_changed` as a legacy session's GET
        listener hears a legacy one's. One per caller and upstream, however many streams the caller
        opens, so a caller holds no more upstream listens than client streams; started by the first
        stream and stopped with the last or at shutdown. Each listen carries a token of the caller's
        streams there that byward still acts for, asked before each listen, keeps it when that stream
        closes while another is open, and ends once that token is refused for its age, or at
        the keep-alive after it is revoked; while there is none, none is open, and it is asked again after the backoff, or
        once a stream joins. It is the caller's request, with byward's own `_meta` and every list
        kind, and counts against the upstream's stream cap (§15). One that ends or fails is opened
        again after the retries' backoff (§5). A token whose request byward answers itself, as
        when it can get no downstream token, is passed over for the longest of those waits: each
        try would be a token exchange and an audit record no client asked for. An upstream that
        refuses it (`404`, `405`, `-32601`) is not asked again for that caller within the era
        verdict's time, and then is, while its streams are open. The refusal is the caller's
        alone: an upstream may answer one user `404` and serve another. Both waits end with the
        caller's last stream: its next one is asked for at once. One held for 2025-11-25 is asked
        again once that verdict is stale. The listen carries none of the query of the client's
        stream; nothing is announced for a change made while no listen was open. A stdio upstream
        gets none (§14 as amended). What it hears is announced as a legacy
        upstream's change is: the replica drops the caller's list, tells its own streams and publishes
        the event. Each replica with a stream of the caller holds its own listen, so a stream may be
        told of one change twice, once by its replica and once through the store: a `list_changed` is
        a hint to list again, so a second one costs a list. _Rejected:_ one listen per upstream for
        every caller (an upstream's list is per caller, §20, and the listen carries the caller's
        identity); a listen per client stream (an upstream's stream slots would follow the clients'
        count).
      - _Amended 2027-01-01 (#1312):_ **an upstream's list changes are combined,** since each one cost a
        store write and a message to every stream of its caller, and an upstream could send any number. Each
        replica tells an upstream's changes to its own streams in rounds, at least 1 second apart: the first
        change at once, those that arrive meanwhile in the next round, each caller's list of each kind once.
        The caller's cached list on that replica is stale at once, without waiting for the round. A change
        told waits to be written to the store, in a queue per upstream that the rounds don't wait for, so a
        slow store delays no stream on the replica that heard the change. The queue holds each caller's list
        of each kind once, so an outage doesn't grow it with the changes sent, and it is written one at a
        time. So at each replica a caller costs at most one message per stream and one write for each kind
        and round. A write has 5 seconds. One that fails is not tried again, since the other replicas fetch
        that list when it expires; the next one waits 1 second, so most of what waits outlasts a short
        outage. At shutdown what waits is told and written without those waits, and a change heard once
        shutdown has begun is told and written by itself. That holds until a write fails that began after
        shutdown did: from then on changes are told to the replica's own streams only,
        and how many were not written is logged. So a store that doesn't answer isn't waited for once for
        each of them. An upstream's recovery (§5) is told and written at once, also during shutdown, once
        for each caller whose list had failed, and the replica tells all of their streams before its first
        write (#1430). A recovery needs a client's failed list first, so an upstream
        cannot bring one about by sending. Its writes at shutdown end with the first that fails too
        (#1420): otherwise a store that doesn't answer would be waited for once for each of those callers.
        A store that is slow but takes each write is still waited for, once for each change.
        _Rejected:_ one write for every caller of an upstream and kind, which would tell callers of
        lists that are not theirs (invariant 13); rounds per caller, where an upstream with many
        callers could still fill the store with writes at once; writing within the round, where
        one caller's stream waits for the writes of the others.
      - _Amended 2027-01-02 (#1413):_ **a change also reaches a list that is being fetched.** The upstream may
        have answered that fetch before the change. The list still serves the request that fetched it, but
        is cached as stale, so the caller's next call or list fetches it anew. _Why:_ it was cached as fresh,
        even over a newer one, and calls were decided from it for up to a minute. Only the lists the change
        concerns are fetched again: a caller's change doesn't cost another caller's fetch.
        **byward may also hear of no change.** Two answers whose fetches overlapped and that hold other names show
        that there was one, but not which of them is newer: neither the order the fetches began in nor the one
        they ended in tells. So the cached list is then stale too, and the last good list is that of the
        fetch that began last. A late failure makes a newer good list stale, and its caller is told when the
        upstream is back. _Cost:_ a list with other names at every fetch is fetched at each call of a client whose
        fetches keep overlapping, as it calls in parallel or the upstream is slow. _Rejected:_ one counter per upstream and kind, with
        which an upstream that keeps sending changes for one caller would turn off the cache for all;
        trusting the order the fetches began in, as the client may have been shown the other list.
      - **The events cursor** (the structure review at acceptance): events are read so that one
        committed out of order is not missed (§17's requirements, P5-7), and a replica whose events
        went back (its cursor above the newest event's number, or a number it read now holding
        another event) reads every held event again. Event numbers can go back: a restore brings the
        events table back as it was at the dump. The table is logged, not UNLOGGED, so a crash keeps
        it (#970).
    - **The header budget is 8 KB** (the nginx and ingress-nginx defaults, and Azure Application
      Gateway's limit per HTTP/2 field; research Q2). Measured at 10 legacy upstreams: 1.8 to 2.0 KB
      with typical session IDs, 3.2 KB with 128-character ones. 32 upstreams with long IDs exceed it
      (P5-4; §17's requirements).
    - **LISTEN needs a real session:** a direct connection or a session-mode pool. Through a
      transaction-mode pooler, which is the default of Azure's built-in PgBouncer, LISTEN receives
      nothing, silently, and the relay runs at polling speed (research Q6). The docs say so.
    - _Why:_ every pair can be served from sealed state and the store, so no request needs the replica
      that started its session. Cookie-only load balancers give MCP clients no affinity at all, and no
      peer recommends load-balancer stickiness (research Q3).
    - _Rejected:_ affinity, and affinity advice in the docs (AWS ALB, every Azure option and Traefik
      are cookie only, MCP clients keep no cookies, and a hash of `Mcp-Session-Id` does not reach the
      replica that minted it); upstream sessions in the store (their in-flight state cannot be stored
      anyway); one replica in v1 (the first text).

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
      - _Amended 2026-12-13 (#907, phase 3, finding T2), build order:_ the broker's sealing of the
        caller-set intersection ships in the same slice as tool permissions, never after. Without it,
        the token carries only what `assertion-claims` opts in to (by default `roles`), so a caller set
        by a kind it leaves out (`groups`, or `roles` with `assertion-claims` `none`) matches nobody, and
        every user loses the tool with no warning. The prototype showed this. Until the sealing is
        built, startup refuses a caller set whose kind the resource's `assertion-claims` leaves out.
      - _Amended 2026-12-13 (#907, the structure review at acceptance; squares §11 with §1):_ the
        assertion settings are per upstream (§1), so `assertion-claims` is each upstream's, not the
        resource's. The broker seals into the proxy token the caller-set intersection above together
        with the union of what the resource's upstreams opt in to. Each upstream's minter asserts only
        the claims that upstream opts in to (invariant 22, per upstream). That filter moves from §11's
        slice, as the note above places it, to slice 1: the first gateway resource with two upstreams
        needs it. The T2 interim reads accordingly: until the sealing is built, startup refuses a
        caller set whose kind no upstream of the resource opts in to.
    - A refused name is hidden from every list: it is not in the caller's visible catalogue (§20). A
      call to it answers JSON-RPC `-32602` "Unknown tool: <name>", as 2026-07-28's tools page defines for an unknown tool (and the spec's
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
    - The amendment (§§18–25) adds **Tools view**, **Tool group**, **Toolset** and **Add-on**.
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
      _Amended 2026-12-27 (#1053):_ that reason is `busy`, for a full process cap and for a full HTTP
      admission alike: byward's own cap refused the list before any upstream saw it. `unavailable`
      stays the upstream's own failure.
    - _Amended 2026-12-13 (#907, phase 4, finding Q4):_ a first list waits for each stdio upstream's
      process to start, up to the list timeout (§5). A slower upstream is left out of that list and
      recovers through `list_changed`, degraded by design; the docs say so. The prototype timed it with
      fake processes; the slice measures it with one real Node and one real Python server.
    - **A startup check:** a gateway resource's stdio upstreams may not outnumber
      `stdio-max-processes-per-user` (default 8); otherwise startup is refused, naming the resource, the
      count and the setting, since the user's own processes would evict each other. The docs size
      `stdio-max-processes` (default 64) at concurrent users times stdio upstreams, and `check --offline`
      prints that product. One user whose clients declare different capabilities can hold one process
      per variant per legacy-era stdio upstream, so the check assumes one variant; there is no code
      rule for it.
    - _Amended 2026-12-15 (#971):_ the startup check applies to the per-resource tier too. A gateway
      resource whose stdio upstreams outnumber its `stdio-max-processes-per-resource` is refused, since
      a first list starts a process of each at once and would always leave some out, even for one user.
      The cap is the resource's own key, never an upstream's, and needs a stdio upstream to cap.
    - _Amended 2026-12-15 (#971, after #1037):_ a legacy client's sessions with a stdio upstream are
      never opened at its `initialize`, sealed or adopted (§3 and §10 as amended): one would start a
      process that no other replica can end, and a stdio upstream has no URL to bind a sealed session to
      (invariant 21). They open at the client's first request, as each replica's own; the PostgreSQL
      store is refused beside stdio, so there is one replica.
    - _Amended 2026-12-18 (#971, after #970; decided by the coordinating session):_ the core holds no
      GET listener (§3 as amended, §10) in a session with a stdio upstream. A GET there is a stream
      lease on the process, which the caps evict only after `stdio-stream-idle-timeout` (10 minutes by
      default) without traffic, and the listener lasts as long as the session: every active user's
      processes would be pinned, and other users refused once the caps fill. So a stdio upstream's
      `list_changed` reaches clients when the caller's cached list of it expires (§20), as a 2026-07-28
      upstream's does. _Not built:_ a lease for the core's own listener that the caps may evict at once;
      it waits for demand.
    - _Why:_ ADR-0003's one user per process, and its isolation, carry over unchanged.
    - _Rejected:_ one shared process per upstream serving every user (ADR-0003); tool lists declared in
      config to avoid starting a process (only if asked).

15. **Defaults that follow from existing rules.**
    - **Audit:** in gateway mode `mcp_request_handled` takes `mcp_name` from the body, the prefixed name as
      the client sent it (mirrored headers are not trusted input, SEP-2243). It gains `upstream`, the unprefixed name
      and the tool permission's decision. A call to a hidden tool is audited as refused. A fan-out request
      (a list) mints one assertion per upstream, so the single `assertion_id` field is left out of it;
      each upstream left out already has §5's event. A call to one upstream keeps `assertion_id`.
    - _Amended 2026-12-13 (#907, finding F5):_ the method is taken from the body too, not only the name,
      so a 2025-11-25 client's requests, which carry no `Mcp-Method` header, are audited by method.
    - _Amended 2027-01-01 (#1307):_ `BYWARD_AUDIT_MCP_METHODS` goes by that method too; before, it went by the header, so a
      method list missed every 2025-11-25 client. A request refused before its body is read, or a `GET`, gets neither
      method nor name, whatever its headers say. The lists the gateway asks for to prefix the links in a call's answer (§6)
      are not the call's, which keeps its own `assertion_id`.
    - _Amended 2026-12-13 (#907, the structure review at acceptance; amends ADR-0021 §1, §3):_ ADR-0021
      says bodies are never parsed for logs and that the MCP audit reads no body. Gateway mode is a
      narrow exception: the gateway reads a request's JSON-RPC method and its tool, prompt or resource
      name from the body, and logs and the audit take only these two from it. Nothing else of a body,
      arguments and results included, reaches a log or the audit.
    - _Amended 2026-12-28 (#1184):_ a call whose `requestState` of byward's resumes nothing (§3 as
      amended) is audited as a failure with reason `request_state_` and the refusal's reason
      (`unreadable`, which another resource's state is, `other_caller`, `other_tool` or `expired`). It
      keeps the method and name the body gives, and names no upstream: the call reached none. A relayed
      answer the holding replica took and gave no outcome for may have reached its upstream, so its
      record keeps the routing.
    - _Amended 2026-12-29 (#1252):_ a call answered that its upstream is unavailable (§5) is audited as a
      failure with reason `upstream_unavailable`, though its status is 200: the upstream failed it, or
      was left out of the caller's list, or failed a parked call after its answer, at whichever replica
      held it, or byward could not park the call, relay its answer, or open the outcome that came back,
      as when its row in the store was damaged; the client gets the same answer then, no
      longer `-32602` expired. The reason is `busy` when byward's own cap refused the call or that
      list, as §14 has it for a list. The record keeps the upstream, the name and the permission rule.
      A call whose client went away, or that the shutdown of the replica its client reached ended, is
      no failure, as in direct mode. The shutdown of another replica that holds the call is one: the
      waiting replica learns only that the call failed there.
    - _Amended 2026-12-29 (#1261):_ a call byward answers in its upstream's place is audited as a failure
      too, with ADR-0021 §3's reasons: `upstream_refused`, `upstream_timeout`, `upstream_exited` or
      `downstream_token_refused`. Only the call's own request counts, never the list, the era probe, the
      session's initialize or an acknowledgement sent on its way. A call too large for the relay's copy,
      which the client is told is unavailable, keeps the reason. A parked call keeps
      it at the replica holding it; the store relay carries none, since after a call parks only a stdio
      process's exit gives one, and the store that relays serves no stdio upstream (ADR-0007 §4). A round the store fails to spend at the replica
      holding the call is `upstream_unavailable`, answered so, and the call stays parked; before, it was
      answered and audited as an expired `requestState`.
    - **Metrics:** an `upstream` label, bounded by the configuration, as ADR-0035 bounds `resource`.
    - **In-flight cap** (amended 2026-12-12, #917)**:** ADR-0018 §7's cap stays per upstream. Each
      upstream's handler in a gateway resource is wrapped with the same `admit` as a direct resource, its
      metrics carrying the `upstream` label, so one stuck upstream cannot take the slots of the others.
    - **Per upstream, in `config.Upstream`:** On-Behalf-Of, the identity assertion's audience, and the
      upstream credential. The exchange client stays shared (ADR-0035).

16. **One gateway at today's URL.** A resources file with one gateway-mode resource at `path` `"/mcp"`
    serves the same URL as today's single resource in direct mode; ADR-0035 §3 allows `/mcp` as a path.
    - claude.ai also works at another path: verified on 2026-12-09 despite anthropics/claude-ai-mcp#878
      (ADR-0035 §3).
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
    - [x] the core and a legacy upstream adapter carrying one parked elicitation end to end (§3);
    - [x] the scenarios of the Bundle A sitting (ADR-0035 §3) written as resources files in the rule shape
      (§4), as the last readability check;
    - [x] the hujson pseudo-version pinned, and an offset test: a line comment, a block comment, a
      trailing comma and a non-ASCII comment each leave lines and offsets unchanged (§9);
    - [x] the replica-local state declarations checked by a registry walk (§10);
    - [x] a test that `list_changed` reaches every session, before the modern-client, legacy-upstream pair
      is lifted to several replicas (§10);
    - [x] a `tools/list` over N stdio upstreams, timed (§14);
    - [x] a cross-upstream Landlock test in Linux CI (§14);
    - [x] the per-resource `tools-view` key, with only `merged` implemented (§18);
    - [x] the merged-view add-on seam with a trivial test add-on, and a test that every add-on's output is
      a subset of the caller's `tools/list`, with identical definitions (§22);
    - [x] the tool-permission config shape of §24 (points 1 to 4), with tests that an unknown kind, an
      empty set and a dangling reference each refuse startup;
    - [ ] only if the search view is prototyped: `call_tool_read` never reaches a tool that is not read,
      and the tier check runs after the permission check (§19). Not prototyped, so not required;
    - [x] tests on two replicas over one PostgreSQL store, one per era pair, with `list_changed` reaching
      sessions on both replicas (§10);
    - [x] the store relay's cases: an answer at the other replica, two rounds, a second answer refused,
      the replica holding the call gone, and polling only, with no LISTEN (§3);
    - [x] the parked-call miss error: `-32602` with `data.reason` and the hint to call again, over HTTP
      200 (§3).
    - _Amended 2026-12-13 (#907, phase 5):_ the last three items were added for several replicas
      (§10 as rewritten). The prototype (phases 1 to 5, draft PR #925) met every required item, and
      this ADR was accepted on 2026-12-13.
    - **Requirements for the slices, from the prototype** (findings cited by ID from
      `907-prototype/phase-5.md`):
      - every sub-request to an upstream gets a cut-off record of its own, never the client response's
        (`logging.Detached` in the gateway's sub-request context). Sub-requests that end together, as
        the core's listeners do at shutdown, otherwise write one record at once: a data race (P5-3);
      - the session state is sealed as raw JSON, not as a JSON string inside the session binding, and
        startup warns above about 16 legacy upstreams in one gateway resource, before the 8 KB header
        budget is reached (P5-4);
      - the session state is always sealed, with authentication or without. Unsealed, a client could
        change which upstream session its state names (P5-6);
      - `list_changed` events are read so that one committed out of order is not missed, for example by
        reading a window behind the last one seen, and a cursor above the newest event is reset (P5-7;
        §10's events cursor);
      - the relay's tables come as a store migration, not created when the relay opens (P5-9).

**Amendment of 2026-12-12: tool views, tool groups and the tool-permission shape.** Sections 18 to 25
were settled with the maintainer on 2026-12-12, from research of that date outside the repository: a
survey of gateways with a search view, of tool grouping, of whether MCP clients use tool annotations
for approval, of permission extensibility, and of where MCP tool discovery is heading. Each finding is
summarised where it decides something.

18. **Two views of a resource's tools.**
    - A gateway resource serves its tools in one of two views, set per resource:
      `tools-view: "merged" | "search"`.
      - **Merged** (the default, agentgateway's style): `tools/list` is every upstream's tools under
        prefixed names (§6), filtered by tool permissions (§4).
      - **Search** (mcpproxy-go's style): `tools/list` is three fixed meta-tools, and the model finds
        tools by searching (§§19, 20).
    - One view per resource. A `views` shorthand may come later.
    - `tools-view` affects tools only. Prompts and resources keep the merged, prefixed,
      permission-filtered lists (§§4, 6, 12) in both views (§21).
    - **Build order:** merged first. The search view is a later slice; client demand is checked at the
      MCP soft freeze (2027-01-15) before it is built.
    - _Why:_ a long merged list loads the model's context, and several gateways answer that with a
      search view (mcpproxy-go v0.77.0, ToolHive's optimizer v0.79.1, Obot v0.29.1, LiteLLM v1.113.3,
      MuleSoft, Cloudflare); agentgateway v1.8.1, ContextForge v1.1.3 and Microsoft's gateway v1.0.1
      have none. The MCP project has standardized no search method, and its draft
      "Progressive Disclosure via Groups" extension has no decision yet, so the search view is byward's
      own and stays swappable.

19. **The search view's meta-tools, and a tool's tier.**

    | Tool | Annotations | Reaches |
    |---|---|---|
    | `search_tools{query, limit}` | `readOnlyHint: true` | the caller's visible catalogue |
    | `call_tool_read{name, arguments}` | `readOnlyHint: true` | read-tier tools only |
    | `call_tool{name, arguments}` | `readOnlyHint: false`, `destructiveHint: true`, `openWorldHint: true` | any tool the caller may use |

    - `arguments` is an object, never a JSON string.
    - **A tool's tier** comes from the operator's per-upstream `tiers` map (exact names) first, then the
      upstream's annotations, then the spec's defaults. A tool with no annotations is not read.
    - `call_tool_read` never reaches a tool that is not read: it answers a tool result with `isError`
      naming `call_tool`. A test pins this.
    - **The tier is never a permission.** Whether the caller may use the tool is decided only by §4.
      The tier check runs after the permission check, so it never reveals a refused tool.
    - Following from existing rules (§§4, 6, 11, 15): `name` resolves by exact lookup; a refused name
      and a missing one get the same answer; a modern request's `Mcp-Name` names the meta-tool, and the
      inner name is read from the body's `arguments`; the audit records the inner prefixed name and its
      upstream.
    - _Why two variants, not three:_ VS Code 1.150.0, Codex rust-v0.177.3 and ChatGPT skip confirmation
      for read-only tools, so the read variant is what changes clients' prompting. Codex also
      auto-approves a tool whose `destructiveHint` and `openWorldHint` are both false, so a separate
      "write" variant would run without a prompt there. Clients take the hint as given, which is why
      `call_tool_read` must never reach a tool that is not read.
    - Annotations stay untrusted (§4): a lying upstream can change only how a client prompts, never what
      a caller may use, and the operator's `tiers` overrides it.
    - Confidence 88 %; real client runs (the v0.9 sitting) are what raises it.
    - _Rejected:_ three variants (read, write, destructive), for the reason above; annotations as a
      permission input (§4).

20. **Search ranking and results.**
    - **One visible catalogue per caller** (amended 2026-12-12, #917). byward builds, for the caller, one
      catalogue of what it may see: each entry's prefixed name, upstream, original name, definition and
      tier. Hiding happens only there (§§4, 6, 7, 11). Every list, call, search, add-on (§22) and group
      (§23) reads this catalogue and nothing else.
      - A name missing from it is the only path to `-32602` (§11). Availability (§5) and the tier (§19)
        are checked after a hit, so neither reveals a refused tool.
      - Upstream lists are cached by the principal type, the user, the resource and the upstream, as
        §14 keys stdio processes. A list is shared between callers only when its upstream marks it
        `cacheScope: "public"`; an upstream that gives no `cacheScope` counts as private.
      - _Why:_ an upstream's list may differ by caller (a stdio process per user, an HTTP upstream that
        reads each user's assertion), so a catalogue or index shared per resource would show one caller
        another's tools. With one lookup, the rules that hidden means missing, that the tier is checked
        after permission and that add-ons return a subset each hold in one place, not as a second copy
        on each path.
    - Lexical BM25, written by hand, in memory, built over each caller's visible catalogue.
    - Field weights (Obot's): tool name ×4 (split on `_`, `-`, `.` and camelCase), upstream name ×2,
      description ×2, parameter names and descriptions ×1. An exact name match goes to the top; ties
      sort by name.
    - The index is rebuilt when an upstream's tool list changes (`listChanged`, §5).
    - A result carries `{name, description, inputSchema, annotations, call_with}`. `limit` defaults to
      10, at most 50. No `describe_tool` and no compact format in v1.
    - Results are filtered by the caller's permissions before ranking and before the limit. No count of
      hidden tools is given (§11).
    - A search resource's `tools/list` is the three fixed meta-tools, the same for every caller.
    - _Why:_ mcpproxy-go and Obot use BM25, and Docker writes it by hand; filtering after the limit would
      return short pages and let counts reveal hidden tools.
    - _Rejected:_ embeddings (an outbound model service and a new secret); Bleve (a large dependency
      tree; reconsidered only if stemming is needed).

21. **Prompts and resources in a search resource are not searchable.**
    - They keep the merged, prefixed, permission-filtered lists (§§4, 6, 12).
    - _Why:_ in the spec, prompts are user-controlled and resources application-driven; they don't load
      the model's tool context. Obot, ToolHive, mcpproxy-go, Docker and LiteLLM (per key) do the same.
    - Revisited if the MCP roadmap's "progressive discovery" item, which names resources too, reaches the
      spec.

22. **Merged-view add-ons.**
    - A resource in the merged view may list add-ons, in order (`merged-addons`).
    - An add-on reads only the caller's visible catalogue. It may add methods, `_meta` or a different
      serialization; it never adds items and never routes calls.
    - A test pins this: every add-on's output is a subset of the caller's `tools/list`, with identical
      definitions.
    - The prototype ships a trivial test add-on to prove the seam. Tool groups (§23) are expected to be
      the first real add-on; deferred schemas may follow.
    - _Amended 2026-12-13 (#907, phase 4, finding Q2):_ an add-on reads the caller's listed tools only,
      never a left-out upstream's last good list, which only resolves calls (§5 as amended). A mutant
      that handed it the whole catalogue showed tools that `tools/list` hides.
    - _Why:_ a discovery feature then changes how the catalogue is presented, never what a caller may see
      or call.
    - _Amended 2026-12-17 (#980):_ the groups draft (modelcontextprotocol/progressive-disclosure-wg
      PR #19, unmerged, last changed 2026-11-07) gives every tool one placement in a view: top-level, in
      `tools/list`, or scoped, in groups, never both. byward follows it.
      - For a request whose client declares an add-on's extension (`_meta`'s
        `io.modelcontextprotocol/clientCapabilities.extensions`, read per request, with an object as its
        settings), the tools that add-on scopes leave `tools/list` for its own methods. Every other
        request, and every 2025-11-25 client, whose version has no extensions, gets the flat list.
      - The rule this section pins becomes: every add-on's output is a subset of the caller's flat
        list (the listed catalogue), with identical definitions; and the scoped and top-level tools
        together are the flat list exactly, each once. Tests pin both.
      - `merged-addons` is a gateway resource's key, `["groups"]` its one value; none is the default.
        A request whose extensions another reader could read otherwise is refused, as an ambiguous
        version is (§4).

23. **Tool groups: discovery only, never a permission unit.**
    - A **tool group** is a named subset of a caller's catalogue, for discovery. The default is one group
      per upstream.
    - It follows the draft "Progressive Disclosure via Groups" extension (`groups/list`, `groups/get`).
      `groups/get` returns a subset of `tools/list`, with identical definitions.
    - Groups across upstreams come later, as data: `{upstream, tools: [exact names | "*"]}`.
    - **Names:** upstream names follow the draft's group-name rule (1 to 64 characters: lowercase
      letters, digits and single hyphens, none leading or trailing), and share one namespace with group
      names. A prefixed tool name over 64 characters gives a warning, when and where §6's does.
    - _Amended 2026-12-13 (#907, phase 4, finding Q5):_ the warning is given for names in some
      caller's visible catalogue, once per upstream and tool, and names the upstream and the tool. A
      name every caller is refused never warns, which reveals nothing.
    - The resource's `instructions` are built from the upstream list.
    - An upstream byward trusts may feed discovery (instructions, groups), never access.
    - _Amended 2026-12-17 (#980):_ what is built, a preview of the draft (§22 as amended):
      - **Groups.** One group per upstream that has a tool in the caller's listed catalogue, named
        after it, holding those tools; tools only, prompts and resources stay top-level (§21). An
        unknown group and an upstream the caller sees no tool of get the same answer, byte for byte:
        the draft's `-32002` for an unknown group. Both methods answer one page, private, never
        cached.
      - **Instructions,** in `server/discover` and a 2025-11-25 `initialize`: how names are prefixed,
        then the upstreams the caller may see anything of, decided from the tool permissions alone (an
        upstream without rules, or one some rule gives the caller at least one name of), never from a
        list. So every replica says the same, at the first `initialize` too, and an upstream whose
        every tool the caller is refused is never named. An upstream's own instructions are never
        relayed: they would be one more place an upstream's text reaches the model's context, an
        injection surface, with no operator setting to trust them.
      - **The warning** is a log line and a `tool_name_long` audit record, once per upstream and tool
        on each replica, after the permission check, for the first 1000 of each upstream and one more
        (#1169; of each gateway resource before #1307). `doctor` does not report long names: its
        `/doctor/hidden-names` holds hidden names, and a long name stays listed.
    - _Why:_ the draft itself says "discovery gating is not access control", and a group that granted
      access would widen it whenever a tool joined the group.
    - _Rejected:_ a group as a permission unit (§24).

24. **The tool-permission shape** (makes §4 exact).
    1. **One explicit key per kind, on both sides.** A caller set has one key per kind of caller
       (`roles`, `groups`, `app-roles`, `app-client-ids`); a rule has one key per kind of target
       (`allow`, `toolsets`). No prefix strings, operators, negation or deny rules.
    2. **AND across kinds within a caller set, OR within a kind, and the union across caller sets and
       rules.** This is the access gate's existing rule: a user must pass every list that is set, and
       any entry of one list is enough.
    3. **An unknown kind refuses startup,** on an older byward too: the strict reader names the key.
       Ignoring it would widen access, since kinds are ANDed.
    4. **Empty sets and dangling references refuse startup.**
       - _Amended 2026-12-13 (#907, decided on the issue, built in the prototype's phase 3):_ a
         caller set that mixes user kinds (`roles`, `groups`) with app kinds (`app-roles`,
         `app-client-ids`) refuses startup, with a hint to split it into two sets, since rules combine
         sets as a union. The principal type is checked before any kind, so `roles` never matches an
         app.
    5. **Toolsets:** an upstream may name lists of its tools' exact names, and its rules may use them.
       A rule never references a tool group. _Deferred:_ whether a tool group may reference a toolset
       is decided when groups across upstreams are built; the default group per upstream never needs
       it.
       - _Amended 2026-12-13 (#907, phase 3):_ only `tools` rules use toolsets; a toolset in a
         `prompts` or `resources` rule refuses startup.
    6. **Tooling:** `check --explain`, `--as <user>`, `--diff --no-new-access` and JSON output; a
       `permission_rule` field on `mcp_request_handled`; `doctor` warns about allowed names the upstream
       does not serve.
       - _Amended 2026-12-15 (#974, decided by the coordinating session on the issue's plan):_
         - `--as` takes a claim set, not a user: `--as roles=<a,b>` and `--as groups=<a,b>`, offline,
           with no IdP lookup, since the decision reads only the roles and groups in the proxy token
           (§11). The output names the claims the decision read, and says that the IdP and the gate's
           other lists are taken as met.
         - `--print-config` prints one line per resource that points to `check --offline`, so the
           effective access has one printer.
         - `--diff` reads a baseline saved from `check --offline --json`. With `--no-new-access` it
           fails on any grant that no single baseline grant covers. A grant is covered when the
           place, the callers (or the baseline gives anyone) and the name match (or the baseline gives
           every name), and every list of the
           baseline grant is met by every caller of the new one. Two grants that only together cover
           a new one leave it new, so the check fails closed.
         - _Amended 2026-12-15 (#974, decided by the coordinating session after the round-2 runtime
           sweep):_ the place includes the upstream's target, the server it reaches, as
           `--print-config` shows it (a URL's path parameters, query and fragment hidden; a stdio command is its
           program and how many arguments). A name repointed at another server is new access, since
           a gate called `--no-new-access` must catch exactly that change. A change the redaction
           hides is not seen. A baseline written before targets covers nothing, so every grant is
           new, and the message says to re-save it.
         - _Amended 2026-12-17 (#1045, decided by the coordinating session at triage):_ an `oidc`
           IdP's subject claim and audience are part of the IdP, as its issuer and client are, so
           changing the subject claim, or setting, changing or unsetting the audience, is new
           access. A subject claim re-keys every user, and two people may collide on one key, so
           stored sessions, grants and `revoke-user` could apply to someone else. The audience
           shapes the sign-in token byward exchanges for downstream tokens, so it can change what
           the IdP's exchange policy grants, which an offline check cannot see. Both fail closed;
           the operator re-saves the baseline on purpose. Every field of the IdP value is labelled
           and quoted (decided by the coordinating session after the round-2 sweep): a claim name
           may hold spaces, and `--no-new-access` reviews configurations others write, so no field's
           text may stand for another's.
         - _Amended 2026-12-17 (#1059, decided by the coordinating session on the plan):_ a test
           walks the registry and the resources file's schema, and classifies the settings of every
           group that can change access, every per-resource setting and every resources-file key as
           part of it, or as never changing it, with a reason; every other group is out of scope
           with a reason. A new setting, key or group fails the test until it is classified. The sign-in scopes join the IdP value: a scope
           can decide which claims arrive and shapes the token byward exchanges, which is unverified
           per IdP, so any change fails closed. Each grant also carries what its upstream is sent
           about each caller (`sends`): the identity assertion's claims, the identity headers, and a
           downstream token's scopes, audience and client. It is compared exactly, since any change
           is new disclosure to the upstream, or a downstream token that grants something else.
           Which clients may register is out of scope: every client still needs a user who passes
           the gate and consents.
         - The `doctor` warning moved out of S12 to #1042, since doctor never lists an upstream and
           lists are per caller (§20).
         - _Amended 2026-12-17 (#1042, decided by the coordinating session; it replaces the
           triage's candidate 1, a union of every name each upstream lists):_ each replica tracks,
           per gateway upstream and kind with a rule that allows names exactly, those names
           (toolsets expanded, never `*`), whether it has seen a list of the kind, and which of the
           names an answered list has held, from a client's list or a background retry. The
           internal listener serves them at `GET /doctor/unserved-names`, each name as the log
           shows it. Doctor warns of each allowed name no list has held, and says the warning
           covers only lists callers made on the replica it reaches, since that replica started; an
           upstream and kind with no list seen yet is a skip, not a warning per name. The replica
           keeps only names the configuration gives, so the memory is bounded by the configuration,
           there is nothing to drop, and no name an upstream sent leaves the internal listener.
           The replica also serves every name it tracks, and doctor compares that set with its own
           configuration's for each upstream and kind: where they differ either way, the running
           proxy runs other rules, and doctor says so once instead of warning per name. _Rejected:_
           the union (candidate 1): unbounded but for a bound whose overflow leaves doctor unable
           to tell "not served" from "dropped", and it serves names an upstream sent; doctor
           listing each upstream itself (candidate 2), as #1004 rejected: a new outbound surface,
           and a new caller every upstream sees.
    7. **Later kinds:** `tenants` (it needs the tenant ID sealed in the proxy token), `users`, `clients`,
       a scope condition (§11); and a log-only shadow mode.
    8. _Rejected:_ a `trusted` upstream flag that turns annotations into grants; customer plans in
       byward's config.

    Confidence about 90 %, with point 5's question deferred.

25. **Changed tool definitions: pinning, later.**
    - Not in v1. Later, an issue under the gateway-mode epic: an optional per-upstream
      `pins: {"<tool>": "sha256:..."}`.
    - The hash covers the name, the description, the input and output schemas, and the annotations,
      since a hint that flips changes how clients prompt (§19).
    - `check` prints the current hashes. A tool whose hash does not match is hidden and audited, in both
      views.
    - A pin is stateless data, not a policy language (ADR-0001 §4).
    - **The gap until pins ship:** a new tool is covered by deny by default once an upstream has rules
      (§4), but a changed definition is served as it changes.
    - _Rejected:_ an approval queue (mcpproxy-go; stateful, beyond an auth proxy); per-call revisions
      (Obot; they fit the search view only); serving a pinned definition the upstream no longer has
      (LiteLLM; it misleads the model and the audit).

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
  - a parked call's answer is spent once, and resumes the call only for its caller and tool (§3,
    added 2026-12-13);
  - with stdio isolation in effect, a stdio process reaches only its own upstream's secrets and token
    (ADR-0035's planned invariant 24, per upstream).
- **The Bundle A sitting's table gains two columns:** the negotiated protocol revision, and whether
  URL-mode elicitation works.
- **More configuration:** `callers`, rules per upstream, `-env` keys, and comments in the resources file;
  with the amendment, `tools-view`, `merged-addons`, `toolsets` and `tiers`.
- **A known gap until pins ship (§25):** a changed tool definition is served as it changes.
- **Gateway mode runs on several replicas on the PostgreSQL store** (§10, rewritten 2026-12-13). A
  parked call answered at another replica costs store round trips. LISTEN needs a direct or
  session-mode connection, or the relay runs at polling speed. stdio upstreams stay on one replica
  (ADR-0007 §4).
- **Open checks for the real-client sitting** (ROADMAP's client runs):
  - how Claude Code handles the parked-call miss error. The TypeScript, Python and Go SDKs surface it
    once, with no retry; VS Code 1.150.0 does not implement the flow (research Q1);
  - whether LISTEN works through AWS RDS Proxy, which pins the connection: AWS documents the pinning,
    not the delivery (research Q6). Polling keeps the relay correct either way.
- **Open:**
  - how a permission change reaches an open session beyond §12 (agentgateway #4569);
  - _Closed 2026-12-13:_ whether `--dev`'s inline secret (ADR-0020 §2) stays beside the `-env` form
    (§2). It stays, for the file-only secrets only (a PEM key, `upstream-env`); the scalar secrets
    come from their own variables in any mode (#972);
  - whether `app-tokens` stays the global switch that turns app-only tokens on (§7);
  - _Closed 2026-12-13:_ where the legacy-client, modern-upstream pair falls in §10's order of lifts.
    Every pair runs on several replicas (§10 as rewritten);
  - whether a tool group may reference a toolset (§24, point 5).

## Considered options

- **Keep the non-goals and document a gateway behind byward** (`docs/how-to/behind-byward/`). Kept
  for operators who already run one. Rejected as the only answer: the tool decision then sits in a second
  product, which cannot see byward's claims without a second token check.
- **Tool permissions without gateway mode** (per-tool rules on a direct resource). Rejected: it needs
  the same body parsing, so it would be gateway mode without its naming and failure rules.
- **A gateway mode with no translation** (modern-era clients and upstreams only). Rejected: most deployed
  clients still speak 2025-11-25.
