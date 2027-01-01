# ADR-0018: Hardening — Origin and Host checks, bounded HTTP, Rewrite-only proxying

- Status: Accepted; amended 2026-11-06 (#102, #103, #105), 2026-11-07 (#167), 2026-11-14 (§13), 2026-11-27 (§9, #672), 2026-11-28 (§9, #710), 2026-12-18 (§6, #1111), 2026-12-27 (§6, #1175; §4, #1171), 2026-12-28 (§4, #1200; §6, #1176; §9, #1242), 2026-12-29 (§9, #1247; §6, #1203), 2026-12-30 (§6, #1305); amended by ADR-0032 (§1–2)
- Date: 2026-11-06
- Issue: #18 (F17)

## Context

MCP 2026-07-28 (Streamable HTTP): "Servers **MUST** validate the `Origin` header on all incoming
connections … If the `Origin` header is present and invalid, servers **MUST** respond with HTTP 403";
local servers "SHOULD bind only to localhost". Go `net/http`: for server timeouts "A zero or negative
value means there will be no timeout"; `httputil.ReverseProxy.Director` "is deprecated … This function is
insecure" (headers it adds can be removed through `Connection`; inbound `X-Forwarded-For` is preserved).
RFC 9110 §7.6.1: intermediaries remove hop-by-hop headers and those named in `Connection`. OWASP ASVS 5.0:
4.1.3 (identity headers cannot be overridden), 4.2.1 (request smuggling), 13.4.x (no debug or exposed
monitoring), 16.x (log authentication and denials, no fail-open, a last-resort handler). Recent Go CVEs
hit `ReverseProxy` and HTTP/2.

Competitors (source): ToolHive's `Origin` check is the strictest; nobody validates `Host` on public
listeners; babs sets sensible timeouts, body limits and per-IP OAuth rate limits; sigbit sets no timeouts;
nobody cancels streams on shutdown; go-sdk had DNS-rebinding and cross-site advisories fixed in 1.4.1.
Clients (runtime, 2026-11-06): Node `fetch` and MCP Inspector CLI 2.14.0 (TypeScript SDK) send no
`Origin` to the MCP endpoint.

## Decision

1. **`Origin` on the MCP endpoint, before authentication:** an exact allowlist (scheme, host, port);
   multiple `Origin` headers or `null` get 403; a missing `Origin` passes. The default allowlist is empty,
   so browser-based clients must be listed. _Amended by ADR-0032._
2. **`Host`** is validated on every listener against the configured public URL plus operator-configured
   hosts (e.g. the ingress's internal name); a mismatch gets 421 and is logged; `doctor` shows the list.
   _Amended by ADR-0032._
3. **Bind `127.0.0.1` by default;** public addresses only when configured.
4. **`http.Server`:** `ReadHeaderTimeout` 10 s, `ReadTimeout` 30 s, `WriteTimeout` 0 with per-request
   deadlines via `ResponseController` for streams, `IdleTimeout` 120 s, `MaxHeaderBytes` 64 KiB.
   _Amended 2026-12-27 (#1171)._
5. **Body limits enforced while reading:** MCP 8 MiB, OAuth endpoints 64 KiB, consent 4 KiB.
6. **Reverse proxy:** `Rewrite` only; strip-then-inject per ADR-0016; `X-Forwarded-For` trusted only from
   configured CIDRs (none by default), untrusted values deleted.
7. **Upstream:** an in-flight cap per upstream (64, then 503); dial and response-header timeouts; request
   contexts cancelled when the client disconnects.
   _Note 2026-12-12 (#917):_ in a gateway resource of ADR-0036 (§15) the cap stays per
   upstream, not per resource.
8. **Rate limits on OAuth endpoints only,** per IP (IPv6 grouped by /64): `/authorize` 30/min, `/token`
   60/min, `/register` 30/min, `/revoke` 30/min. No rate limiting of MCP traffic (ADR-0001), only the
   in-flight caps.
9. **Failure handling:** a recovery middleware that never dumps headers, a test that logs are redacted,
   shutdown within 25 s cancelling streams through context.
10. **Exposure:** no debug endpoints or TRACE; metrics and health on a separate internal listener.
11. **Development mode** (`--dev`) is the only source of relaxations (loopback `http`, ADR-0010); each is
    logged at startup.
12. **Process:** track the latest Go patch release; `govulncheck` in CI; fuzz tests for every parser
    (sealed tokens, redirect URIs, CIMD documents, era detection); go-sdk ≥ 1.4.1 if used.
13. **Security invariants 16–18** are added to `docs/quality-lenses.md`, and `AGENTS.md` requires every
    change to keep the invariants list.
    _Amended 2026-11-14:_ the invariants list, with its wording, moved to
    [`docs/security-posture.md`](../security-posture.md#security-invariants); `docs/quality-lenses.md` links to it.

## Consequences

- All limits are configurable within bounds; the defaults fit Claude's 10 s / 30 s client timeouts.
- Behind an ingress the operator lists the internal host, or requests fail with an explicit 421.

## Amendment 2026-11-06 (OAuth rate limits built)

- §8 budgets add `/consent` 60/min (the consent answer; the page itself is served by `/authorize`, and a user may retry an answer) and the IdP callback 30/min. Each is a token bucket
  per endpoint and client address, with a burst of the per-minute budget. Values are 1–10,000 per minute through
  `BYWARD_OAUTH_RATE_LIMITS`, with no off switch.
- §6 is implemented as `BYWARD_TRUSTED_PROXIES` (CIDRs or addresses, none by default). The client address is
  the rightmost `X-Forwarded-For` entry that is not a trusted proxy, and it is shared by the request log, the audit
  stream and the limits.
- Over-budget responses:
  - `/token`, `/revoke` and `/register`: 429 with `Retry-After`, `no-store` and JSON `temporarily_unavailable`.
  - `/authorize`: a `temporarily_unavailable` redirect to a valid client, else a 429 page.
  - Browser endpoints: a 429 page.
  - Every refusal is audited as `rate_limited`.
- Limits are per process. Each endpoint tracks at most 100,000 addresses and then falls back to a shared bucket.
- A per-`client_id` limit on failed `/token` client authentication is deferred to DCR.

## Amendment 2026-11-06 (hardening gaps #102, #103, #105)

- **§7 response-header timeout:** `BYWARD_UPSTREAM_HEADER_TIMEOUT`, default 5 minutes, 1 s to 1 h. An upstream that
  answers a request with plain JSON sends its headers only when the tool has finished, so a short timeout would
  cut long tool calls (oauth2-proxy's 30 s does). 5 minutes is well beyond the TypeScript SDK's default request
  timeout (60 s) and equals Envoy's default stream idle timeout. A streamed response is not limited once its
  headers have arrived. A request that times out is answered as in ADR-0025: a `tools/call` gets a tool result
  with `isError`, another request a JSON-RPC error `-32603` with `data.upstreamTimeout`, a notification 202, a
  non-`POST` 405, and a request whose `id` is unknown 504. Its in-flight slot is freed and the upstream request
  is dropped. _Amended 2027-01-01 (#1373):_ the upstream got the request, so a `tools/call` is told that it may
  have run and to check before calling again, no longer to try again later; another request still is.
- **§7 stdio request timeout (#721):** `BYWARD_STDIO_REQUEST_TIMEOUT`, with the same default and bounds, bounds the
  wait for a stdio upstream's first message on a request; once one arrives, the answer is not limited. A request
  that waits longer gets the relay's answer above (`internal/upstream/answer`), as the last event of its stream,
  which then ends. A 2026-07-28 upstream is told with `notifications/cancelled`, as when the client leaves; a
  2025-11-25 upstream's late answer is dropped as one for no waiting request. The process is not stopped. A
  `subscriptions/listen` is not timed: it may stay quiet for as long as nothing happens. A 2025-11-25 `initialize`
  that times out gets the answer as plain JSON, without a session, and its process stops like any failed
  `initialize`: it has no session to serve.
- **§7 a process that does not read its stdin (#1325, #1283):** the same time now covers the wait for the process to
  read the request too, and bounds the write of every other message a client sends, a `subscriptions/listen`
  included. If nothing of the message was written, the process goes on, and gets no cancellation for a request it never had. If
  a part was, the process is stopped, as framing is lost. A client that leaves with its message partly written, or a gateway's list
  that gives up, does not stop it: byward finishes the message in the background, in what is left of the time, and then cancels the
  request as usual. byward's own messages wait in two queues per process: answers to
  the process's requests, past whose limit (1024, or 1 MiB) it is stopped, as only the process causes them; and
  cancellations, dropped past 1024, as a client causes them and must not end a process that serves others. Each waits at
  most 30 s. A message under 512 bytes, as every cancellation of byward's own is, is written with its newline in one write, which a pipe takes whole or
  not at all, so it never counts as partly written.
- **§7 messages waiting for clients (#1324):** they were limited in number only, and one may be 64 MiB. byward now
  counts their bytes, from the first one read until the message is written, dropped or answered. Past 16 MiB for one
  process's clients, its notifications are dropped and its requests get an error; an answer is never dropped. Past
  48 MiB for all processes, byward stops one: first the user who holds the most is chosen, then that user's largest process, so a
  user with many processes can't cost another theirs. Holding back every reader instead would let one client that
  does not read stall everyone. What a stopped process still holds is not counted against the others, so one overflow
  stops one process; its streams end and their writes are cut, so that memory is soon free. The limits are constants,
  measured in a container with the chart's 512 MiB. byward's log lines about a process's output have its stderr's rate limit.
- **§2 on the internal listener:** `Host` is checked there too. Kubelet probes and Prometheus address a pod by its
  IP, which changes, so the internal listener accepts any IP literal, `localhost`, and the `BYWARD_ALLOWED_HOSTS`
  names (port ignored); other names get 421. A DNS rebinding attack always carries the attacker's own host name.
  _Amended by ADR-0032._
- **§5 consent body:** the limit is 16 KiB, not 4 KiB. The consent answer carries the sealed consent flow, which
  holds the whole sign-in state: the login (up to 2,600 bytes of JSON, including the client's `state` of up to
  512 bytes) plus the flow's own fields, then sealed and base64url-encoded (about 4/3 larger). That reaches about
  4.7 KB with a 512-byte `state`, over 4 KiB. 16 KiB keeps the limit explicit with headroom.
- **§11 secret files:** outside `--dev`, a secret file (the Entra client secret, a static client's
  `client_secret_file`) that its group or others can read or write refuses to start, unless it is on a read-only
  mount: Kubernetes secret volumes are mode 0644 by default and can be changed by no one inside the pod. `--dev`
  logs the relaxation.
- **§12:** `govulncheck` (pinned in `mise.toml`) runs once per release GOOS in `mise run check`, so in CI, and
  weekly in `pin-freshness`.

## Amendment 2026-11-07 (request trailers, #167)

- **§6 reverse proxy:** the relay drops every request trailer an MCP client sends (`Rewrite` sets
  `Request.Trailer` to nil). Trailers arrive after a chunked body, so the strip-then-inject of ADR-0016 §4
  never sees them. `ReverseProxy` removes the client's `Trailer` header as hop-by-hop, but `Request.Clone`
  keeps the announced names, and the Transport announced and sent them on: a trailer named like the
  identity assertion, the upstream credential or a plain identity header reached the upstream by name,
  with an empty value, because the relay forwards before the body is read. Anything that read the body
  first would have sent the client's values too, for an upstream framework that reads trailers as headers
  to take for ours. Nothing legitimate is lost:
  - neither revision of the MCP transports spec (2025-06-18, 2025-11-25) mentions trailers;
  - none of the six official SDKs (TypeScript, Python, Go, Java, C#, Rust) or the HTTP libraries they use
    sends them;
  - the Fetch Standard forbids `Trailer` and `TE` as request headers, so a browser cannot send them;
  - RFC 9112 §7.1.2: a recipient that removes the chunked coding "MAY selectively retain or discard the
    received trailer fields".

  Sources checked 2026-11-07; research notes kept outside the repository. The stdio bridge reads its headers
  from the header section only, so a trailer is never read as one there either. Response trailers from the
  upstream are a separate matter.

## Amendment 2026-11-27 (a sign-in in flight at shutdown, #672)

- **§9 failure handling:** a shutdown ends every request in flight through its context. An OAuth callback
  that has spent its login is the exception: it finishes on its own context, bounded by
  `broker.CallbackTimeout` (20 s), for its whole remainder: the IdP's code exchange, the access gate, the
  client lookup, the grant and code, and the audit. Nothing can retry it. The login was spent before the IdP
  was called (#150), and the IdP's authorization code is single-use and never re-posted
  (`internal/idp/fetch.go`), so a callback cut short would make the user sign in again. The bound is below
  the 25 s grace (`server.ShutdownTimeout`), which `http.Server.Shutdown` spends waiting for handlers still
  running, so the store is still open when the callback ends. A test pins the order. A browser that went
  away gets nothing and no grant: the callback checks for it after the IdP's answer and before the grant.

## Amendment 2026-11-28 (one budget for the whole exit, #710)

- **§9 failure handling:** the 25 s (`server.ShutdownTimeout`) bounds the whole exit, from the stop signal
  to the process's exit, with one deadline for every step. Before, each step had a fresh 25 s of its own,
  one after another: the public listener, then the internal one, then the stdio processes, then a 5 s
  tracing flush. A runtime's grace period could not be set from the number.
  - `server.Run` gets 23 s, and the tracing flush the 2 s left (`server.FlushReserve`). A fixed budget,
    with no setting: the runtime's grace is what an operator sets (30 s, `docs/how-to/deploy.md`).
  - Once the requests are ended, the stdio processes stop while the public listener closes, as no request
    needs them any more; their stop (10 s) no longer adds to the listeners' wait. The store still closes
    last, once both listeners and the processes are done, so a callback or revocation finishing detached
    has it. `broker.CallbackTimeout` (20 s) and three `broker.DetachedTimeout` (15 s) stay below Run's 23 s;
    tests pin each bound and the order.
  - At the deadline, every stdio process still there is killed with its group (SIGKILL), so none outlives byward on
    a host.
- **A second signal** ends the process at once, by its default action: after the first, byward stops
  handling SIGINT and SIGTERM.
- **Startup honours the signal.** The store's open (bounded at 30 s), the first revocation-list sync
  (10 s) and the upstream address lookup (2 s) run under the signal's context. A signal during them ends
  the startup with exit 0 and the log line `stopped during startup`, not a configuration error (exit 2).

## Amendment 2026-12-18 (byward's own cookies, #1111)

- **§6 reverse proxy:** cookies cross the relay in both directions, and the upstream is less trusted
  than byward, so it must neither see nor set byward's state on byward's origin. byward's cookies are
  the broker's (ADR-0010 §10), set with `Path=/`, so a browser that calls the MCP endpoint sends them
  too: the sealed login cookie, and the consent binding and hint cookies.
  - **Inbound:** each of byward's cookies is removed from the client's `Cookie` header before the
    relay, with or without the `__Host-` prefix, its name compared in any case and with `_` read as
    `-`, as the strip list compares headers. Every other cookie passes as the client sent it, since an
    upstream behind a load balancer may rely on its own stickiness cookie.
  - **Outbound:** an upstream's `Set-Cookie` of one of byward's cookies, compared the same way, is
    dropped, so an upstream can neither set nor clear one. Any other `Set-Cookie` passes for now.
  - **byward's names only.** Dropping every upstream `Set-Cookie`, with an operator opt-in for an
    upstream that needs cookies, is deferred to v0.10: no MCP transport needs a cookie, but an
    operator may rely on an upstream's own today, and such a change wants its setting and upgrade note.
  - The names come from one list, the broker's (`broker.CookieNames`), which the server hands to the
    relay; a test fails when the broker sets a cookie the list does not name. A gateway resource's
    upstream requests are byward's own and carry no client header but `Mcp-Param-*`, and their
    answers are read, never relayed, so no cookie crosses there.

## Amendment 2026-12-27 (`_` spellings and `Clear-Site-Data`, #1175)

- **§6 reverse proxy, inbound:** Go keeps a header spelled with `_`, such as `Mcp_Session_Id`, apart
  from its `-` spelling, so the session binding and every other check of the proxy's never read it,
  while an upstream that folds `_` into `-` (Python's `wsgiref`, Rack) reads the two as one. The relay
  drops every inbound header with a `_` whose name, folded as the upstream may read it
  (`config.CanonicalHeader`), is one the proxy, the transport or MCP relies on: the list that no
  upstream header setting may name (`config.ReliedOn`). Any other header with a `_` passes as the
  client sent it, as does a `_` after `Mcp-Param-`: that part is the parameter's own name (its
  `x-mcp-header`), a token character an intermediary must pass on.
- **§6 reverse proxy, outbound:** an upstream's `Clear-Site-Data` is dropped beside its
  `Strict-Transport-Security`. From byward's origin it would clear byward's own cookies, which an
  upstream may neither set nor clear by name (the 2026-12-18 amendment). An upstream can still
  crowd them out of the browser's cookie jar with cookies of its own (Known gaps in
  `docs/security-posture.md`).

## Amendment 2026-12-27 (a write deadline on every answer but the upstream's, #1171)

- **§4 `http.Server`:** a client that stops reading its answer held the handler writing it for as long
  as it liked. Over HTTP/2, with TLS at byward, a client that grants no flow-control window can do that
  on every stream of every connection whose answer has a body: in the audit, 4 connections held 1,012
  goroutines past `ReadTimeout`. Only the MCP streams had write deadlines.
  - Every answer on both listeners gets a write deadline 30 s from its request's start
    (`server.WriteDeadline`), through `ResponseController`. Over HTTP/2 it bounds the stream's whole
    time, so the routes it covers answer well inside it: their IdP calls and client metadata fetches
    have shorter bounds of their own.
  - At a direct resource, an MCP request admitted to its upstream has the deadline lifted just before
    the upstream answers, so a relayed stream or a slow answer is not cut. Every refusal before that
    point (Host, Origin, authentication, body size, capacity) stays bounded.
  - A gateway resource's mount admits no request (it admits per upstream, ADR-0036 §10), so the mount
    lifts nothing. The gateway lifts the deadline itself where it relays to an upstream (a call, a
    2025-11-25 client's call, the resume of a parked call) or holds a session's GET stream open, which
    is quiet until its first change or keep-alive. A listen needs no lift: it writes its
    acknowledgement at once, and each write of a stream sets its own deadline. The gateway's own
    answers stay bounded: its refusals, `server/discover`, `ping`, its lists and an unknown name's
    answer.
  - A stream bounds each of its own writes (`mcpstream.WriteTimeout`). Once the deadline is lifted, the
    call or stream is held by its caller: at a direct resource within the in-flight caps of §7; at a
    gateway resource, a call within its upstream's in-flight cap and a stream within the resource's
    stream cap.
  - `WriteTimeout` stays 0: it would cut the relayed streams and slow answers too.

## Amendment 2026-12-28 (a stream's write deadline is lifted after each write, and an answer's end is bounded, #1200)

- **§4 `http.Server`:** a stream set its write deadline 30 s out for each write and left it set. Over
  HTTP/2 that deadline is a timer on the stream, written to or not, so a stream quiet for 30 s after
  its last write was reset (`RST_STREAM INTERNAL_ERROR`). A stdio upstream's answer stream sends no
  keep-alives, so a tool that sent one progress notification and then worked for more than 30 s lost
  its result. Each write and keep-alive now lifts the deadline once it returns, so the deadline bounds
  the write itself, as "a stream bounds each of its own writes" says. A quiet stream is held by its
  caller's caps (§7), as before.
- **§4, an answer once its upstream has given it (#1171):** where the deadline had been lifted, nothing
  bounded the writing of an upstream's answer to a client that stopped reading. A gateway resource's
  call gives its in-flight slot back before its answer is written, so the caps of §7 did not either:
  an HTTP/2 client that granted no flow-control window, calling a gateway resource's tools one at a
  time, held every answered call for as long as it stayed connected, past the cap of 64.
  - At a gateway resource, an answer whose deadline was lifted has one of its own again while it is
    written: 30 s (`mcpstream.WriteTimeout`) for each MiB of it, so a client that reads slowly can
    still get a large answer whole. Measured as below, with and without the connection timeout of
    #1239: a client that read 64 KiB a second got the whole answer, and one that read 48 KiB a second
    did not, though that is more than 1 MiB in 30 s. A client that reads just fast enough can hold an
    answer of the 16 MiB a call may have for about 8 minutes. All its answers go through one writer
    (the gateway's `clientWriter`), the resume of a parked call's and a 2025-11-25 client's included.
  - net/http writes the rest of an answer after its handler returns: a small answer whole, a stream's
    last chunk over HTTP/1.1. For that, every answer on both listeners gets a write deadline of 30 s
    again when its handler is done, an aborted handler included.
  - It reaches no other request: net/http clears it before an HTTP/1.1 connection's next request, and
    over HTTP/2 it belongs to the stream and stops with it. That needs a deadline in place when the
    stream ends, so a lift sets one a century away, not none: with none, every stream its client
    cancelled was reset again 30 s later, a frame on a closed stream that RFC 9113 §5.1 forbids. A
    stream that ends before net/http has taken even its first deadline can still get that reset.
  - A bounded answer can therefore take up to 30 s from its handler's end, not only from its request's
    start.
  - This bounds the time each answer is held, not how many answered calls a client holds at once: that
    can still pass the cap of 64.
  - A 2025-11-25 client's event stream can be under way when the gateway lifts the deadline, if an
    upstream asked for input while the call's lists were fetched. The lift waits for a write under way,
    so it never takes that write's own deadline.
- **§4, an HTTP/2 client that stops reading its connection (#1239):** a write deadline ends an HTTP/2
  stream with a `RST_STREAM`, a frame on the connection. A client that grants a large window but does
  not read its socket holds that frame back too, so no write deadline ended its handlers. Both
  listeners now set net/http's `HTTP2Config.WriteByteTimeout` to 30 s: a connection that does not take
  a write for that long is closed, which ends every handler on it, at a direct resource too. Closing a
  TLS connection can add 5 s: in a run against the real listener, every handler had ended after 35 s.
  It does not run while nothing waits to be written, so a quiet stream is not cut. net/http starts it
  again when part of a write was taken, but a TLS connection, the only one byward serves HTTP/2 on,
  cannot go on after a write that timed out. So the limit is one frame in 30 s, and the client sets the
  largest frame: 16 KiB by default, 1 MiB for Go's client. When a client misses it, the whole
  connection closes, its quiet streams included, where the write deadline alone reset only the large
  answer's stream. Measured on Linux over loopback, with TLS, 16 KiB frames and a 6 MiB answer from a
  direct resource: a client that read 16 KiB a second lost its connection after 32 s, and one that read
  32 KiB a second got the whole answer. The likely reason, not traced, is that the kernel's send buffer
  makes a frame wait for more than its own size. Accepted: only a client that itself reads that slowly
  is cut, and a longer timeout would hold a stalled client's handlers for longer.
- **Not bounded, at a direct resource:** a write of an upstream's answer has no deadline of its own,
  unless it is an event of a stream byward writes itself (`mcpstream`). A client that keeps its
  connection moving but grants the answer no window, or stops reading over HTTP/1.1, holds the answer
  and its in-flight slot (§7) until it disconnects.

## Amendment 2026-12-28 (client-address and override headers, #1176)

- **§6 reverse proxy:** besides `Forwarded` and `X-Forwarded-*`, the relay removes twenty-one headers that
  some proxies set and some frameworks believe for the client's address, the request's URL or host, or
  its method: `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Cluster-Client-IP`, `X-Forwarded`, `Forwarded-For`, `X-Appengine-User-IP`, `CF-Pseudo-IPv4`, `Fly-Client-IP`, `DO-Connecting-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host`, `X-Host`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. They are compared as the strip list compares headers.
- **Why always, with no setting:** byward cannot tell an ingress's value from one a client forged, and
  `X-Forwarded-For` already works this way. The cost is that an upstream behind an ingress no longer
  sees the client's address in `X-Real-IP` or `CF-Connecting-IP`. byward's logs hold the address, read
  from a trusted proxy's `X-Forwarded-For`, and the identity assertion names the user.
- _Rejected:_ passing them when the peer is in `BYWARD_TRUSTED_PROXIES`: that setting vouches for the peer's
  `X-Forwarded-For` alone, and an ingress that does not set one of these passes the client's own copy on.
  Only documenting them for `BYWARD_UPSTREAM_STRIP_HEADERS`: unsafe until the operator reads it.

## Amendment 2026-12-28 (a refresh at the IdP, #1242)

- **§9 failure handling:** a refresh that has asked the IdP is a second exception to a shutdown ending
  every request (the first is the callback, amended 2026-11-27). An IdP can issue single-use refresh
  tokens, and may spend one as the call arrives. A refresh that ended with its request then lost the
  new token, and the next refresh ended the grant.
  - The IdP call and the access gate, and then keeping the IdP's tokens or revoking the grant, run on
    their own context, bounded by `broker.RefreshTimeout` (20 s): 15 s, and 5 s
    (`broker.DetachedTimeout`) for the write. That is below Run's 23 s. The rotation, for a client still
    there, stays on the request's context; if the request ends during it, the IdP's tokens are kept.
  - Run waits for every public handler to return before it closes the store. `http.Server.Shutdown`
    alone does not: over HTTP/2 it stops counting a stream its client reset, though its handler may
    still run. The store then closed under a request whose client had left: a refresh lost the IdP's
    new token, a `/revoke` lost its revocation, and a sign-in callback logged a false ERROR (no
    sign-in was lost: its code reaches no browser that left). A handler that hangs holds the stop until
    Run's deadline.
  - A request that has ended before the call never asks the IdP, and one waiting for its grant's lock
    still ends with its request (#1176).
  - Whether the request ended, by its client going away or by a shutdown, is decided once, after the
    IdP's answer and the gate and before the write. If it did, byward keeps the IdP's new tokens and
    does not rotate its own refresh token, since the client gets no new one. The client's token so
    stays valid past the reuse grace, unless an earlier refresh had already rotated it. A client that
    leaves after the rotation has the ordinary lost answer, which the grace covers (ADR-0006 §4).
  - A user the gate refuses, or another user, still loses the grant, whether or not the client is there.
  - _Amended 2026-12-29 (#1247):_ when the IdP's tokens can't be checked yet, or the gate can't decide,
    byward keeps only the IdP's new refresh token (ADR-0006 §6).

## Amendment 2026-12-29 (upstream origin-scoped response headers, #1203)

- **§6 reverse proxy, outbound:** an upstream's `NEL`, `Report-To` and `Reporting-Endpoints` are
  dropped. They can install reporting behavior for byward's origin, including directing browser
  reports to an endpoint chosen by the upstream. `Origin-Agent-Cluster`, `Permissions-Policy` and
  `Accept-CH` are dropped for the same origin boundary: an upstream cannot choose browser policy or
  client hints for byward's origin. `Critical-CH` is dropped with `Accept-CH`, since it can trigger a
  retry based on requested client hints. `Alt-Svc` is dropped because RFC 7838 §§2–3 lets an origin
  advertise cached, origin-authoritative alternative routing. byward does not set these policies
  itself. Cache directives remain a separate group, as do `Strict-Transport-Security` and
  `Clear-Site-Data`.
- The relay drops these headers on successful, failed and streamed answers; the wired gateway test
  pins the client-facing answer too. The body, status, content type and unrelated response headers
  remain relayed as before.

## Amendment 2026-12-30 (upstream headers that steer a proxy in front of byward, #1305)

- **§6 reverse proxy, outbound:** a reverse proxy, a CDN or a cache in front of byward takes some response
  headers as instructions from byward, whoever wrote them. An upstream's are dropped, on every answer and
  stream of a direct resource:

  | Header | What a front proxy does with it | Source |
  |---|---|---|
  | any name ending in `-Cache-Control` | Obeys it before `Cache-Control`. RFC 9213 gives `CDN-Cache-Control` to all CDNs and lets each cache have a field of its own, so the ending is the rule here, not a list of vendors, though by the RFC (§2.4) it is only a convention: `Cloudflare-CDN-Cache-Control`, `Vercel-CDN-Cache-Control`, `Netlify-CDN-Cache-Control`, `Akamai-Cache-Control`, `X-LiteSpeed-Cache-Control` | [RFC 9213 §2](https://www.rfc-editor.org/rfc/rfc9213#section-2); [Cloudflare](https://developers.cloudflare.com/cache/concepts/cdn-cache-control/), [Vercel](https://vercel.com/docs/caching/cache-control-headers), [Netlify](https://docs.netlify.com/build/caching/caching-overview/), [Akamai](https://www.akamai.com/blog/news/targeted-cache-control) |
  | `X-Accel-*`, but for `X-Accel-Buffering` | nginx: caching time (`-Expires`), an internal redirect (`-Redirect`), the send rate (`-Limit-Rate`), the charset (`-Charset`) | [nginx, `proxy_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ignore_headers) |
  | `X-Sendfile`, `X-Sendfile2`, `X-LIGHTTPD-*` | Apache's mod_xsendfile and lighttpd: serve a file instead of the answer; lighttpd: the send rate | [mod_xsendfile](https://tn123.org/mod_xsendfile/), [lighttpd](https://redmine.lighttpd.net/projects/lighttpd/wiki/X-LIGHTTPD-send-file), [its source](https://github.com/lighttpd/lighttpd1.4/blob/master/src/http-header-glue.c) |
  | `X-Reproxy-*` | H2O and Perlbal: serve another URL or a file instead | [H2O](https://h2o.examp1e.net/configure/reproxy_directives.html), [Perlbal](https://metacpan.org/dist/Perlbal/view/doc/reproxying.txt) |
  | `X-LiteSpeed-*` | LiteSpeed: serve another URI (`-Location`), purge, tag or vary its cache | [cache](https://docs.litespeedtech.com/lscache/devguide/controls/), [redirect](https://docs.litespeedtech.com/lsws/redirect/) |
  | `Edge-Control`, `Cf-Edge-Cache` | Akamai, and Cloudflare's APO: whether and how long to cache | [Akamai](https://techdocs.akamai.com/property-mgr/docs/know-caching), [Cloudflare](https://developers.cloudflare.com/automatic-platform-optimization/get-started/verify-apo-works/) |
  | `Surrogate-Key`, `Cache-Tag`, `Edge-Cache-Tag`, `Netlify-Cache-Tag`, `Netlify-Cache-ID`, `Vercel-Cache-Tag`, `CDN-Tag`, `xkey`; `Netlify-Vary` | Which purges reach the stored answer; what the cache key holds | [Fastly](https://www.fastly.com/documentation/reference/http/http-headers/Surrogate-Key/), [Cloudflare](https://developers.cloudflare.com/cache/how-to/purge-cache/purge-by-tags/), [Google](https://cloud.google.com/cdn/docs/invalidating-cached-content), [Akamai](https://techdocs.akamai.com/property-mgr/docs/cache-tag), [Netlify](https://docs.netlify.com/build/caching/caching-overview/), [Vercel](https://vercel.com/docs/caching/cdn-cache/purge), [bunny.net](https://bunny.net/docs/cdn/purge-cache), [Varnish](https://github.com/varnish/varnish-modules/blob/main/src/vmod_xkey.vcc) |
  | `Cache-Groups`, `Cache-Group-Invalidation` | Which stored answers are invalidated together, and which this answer invalidates | [RFC 9875](https://www.rfc-editor.org/rfc/rfc9875.html) |
  | `Fly-Replay*`, and the type `application/vnd.fly.replay+json` | Fly Proxy: sends the client's request again to another app or machine, and remembers to | [Fly](https://docs.fly.io/networking/dynamic-request-routing) |
  | `Grip-*`, and the type `application/grip-instruct` | A GRIP proxy, such as Pushpin: holds the client's connection open and sends it what is published on a channel | [GRIP](https://pushpin.org/docs/protocols/grip/), [Pushpin's source](https://github.com/fastly/pushpin/blob/main/src/handler/instruct.cpp) |
  | `Endpoint-Load-Metrics*` | Google's load balancer: how loaded byward is, by which it picks a backend | [Google](https://docs.cloud.google.com/load-balancing/docs/https/applb-custom-metrics) |
  | `X-Envoy-Immediate-Health-Check-Fail`, `-Ratelimited`, `-Upstream-Canary`, `-Decorator-Operation` | Envoy: takes byward out of load balancing, stops retrying, changes its statistics and its spans' names | [Envoy, headers consumed from upstream](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/router_filter) |
  | `Refresh` | A browser goes to another URL, as with the redirects the relay already refuses | [MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Refresh) |

- **The two types become `application/octet-stream`,** since the instructions are then in the body, which the relay
  never changes. No MCP answer has either.
- **`X-Accel-Buffering` still passes:** a streaming server turns nginx's buffering off with it, and it changes
  nothing beyond its own answer. So does `Vary`, a standard field that stores nothing beside byward's `no-store`.
- **A 1xx and a trailer never carried them:** the relay lets only `Link` and the sealed `Mcp-Session-Id` through on
  a 1xx, and no trailer. A gateway resource writes its answers' headers itself.
- **A header name the operator chose in the front proxy** can't be known here. nginx and Envoy can be told to
  ignore or remove headers, and that stays the operator's to do for such a name.
