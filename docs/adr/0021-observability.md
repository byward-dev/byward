# ADR-0021: Observability — redacted logs, an audit stream, one request ID, telemetry off by default

- Status: Accepted; amended 2026-11-06; amended by ADR-0036 (§15); amended 2026-12-29 (§3), 2027-01-01 (§3, #1307; §7)
- Date: 2026-11-06
- Issue: #21 (F20)

## Context

OWASP ASVS 5.0.0 V16 asks for a log inventory (16.1.1), "when, where, who, what" (16.2.1), UTC or an
explicit offset (16.2.2), no credentials and session tokens only "hashed or masked" (16.2.5), every
authentication operation and failed authorization (16.3.1–16.3.2), and logs shipped to "a logically
separate system" (16.4.3). GDPR Recital 26: pseudonymised data "should be considered to be information
on an identifiable natural person". OpenTelemetry semconv 1.45.0: HTTP server spans and
`http.server.request.duration` are Stable; the MCP conventions are "Development" and say
instrumentations "SHOULD propagate context … by injecting it into the MCP request `params._meta`". MCP:
`traceparent`, `tracestate` and `baggage` in `_meta` "MUST follow W3C Trace Context". Kubernetes:
"Readiness probes determine when a container is ready to accept traffic"; misconfigured probes cause
cascading failures.

Competitors (source): babs exposes Prometheus metrics; ToolHive has an audit package and injects
`traceparent` into `_meta` (a body rewrite); dex and agentgateway serve health on a separate port and
expose pprof; Obot keeps an audit log.

Clients (source, 2026-11-06): none sends trace context by default. Claude Code sends a `traceparent`
header on HTTP MCP requests when its beta tracing is on; the Python SDK and VS Code with Copilot (opt-in)
put it in `params._meta`; the TypeScript SDK, go-sdk, Inspector and Gemini CLI send none.
`error_description` reaches the user unreliably: VS Code only logs `/token` errors, the TypeScript SDK
drops redirect descriptions without `iss`; every client shows the page we render in the browser.

Runtime (2026-11-06):
- Entra echoed a sent `client-request-id` and returned it as `correlation_id` in the error body
  (`trace_id` = `x-ms-request-id`).
- A Go spike (otel v1.47.0, autoexport v0.72.0, client_golang v1.25.0):
  - `ReverseProxy.Rewrite` forwards the client's `traceparent` unchanged unless we inject;
  - `_meta` arrives byte-identical;
  - **autoexport with no `OTEL_*` variables exports OTLP to `https://localhost:4318`**;
  - an slog `ReplaceAttr` allowlist redacts as intended, except for whole-`http.Header` values;
  - Prometheus names come out as registered.

## Decision

1. **Logs:** `slog` JSON on stdout (`BYWARD_LOG_FORMAT=text|json`, default `json`), UTC. _Amended 2026-11-06:_ logs and the audit stream go to standard error, so that standard output carries only command output (`--print-config`, `--version`) and can be piped; container runtimes collect both. A
   `ReplaceAttr` allowlist plus a redaction test; whole header maps are never logged. Request lines
   carry method, status, duration and the `Mcp-Method` header value; bodies are never parsed for logs.
2. **Request ID** per request: on every HTML error page we render (the one place every client shows
   the user), in `error_description` of `/token` errors, in logs and audit events, and sent to the IdP
   as `client-request-id`, so it matches Entra's `correlation_id`.
3. **Audit stream:** JSON events with `log.type=audit` and `schema_version` on stdout, optional file
   sink. Events: login success and failure, consent granted and denied, access-gate denial, token
   revoked, client registered, key loaded or rotated, store restore (epoch bump), `Origin`/`Host`
   rejection. The docs map fields to OCSF 3002/3003 and tell operators to ship the stream off the host.
   _Amended 2026-12-04 (#773):_ every MCP request that authentication admitted is also recorded, when
   it ends, as `mcp_request_handled` (OCSF 6003 API Activity): who sent it, its `Mcp-Method`, its
   `Mcp-Name` decoded (a resource URI shown as logs show a URL), the `jti` of the identity assertion
   sent with it, its status and duration. It is on by default, since a trail turned on after an
   incident cannot answer for it, and §4 already logs the user key by default;
   `BYWARD_AUDIT_MCP_METHODS` lists the methods recorded, or `none`. It reads no body, as §1 requires,
   so a tool's arguments and result are never in it, and the header values are what the client
   claims (ADR-0004 §3). It is an audit event, not fields on the request line, because that line is
   written outside authentication.
   _Amended 2027-01-01 (#1307):_ for a direct stdio upstream, the method and the name come from the body, as in a gateway
   resource (ADR-0036 §15), and `BYWARD_AUDIT_MCP_METHODS` goes by the method the record gives. byward parses that body
   anyway, to bridge it, so a false or missing header no longer evades a method list or misnames a call. A request
   refused before its body is read, or a `GET`, gets no method or name, whatever its headers say. A name the
   body gives twice, or in another case, is left out: the process could read the other one. Nothing else of the
   body reaches the record. A direct HTTP upstream's requests still go by the headers, since byward relays their bodies
   unread: there, only `all` is complete.
   A `user_key` or `client_id` that is redacted for its shape keeps the first 8 hex digits of its SHA-256, so that who acted
   stays answerable. _Rejected:_ showing such a key: a token given as one would be logged.
   _Amended 2026-12-29 (#1261):_ the outcome of `mcp_request_handled` no longer follows the HTTP status
   alone. A request byward answers in its upstream's place, mostly over HTTP 200 (ADR-0025, ADR-0018 §7),
   is a failure with a reason of a closed set: `upstream_refused` (401 or 403), `upstream_timeout`,
   `upstream_exited` (a stdio process that exits while the request waits; in direct mode, one that
   exits on the client's `initialize` before it writes anything, or before it answers byward's
   `server/discover` probe, gives a 502 with no reason; for a gateway resource see ADR-0036 §15) or `downstream_token_refused` (ADR-0017 §5, which keeps its own
   event). As a success it hid an upstream outage from an alert on failures. It still reads no body: a
   JSON-RPC error the upstream itself gives over 200 stays a success. A request ended by its client or by
   byward's shutdown is no failure. One case is left out: a 2026-07-28 stdio upstream's response that
   names no one request, which byward answers with an error, stays a success.
   _Amended by ADR-0036 (§15, built after v0.7):_ in gateway mode the gateway reads a request's JSON-RPC
   method and its tool, prompt or resource name from the body, and logs and the audit take only these
   two from it; nothing else of a body reaches them.
4. **Personal data:** logs carry the user key (`tid:oid`) and client IP; email and name only by opt-in;
   no HMAC pseudonyms. The docs hold the log inventory; retention is the operator's.
5. **Abuse:** events from unauthenticated requests are rate-limited per source and summarised with
   `suppressed=N`. *Amended 2026-12-13 (#904):* the limit stays per replica (sharing it would cost a
   store write per limited event); a full key table gives new keys one shared overflow budget whose
   `suppressed=N` also carries the counts of keys removed from it, reported on its next record or,
   once the table has room, the next new key's first, so a full table is never silent.
6. **stdio stderr:** each line becomes a log record tagged with the upstream, the process and the user
   key; lines over 8 KiB are truncated; rate-limited.
7. **IdP errors** log the error code (AADSTS for Entra), `trace_id` and `correlation_id`.
   _Amended 2027-01-01 (#1311):_ an error in the callback query is the browser's word, which anyone with a browser can
   forge. Its audit record, and its log line if it has one, carry `unconfirmed: true`, the metric counts it under the outcome `unconfirmed`,
   and the log's fix begins with the check to make first: the IdP's own sign-in log. A fix follows
   only for a code that the IdP documents as coming through the browser, for Entra AADSTS50105, and a code byward
   doesn't know is in the log alone, not in the audit record.
8. **Metrics:** Prometheus text format at `/metrics` on the internal listener (ADR-0018). Request
   duration, IdP call latency and errors, upstream in-flight and 503s, live stdio processes, auth
   events, deny-list sync age, store errors. Fixed buckets 0.05–10 s. No user, client or tool labels.
9. **Traces are off unless `OTEL_TRACES_EXPORTER` is set.** When on, autoexport; an HTTP server span
   that continues an inbound `traceparent` header; `traceparent` injected explicitly toward the
   upstream; `_meta` never touched; no MCP attributes while they are Development. An `OTEL_*` value
   autoexport refuses (an unknown exporter or OTLP protocol; over `http/protobuf`, an insecure
   endpoint with TLS files) stops startup and fails `check --offline`: deliberately stricter than the
   OpenTelemetry specification's warn-and-ignore, so traces are never silently off when the operator asked for them
   (amended 2026-11-15, L157).
10. **Health:** `/livez` = the process; `/readyz` = config, keys and store. The IdP is not part of
    readiness: MCP requests are validated locally (ADR-0014), so an IdP outage must not drain every
    pod; IdP health is in metrics and `doctor`.
11. **`doctor --json`** with an exit code per check class.
12. **No pprof** unless a flag enables it on the internal listener, bound to localhost.
13. **Docs:** example Prometheus alert rules (IdP error rate, 401 spike, deny-list sync age, refresh
    failures) and a table of which clients propagate trace context.

## Consequences

- The audit schema, metric names and log fields are public interface, changed through deprecation as
  for configuration (ADR-0020).
- Clients that put trace context only in `_meta` join the upstream's trace, not ours.
- Two telemetry libraries (Prometheus client for metrics, OpenTelemetry for traces) while the OTel
  Prometheus exporter is Development.
- Later: OTLP metrics, exemplars, an exact OCSF emitter.

## Considered options

- Parse `_meta` to link our span: rejected; it needs body parsing (ADR-0003).
- HMAC user IDs in logs: rejected; still personal data, adds a secret, breaks Entra log correlation.
- IdP in readiness: rejected; it turns an IdP outage into a full outage.
- autoexport defaults: rejected; they send to localhost without the operator asking.
