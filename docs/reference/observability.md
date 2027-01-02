# Observability reference

Decisions: [ADR-0021](../adr/0021-observability.md). The audit schema, the metric names and the log fields are public
interface; they change only through deprecation ([ADR-0023](../adr/0023-project-governance.md)).

## Where things go

| What | Where | Setting |
|---|---|---|
| Logs and the audit stream | standard error, JSON (`text` for development), UTC; a format or other non-printable character in a logged string (such as U+202E) is written escaped in both formats (`\u202e`; in JSON, JSON's own escape, so the value decodes unchanged); standard output carries only command output such as `--print-config` | `BYWARD_LOG_FORMAT` |
| `/metrics`, `/livez`, `/readyz`, `/doctor/hidden-names`, `/doctor/unserved-names` | the **internal listener**, never the public one | `BYWARD_INTERNAL_LISTEN` (default `127.0.0.1:9090`; empty turns it off) |
| Traces | an OTLP collector you name; **off** unless `OTEL_TRACES_EXPORTER` is set | `OTEL_*` |

In Kubernetes set `BYWARD_INTERNAL_LISTEN=:9090` so the kubelet and Prometheus can reach it, and keep the port
out of the Service that fronts the proxy. Ship the audit stream to a separate system (OWASP ASVS 16.4.3); retention is
yours.

## Audit stream

Every audit record is a log line with `log.type=audit` and `schema_version=1`, so a log pipeline can split it out. It
carries `time`, `level` (`INFO` for success, `WARN` for failure), `msg` (`audit <event>`), `event`, `outcome`
(`success` or `failure`), and the fields below where they apply. No record ever carries a token, secret, code, verifier
or the IdP's `error_description`.

| Field | Meaning |
|---|---|
| `request_id` | The request ID: on error pages, in `/token` error descriptions, in `X-Request-Id`, and sent to Entra as `client-request-id` (Entra's `correlation_id`) |
| `remote_ip` | The client address: the TCP peer, or, when the peer is in `BYWARD_TRUSTED_PROXIES`, the rightmost `X-Forwarded-For` entry that is not a trusted proxy. The request log and the rate limits use the same address |
| `resource` | With a [resources file](../adr/0035-several-protected-resources.md), the protected resource's `name`: on the MCP endpoint's records, on the broker's records from the point it knows the resource (sign-in, consent, `token_issued`, a refresh), on `downstream_token_refused`, and on `process_evicted`, the evicted process's resource. Absent on a record before then (a rate limit, an unknown client, an unknown `resource`, a reused refresh token, which is refused before its grant is read), on `/revoke`, and with the flat settings |
| `client_id` | The MCP client |
| `client_trust` | The client's trust level on the consent page: `verified`, `domain` or `not-verified` (ADR-0008 §8) |
| `user_key` | The IdP user key: `tid:oid` for Entra; for an `oidc` IdP, the value of its subject claim (`BYWARD_OIDC_SUBJECT_CLAIM`, `sub` by default). Personal data (GDPR Recital 26) |
| `grant_id` | The grant (one user's authorization of one client) |
| `grant_origin` | On `token_issued`, where its grant came from when not a sign-in: `id-jag`, an ID-JAG redeemed at `/token` ([ADR-0034](../adr/0034-enterprise-managed-authorization-id-jag.md) §6). Absent for a grant from a sign-in |
| `client_assertion_aud` | On `token_issued`, for a client that authenticated with a `private_key_jwt` client assertion, the form of its `aud`: `issuer` (the issuer alone, as RFC 10070 §4 requires), `token_endpoint` (the token endpoint, alone or in an array) or `issuer_and_token_endpoint` (both). byward accepts the last two until [#1062](https://github.com/byward-dev/byward/issues/1062), and warns once per client on each replica; the client should sign the `issuer` from `/.well-known/oauth-authorization-server` as its only `aud`. Absent for any other client authentication |
| `idp` | The IdP, the `BYWARD_IDP` value: `entra`, `oidc`, `google`, `okta`, `auth0` or `keycloak` |
| `unconfirmed` | `true` when the record names an error that came through the browser, in the IdP's callback, where it can be forged: the IdP may never have said it. On a failed `login` (a user who declined among them) and `consent_silent`; absent otherwise |
| `key_id` | A sealing key ID |
| `host`, `origin` | The rejected `Host` or `Origin` value |
| `reason` | A fixed reason; for `token_rejected` the OAuth error code |
| `epoch` | The store epoch; `store_restored` only |
| `open_streams` | How many open streams the stopped process had; `process_evicted` only, omitted when none |
| `principal_type` | `user`, or `client` for an app-only caller ([app-only callers](../how-to/app-tokens.md)); `mcp_request_handled` only |
| `mcp_method` | In `mcp_request_handled`, the method in the request's body at a gateway resource and at a direct stdio upstream; at a direct HTTP upstream, whose bodies byward does not read for the audit, the `Mcp-Method` header as the client sent it, true or not, absent when it sent none (a 2025-11-25 client). At a stdio upstream or a gateway resource, absent for a request answered before byward read its body as JSON-RPC and for a GET or DELETE, whatever its header says; in `upstream_omitted` and `upstream_request_refused`, the method their rows name |
| `mcp_name` | What the request names, from the body or the `Mcp-Name` header (decoded from its Base64 form, `=?base64?…?=`), whichever `mcp_method` comes from (absent when a stdio upstream's request gives the name twice, or in another case): the tool's name for `tools/call`, the prompt's for `prompts/get`, and for `resources/read` the resource's URI without user information, query, fragment or path parameters, as the logs show a URL (left out when it is no URL with a scheme). Absent for any other method and for a value that does not decode. Redacted when it looks like a secret, and escaped like every logged value; `mcp_request_handled` only |
| `upstream` | In a [gateway resource](../adr/0036-resource-modes.md), the upstream's `name` in the resource: configured, never request data. Absent in direct mode; `mcp_request_handled`, `upstream_omitted`, `upstream_request_refused`, `tool_hidden`, `prompt_hidden`, `resource_hidden`, `tool_name_long`, `downstream_token_refused` and `process_evicted`, the evicted process's upstream |
| `mcp_tool` | In a gateway resource, the tool's name without its upstream's prefix, read from the request's body (`mcp_request_handled`), or the name of a tool the upstream listed (`tool_hidden`, `tool_name_long`). Redacted when it looks like a secret, and escaped like every logged value |
| `mcp_prompt` | As `mcp_tool`, for a prompt: a `prompts/get`'s prompt name without its upstream's prefix (`mcp_request_handled`), or the name of a prompt the upstream listed (`prompt_hidden`) |
| `mcp_resource` | In a gateway resource, a `resources/read`'s URI without its upstream's prefix, shown as `mcp_name` shows a URI (`mcp_request_handled`); or the URI of a resource the upstream listed (`resource_hidden`), cut before any `?`, `#`, `;` or `@` and to 256 bytes. Redacted when it looks like a secret, and escaped like every logged value |
| `permission_rule` | In a gateway resource with tool permissions, the rule that decided an `mcp_request_handled` call: `<upstream>.<kind>[<index>]`, as `a.tools[0]`, the first rule of upstream `a`'s `tools` list that allows it; or `denied` for a call no rule allows. From the resources file, never request data. Absent for an upstream without rules, and in direct mode |
| `assertion_id` | The `jti` of the [identity assertion](identity-assertion.md) sent to an HTTP upstream with the request, never the assertion: an upstream that logs the `jti` can find its own record of the request. Absent for a stdio upstream, without authentication, and when no assertion was sent; `mcp_request_handled` only |
| `status`, `duration_ms`, `error_type` | The status the proxy sent, how long the request took, and why a response was cut off after its headers, as on the [request line](#logs); `mcp_request_handled` only |
| `suppressed` | How many records of the same event and outcome from the same source (the `remote_ip`, or its IPv6 /64) were dropped by the rate limit since the previous one; after the limiter's key table was full, the overflow budget's record, or the first record of the next new key once the table has room, counts records of other sources, events and outcomes instead (below) |

Events from requests whose sender is not authenticated (marked *limited* below) are rate-limited per source address
(IPv6 grouped by /64, as for the OAuth rate limits), event and outcome: 10 per minute for each, then counted and
reported as `suppressed=N` on the next record with the same event and outcome from that source (from the overflow
budget below, when the key table is full). Until the key
table below is full, a source can therefore only crowd out its own records of the same event and outcome: consent
page views never hide consent decisions, and successful registrations never hide refused ones. Senders sharing an
IPv6 /64 share one budget, so `suppressed=N` can count drops from addresses other than the record's `remote_ip`.
Each replica tracks at most 10,000 (source, event, outcome) keys at once, and limits on its own: across N replicas
the total is N times these limits. A sender with a larger block, such as an IPv6 /48, can fill the table. Then, at
most once a minute, keys whose minute has ended are removed, and records with a new key (a new source, or a known
source's new event or outcome) share one overflow budget of 10 per minute. What the overflow budget drops, and the
unreported counts of removed keys, are reported as `suppressed=N` on the overflow budget's next record or, once the
table has room again, on the next new key's first record, so that record's `suppressed` counts other sources, events
and outcomes than its own
([known gap](../security-posture.md#known-gaps)).
Metrics count every event, logged or not.

### Events and OCSF mapping

For SIEMs that use [OCSF](https://schema.ocsf.io) 1.9.0. Fields map as follows: `time` → `time`; `request_id` →
`metadata.correlation_uid`; `user_key` → `user.uid`; `client_id` → `actor.app_uid`; `idp` → `actor.idp.name`;
`remote_ip` → `src_endpoint.ip`; `grant_id` → `session.uid`; `reason` → `status_detail`; `outcome` → `status_id`
(1 Success, 2 Failure); `epoch` (the store epoch, `store_restored` only) → `unmapped.epoch`; `open_streams` (`process_evicted` only) → `unmapped.open_streams`; `denylist_entry` (`authorization_refused` only) → `unmapped.denylist_entry`; `unconfirmed` → `unmapped.unconfirmed`; for
`mcp_request_handled`, `mcp_method` → `api.operation`, `mcp_name` → `resources[].name`, `assertion_id` →
`api.request.uid`, `status` → `api.response.code`, and `principal_type`, `duration_ms` and `error_type` →
`unmapped` (OCSF's `duration` is for aggregate events only). Rows marked *approximate* have no exact OCSF counterpart.

| Event | When | Outcomes | Limited | OCSF class / activity |
|---|---|---|---|---|
| `login` | sign-in through the IdP finished, was declined, failed at the IdP, or arrived with a missing, invalid or expired sign-in state | success, failure | only the state failures | 3002 Authentication / 1 Logon; `auth_protocol_id` 6 (OAuth 2.0) |
| `access_denied` | the access gate refused a signed-in user, at sign-in or on a refresh (`reason` = the rule: `tenant`, `role`, `group`, `groups_unavailable`, `email_domain` or `hosted_domain`) | failure | no | 3003 Authorize Session / 99 Other |
| `token_issued` | `/token` issued an access token, from an authorization code, a refresh token or an ID-JAG (`grant_origin`) | success | no | 3002 Authentication / 4 Service Ticket Request |
| `token_rejected` | `/token` or `/revoke` refused a request (`reason` = OAuth error code) | failure | yes | 3002 Authentication / 4 Service Ticket Request |
| `access_token_rejected` | an MCP request carried an invalid or expired access token (`reason` = `invalid` or `expired`); a missing token is the normal start of sign-in and is not an event | failure | yes | 3002 Authentication / 99 Other (*approximate*) |
| `grant_revoked` | a grant was revoked: its authorization code or refresh token was reused, a code was redeemed with the wrong binding, the client revoked a token (`/revoke`), a refresh found the IdP session ended or the user no longer allowed, a client refused at lookup (its metadata document now refused, or its CIMD client ID on the denylist) refreshed, redeemed a code or asked `/revoke`, a refresh or code redemption came from an app denied by a redirect host, the user's oldest sign-in grant was ended past the cap of live sign-in grants per user (`user_key` set), or the operator ran `revoke-user` (`user_key` set) or `revoke-all`; or its refresh token was rotated too often; `reason` is one of the [values below](#grant_revoked-reasons). A `failure` is a [revocation the store failed to save](#a-revocation-the-store-failed-to-save) | success, failure | no | 3002 Authentication / 2 Logoff; `disposition_id` 24 Access Revoked |
| `client_registered` | a static client was loaded at startup (`reason` = `static`), or `/register` answered: success with `reason` = `dcr` and the new `client_id`, or failure with `reason` = `invalid_redirect_uri`, `invalid_client_metadata`, `full`, `unavailable` or `rate_limited` ([DCR](../how-to/dcr.md)) | success, failure | only `/register` | 3001 Account Change / 1 Create (*approximate*) |
| `client_evicted` | a client registration never used was deleted at the cap of 10,000 to make room for a new one ([DCR](../how-to/dcr.md#watching-it)): `client_id` is the deleted registration's, `remote_ip` the address of the request that registered the new one | success | yes | 3001 Account Change / 6 Delete (*approximate*) |
| `key_loaded` | a sealing key was loaded at startup (`reason` = `signing` or `verification`) | success | no | 6002 Application Lifecycle / 3 Start (*approximate*) |
| `host_rejected` | a request named a `Host` outside the allowlist (421) | failure | yes | 4002 HTTP Activity; `disposition_id` 2 Blocked |
| `origin_rejected` | a request sent an `Origin` outside the allowlist (403) | failure | yes | 4002 HTTP Activity; `disposition_id` 2 Blocked |
| `consent_shown` | the consent page was shown, before the IdP sign-in (the user is not known yet) | success | yes | 3003 Authorize Session / 99 Other (*approximate*) |
| `consent_granted` | the user allowed the client on the consent page | success | yes | 3003 Authorize Session / 99 Other (*approximate*) |
| `consent_denied` | the user denied the client on the consent page (`reason` fixed) | failure | yes | 3003 Authorize Session / 99 Other (*approximate*) |
| `consent_remembered` | a sign-in skipped the consent page on a remembered consent (ADR-0010 §3): success after the callback confirmed it for the user who signed in (`user_key`, `grant_id`, `client_trust`); failure when it did not hold and the page was shown instead (`reason` = `user_mismatch`: someone else signed in than the hint cookie named; `not_remembered`: the consent was forgotten, expired or the client is no longer trusted) | success, failure | no | 3003 Authorize Session / 99 Other (*approximate*) |
| `consent_silent` | a `prompt=none` request could not finish without the user, so the client got an OAuth error at its redirect URI instead of a page (`reason` = the error sent: `consent_required`, `login_required`, `temporarily_unavailable`, `server_error`, or the IdP's own `login_required`, `interaction_required`, `consent_required`, `account_selection_required`; `client_trust` when refused by `/authorize`'s own checks). An access-gate denial is audited as `access_denied`, not here | failure | no | 3003 Authorize Session / 99 Other (*approximate*) |
| `authorization_refused` | `/authorize` refused an authorization request, or `/consent` a consent answer, by its own checks. `reason` is the class. At `/authorize`: `unknown_client`; `client_denied`, a CIMD client ID on `BYWARD_CLIENT_DENYLIST`, with `denylist_entry` the operator's entry that matched (the denylist matches an ID up to spelling, so the ID as sent is not recorded); `metadata_refused`; `redirect_uri`; or the OAuth error code redirected to the client, `unsupported_response_type`, `invalid_request`, `invalid_target` or `invalid_scope`, with `pkce` for its missing or malformed S256 challenge. At `/consent`: `origin`, an answer not from the consent page, with `origin` as `origin_rejected` records it (`multiple` when sent more than once, absent when missing); `invalid_request`; `expired`; `invalid_flow`, a consent flow that does not open (tampered with or not this proxy's; the browser sees the same page as for `expired`); `binding`, an answer from another browser than the page's; `answered`, a page answered again differently; the client and redirect URI checks above; `too_soon`, an Allow within a second of the page, which shows the page again rather than refusing the request (a click that lands before the user could read the page); and `unconfirmed`, an Allow without the page's confirmation box ticked, which also shows the page again (#1178). `client_id` and `client_trust` once the client is known; never the client ID as sent for an unknown client, nor a code, state, PKCE value or token. Refusals another event already records are not repeated: `rate_limited`, `consent_silent`. All reasons from one source share the event's budget: a burst of one can hide another, and the next record says how many were dropped (`suppressed`) | failure | yes | 3003 Authorize Session / 99 Other (*approximate*) |
| `rate_limited` | an OAuth endpoint refused a request over the client address's budget (`reason` = the endpoint; [rate limits](rate-limits.md)) | failure | yes | 4002 HTTP Activity; `disposition_id` 2 Blocked |
| `store_restored` | the store was found restored from an older copy, so a new `epoch` began and refresh tokens issued before it are refused: those users sign in again (ADR-0007 §9). SQLite finds it at startup (`reason` `restored from an older copy`); with PostgreSQL, one replica finds it while running (`restored from an older copy, found while running`); `byward store new-epoch` records `operator new-epoch` | success | no | 6002 Application Lifecycle / 99 Other (*approximate*) |
| `rate_limit_degraded` | with the PostgreSQL store, the per-address budget the replicas share did not answer within 200 ms (`reason` = `timeout`) or failed (`unavailable`), so this replica decided by its own budget ([rate limits](rate-limits.md#several-replicas)); at most one a minute per replica, while `byward_rate_limit_degraded_total` counts every such request | failure | no | 6002 Application Lifecycle / 99 Other (*approximate*) |
| `session_rejected` | a signed-in user presented an `Mcp-Session-Id` that is not theirs: sealed for another user, upstream or resource, not issued by this proxy, tampered with, or expired (`reason` fixed); the client gets 404 and starts a new session | failure | no | 3003 Authorize Session / 99 Other (*approximate*) |
| `process_evicted` | an idle stdio upstream process, or one held only by quiet streams, was stopped so another could start under `BYWARD_STDIO_MAX_PROCESSES_PER_USER` (`reason` `user_cap`, the user's own process) a resource's `stdio-max-processes-per-resource` (`reason` `resource_cap`, any user's process of that resource) or `BYWARD_STDIO_MAX_PROCESSES` (`reason` `upstream_cap`, any user's); `user_key` is the evicted process's user, whose session ends and whose client starts a new one; `open_streams`, present when it is above 0, is how many streams the stop ended (the process had seen no traffic for `BYWARD_STDIO_STREAM_IDLE_TIMEOUT`) | success | no | 6002 Application Lifecycle / 4 Stop (*approximate*) |
| `app_token_accepted` | an app-only caller's Entra token was first used at the MCP endpoint ([app-only callers](../how-to/app-tokens.md)): once per token (its `uti`), with the service principal as `user_key` (`tid:oid`) and its application ID as `client_id`; while 10,000 tokens are tracked, each request with an untracked token is recorded | success | no | 3002 Authentication / 1 Logon (*approximate*) |
| `app_token_rejected` | an MCP request carried an app-only token that was refused (`reason` = `expired`, `invalid`, `delegated` (a user's token), `keys_unavailable` (the tenant's keys could not be fetched), `too_old` (issued 29 hours ago or more, though not expired), `too_long` (over 16 KiB, refused unread), `revoked` (`revoke-user` or `revoke-all`), `deny_list_stale`, or `denied_role`, `denied_client`, `denied_tenant` (the app gate, answered with 403)); `user_key` and `client_id` only once the token passed every check of its own (the `denied_*`, `too_old`, `revoked` and `deny_list_stale` reasons) | failure | yes | 3002 Authentication / 1 Logon (*approximate*) |
| `downstream_token_refused` | The IdP refused the exchange (Entra's On-Behalf-Of, or an OIDC IdP's token exchange, ADR-0033) for a signed-in user's MCP request, for a stdio process's ask on its token socket, which has no request and so no `request_id` or `remote_ip`, or for the `GET` a gateway resource holds in a 2025-11-25 upstream's session, which has no `request_id` and the `remote_ip` of the request that opened the session (`reason` `consent_required`, `interaction_required`, `unavailable` or `failed`; `unavailable` also when byward's own time limit cut the exchange short, such as a gateway resource's for a list; a refused client credential is `failed`, for Entra since v0.6.0); the client gets an answer it can show, never a 401 or 403, and with `consent_required` the error log carries `admin_consent_url` for Entra (ADR-0017 §5) | failure | no | 3003 Authorize Session / 99 Other (*approximate*) |
| `mcp_request_handled` | the proxy answered an MCP request that authentication admitted, whatever the answer: relayed, refused by the upstream, timed out, refused by the proxy (a body too large, too many requests at once), or cut off (`status` 499, or `error_type`). One record per request, written when it ends, for the methods `BYWARD_AUDIT_MCP_METHODS` lists (`all` by default; `none` turns it off): who sent it (`user_key`, `client_id`, `principal_type`, `grant_id`, `idp`; none without authentication), what it asks (`mcp_method`, `mcp_name`), `assertion_id`, `status` and `duration_ms`. Neither a tool's arguments nor its result is in it, and a JSON-RPC error inside a 200 is a success, except for the requests that carry a `reason` (below): they are failures with `status` 200, so alert on `outcome`, not on `status`. In a gateway resource, a 2026-07-28 upstream's JSON-RPC error that a 2026-07-28 client gets with 400 or 404 is a failure with no `reason`; a 2025-11-25 client gets it, or byward's message in its place, with 200, which is a success (#1366). A call whose 2025-11-25 upstream asked for input in its result is a success here too: `upstream_request_refused` records the refusal (#1389). At a direct HTTP upstream, `mcp_method` and `mcp_name` are what the client's headers claim: the proxy does not compare them with the body (ADR-0004 §3), though the upstream may refuse a mismatch itself. So with a method list, a client that leaves the header out or falsifies it gets no record there; `all` records every request. At a direct stdio upstream and in a gateway resource they come from the body alone (ADR-0021 §3, ADR-0036 §15), so a client's headers can neither evade a list nor add a record. A request answered before byward read its body as JSON-RPC (too large, too many requests at once, not JSON), or a GET or DELETE, has neither: `all` records it without them, and a list leaves it out. In a gateway resource, the record adds `upstream` and `mcp_tool`, `mcp_prompt` or `mcp_resource` for a `tools/call`, `prompts/get` or `resources/read` routed to one upstream. A list asks every upstream, each with its own identity assertion, so its record has no `assertion_id`. A call to a name the caller's catalogue lacks is a failure with `reason` `unknown_tool`, `unknown_prompt` or `unknown_resource`. With [tool permissions](settings.md#resources-file), a routed call's record adds `permission_rule`, the rule that allowed it; a call to a name the upstream serves but no rule allows the caller gets the same answer as an unknown name, and its record is a failure with `reason` `refused_tool`, `refused_prompt` or `refused_resource`, `upstream`, the name, and `permission_rule` `denied` (ADR-0036 §15). A call whose `requestState` of byward's resumes nothing gets `-32602` and a record that is a failure with `reason` `request_state_unreadable` (tampered with, sealed by another key, or another gateway resource's), `request_state_other_caller` (another caller's), `request_state_other_tool` (another tool's, prompt's or resource's, or another method's) or `request_state_expired` (spent, past its park time, or held by no call); it gives `mcp_method` and `mcp_name` as the client sent them, but no `upstream`, routed name or `permission_rule`, as the call reached no upstream (#1184). A call answered that its upstream is temporarily unavailable is a failure too, with `status` 200 and `reason` `upstream_unavailable` (the upstream failed the call, or was already left out of the caller's list, so the call was not sent) or `busy` (byward's own cap refused the call or that list, before the upstream saw it); the record keeps `upstream`, the routed name and `permission_rule`. A call that waits for its client's answer has the reason `upstream_unavailable` too when its upstream fails it after that answer, unless its stdio process exited (`upstream_exited`), or when byward could not park it, record in the store that it was answered, pass the answer to the replica holding it, or read what that replica sent back: the warning in the log says which; with several replicas, it may be in the log of the replica that held the call. A replica that shuts down while it finishes such a call for another one makes it a failure with `upstream_unavailable` too, though the upstream was healthy: a rolling restart can cause a few. A request byward answers for its upstream, mostly with `status` 200, is a failure in either mode (#1261) with the `reason` `upstream_refused` (the upstream answered it 401 or 403, even with a JSON-RPC answer of its own that byward relays), `upstream_timeout` (the upstream did not answer it in time), `upstream_exited` (its stdio process exited while the request waited for its answer; in direct mode, a process that exits on the client's `initialize` before it writes anything, or before it answers byward's `server/discover` probe, gives a 502 and a failure with no `reason`) or `downstream_token_refused` (byward got no downstream token for it and did not relay it; `downstream_token_refused`, the event, says why). In a gateway resource only the call's own request gives it one of these: a list that leaves such an upstream out stays a success, with an `upstream_omitted` record, and a call whose upstream fails its list or the session it needs so has the reason `upstream_unavailable`, or `unknown_*` when byward has no earlier list of that upstream for the caller, as when it refused the caller from the start. A request that its client ended, with a DELETE of its session too, or that byward's shutdown ended, is no failure. An item a permission hides from a list has no record of its own. A request refused by authentication is recorded as `access_token_rejected` or `app_token_rejected` instead, never twice | success, failure (`status` 400 or more, but for a request its client left, 499, or the proxy's shutdown ended, 503: as on the [request line](#logs), neither is a failure; and any `status` with a `reason`: `upstream_refused`, `upstream_timeout`, `upstream_exited` or `downstream_token_refused`, and, in a gateway resource, `unknown_*`, `refused_*`, `request_state_*`, `upstream_unavailable` or `busy`) | no | 6003 API Activity / 99 Other |
| `upstream_omitted` | a [gateway resource](../adr/0036-resource-modes.md) left an upstream out of a caller's tools, prompts or resources list (ADR-0036 §5), with `resource`, `upstream`, `mcp_method` (the list's: `tools/list`, `prompts/list` or `resources/list`) and `reason`: `timeout` (its list took longer than 10 s), `unavailable` (unreachable, an HTTP error, but for the JSON-RPC errors MCP gives that status (`-32020`, `-32021` and `-32602` with 400, `-32601` with 404), a refusal of the protocol version byward sent (`-32022`), no JSON-RPC answer, no answer to the probe that tells a 2025-11-25 upstream from a 2026-07-28 one, or a 2025-11-25 session that would not open), `error` (a JSON-RPC error, or a bug in byward, logged as `panic`; one met while asking the upstream or reading a 2025-11-25 upstream's answer is `unavailable`, with the same `panic` line), `invalid` (not a list of the kind asked for), `over_bound` (over 4 MiB, 1000 items or 100 pages) or `busy` (byward's own cap refused the list before the upstream saw it: the upstream's 64 requests in flight, or a full stdio process cap; `unavailable` is the upstream's own failure). The reason is the class, never the upstream's text; the warning log line gives the detail. The list says it is partial (`ttlMs` 0), and a call to one of that upstream's tools gets a tool result with `isError`, and a `prompts/get` or `resources/read` of its prompts or resources a JSON-RPC internal error (`-32603`). An upstream that answers a list with method not found (`-32601`) has none of that kind, each being an optional capability: it is not left out | failure | no | 6003 API Activity / 99 Other |
| `upstream_request_refused` | a [gateway resource](../adr/0036-resource-modes.md) refused a request a 2025-11-25 upstream sent during a call, or on its session's `GET` stream, or a result of such an upstream that asks the client for input (ADR-0036 §3 as amended), with `resource`, `upstream`, `user_key`, `mcp_method` (`elicitation/create`, `sampling/createMessage` or `roots/list`; absent for any other method, whose name is the upstream's text, and for an ask in a result) and `reason`: `not_declared` (an elicitation byward can't bring to the client: for example, the client declared no form elicitation, the upstream asked in URL mode, or a 2025-11-25 client's session with that upstream is not a sealed one; without `mcp_method`, the upstream, which speaks an older protocol version, asked in a call's result, a way byward doesn't carry, whatever the client declared: the client gets an answer that the call failed, or a list without that upstream, which `upstream_omitted` then records too with the reason `error`; a WARN line names the members, new in v0.11), `park_cap` (an elicitation past its caller's 16 parked calls on that upstream, also logged at WARN), `no_call` (an elicitation on the session's `GET` stream, which no call waits on, also logged at WARN), `ambiguous` (new in v0.10: a request during a call that gives its method, its ID, its `params` or its mode twice, or in another case, so the client could read another request than byward does: `-32600`, and no `mcp_method`) or `unsupported` (sampling, roots, or another method: `-32601`). A `ping` is answered, not refused. A refusal on the `GET` stream has no `remote_ip` or `request_id`: no client request is behind it | failure | no | 6003 API Activity / 99 Other |
| `tool_hidden` | a gateway resource hides an upstream's tool whose prefixed name is not a valid tool name: over 128 characters, or outside `A-Z a-z 0-9 _ . -` (ADR-0036 §6). Once per upstream and tool on each replica, when a list first holds it, for the first 1000 hidden names of each upstream of a gateway resource on a replica, and one more (no further records past them), with `resource`, `upstream` and `mcp_tool` (cut to 256 bytes); no request, so no `request_id` or `remote_ip`. A call to the hidden name is unknown (`-32602`) | success | no | 6003 API Activity / 99 Other |
| `prompt_hidden` | as `tool_hidden`, for a prompt whose prefixed name is not a valid tool name, with `mcp_prompt` (cut to 256 bytes). A `prompts/get` of the hidden name is unknown (`-32602`) | success | no | 6003 API Activity / 99 Other |
| `resource_hidden` | as `tool_hidden`, for a resource whose own URI is not an absolute URI (ADR-0036 §6: the spec has servers validate every resource URI), with `mcp_resource`. A `resources/read` of the hidden URI is unknown (`-32602` "Resource not found") | success | no | 6003 API Activity / 99 Other |
| `tool_name_long` | a gateway resource lists an upstream's tool whose prefixed name is over 64 characters, a tool group's name limit, which some clients refuse (ADR-0036 §23). The tool stays listed. Once per upstream and tool on each replica, when a caller's list first holds it, so a tool every caller is refused never gives one, for the first 1000 such tools of each upstream of a gateway resource on a replica, and one more (no further records past them); with `resource`, `upstream` and `mcp_tool` (cut to 256 bytes); no request, so no `request_id` or `remote_ip` | success | no | 6003 API Activity / 99 Other |

Not emitted: a key rotation as such. Keys are read at startup, and each one loaded is a `key_loaded` record.

### `grant_revoked` reasons

| `reason` | Why |
|---|---|
| `authorization code reused; grant revoked` | an authorization code was presented a second time |
| `authorization code redeemed with the wrong binding; grant revoked` | a code was redeemed with another client, redirect URI or PKCE verifier |
| `refresh token reused; grant revoked` | a rotated refresh token was presented after its grace period |
| `refresh token rotated too often; grant revoked` | a refresh found 50,000 rotated refresh tokens of the grant that had not idled out ([ADR-0006, amendment 2027-01-01](../adr/0006-token-model.md#amendment-2027-01-01-failed-revocations-are-retried-and-rotations-per-grant-are-capped-1319)). At the default settings that takes a refresh about every 24 seconds for the whole 14 days of the idle lifetime. Clients that refresh as their tokens expire don't get near it; look at what this `client_id` does |
| `the client revoked a token (RFC 7009)` | the client called `/revoke` |
| `client metadata no longer valid` | a refresh, a code redemption or a `/revoke` request came from a CIMD client whose metadata document is now refused |
| `client on the operator's denylist; grant revoked` | a refresh or a code redemption came from an app on `BYWARD_CLIENT_DENYLIST`, by its CIMD client ID or a redirect host, or a `/revoke` request from a denied CIMD client ID ([one app](../how-to/revoke-access.md#one-app)) |
| `the grant holds no usable IdP refresh token; grant revoked` | a refresh found no IdP refresh token to use |
| `the IdP ended the session; grant revoked` | the IdP refused the refresh: the user's session there is over |
| `the IdP returned no ID token on refresh; grant revoked` | the IdP's refresh answer had no ID token, so the user could not be checked again |
| `the IdP returned another user on refresh; grant revoked` | the refreshed ID token named another subject or issuer |
| `the access gate refused the user on refresh; grant revoked` | the user no longer passes the access gate |
| `operator revoke-user` | `byward revoke-user`; `user_key` names the user. Written by the command and by each running proxy ([where](../how-to/revoke-access.md#where-an-operator-revocation-is-recorded)) |
| `grant_cap` | the user's client redeemed a code past the cap of 100 live redeemed sign-in grants per user, or the user signed in past the cap of 20 unredeemed ones, and this, their oldest of that kind, was ended ([amendment 2026-12-27](../adr/0006-token-model.md#amendment-2026-12-27-unredeemed-sign-ins-capped-apart-and-at-most-5-login-cookies-1179)) ([ADR-0006, amendment 2026-12-18](../adr/0006-token-model.md#amendment-2026-12-18-a-cap-of-100-live-sign-in-grants-per-user-1075)). `user_key` names the user; the user's consents stay |
| `operator revoke-all` | `byward revoke-all`. Written by the command and by each running proxy ([where](../how-to/revoke-access.md#where-an-operator-revocation-is-recorded)) |

### A revocation the store failed to save

byward decides most revocations itself, after a token reuse for example. When the store fails one, the record has the
outcome `failure` and the same `reason`. This replica refuses the grant's access tokens at once and tries
the store again every 5 s. Until that works:

- other replicas accept the grant;
- this replica still refreshes it, if the store can save that, though it refuses the new access token too;
- a consent the user chose to remember for this client still skips the consent page.

What follows in the log and the audit stream:

- **Once a retry works,** a second record has the outcome `success` and the same `reason`, `client_id` and `grant_id`. It has
  no `request_id` or `remote_ip`; the first record has them.
- **When the grant is gone by the retry,** no `success` follows, only the log line `a revocation that failed before
  needs no retry: the grant is gone`. byward can't tell why it's gone: another replica revoked it and
  recorded that, this replica's failed write had taken effect after all, or the grant expired.
- **When no `success` and no such line follows,** the store still fails, the replica stopped before it was back (an error
  line, `stopping with revocations the store never saved`, gives the number), or 10,000 revocations were already waiting, and
  the error line for this one ends with `not trying this one again`. End the user's grants with
  [`byward revoke-user`](../how-to/revoke-access.md).

So count revocations by `success`, and alert on token reuse whatever the outcome. When a client's own
`/revoke` fails, it gets 503, no record is written and byward doesn't retry: the client does. The exception is a client refused at
lookup, whose `/revoke` gets 401: byward revokes that grant itself, so a failure is recorded and retried as above.

## Metrics

Prometheus text format at `/metrics` on the internal listener. Histogram buckets are fixed: 0.05, 0.1, 0.25, 0.5, 1,
2.5, 5 and 10 seconds. Label values come from fixed sets: never a user, client, tool or raw path.

With a [resources file](../adr/0035-several-protected-resources.md), `byward_http_request_duration_seconds`,
`byward_upstream_in_flight`, `byward_upstream_busy_total`, `byward_upstream_refusals_total` and
`byward_downstream_tokens_total` also carry `resource`, the resource's `name` (empty on a route that is no
resource's MCP endpoint), and both refusal series of every resource are exported at 0 from the start. The flat
settings define no `resource` label, so their series stay as they were. When the resources file has a
[gateway resource](../adr/0036-resource-modes.md), the four upstream metrics, `byward_gateway_upstream_omitted_total` and `byward_gateway_upstream_request_refused_total` also carry `upstream`, the upstream's
`name` in its gateway resource (empty for a resource in direct mode, and for a gateway resource's own streams in
`byward_upstream_in_flight` and `byward_upstream_busy_total`), and both refusal series of every upstream
are exported at 0 from the start.

| Metric | Type | Labels |
|---|---|---|
| `byward_http_request_duration_seconds` | histogram | `route`: the matched route pattern (`/mcp` or your public path, `/authorize`, `/consent`, `/assets/page.css`, `/callback/{idp}`, `/token`, `/revoke`, `/register`, the `/.well-known/…` metadata paths, `GET /.well-known/jwks.json`) or `other`; `status_class` (`2xx` …); `error_type`, empty unless the response was [cut off after its headers](#a-stream-cut-off-after-its-headers) (`client_closed`, `shutdown`, `upstream_aborted`) |
| `byward_idp_request_duration_seconds` | histogram | `idp`, `operation` (`authorize`, `callback`, `refresh`), `outcome` (`success`, `rejected`, `unavailable`, or `unconfirmed`: an error in the callback, which the browser brought and can forge) |
| `byward_upstream_in_flight` | gauge | `kind` (`request`, `stream`) |
| `byward_upstream_busy_total` | counter | `kind`: requests refused with 503 because an admission cap was full |
| `byward_upstream_refusals_total` | counter | `status` (`401`, `403`): relayed requests the HTTP upstream refused ([ADR-0025](../adr/0025-upstream-refusal.md)); both are exported at 0 from the start |
| `byward_gateway_upstream_omitted_total` | counter | `reason` (`timeout`, `unavailable`, `error`, `invalid`, `over_bound`, `busy`): upstreams a gateway resource left out of a caller's tools, prompts or resources list, as `upstream_omitted` records them |
| `byward_gateway_listener_contended_total` | counter | none: GETs a gateway resource's 2025-11-25 upstream refused with 409 because another replica holds that session's GET stream ([ADR-0036 §3](../adr/0036-resource-modes.md)). The replica asks again every 30 s and takes over when that GET ends; it logs these only at debug. One per session and replica every 30 s is expected with several replicas |
| `byward_gateway_upstream_request_refused_total` | counter | `reason` (`not_declared`, `park_cap`, `no_call`, `ambiguous`, `unsupported`): requests a 2025-11-25 upstream sent during a call or on a session's `GET` stream that a gateway resource refused, and its results that ask for input, as `upstream_request_refused` records them |
| `byward_audit_events_total` | counter | `event`, `outcome`: every audit event, including rate-limited ones |
| `byward_rate_limited_total` | counter | `endpoint`: OAuth requests refused with 429 (or a `temporarily_unavailable` redirect) over a client address's budget |
| `byward_rate_limit_degraded_total` | counter | `endpoint`: OAuth requests this replica decided by its own budget alone, because the budget the replicas share in the PostgreSQL store did not answer within 200 ms or failed ([rate limits](rate-limits.md#several-replicas)) |
| `byward_cimd_fetches_total` | counter | `outcome`: Client ID Metadata Document fetches: `ok`, `invalid`, `refused` (non-public address, a 4xx other than 403, 408 and 429, redirect, too large), `unavailable` (network, timeout, 5xx, 403, 408, 429), `rate_limited` (not fetched: the URL was tried less than 10 s ago, or its site had its fetches this minute: 60 for documents byward doesn't hold, 600 for those it holds), `busy` (16 fetches already in flight, or 2 from the document host's site, its registrable domain or IP address; a busy lookup does not delay the next one) |
| `byward_grants_evicted_total` | counter | none: sign-in grants ended by the caps of 100 live redeemed and 20 unredeemed sign-in grants per user, oldest first ([ADR-0006, amendment 2026-12-18](../adr/0006-token-model.md#amendment-2026-12-18-a-cap-of-100-live-sign-in-grants-per-user-1075)); each is also a `grant_revoked` event with `reason` `grant_cap`. Exported at 0 from the start |
| `byward_dcr_registrations_total` | counter | `outcome`: `/register` answers: `registered`, `invalid_redirect_uri`, `invalid_client_metadata`, `full` (the cap), `unavailable` (store failure), `rate_limited`. With `BYWARD_DCR` on, each is exported at 0 from the start |
| `byward_dcr_registrations_evicted_total` | counter | none: client registrations never used, deleted at the cap of 10,000 to make room for a new one ([ADR-0008](../adr/0008-client-registration.md) §3); each is also a `client_evicted` event. Exported at 0 from the start |
| `byward_consent_total` | counter | `trust` (`verified`, `domain`, `not-verified`), `outcome`: `shown` (the page), `granted`, `denied`, `remembered` (a sign-in that skipped the page, confirmed after the callback), `silent_refused` (a `prompt=none` request answered with an error; trust empty when refused after the IdP) |
| `byward_client_assertion_aud_total` | counter | `form` (`issuer`, `token_endpoint`, `issuer_and_token_endpoint`): accepted `private_key_jwt` client assertions at `/token` and `/revoke` by the form of their `aud`, as `client_assertion_aud` names it. Any form but `issuer` is accepted until byward enforces RFC 10070 ([#1062](https://github.com/byward-dev/byward/issues/1062)); a rising count of the other two names clients to update first |
| `byward_app_tokens_total` | counter | `outcome`: every app-only token at the MCP endpoint: `accepted`, or the `app_token_rejected` reasons |
| `byward_downstream_tokens_total` | counter | `outcome`: downstream tokens (On-Behalf-Of or token exchange) for upstream requests and stdio processes' asks: `cached`, `issued`, `consent_required`, `interaction_required`, `unavailable`, `failed`; for a stdio process also `no_user` (an app-only caller) and `sign_in_expired` (ADR-0017). The IdP refusing byward's own client credential is `failed`, with the `credential_rejected` alert, for both exchange kinds; Entra's On-Behalf-Of counted it as `unavailable` before v0.6.0 (#755) |
| `byward_idp_alerts_total` | counter | `idp`, `operation` (`authorize`, `callback`, `refresh`, `on_behalf_of`), `reason`: IdP errors that will not clear without the operator: `credential_rejected` (the IdP refuses the proxy's client credential or client ID, the exchange client's included: `invalid_client` or `unauthorized_client` from the token endpoint, Auth0's `access_denied` with 401, an expired secret, an unregistered app), `credential_unusable` (the proxy could not build its credential: an unreadable certificate, key or federated token file), `protocol` (the IdP answered against the protocol, such as a success without tokens). Every series is exported at 0 from the start (`on_behalf_of`, which labels the token exchange too, only with downstream tokens on), so `increase()` sees the first one. Alert on any increase |
| `byward_build_info` | gauge | `version`, `go_version`; always 1 |
| `byward_stdio_processes` | gauge | none; live stdio upstream processes, starting and stopping ones included (only with a stdio upstream) |

Plus the standard `go_*` and `process_*` collectors. There is no metric for the deny list's sync age
or for store errors: a store that fails turns `/readyz` to 503 (below) and is logged.

Example alert rules (what to do when each fires: [respond to alerts](../how-to/respond-to-alerts.md)):

```yaml
groups:
  - name: byward
    rules:
      - alert: BywardIdPUnavailable
        expr: sum(rate(byward_idp_request_duration_seconds_count{outcome="unavailable"}[5m])) > 0
        for: 10m
      - alert: BywardIdPNeedsTheOperator
        expr: sum by (idp, reason) (increase(byward_idp_alerts_total[5m])) > 0
      - alert: BywardRejectedTokenSpike
        expr: sum(rate(byward_audit_events_total{event="access_token_rejected"}[5m])) > 1
        for: 10m
      - alert: BywardUpstreamBusy
        expr: sum(rate(byward_upstream_busy_total[5m])) > 0
        for: 5m
      - alert: BywardUpstreamRefusing
        expr: sum by (status) (increase(byward_upstream_refusals_total[5m])) > 0
      - alert: BywardRegistrationsFull
        expr: sum(increase(byward_dcr_registrations_evicted_total[5m])) > 0 or sum(increase(byward_dcr_registrations_total{outcome="full"}[5m])) > 0
```

## Health

| Probe | Meaning | 503 when |
|---|---|---|
| `GET /livez` | the process is serving | never (if it does not answer, restart it) |
| `GET /readyz` | ready for traffic: configuration loaded, a signing key present, the store reachable | a check fails, or the proxy is shutting down (`"draining":"fail"`) |

The body is JSON, e.g. `{"status":"ok","checks":{"keys":"ok","store":"ok"}}`. Check errors go to the log, not the body.

| Check | Fails when | Fix |
|---|---|---|
| `keys` | no sealing key signs | add a key to `BYWARD_KEYS_DIR` ([sealing keys](../how-to/sealing-keys.md)) |
| `store` | the store does not answer a ping | the SQLite state directory or the PostgreSQL database; the log names the error |
| `draining` | the proxy is shutting down | none: it is stopping |
**The IdP is not part of readiness:** MCP requests are validated locally, so an IdP outage must not take every replica
out of service. Watch IdP health in `byward_idp_request_duration_seconds{outcome="unavailable"}`.

## Traces

Off unless `OTEL_TRACES_EXPORTER` is set (`none` also means off). The proxy never connects anywhere for telemetry by
default; the OpenTelemetry SDK would otherwise send to `localhost:4318`. When on, configure the exporter with the
standard variables, e.g. `OTEL_TRACES_EXPORTER=otlp`, `OTEL_EXPORTER_OTLP_ENDPOINT=https://collector:4318`,
`OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`.

- A client key for the collector (`OTEL_EXPORTER_OTLP_CLIENT_KEY` or `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY`) is a
  secret file: with `OTEL_TRACES_EXPORTER=otlp`, the proxy refuses to start when it is missing or its group or others
  can read it, unless it is on a read-only mount, and a stdio upstream process may not reach it
  ([secret files](../how-to/harden-a-deployment.md#sealing-keys-and-secret-files)).

- OpenTelemetry's own errors, such as a failed export, are logged at warn level as `tracing error`, not printed to
  stderr. Through an [environment proxy](../how-to/harden-a-deployment.md#protect-the-upstream-hop) whose setting Go misread, the error is a
  fixed cause that never quotes the address Go dialled. An `OTEL_*` setting the exporter rejects is logged the same
  way, by what was being parsed (e.g. `parse headers`, `parse url`), never by its value: a header can be a
  credential and an endpoint can carry userinfo. An SDK setting it rejects is logged by its name (e.g.
  `invalid OTEL_RESOURCE_ATTRIBUTES`, `invalid OTEL_TRACES_SAMPLER or OTEL_TRACES_SAMPLER_ARG`), never by its
  value. From v0.11 a failed export is logged with its cause, such as the HTTP status or gRPC code, and the
  collector's scheme and host where the exporter names it: never the endpoint's path, nor what the collector or an environment proxy answered. One exception, a [known gap](../security-posture.md#known-gaps): a span limit setting such as
  `OTEL_ATTRIBUTE_COUNT_LIMIT` that is not a number is printed to stderr with its value at start, even with tracing
  off.
- One server span per request, named `<METHOD> <route pattern>` (e.g. `POST /mcp`), continuing an inbound
  `traceparent` header. A method other than RFC 9110's, `PATCH` and `QUERY` is recorded as `_OTHER` in
  `http.request.method`, and the span is named `HTTP <route pattern>`, as the
  [HTTP span conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/) require; the method a client
  sent can hold a secret, so `http.request.method_original` is not set. It records `http.response.status_code`, and
  its status is `Error` for a 5xx. A response
  [cut off after its headers](#a-stream-cut-off-after-its-headers) also records why as `error.type`.
- A client's `traceparent` sets the trace ID of its request's span and, by default, whether the span is recorded: the
  SDK's default sampler (`parentbased_always_on`) follows the caller's choice. Set `OTEL_TRACES_SAMPLER=always_on` to
  record every request whatever the client sends; `traceidratio` with a ratio between 0 and 1 decides by the trace ID, which is still the client's.
  Traces are not a security record: the [audit stream](#audit-stream) does not depend on them.
- `traceparent` toward the upstream is our span's; with tracing off an inbound `traceparent` passes through unchanged.
- The MCP body, including `params._meta`, is never read or changed. A client that puts trace context only in `_meta`
  joins the upstream's trace, not ours.
- `baggage` is not propagated (it can carry user data). No MCP span attributes while those conventions are
  Development.

| Client (2026-11-06) | Sends trace context |
|---|---|
| Claude Code | `traceparent` header, when its beta tracing is on |
| Python SDK, VS Code with Copilot (opt-in) | in `params._meta` |
| TypeScript SDK, go-sdk, MCP Inspector, Gemini CLI | none |

## Logs

One JSON line per request: `request_id`, `method`, `path` (never the query string), `status`, `duration_ms`,
`remote_ip`, and the `Mcp-Method` header value as `mcp_method`. Attribute keys are allowlisted; whole header maps,
bodies, tokens and secrets are never logged, and a value shaped like a credential is redacted as a
whole: a Bearer or Basic credential, a JWT, a GitHub or Slack token, one of byward's own access tokens,
authorization codes or refresh tokens, or a connection string with a password. The names of
byward's cookies and its MCP session IDs (`byw_ms_`) are not credentials and are shown.

A `user_key` or `client_id` shaped like a credential, such as a name with the word "Basic" in it, is shown as
`[REDACTED] sha256:` and the first 8 hex digits of its SHA-256 (so is one too long to show), so its
records can still be told from another's. To find a user's or client's records, work out the same digits:

```sh
printf %s "$ID" | shasum -a 256 | cut -c1-8
```

A value longer than its key's limit is also redacted as a whole, without being read. This keeps the cost of a log line small whatever a request holds:

| Key | Longest value shown |
|---|---|
| `method`, `mcp_method` | 128 bytes |
| `host`, `origin` | 512 bytes |
| `path` | 1 KiB |
| `mcp_name`, `mcp_tool`, `mcp_prompt`, `mcp_resource` | 2 KiB |
| Any other, such as an upstream's `line` or an `error` | 16 KiB; 8 KiB when it holds a comma, `%`, `\` or a character that is not printable |

For the keys in the first four rows, a value with more than 64 commas is redacted too, and one that is not printable is
measured with its escapes, as a resource URI is with its percent-escapes. The limits hold in the audit stream too.

A [gateway resource](../adr/0036-resource-modes.md) is a narrow exception to "bodies are never logged" (ADR-0036 §15,
amending ADR-0021 §1 and §3): the gateway reads a request's JSON-RPC method and its tool, prompt or resource name from the
body, and logs and the audit take only these two from it. The audit takes the same two from a request to a direct stdio
upstream. Nothing else of a body, arguments and results included,
reaches a log or the audit.

A request to the upstream whose client went away before its answer started records `status` 499, nginx's "client closed
request": one relayed to an HTTP upstream, one sent to a stdio upstream process, one whose body the stdio bridge was
still reading, one waiting for the `server/discover` probe that tells a stdio upstream's protocol era, or one waiting
for its On-Behalf-Of token. Nothing is sent, since the client is gone. The same status reaches `byward_http_request_duration_seconds`
(class `4xx`) and the server span, so a client that gave up is not counted as an upstream failure. Such a request still
waiting when the proxy shuts down is answered 503 `the proxy is shutting down`. That includes one whose client is still
uploading its body: the shutdown ends the body's read at once, so the client does not wait out the shutdown grace. Its
connection is then closed (`Connection: close` over HTTP/1.1, GOAWAY over HTTP/2), so the client can retry. In neither case, nor during a stream
that ends either way, is a failure logged: not the relay's `upstream error`, nor the stdio upstream's `relaying to the
upstream process failed`, `cannot start the upstream process` or `initialize failed: no MCP session`.

An upstream may start its response before the client has sent all of the request body: the relay keeps sending the
body, and relays the response whole. The error line `relay cannot keep the request body flowing once the response
starts` means it could not, and such a response can be held back or cut: it is a byward bug, please report it.

`Go's standard library logged a warning` carries, in `reason`, a line Go's own packages wrote, such as one about a
server that sent something on an idle connection. It is cut at the first text it quotes, which that server chose.

IdP sign-in and refresh failures (the `the IdP ended the session; grant revoked` line among them) and refused On-Behalf-Of and token exchanges log the IdP's error code (`idp_error_code`, the
AADSTS number for Entra), `trace_id` and `correlation_id`, each only when the IdP sent it, the IDs only as GUIDs. The IdP's `error` value is in the `error` field, or `(not shown: no OAuth error code)` when it has another form;
with Entra, `correlation_id` equals our `request_id`, so a user's reference finds both logs.
An error in the IdP's callback came through the browser, which can forge it. When it is logged, its line, `IdP sign-in failed`, has `unconfirmed`
`true`, and its `reason` begins with what to do first: find the sign-in in the IdP's own log and check that it failed with this error.
byward's own fix follows only for AADSTS50105, the one code Microsoft documents as coming through the browser. The
`trace_id` and `correlation_id` on such a line came from the browser too. An AADSTS code byward doesn't know is in `error`, not in
`idp_error_code` or the audit record. A lasting rate of `outcome="unconfirmed"` can be an outage at the IdP's sign-in page. An error from the IdP's token endpoint has no such mark.

With a resources file, a refused On-Behalf-Of or token exchange's error line also carries `resource`, the
resource's `name`; the flat settings' one resource adds none.

An IdP error counted in `byward_idp_alerts_total` is also logged once, at error level, as its own line
`IdP alert: the operator must act` with `request_id`, `idp`, `operation`, `alert` (the reason, as in the metric) and the fix in `reason`
(so `reason` here holds the fix, not a reason code), for example
`{"level":"ERROR","msg":"IdP alert: the operator must act","request_id":"<id>","idp":"entra","operation":"refresh","alert":"credential_rejected","reason":"<the fix>"}`. For
On-Behalf-Of that is once per exchange with the IdP, however many requests were waiting on it; each refused request's
line, and each refused token-socket ask's line, also carries `alert`. A log-based alert can match on that message or on `alert` being present. An error in the
IdP's callback query never counts: a browser can forge it, so only the token endpoint's answer can say the proxy's
credential was refused.

Personal data in logs: `user_key` and `remote_ip`, and `mcp_name` can be: a resource URI's path may name a person. Email and name are never logged.

A stdio upstream process logs `upstream process started` when it starts, `stopping upstream process` with a `reason`
when byward stops it, and `upstream process exited` with `exit_code` (and `signal`, if a signal ended it) once it is
gone; one that exits without being stopped logs `upstream process exited unexpectedly` as a warning instead. Each
line carries `upstream`, `process` (the process ID) and `user_key`. A stop closes the process's stdin, then sends
SIGTERM and finally SIGKILL to its process group, each after 5 s, and to the process itself if it has left that
group; the process holds its slot under the caps until it
has exited. When byward shuts down, a process still there at the shutdown's deadline is killed at once with its group.
The warning `cannot wait for the upstream process's exit before reaping it` means the system refused that wait, for
want of a file descriptor on macOS for example: what the process left running in its group is then not killed at its
exit. On Linux byward's shutdown ends it; on macOS nothing does. On
Linux, a descendant that left its process group (`setsid`) becomes byward's child when its parent ends; once every
process has exited, the shutdown kills those descendants and logs `killed upstream descendants outside their process
group` with `descendants`, how many it killed or reaped, of any upstream (#1183). It names no upstream, and does not say
how many were left. Several upstreams stopping at once can log it more than once. So can a second stop signal, and
those lines can count the same descendant again: don't add them up.

### stdio upstream stop reasons

| `reason` | Why byward stopped the process |
|---|---|
| `idle` | No request or stream of its own was open, and it had no traffic, for 30 minutes |
| `evicted_user_cap` | It made room for another of the same user's processes under `BYWARD_STDIO_MAX_PROCESSES_PER_USER` (audited as `process_evicted`, `reason` `user_cap`) |
| `evicted_resource_cap` | It made room for another process of the same protected resource under that resource's `stdio-max-processes-per-resource` in the resources file; it may be any user's (audited as `process_evicted`, `reason` `resource_cap`) |
| `evicted_upstream_cap` | It made room for another process under `BYWARD_STDIO_MAX_PROCESSES`; it may be any user's (audited as `process_evicted`, `reason` `upstream_cap`) |
| `closed` | Its MCP client ended its MCP session (`DELETE`) |
| `shutdown` | byward is shutting down |
| `initialize_failed` | An `initialize` on it got no result, so its MCP session never started |
| `not_modern` | It did not answer `server/discover` as a server of 2026-07-28 or later |
| `partial_write` | A message to it was cut short, which breaks framing: `BYWARD_STDIO_REQUEST_TIMEOUT` passed (30 s for an answer of byward's own) when the process had read only a part of it |
| `stdin_closed` | A write to it failed, and not because the request's end cut it, and it was still running 5 s later: it closed its stdin, so it can take no more messages. One that exits within the 5 s is logged as exited unexpectedly, not stopped |
| `stdin_unread` | It sent requests and did not read byward's answers: 1024 of them, or 1 MiB, were waiting |
| `message_too_large` | It wrote a stdout line over the 64 MiB message limit |
| `stdout_closed` | It closed its stdout but kept running, for 5 s |

### A stream cut off after its headers

A response whose headers were already sent can still be cut off: usually a stream from the upstream. It is recorded
with the status it sent (usually 200), never 499, and with why it was cut off, as `error_type`:

| `error_type` | Cause |
|---|---|
| `client_closed` | its MCP client went away |
| `shutdown` | the proxy shut down |
| `upstream_aborted` | its upstream broke off the body; the relay also logs this as `upstream error` |

It has one request line, with `error_type`; one observation of `byward_http_request_duration_seconds`, whose
`error_type` label has the same value (and is empty for every other request); and its server span records the same
value as `error.type`. The span's status is `Error` only for `upstream_aborted`, and stays unset for `client_closed` and
`shutdown`: a client that leaves, or the proxy stopping, is no failure of the request, as with 499 above. OpenTelemetry's
HTTP span conventions (their Status section, still in Development) say a 2xx with another error, such as a network error
on the response body, "MUST be set to `Error`". They also let an instrumentation "that ha[s] additional context about a
specific request ... use this context to set the span status more precisely", which is what byward does here.
otelhttp v0.72.0 sets status from the code alone (`internal/semconv/server.go`, `HTTPServer.Status`), and records
neither status nor metrics for an aborted response (`handler.go` does so after `next.ServeHTTP`, not in a defer). The
connection is then closed, so a client still there sees the stream break off rather than end.

A stream from a stdio upstream process is recorded the same way when it ends without its answer: `client_closed` when
its client went away or stopped reading, so that a write failed, and `shutdown` when the proxy's shutdown ended it. A
`subscriptions/listen` that the proxy ends at shutdown with its completion result has completed, so it has no
`error_type`. So has a [gateway resource](../how-to/gateway.md)'s listen that it ends with its completion result at
shutdown, or once the caller's token has expired or is revoked; one its client closes is `client_closed`.
