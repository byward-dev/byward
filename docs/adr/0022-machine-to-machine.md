# ADR-0022: Machine-to-machine — accept Entra app-only tokens, opt-in, in v0.1

- Status: Accepted; amended 2026-11-06 (release), 2026-11-07 (#64), 2026-12-30 (#1295, #1344); amended by ADR-0034 (§10); amended by ADR-0035
- Date: 2026-11-06
- Issue: #16 (F15)

## Context

Headless callers (CI, scheduled jobs, agents) cannot run a browser login. MCP defines two extensions
for them: OAuth client credentials (`io.modelcontextprotocol/oauth-client-credentials`) and
Enterprise-Managed Authorization (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06). Entra
issues no ID-JAG.

Clients (source and docs, 2026-11-06):
- The Python SDK v2.3.0, the TypeScript SDK v2.4.0 and the FastMCP client ship client credentials.
- Most headless callers send a token obtained elsewhere as a static header. Claude Code, VS Code,
  Cursor, Gemini CLI, Inspector and Claude.ai (Team/Enterprise) support static `Authorization` headers;
  ChatGPT does not.
- Claude Code `-p` and Agent SDK runs cannot run the OAuth flow; they use `${VAR}` headers or
  `headersHelper`, a command that prints headers.

Entra (Learn, 2026-11-06): client credentials, managed identity and Agent ID (GA) give app-only tokens;
`idtyp` is "the most accurate way" to tell app-only from delegated; checking only `tid` and `oid`
authorizes every service principal in the tenant. OBO "only works for user principals".

Competitors (source) all ship a non-interactive path: oauth2-proxy extra JWT issuers, Pomerium JWT
bearer, agentgateway JWT and API keys, Obot API keys, microsoft/mcp-gateway Entra app roles, ToolHive
ID-JAG. Their advisories:
- token sources mixed by a fallback chain (FastMCP MultiAuth);
- no issuer binding (FastMCP, ToolHive);
- jwt-bearer replay (ToolHive);
- audience confusion (Obot).

agentgateway refuses to send its own IdP credential on a caller's `client_credentials` request.

Runtime (2026-11-06):
- Real tenant, client credentials:
  - **without a role assignment Entra still issued a token**, with no `roles`;
  - with a role: `idtyp: app`, `roles`, no `scp`, `azp` = client, `sub` = `oid` = service principal;
  - "assignment required" and no role: AADSTS501051, no token;
  - header `typ: JWT`, `alg: RS256`, `aud` = the API's client ID, v2 `iss`.
- Claude Code 2.1.142 with `headersHelper`:
  - the helper runs once per connection;
  - a 401 at connect tries OAuth discovery and `/register`, then drops the server without running the
    helper again;
  - a 401 mid-session runs the helper again, reconnects and retries the call.

## Decision

1. **The MCP endpoint accepts Entra app-only tokens**, off by default
   (`BYWARD_APP_TOKENS=entra`), Entra only.
   _Amended by ADR-0035:_ refused at startup beside a resources file, for v0.7.
2. **The validator is chosen by token format, never by fallback:** our type prefix → sealed path
   (ADR-0014); a three-part JWT → the app-only path, only when enabled; anything else → 401.
3. **App-only path checks:** signature from the tenant's JWKS; `alg` `RS256` and `typ` `JWT` pinned;
   `iss` = the configured tenant's v2 issuer; `aud` = our app's client ID; `exp`/`nbf` with the 30 s
   leeway; **`idtyp` = `app` and no `scp`**, so a delegated Entra token is never accepted directly.
4. **Access gate:** at least one required app role (startup refuses an empty role list on this path);
   optional `azp` allowlist. Never `tid` plus `oid` alone. Checked on every request, since there is no
   grant.
5. **Principal:** `sub` = the service principal's `oid`; the identity assertion (ADR-0016) adds
   `principal_type: client` (users get `principal_type: user`); stdio runs one process per client
   principal under the same caps (ADR-0003). No consent, refresh or OBO on this path.
6. **`init entra`** adds an app role for applications, the `idtyp` optional claim and "assignment
   required".
7. **Audit and metrics** count app-only results separately (ADR-0021).
8. **Docs:** `headersHelper` and `${VAR}` examples that fetch a fresh token on every run (GitHub
   Actions OIDC → Entra, managed identity); role changes for managed identities take hours because of
   token caching.
9. **Never send our IdP credential on a caller's behalf** (invariant 19). `/token` answers
   `client_credentials` and `jwt-bearer` with `unsupported_grant_type`; metadata does not list them.
   _Amended by ADR-0034 (2026-12-13, #804):_ with `BYWARD_ID_JAG` on, `/token` answers `jwt-bearer`
   for an ID-JAG only, and the metadata lists it. The caller presents an assertion its IdP issued; byward
   still sends no credential of its own. `client_credentials` stays refused.
10. **v0.2:** client credentials at our own authorization server; ID-JAG once Entra issues it or users
    ask.
    _Amended by ADR-0034 (2026-12-04, #796):_ ID-JAG is designed there for any IdP that issues it, not
    only Entra, and is built when a mainstream MCP client ships the extension; until then §9 holds.
    _Amended by ADR-0034 (2026-12-13, #804):_ built in v0.8, opt-in, without waiting for a mainstream
    client (ADR-0034 §11).

## Consequences

- Amends ADR-0014: a second token type at the MCP endpoint, chosen by format.
- A 401 to Claude Code triggers a `/register` attempt; ADR-0008 deletes never-used registrations after
  24 h.
- Delegated Entra tokens keep going through the broker; only app-only tokens bypass it.
- The real-Entra CI lane (F21) tests the GitHub Actions OIDC path end to end.

## Considered options

- Client credentials and jwt-bearer at our `/token`, issuing sealed tokens: v0.2; callers need an extra
  exchange step, and jwt-bearer needs a replay store.
- Defer all M2M: rejected; headless callers would reach the upstream around the proxy.
- Try validators in turn: rejected; that is the FastMCP MultiAuth flaw.

## Amendment 2026-11-06 (release)

Accepting Entra app-only tokens ships in v0.2, not v0.1 (slice 4.3, #64), together with On-Behalf-Of
(ADR-0017 amendment). The first release is gated on interactive clients connecting without manual
setup: CIMD, dynamic registration and stdio upstreams. Headless callers are not part of that. The
design in this ADR is unchanged. The exceptions:
- Decision 6 (`init entra`'s app role, `idtyp` claim and assignment required) can already ship in
  v0.1, since it is harmless without Decision 1.
- The later work in Decision 10 moves to a release after v0.2.

## Amendment 2026-11-07 (#64, implementation)

- **Principal key (§5):** an app-only caller's `sub`, `user_key`, `BYWARD_SUBJECT` and `revoke-user`
  key are `tid:oid` of its service principal, shaped like an Entra user key, not the bare `oid`. The
  assertion and stdio carry `principal_type` / `BYWARD_PRINCIPAL_TYPE` (ADR-0016 amendment), and MCP
  sessions and stdio processes are keyed by the principal type too, so a user and an app never share
  one. `revoke-user <tid:oid>` cuts an app off at once: tokens issued before it are refused.
- **Checks (§3):** `iat` is checked with the leeway as well; `sub` must equal `oid`, and `oid` and
  `azp` must be GUIDs.
- **Gate (§4):** `BYWARD_APP_ROLES` (required) and `BYWARD_APP_CLIENT_IDS` (`azp`); `BYWARD_GATE_TENANTS`
  applies too. A refusal is `403 insufficient_scope` (ADR-0014 amendment 2026-11-07).
- **Audit (§7):** `app_token_accepted` once per token (Entra's `uti`, at most 10,000 tracked; while
  that many are, each use of an untracked token is recorded), `app_token_rejected` with its reason, and
  `byward_app_tokens_total{outcome}`.
- Claude Code (docs, 2026-11-07) re-runs `headersHelper` and retries once when a tool call gets 401
  or 403; a credential refused at connect fails the connection, as the 2.1.142 run above observed.

## Amendment 2026-12-30 (an age bound on app-only tokens, #1295)

**Context.** byward accepted an app-only token until its `exp`, however far ahead. `revoke-user` and
`revoke-all` refuse such a token only while their cut-off is kept, so the token needs a bound (ADR-0006,
amendment of the same date). What Microsoft documents, read on 2026-12-30:

- Access tokens of any kind: 60 to 90 minutes by default, and up to 28 hours in sessions with continuous access
  evaluation ([configurable token lifetimes](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes)).
- A token lifetime policy: at most 23:59:59, and not supported for managed identities (same page).
- Continuous access evaluation for workload identities: up to 24 hours, only for Microsoft Graph
  ([workload identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-workload)).
- Managed identities: no stated token lifetime, only a cache of "around 24 hours"
  ([FAQ](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq)).

None of these is a maximum for app-only tokens as such.

**Decision.** byward refuses an app-only token 29 hours after its `iat`, whatever its `exp`
(`store.AppTokenMaxAge`): 401 `invalid_token`, recorded and counted as `too_old`. The bound is byward's own; it
leaves an hour above the longest lifetime Microsoft gives for any access token. An `iat` more than 30 s ahead is
refused already, so it cannot stretch the bound. In a gateway resource, what byward does for the caller past the
request, such as its open stream or a background retry, ends at the bound too. A direct resource's open stream does
not: neither the bound nor the token's expiry ends it (#1301), except a 2025-11-25 client's `GET` stream, which ends at
either (#1331).

## Amendment 2026-12-30 (a longest app-only token, #1344)

An app-only token was parsed whole before its signature was checked, with no rate limit before it, so the only
bound on that work was the 64 KiB for all headers.

**Decision.** byward refuses an app-only token over 16 KiB (`apptoken.MaxLen`) without parsing it: 401
`invalid_token`, recorded and counted as `too_long`. That is a proxy token's limit too. Microsoft documents no
longest token. What it documents allows one no header could carry: by default up to 700 app roles for one application
([limits](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps)), each up to 120
characters ([appRole](https://learn.microsoft.com/en-us/graph/api/resources/approle?view=graph-rest-1.0)), over
100 KB in all. 16 KiB holds some 90 roles of that length, or several hundred short ones, on one caller.
