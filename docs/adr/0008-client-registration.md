# ADR-0008: Client registration — static, CIMD and DCR, strictly validated

- Status: Accepted; amended 2026-11-14 (#338), 2026-12-13 (#804, §1, §5), 2026-12-14 (#997, §6), 2026-12-30 (#1302, §3) and 2027-01-01 (#1308, §4); amended by ADR-0032 (§4, §8–9)
- Date: 2026-11-05
- Issue: #7 (F6)

## Context

MCP 2026-07-28: clients try pre-registered → CIMD → DCR; "Dynamic Client Registration is
deprecated" and servers MAY support it; PKCE S256 is a client MUST, and clients MUST refuse a
server without `code_challenge_methods_supported`; "MCP proxy servers using static client IDs
**MUST** obtain user consent for each dynamically registered client". CIMD draft -03: the
`client_id` URL rules (§3), no redirects (§6), never cache errors or invalid documents (§6.2),
read at most 5 KB, and "MUST NOT fetch a Client ID Metadata Document URL or any URLs contained
within" it that resolve to special-use addresses (§10.7).

Clients (2026-11-05): Claude, ChatGPT and VS Code use CIMD when advertised (Claude only if
`none` is advertised too); ChatGPT's CIMD client and Claude's `/confidential_client` use
`private_key_jwt`; CIMD is unverified for Cursor, Gemini CLI and Windsurf, which use DCR.
VS Code, the TypeScript SDK and Claude Code re-register on `invalid_client`; claude.ai registers
a new client on every fresh connection. All send PKCE S256 (babs's claim that Cursor and MCP
Inspector omit it is outdated).

Competitors (source, 2026-11-05): registration lifetimes range from none (Pomerium, FastMCP,
sigbit — unbounded growth) to 168 h (babs — expires before our 30-day refresh tokens) to 90 days
sliding (workers-oauth-provider). Pomerium only logs the redirect URI at `/token` and accepts
PKCE `plain`; agentgateway echoes redirect URIs unchecked; sigbit stores DCR input unvalidated
(its #191: code interception). ToolHive labels names "(not verified)"; FastMCP badges any CIMD
domain; nobody offers operator-trusted hosts.

## Decision

1. **All three methods; DCR on by default, can be switched off.** Advertise
   `client_id_metadata_document_supported`, `token_endpoint_auth_methods_supported`
   `["none","private_key_jwt"]`, `code_challenge_methods_supported` `["S256"]` and
   `authorization_response_iss_parameter_supported`.
   _Amended 2026-12-13 (#804):_ when the static clients file has a client that authenticates with
   a secret, `token_endpoint_auth_methods_supported` also lists `client_secret_basic` and
   `client_secret_post`, after `none` and `private_key_jwt`. RFC 8414 lists the methods the token
   endpoint supports, and the MCP TypeScript SDK (2.3.1, in mcpc 0.8.0) picks its method from that
   list: without a secret method there, it sends a static client's request with `none`, and byward
   refuses it. No ID-JAG (ADR-0034) could be redeemed with it, and the SDK picks the method the same
   way for its other token requests. DCR still accepts only `none` and `private_key_jwt` (§2), and
   CIMD never a secret (§5).
2. **DCR accepts** `token_endpoint_auth_method` `none` or `private_key_jwt` (with `jwks` or
   `jwks_uri`), never issues a client secret, only `authorization_code` + `refresh_token` and
   `response_type=code`, only supported scopes, redirect URIs per ADR-0009; `software_statement`
   ignored; no RFC 7592 management endpoint.
3. **DCR records** live in the store (ADR-0007): 90-day sliding expiry renewed by a conditional
   update; never-used registrations deleted after 24 h; per-IP limit 30/min with burst 10 (IPv6
   grouped by /64); global cap 10,000 (503). Unknown or expired clients get exactly
   `invalid_client`.
   _Amended 2026-12-30 (#1302):_ at the cap, the oldest registration never used makes room for the new
   one, in the same transaction; 503 is left for a table whose every registration is marked used, and one
   marked used is never dropped for this. "Used" is what the 24 h rule already means: the client redeemed a
   code. The mark is the last step of that redemption, so a registration dropped while its first code is
   being redeemed gets its tokens, and its next refresh is refused as `invalid_client`. Each one dropped is
   audited as `client_evicted` and counted in `byward_dcr_registrations_evicted_total` (#1343). A new registration is at most 28 KiB: `jwks_uri` 512 characters, `jwks` 16 KiB and 10 keys,
   beside the existing limits on the name (100 bytes) and redirect URIs (10 of 512, ADR-0009 §7). The
   limits hold when registering, not at a lookup, so a larger registration made before them still works.
4. **CIMD:** §3 URL rules; the SSRF guard (`code.dny.dev/ssrf`, pinned) covers the document,
   `jwks_uri` and `logo_uri` — https only, no redirects, 5 KB, 5 s; cache per HTTP headers clamped
   to 60 s–24 h; errors never cached, fetches rate-limited per URL; optional host allowlist, off by
   default. Any failure returns `invalid_client` and never redirects to the client. _Amended by ADR-0032._
   _Amended 2027-01-01 (#1308):_ anyone can have byward fetch a URL they choose, so fetches are also
   limited per site, a registrable domain or an IP address: 60 a minute for documents not held, 600 for
   refetches of held ones, whose copy serves on when refused, and the same again for the `jwks_uri` keys
   of all clients, each counted apart. Keys whose reload a limit holds back are used until they are an
   hour old, not a day: anyone can use a limit up, and must not keep a withdrawn key in use by it. A registered client's keys that a failed request ended stay unused until a request succeeds. All clients that name one `jwks_uri` share its key set (#1406),
   so many registrations with someone else's URL cost that site one request a minute. At most 2 are in flight from a site and 16 in all, for documents and
   for keys each. A full document cache drops the clients nobody signed in
   with first. A 403 for a document is a temporary failure, like a 5xx: a site answers it to a sender
   it blocks, and a stranger's flood must not end the grants of that site's own clients. The CIMD draft
   (-03, §6.1) names no status codes. A client withdraws with 404 or 410. A 403 for a `jwks_uri` stays
   definite: it refuses the one request and ends no grant.
5. **Static clients** from operator config: `none`, `private_key_jwt`, or `client_secret_basic`/
   `post` (static only; secrets via `*_FILE`, constant-time comparison).
   _Amended 2026-12-13 (#804):_ a static client with a secret accepts it by either method,
   `client_secret_basic` or `client_secret_post`, one per request; a request that sends both is
   still refused. RFC 6749 §2.3.1: the server "MUST support the HTTP Basic authentication scheme for
   authenticating clients that were issued a client password". The metadata lists both (§1), and an
   SDK that picks from it sends Basic, whatever the client registered.
   _Amended 2026-12-14 (#1001):_ a Basic secret is compared form-decoded and, failing that, as sent,
   both in constant time: the MCP TypeScript SDK sends it without the form-encoding RFC 6749 §2.3.1
   asks for, so a secret with `+` or `%` failed. A form body's `client_secret` is decoded by the form
   parser alone, as before. The Basic client ID is still decoded only: a static client ID with `+`
   or `%` reads differently sent unencoded (#1005).
6. **`/token` re-checks** client ID, exact redirect URI, S256 verifier and client
   authentication; `private_key_jwt` assertions need `aud` = our token endpoint, a short `exp`,
   and a `jti` replay cache in the store.
   _Amended 2026-12-14 (#997):_ `aud` may also be our issuer as its sole value, a string or an array
   of one. RFC 10070 (November 2026) §4 updates RFC 7523: a client assertion's `aud` "MUST use the
   issuer identifier [RFC8414] of the authorization server as its sole value", and the MCP TypeScript
   SDK (1.32.2) sends it so by default. Both audiences compare as exact strings (RFC 10070 §4,
   "Simple String Comparison"): a trailing slash or another case is another audience. The token
   endpoint anywhere in `aud` is still accepted, so an array of the issuer and the token endpoint
   is; the issuer beside any other value is not. RFC 10070 also forbids the token endpoint, but
   refusing it would stop every client written to RFC 7523. That is a breaking change for a release
   cut, once the client SDKs send the issuer (RFC 10070 §6: update clients before servers enforce).
7. **PKCE S256 required**; `plain` or a missing challenge is rejected. No override.
8. **Client trust level** for consent: verified (CIMD host on the operator's trusted list), domain
   (other CIMD hosts), not verified (DCR). A redirect host different from the CIMD host triggers a
   warning, never a block; loopback reads "an app on this computer". _Amended by ADR-0032._
9. **Denylist** by CIMD URL or redirect host (a client ID alone is re-registered around).
   _Amended 2026-11-14 (#338):_ a denial also ends what the MCP client already holds. Its next
   refresh is refused and revokes the grant: `invalid_grant`, or `invalid_client` for a denied CIMD
   URL, which the lookup refuses. A proxy token of a denied CIMD URL is refused at every request,
   an in-memory check. A proxy token of an MCP client denied by its redirect host runs out within
   its lifetime (1 h), since checking the host would need the client's registration on every
   request. _Amended 2026-11-17 (L168):_ a denied CIMD URL's code redemption and its own `/revoke`
   request end the grant too, as its refresh does, still answered `invalid_client`. _Amended by
   ADR-0032._
10. **Consent** is mandatory for DCR and CIMD clients; whether static clients see it, and how
    scopes are worded (operator text per scope), is F7.

## Consequences

- Hosted clients that register from shared egress IPs can hit the per-IP limit; documented, and
  mitigated because Claude, ChatGPT and VS Code use CIMD instead.
- Expiring registrations is safe: every surveyed client re-registers on `invalid_client`.
- Startup rejects DCR without consent and static secrets supplied inline instead of `*_FILE`.

## Considered options

- Static + CIMD only (DCR off) — rejected for v0.1: Cursor, Gemini CLI, Windsurf need DCR.
- Sealed, stateless `client_id` (babs) — rejected: no cap, listing, deletion or denylist.
- Signed software statements, attestation-based client auth, RFC 7592, OpenID Federation, a
  curated registry of known clients, initial access tokens — rejected: no client uses them, or
  they go stale. DPoP is v0.2; an operator approval queue and per-host quotas are later.
- Showing registration age on consent — rejected: claude.ai re-registers on every connection.
