# ADR-0006: Token model — minted, sealed proxy tokens with a revocation deny list

- Status: Accepted; amended by ADR-0007, 2026-11-14 (#287), 2026-11-28 (#722), 2026-12-13 (#804), 2026-12-13 (#938), 2026-12-14 (#985), 2026-12-18 (#1075), 2026-12-27 (#1179), 2026-12-28 (#1242), 2026-12-29 (#1247), 2026-12-29 (#1243), 2026-12-30 (#1295), 2026-12-30 (#1301), 2026-12-30 (#1331) and 2027-01-01 (#1319)
- Date: 2026-11-05
- Issue: #5 (F4)

## Context

The spec forbids passthrough ("The MCP server **MUST NOT** pass through the token it received from
the MCP client"), requires audience-bound tokens, and requires refresh-token rotation for public
clients. Relaying IdP tokens (only agentgateway does — its Entra `/token` forwards the form and
returns Entra's response) hands the MCP client a 90-day Entra refresh token bound to our IdP app
and a GUID audience; every other surveyed project mints its own tokens and keeps IdP refresh
tokens server-side.

Nothing but the broker ever reads a proxy token (no passthrough; MCP clients treat tokens as
opaque), so a JWT's portability buys nothing and exposes claims. OWASP ASVS 5.0.0 7.4.1 (L1)
requires that terminated sessions cannot be used again and names, for self-contained tokens,
"a list of terminated tokens, disallowing tokens produced before a per-user date and time"; 7.4.2
(L1) requires ending all sessions of a disabled account. RFC 7009 §3 accepts short-lived access
tokens as the alternative to immediate revocation. Closest competitor babs seals tokens but can
only revoke all users at once (`REVOKE_BEFORE`) and has no revocation endpoint; Pomerium
advertises `revocation_endpoint` without a route. MCP Inspector revokes on "Clear OAuth state"
and Claude Code reads `revocation_endpoint` on logout.

Refresh rotation grace in practice: Okta 0–60 s (default 30 s); Auth0 lets "only the previous
token" be reused inside its overlap period; RFC 9700 §4.14.2 defines no grace. Claude Code
shares one refresh token across concurrent sessions and reuses it minutes apart
(anthropics/claude-code#91641, open; not fixed as of 2.1.318), which fails against any compliant
server.

## Decision

1. **The broker mints its own proxy tokens.** IdP tokens never reach MCP clients; the IdP refresh
   token is stored encrypted and deleted when the grant ends.
2. **Access token: sealed, self-contained** (AEAD, e.g. XChaCha20-Poly1305) bound to our resource
   URL and token type as associated data. Minimal claims: grant ID, subject, `iat`, `exp`. Carries
   a key ID and a format version so sealing keys rotate with overlap and the format can change.
3. **Revocation deny list:** revoked grant IDs and per-user "issued before T" cut-offs, kept for
   one access-token lifetime, held in memory and synced from the store. A replica whose list is
   staler than 30 s rejects tokens (fail closed).
   _Amended 2026-12-30 (#1301):_ the list also ends a request's open stream; see the amendment below.
4. **Refresh token:** random, stored only as a hash, rotated on every use. Reuse of the
   immediately previous token within the grace window (default 30 s, range 0–60 s) issues a new
   token; any other reuse revokes the grant.
   _Amended 2026-12-29 (#1243):_ with a window of 0 every reuse revokes the grant, without comparing
   times: replicas' clocks may disagree, and one behind the rotation's would read a reuse as a retry.
   _Amended 2027-01-01 (#1319):_ a revocation the store fails is retried, and a grant rotated 50,000 times
   within the idle lifetime ends; see the amendment below.
   _Amended 2026-11-14 (#287):_ a refresh token goes to every client that registered the
   `refresh_token` grant, whether or not it asks for `offline_access`; see the amendment below.
5. **Lifetimes (configurable, bounds checked at startup):** authorization code 60 s single-use (a
   reused code revokes its tokens); access token 1 h (5 min–1 h); refresh token 30 days absolute,
   14 days idle, and never beyond the IdP session — each refresh also refreshes the IdP token.
6. **IdP failures during refresh:** `invalid_grant` from the IdP revokes the grant; a transient
   failure returns `503 temporarily_unavailable` without consuming the refresh token. The IdP call
   budget keeps a refresh well inside Claude's 30 s refresh timeout.
   _Amended 2026-12-28 (#1242):_ a refresh whose request ended while the IdP answered doesn't consume
   the refresh token either, and keeps the IdP's new tokens (ADR-0018 §9, amended the same day).
   _Amended 2026-12-29 (#1247):_ nor does one whose new IdP tokens can't be checked for now, because the
   JWKS can't be fetched (503) or doesn't list the key (500), or whose access gate can't decide
   (500). Of the IdP's answer, byward then keeps only the refresh token, which the next refresh
   presents. The IdP access token and the claims stay the last ones checked and let in, since
   On-Behalf-Of presents the stored access token. Of an answer whose token is wrong (its signature,
   issuer, audience or time), nothing is kept. A refresh that failed or whose request ended replaces
   only the tokens it read, so it never overwrites what another replica stored meanwhile; one that
   succeeds always stores its own.
7. **`/revoke` (RFC 7009) in v0.1:** revoking either token revokes the grant (refresh token
   deleted, grant deny-listed, IdP tokens deleted); best-effort revocation at the IdP runs in the
   background with a timeout; tokens are revocable only by the client they were issued to; unknown
   tokens get 200; a store failure gets 503 with `Retry-After`, never a false 200. Advertised with
   `revocation_endpoint_auth_methods_supported` `none` and `private_key_jwt`. No introspection.
   _Amended 2026-12-13 (#804):_ the list follows the token endpoint's (ADR-0008 §1): with a static
   client that authenticates with a secret, `client_secret_basic` and `client_secret_post` follow.
   _Note 2026-12-05 (#810):_ the revocation at the IdP is not built. No IdP adapter has a revocation
   endpoint, so the IdP's tokens are deleted with the grant and expire at the IdP
   (`internal/broker/revoke.go`).
8. **Separate keys per purpose:** proxy-token sealing, F13 identity-assertion signing, IdP-token
   encryption at rest. Type prefixes distinguish access and refresh tokens (names decided in
   implementation) and enable secret scanning.
   _Amended 2026-12-13 (#938):_ the sealing keys derive one key per purpose; see the amendment below.
9. **Operator controls:** revoke-user and revoke-all commands; metrics for reuse detections,
   revocations and deny-list size.

## Consequences

- A user disabled at the IdP keeps access for at most one access-token lifetime (1 h), comparable
  to Entra's own 60–90 min tokens. Revocations in the proxy apply within the 30 s sync bound.
- Losing the sealing key only forces refreshes. Restoring an old store resurrects revoked grants
  and rotated refresh tokens: the runbook rotates the sealing key after any restore, and
  _amended by ADR-0007_, a store epoch refuses refresh tokens from before the restore.
- Constraint on F6: DCR client registrations must outlive the 30-day absolute refresh lifetime.
- Claude Code users running several sessions may be asked to sign in again (#91641) — documented
  limitation.

## Considered options

- Relay IdP tokens — rejected: IdP refresh token in the client, no rotation of our own, GUID
  audience.
- JWT access tokens — rejected: no external verifier exists; exposes claims; RFC 8725 pitfalls.
- Opaque reference with a store lookup per request (Pomerium, workers-oauth-provider) — rejected:
  store on every MCP request; the deny list meets ASVS 7.4.1 without it.
- Wider grace window to absorb #91641 — rejected: weakens replay detection for every client.

## Amendment 2026-11-14 (refresh tokens without `offline_access`, #287)

**Context.** byward issued a refresh token only when the client asked for `offline_access`. MCP
clients that follow the spec's scope selection request the scope in the `WWW-Authenticate`
challenge (`mcp`), so they got no refresh token and their users signed in again every hour: the MCP
Python SDK 1.30.0 (verified on Auth0, #282) and the TypeScript SDK 1.x never add `offline_access`.

The MCP specification (revision 2026-07-28, Authorization, "Refresh Tokens") says clients that want
refresh tokens "**SHOULD** include `refresh_token` in their `grant_types` client metadata" and "**MAY**
add `offline_access` to the `scope` parameter ... when the Authorization Server metadata contains it in
`scopes_supported`", that they "**MUST NOT** assume refresh tokens will be issued; the AS retains
discretion", and that servers "**SHOULD NOT** include `offline_access` in `WWW-Authenticate` scope or
Protected Resource Metadata `scopes_supported`, as refresh tokens are not a resource requirement".
OAuth 2.1 (draft-ietf-oauth-v2-1-17, §3.2.3) names both policies an authorization server may use:
issuing refresh tokens "only to clients that are registered to receive them" or "only when the client
requests a particular scope (such as the offline_access scope ...)". OIDC Core §11 and RFC 6749 §1.5
leave issuance to the authorization server.

**Decision.**

1. A refresh token goes to every client that registered the `refresh_token` grant (`grant_types` in
   its DCR or CIMD metadata, or a static client), whether or not it asks for `offline_access`. A
   client that did not register it gets none, even when it asks for `offline_access`.
2. The grant records it as `offline_access` in its scopes, and the token response reports that scope
   as granted (RFC 6749 §5.1). A grant whose IdP returned no refresh token still gets none of ours
   (its first refresh could only revoke the grant), with the warning that names the IdP.
3. `offline_access` stays in the authorization server metadata's `scopes_supported`, for clients that
   add it, and is never in the challenge or the protected resource metadata.
4. The consent page shows the grant's lifetime ("up to 30 days") for a client that registered the
   grant, otherwise one access token's (ADR-0010 §4), and a remembered consent covers a grant that
   refreshes only if it was given for that lifetime (ADR-0010 §3). The lifetime is fixed when the
   login starts at `/authorize`: the callback grants refresh tokens only if the page said "up to 30
   days" and the client still registers the grant, and `/token` checks the registration again, so a
   registration change during a sign-in never lengthens the grant past what the page showed.
5. No setting restores the old rule: a client that registered the grant has declared that it wants
   refresh tokens, and the rotation, reuse detection and lifetimes of this ADR apply to it unchanged.

**Consequences.** Spec-following clients keep a session for up to 30 days instead of an hour. An
attacker gains nothing: it always chose its own scope. Clients whose metadata leaves out the
`refresh_token` grant get one access token, as before. Consents remembered before this change for
a client that registered the grant were given while the page said "up to 1 hour": they do not cover
the longer grant, so those users see the page once more.

**Considered.** Adding `offline_access` to the challenge's scope or to the protected resource
metadata — rejected: the spec advises servers against both, and the challenge's scope would wrongly
tell clients that the resource requires long-lived access (the protected resource metadata would not
even reach clients that take the challenge's scope). A setting to keep the old rule — rejected, as in
decision 5.

## Amendment 2026-11-28 (configurable lifetimes, #722)

**Context.** §5 decided that the lifetimes are configurable, with bounds checked at startup, but they
were constants. Two other rules bound them. The deny list (§3) keeps a revocation for one access-token
lifetime. A dynamically registered client's registration must outlive the absolute refresh lifetime
(Consequences, constraint on F6), and it is renewed on use only when that gains at least a day
(`registration.DCRRenewal`), so after a redeem or a refresh it may have as little as 90 days less a
day left (ADR-0008 §3).

**Decision.**

1. Three settings, in whole minutes, checked at startup:

   | Setting | Default | Bounds |
   |---|---|---|
   | `BYWARD_ACCESS_TOKEN_LIFETIME` | 1 h | 5 min to 1 h |
   | `BYWARD_REFRESH_TOKEN_LIFETIME` (absolute, the grant's) | 30 days | 1 h to 89 days |
   | `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME` | 14 days | from the access-token lifetime to the absolute one |

   89 days is `DCRLifetime` less `DCRRenewal`, so a grant always ends inside its client's
   registration. Startup refuses an idle lifetime outside its range, naming both settings and the
   value each would need; it never adjusts one silently.
2. **Revocations are kept for the longest access token, 1 h, whatever the setting**
   (`store.GrantRevocationRetention`). A token minted before a restart that lowered the lifetime keeps
   its own `exp`, and its revocation must outlive it.
   _Amended 2026-12-30 (#1295):_ this holds for a grant's revocation; a cut-off is kept for 29 h 1 min.
3. **A grant keeps the end it was given.** A new absolute lifetime applies to new grants, and a new
   idle lifetime from a grant's next rotation, never past the grant's end. The IdP tokens sealed for a
   grant and an MCP session's binding last the absolute lifetime as configured when they are sealed.
4. **The consent page shows the configured lifetime** (amendment 2026-11-14, decision 4, and
   ADR-0010 §4): whole days when the value is a multiple of a day, otherwise whole hours, or minutes
   under an hour, rounded up so it never understates ("up to 7 days", "up to 36 hours", "up to
   5 minutes").
5. The code, login and remembered-consent lifetimes stay constants.

**Consequences.** A consent records that the page showed the grant's lifetime, not which one. After a
raise, a consent remembered under the shorter lifetime covers the longer grants without the page,
for at most its own 30 days (ADR-0010 §3), and only for clients whose consent is remembered. Lowering
is always safe. `byward revoke-all` forgets every remembered consent with the grants, for an operator
who wants every user to see the page again. Recording the shown lifetime with the consent closes this
(#727, done 2026-12-02: ADR-0010 §3). Raising the idle lifetime lengthens the key retirement period of the
sealing-keys runbook, which counts the idle lifetime plus a day.

**Considered.** A 90-day ceiling — rejected: a refresh in the registration's last day would find it
expired. Lowering the idle lifetime silently to the absolute one when only the absolute one is set —
rejected: a setting that does not take the value given hides a mistake.

## Amendment 2026-12-13 (a sealing key per purpose, derived, #938)

**Context.** §8 asks for separate keys per purpose, but one sealing key ring sealed all seven
artifacts: access tokens, codes, IdP tokens, login cookies, consent flows, the consent hint cookie and
MCP session IDs, each bound to its purpose only as associated data.

**Decision.**

1. **Derived, not separate directories.** Each ring key derives one AES-256 key per purpose, once at
   load, with NIST SP 800-108r1-upd1's KDF in feedback mode (§4.2) with HMAC-SHA256, an empty IV
   (allowed, §4) and an 8-bit counter after the fixed data: Go's `hkdf.Expand`, inside its FIPS 140
   module. The fixed data is the purpose, a zero byte, a fixed context naming byward and the format,
   and the length in bits. SP 800-108r1-upd1 §6.5 makes keys derived with distinct labels separate.
   Key files, `BYWARD_KEYS_DIR`, key IDs and rotation stay as they are.
2. **Expand, then contract, over three minor releases**, so replicas one release apart and a
   rollback of one release open each other's artifacts: the first opens with the derived key or the
   ring key and seals with the ring key; the second seals with the derived key; the third stops
   opening with the ring key.
   _Amended 2026-12-14 (#985):_ the second and third steps ship with the first, in v0.9: byward has
   no production users yet, so v0.9 seals and opens with the derived keys only, and the upgrade
   from v0.8 signs every user out once.

**Consequences.** If a ring key leaks, every key derived from it leaks too (SP 800-57 Pt 1 Rev 5
§8.2.4); every replica holds every key anyway, so separate directories would rarely isolate one
purpose. The 2^32 random-nonce bound of SP 800-38D §8.3 applies per purpose.

**Considered.** A key directory per purpose: rejected, seven directories of operator work for
isolation that every replica holding every key undoes. A counter-mode KDF of our own over
`crypto/hmac`: rejected, it sits outside Go's FIPS module. Sealing with the derived keys in the first
release: rejected, a replica not yet upgraded, or a rollback, could not open what it sealed.

## Amendment 2026-12-18 (a cap of 100 live sign-in grants per user, #1075)

**Context.** Each sign-in creates a grant that lives for the refresh-token lifetime (30 days by
default) and can hold sealed IdP tokens. The `/authorize` and `/token` budgets are per client
address, so a user with a valid IdP account could script sign-ins and grow the store without a bound
of byward's own. Registered clients are capped (ADR-0008 §3); grants were not.

**Decision.**

1. **At most 100 live sign-in grants per user**, by the user key alone, as revocation keys a user.
   A sign-in grant is one that holds IdP tokens: every grant of the IdP callback does, and only
   those. A grant is live until its `ExpiresAt`; a sign-in's grant counts from the callback, before
   its code is redeemed.
   _Amended 2026-12-27 (#1179):_ only redeemed grants count toward the 100, from their redemption;
   unredeemed ones have a cap of their own (amendment 2026-12-27 below). The cap is a constant (`MaxGrantsPerSubject` in
   `internal/broker/broker.go`), not a setting: no legitimate user holds 100 sign-ins at once (one
   per client and device), and nothing shows an operator needing another value.
2. **An ID-JAG's grant is not capped** (ADR-0034). It holds no IdP tokens and no refresh token and
   lives one access lifetime (at most 1 h), and an agent may exchange one per task. Counted, it would
   evict the user's sign-ins, the oldest grants, without any scripting. It is bounded instead by the
   `/token` budget, 60 a minute per client address by default: about 3,600 live per address, 614
   bytes each in PostgreSQL (2.2 MB), which `Collect` removes within 5 minutes of their expiry. It neither
   counts against the cap nor is evicted by it.
3. **The oldest goes, never the new sign-in.** A grant past the cap ends the user's oldest live
   grants (by creation time, then ID) down to one below it, in the store's write that creates the
   new grant: one SERIALIZABLE transaction on PostgreSQL, retried on 40001 (ADR-0007, amendment
   2026-11-13), BEGIN IMMEDIATE on SQLite, one lock in memory. Concurrent sign-ins of one user on
   any replica never leave more than 100.
4. **An eviction ends the grant as a revocation does, except the consent.** The grant goes with its
   code and refresh tokens, and its revocation record refuses its access tokens: at once on the
   replica that evicted it, at their next deny-list sync on the others. The user's consent to the
   grant's client stays: an eviction is not a security event, and that consent is often the one
   just given for the new sign-in, which forgetting would drop.
5. **Audited and counted.** Each eviction is a `grant_revoked` record with `reason` `grant_cap` and
   the user's key, and counts in `byward_grants_evicted_total` (no labels: a user key is no label).

**Consequences.** The store holds at most 100 sign-in grants per user, whatever their sign-in rate.
Nothing clears a grant's IdP tokens (`SetIdPTokens` refuses empty ones, and a refresh replaces them
with new ones), so a sign-in grant counts for its whole life. A user
with more than 100 live sign-ins loses the oldest without notice: an idle device's client must sign
in again, and the audit record says why. A scripted user can sign their own oldest devices out,
nobody else's.
_Amended 2026-12-27 (#1179):_ that last claim was wrong. A third-party page could sign anyone out:
a silent sign-in it starts in the user's browser creates a grant, which counted, though its code
goes to the real client and is never redeemed. Since the amendment below, only a redemption, which
needs the client's PKCE verifier, can end a grant in use.

**Considered.** Refusing the new sign-in at the cap (the client cap's way): rejected, it locks the
user out until a grant expires, up to 30 days, and the sign-in in front of them is the one they
want. A setting: rejected until an operator shows a need. Counting per user and client: rejected,
a scripted user can name any number of clients by CIMD. Counting every grant, an ID-JAG's
included: rejected, an agent exchanging per task would sign the user's devices out.

## Amendment 2026-12-27 (unredeemed sign-ins capped apart, and at most 5 login cookies, #1179)

**Context.** The remembered-consent hint cookie is SameSite=Lax, so a third-party page's top-level
navigation to `/authorize` carries it, and with `prompt=none` or a single IdP session the sign-in
is silent. Its grant is created at the callback, before any code is redeemed, and counted against
the cap of 100: about 100 such navigations in 10 minutes ended the user's real sessions as
`grant_cap` evictions. Each `/authorize` also left a 1,421-byte login cookie for 10 minutes, so about
50 abandoned sign-ins pushed the browser's `Cookie` header past the 64 KiB header limit, and byward
answered every request from that browser 431.

**Decision.**

1. **A grant records its redemption.** The store marks a grant redeemed when its code is redeemed
   (`RedeemGrant`, which replaces `UpdateGrant`; SQLite schema v12 and PostgreSQL v9 add the column).
   Every grant from before the column counts as redeemed, as it counted against the one cap then.
2. **Two pools per user, each capped as the 2026-12-18 amendment caps.** A redemption past 100 live
   redeemed sign-in grants (`MaxGrantsPerSubject`) ends the user's oldest redeemed one, in the write
   that marks the redemption. A sign-in past 20 live unredeemed ones (`MaxPendingGrantsPerSubject`)
   ends the user's oldest unredeemed one, in the write that creates the grant. Neither pool's cap
   ever ends a grant of the other. A code lives 60 s, so a user rarely has more than a few sign-ins
   in flight; 20 leaves room for a client that starts several at once.
3. **At most 5 login cookies per browser.** Each `/authorize` that starts a sign-in expires the
   login cookies the request carries beyond the newest 4, so with its own the browser holds at most
   5. Browsers send cookies of one path oldest first (RFC 6265 §5.4, step 2), so the oldest go;
   their sign-ins end at the callback as any login without its cookie.

**Consequences.** A user holds at most 120 live sign-in grants: 100 redeemed and 20 unredeemed. A
page that forces sign-ins can end only the user's sign-ins still in flight, the oldest of the 20
unredeemed, which the user starts again; it cannot end a grant in use. A user who starts more than
5 sign-ins in one browser within 10 minutes and finishes the oldest first sees that one fail and
signs in again. byward's login cookies add at most 5 cookies of at most 4 KiB each to the Cookie
header, far below its 64 KiB limit.

**Considered.** Evicting unredeemed grants first from one pool of 100: rejected, a user already at
100 redeemed grants would still lose one to each forced sign-in. Telling redeemed grants by their expiry or their code: rejected, the
expiry of a redeemed grant can equal a pending one's, and spent codes are collected after 60 s while
the pending grant lives 10 minutes. Creating the grant at redemption instead of at the callback:
rejected, the callback is where the IdP tokens arrive and the sealed grant ID goes into the code.
Bounding login cookies by opening each to read its time: rejected, the box's expiry is in whole
seconds, and the Cookie header's order already says it.

## Amendment 2026-12-30 (cut-offs kept for app-only tokens, #1295)

**Context.** `revoke-user` and `revoke-all` record a cut-off, which the deny list also applies to Entra
app-only tokens (ADR-0022). Every revocation was kept for 61 minutes, sized for byward's own access tokens.
Entra sets an app-only token's lifetime, so one could outlive its cut-off and be accepted again.

**Decision.**

1. **A cut-off is kept for 29 h 1 min** (`store.CutOffRetention`), a grant's revocation for 61 minutes as
   before (`store.GrantRevocationRetention`): only byward's own tokens carry a grant.
2. **byward refuses an app-only token 29 h after its `iat`,** whatever its `exp` (ADR-0022, amendment of the
   same date). The retention is that bound plus a minute for clock skew between replicas, defined from it in
   code, so neither changes alone.

**Consequences.** The deny list holds each operator revocation about 28 times longer, one row per run
([size replicas](../how-to/size-replicas.md#the-deny-list)). Cut-offs v0.9 already deleted do not come back
with the upgrade. A restore that loses a cut-off brings back an app-only token for at most 29 h from its issue.

**Considered.** Keeping cut-offs longer without a bound on the token: rejected, Microsoft states no maximum
lifetime for an app-only token. Bounding the token's age at 61 minutes: rejected, Entra's default lifetime is
60 to 90 minutes. A setting: rejected, no deployment needs another value. One row per subject instead of one
per run: not needed at the sizes expected.

## Amendment 2026-12-30: a revocation ends open streams (#1301)

**Problem.** §3's deny list was read when a request arrived. A direct resource's `GET` stream or
`subscriptions/listen` stays open for as long as its client likes, so it went on after its token was
revoked. A gateway resource's streams already ended (ADR-0036).

**Decision.**

1. **One rule decides when byward stops acting for a token** (`resource.TokenEnd`), for a gateway's client
   streams, the relay and the stdio bridge. It asks the deny list as the validator does, every 15 s and, where
   byward itself writes the stream, at each message. A list too stale to trust counts as revoked.
2. **A direct resource's streams end on a revocation only, not at expiry.** The Go SDK closes a session once six
   of its streams without event IDs have ended (go-sdk#1175), so ending them at expiry would break clients that renew their
   tokens. The check goes on after the expiry, so a later revocation still ends the stream.
3. **A gateway resource's streams still end at expiry,** now at the moment its validator starts to refuse the
   token (`Identity.RefusedFrom`: its expiry and the leeway, or an app-only token's age bound), so a
   client that connects again gets a 401 and refreshes.
4. **A call in flight finishes.** Cutting it off would lose a result the upstream has already acted on.
   At a direct resource, the relay takes a request for a call only when it has read its whole body as one.
   Any other, such as one over 64 KiB, may be a listen to a more lenient upstream, so a revocation ends its
   answer too.

**Considered.** Ending direct streams at expiry: rejected for the reason in 2. Ending them unless the
sign-in was renewed since: left to #1331, as a replica must first learn of a renewal at another.

## Amendment 2026-12-30: a 2025-11-25 client's `GET` streams end with their token (#1331)

**Problem.** After #1301 a direct resource's stream ended on a revocation only, so a client that never renewed its
token went on receiving what the upstream sent.

**Decision.**

1. **byward starts a 2025-11-25 client's `GET` stream with a priming event:** a new event ID and empty data. That
   revision's transport asks for one at the start of a `POST`'s stream (SHOULD), so its clients can take one here
   too. The Go SDK doesn't count the end of such a stream as a failure. For a `GET` stream the transport asks for a
   `retry` field before the server closes the connection (SHOULD); byward sends none, and clients keep the
   reconnect delay they choose themselves.
2. **Such a stream ends when byward starts to refuse its token,** on direct and gateway resources alike. The client
   reconnects, which makes it renew its token; one that can't gets a 401. This replaces point 2 of the
   amendment for #1301 for these streams.
3. **An upstream never sees byward's event ID.** A Go server answers an ID it never gave with 400. When the stream
   resumed one of the upstream's own, byward's ID carries that, and the relay puts it back on the next `GET`. No
   replica keeps any state for it.
4. **A stdio upstream's notifications that a stream still held at that end wait for the session's next stream,** in
   order, among the 256 that may wait. A revocation drops them, and an upstream's request gets an error in both
   cases, as when no stream is open.
5. **`GET` streams of earlier revisions, and `subscriptions/listen`, keep #1301's rule** at a direct resource. Earlier
   clients may not expect empty data, and no SDK opens an ended listen again.

**Considered.** Ending a stream unless its sign-in was renewed since: rejected for `GET` streams, because the SDKs
don't renew while they only listen (measured with the Go SDK v1.9.1; read in the TypeScript SDK's source), so every
quiet client would lose its stream. For listens it is part 2 of #1331.

## Amendment 2027-01-01: failed revocations are retried, and rotations per grant are capped (#1319)

**Problem.** When the store failed a revocation byward had decided on (a reused token, a refused client), the audit said
`success`, this replica stopped the grant's access tokens for 61 minutes, and nothing tried again: the grant went on at every other
replica, and after that hour here too. Besides, a grant is deleted with every rotated refresh token it still holds (§4), and nothing
bounded their number. On SQLite the deletion took 0.1 s at 50,000 and 5 s at a million, which is where byward gives a store
call up.

**Decision.**

1. **A failed revocation is audited as `failure` and tried again every 5 s** by the replica that decided it, with the time of
   the try, so tokens issued meanwhile are covered. The try that works writes the `success`. The list is in memory, one entry
   per grant, 10,000 at most.
2. **At shutdown there is one last try,** once the requests have finished, within the exit's one deadline (ADR-0018 §9).
3. **A refresh of a grant that holds 50,000 rotated tokens, not counting idled-out ones, ends the grant** as a reuse does. It is a
   constant: refreshing as each token expires makes 336 at the defaults, and 25,632 at the settings' limits.
   PostgreSQL counts before the rotation's transaction, since a count inside it made the rotations of other grants
   fail and retry. Refreshes of one grant at the same time can then each count 49,999 and go on. A replica refreshes a
   grant once at a time, so the grant can pass 50,000 by at most the number of replicas less one, and its
   next refresh ends it.

**Considered.**

- Storing the failed revocations: the store is what failed.
- Forgetting a grant's oldest rotated tokens past the cap: a thief could then refresh until the victim's token is forgotten, and
  the victim's next refresh would no longer end the thief's grant.
- Marking the grant ended and deleting its tokens in steps: three stores and `Collect` would change, for a number
  the cap now bounds.
