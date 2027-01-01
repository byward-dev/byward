# ADR-0034: Enterprise-Managed Authorization — the broker redeems ID-JAGs, built when a mainstream client ships it

- Status: Accepted; built in v0.8, opt-in (`BYWARD_ID_JAG`, #804: #920, #923). Amended 2026-12-13: §3, §5, §6, §8, §11 and Consequences; 2026-12-30: D3 and §2 (dated notes).
- Date: 2026-12-04
- Issue: #796

## Context

**The extension.** Enterprise-Managed Authorization (EMA), `io.modelcontextprotocol/enterprise-managed-authorization`,
is a Stable MCP extension [7]. Its spec is the 2026-07-28 revision in `modelcontextprotocol/ext-auth`, published
2026-10-23 [2]. The flow:

1. The **MCP client** signs the **user** in at the enterprise **IdP**.
2. It exchanges the ID token at the IdP by RFC 8693 token exchange for an **ID-JAG** (Identity Assertion JWT
   Authorization Grant): `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, `audience` = the issuer of
   the MCP server's authorization server, and optionally `resource` = the MCP server [2, §4].
3. It presents the ID-JAG at that authorization server's token endpoint with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, and gets an access token audience-restricted to the
   MCP server [2, §5, §5.1].

For byward, the authorization server is the **broker**, the MCP server is the **protected resource**, and the
access token is a **proxy token**. The IdP's admin policy decides which users may use which MCP client with which
MCP server [2, §7.2]. No browser redirect reaches byward.

**The IETF draft has moved.** The MCP spec cites draft-ietf-oauth-identity-assertion-authz-grant-04 (21 May 2026)
throughout [2]. The current revision is -06 (31 October 2026, WG document) [3][4]. The differences that matter
to byward as the resource authorization server are listed below, with the decision each one drives:

| # | -04 [3] | -06 [4] | Here |
|---|---|---|---|
| D1 | Client authentication: "This specification SHOULD only be supported for confidential clients" (§9.1). | The resource AS "SHOULD require client authentication. It MUST reject a request that has neither client authentication nor a sender-constrained ID-JAG … with invalid_client" (§4.4). | §4 |
| D2 | Issuer trust and keys are left to RFC 7521 §5.2. | The resource AS MUST reject an untrusted `iss` with `invalid_grant`, SHOULD take keys from the `jwks_uri` in the issuer's metadata, and accepts only the algorithms it allows for that issuer (§4.4.1). New IdP metadata `id_jag_signing_alg_values_supported` (§7.1). | §2 |
| D3 | The IdP MUST include `tenant` "if the issuer is multi-tenant and the tenant context is relevant for the Resource Authorization Server" (§6.1). No rule for the resource AS. _(Corrected 2026-12-30, #1353: this said "No tenant rule".)_ | A multi-tenant issuer's ID-JAG MUST carry `tenant`, trusted with `iss` for the recipient tenant, or be refused (§4.4.1). | §2 |
| D4 | `resource` processed per RFC 8707; the AS may grant a subset (§4.4.1). | Each `resource` MUST be governed by this AS, else `invalid_grant`; the token MUST be restricted to them; `access_denied` if none is acceptable; absent `resource` may default or be required (§4.4.1). Compared by simple string comparison (RFC 3986 §6.2.1, §4.3). | §3 |
| D5 | Errors are not profiled. | `invalid_grant` when the ID-JAG fails validation ("a re-issued ID-JAG may resolve the error"); `access_denied` when it is valid but the user or client is not authorized ("a re-issued ID-JAG will not resolve the error") (§4.4.3). | §5 |
| D6 | The response MUST include the granted `resource`, `scope` and `authorization_details` (§4.4.1). | Only the granted `scope` and `authorization_details` (§4.4.1). | §6 |
| D7 | The AS SHOULD NOT return a refresh token (§4.4.3). | The same, plus: a client MAY re-submit the same ID-JAG for a new access token, and the AS can "accept each ID-JAG only once by tracking its jti" or refuse an `exp` longer than its policy allows (§4.4.4). | §6, §7 |
| D8 | DPoP binding of the ID-JAG (`cnf`, §9.8). | DPoP and mTLS binding (§9.11); a `cnf` claim MUST be verified (§4.4.1). | §4 |
| D9 | `sub` identifies the user. | `sub` is "selected by the IdP Authorization Server for the Resource Authorization Server identified by the aud claim" (§3.1, §5.2). | §8 |

The resource AS metadata rule (§7.2, `authorization_grant_profiles_supported`) is the same in both [3][4].

**IdPs that issue ID-JAGs** (MCP docs' table, source as of 2026-11-16 [1]): Athenz, Descope, Janssen (since 2.2.0,
off by default, "targeting draft revision 04"), Okta (Cross App Access), Ping Identity (PingFederate 13.1 and later)
and ThunderID (1.0 and later). Auth0, AuthPlane, Keycloak, Scalekit, Stytch and WorkOS only accept ID-JAGs, so they
cannot be the IdP here. Keycloak's accepting role is experimental, since 26.7.0. Microsoft Entra is not in the table [1],
and a search found no Microsoft documentation of ID-JAG issuance (2026-12-04; unverified beyond that search).
ADR-0022 already recorded "Entra issues no ID-JAG".

**Okta's ID-JAGs come from its org authorization server.** Okta's validation guide says "The Okta org authorization
server issues the ID-JAGs", with keys at `https://{yourOktaDomain}/oauth2/v1/keys`, and warns that the path must not
contain `/default/` [5]. byward's `okta` preset refuses an org authorization server issuer and requires a custom one,
`https://{domain}/oauth2/{id}` (`internal/idp/oidc/presets.go`). With Okta, the ID-JAG's `iss` is therefore not
byward's configured IdP issuer.

**MCP clients** (client matrix, source as of 2026-12-03 [6]): Glean, the mcpc CLI, Archestra.AI and agentgateway are
marked for Enterprise Auth. Claude (web, Desktop and Code), VS Code GitHub Copilot, Microsoft 365 Copilot, ChatGPT,
Cursor and Goose are not. The matrix is "maintained by the community", and its note says auth extension support is
"tracked separately" [6].

**byward today.**
- `/token` answers `authorization_code` and `refresh_token`. jwt-bearer is refused with `unsupported_grant_type`
  (ADR-0022 §9, invariant 19).
- The access gate runs when a grant is created and at every refresh (ADR-0015 §1).
- Consent comes before the IdP redirect (ADR-0010 §1, invariant 5).
- Client registration offers static clients, CIMD and DCR. Clients authenticate with `none` or `private_key_jwt`
  (static clients also with a secret), and `private_key_jwt` assertions are single use across replicas
  (ADR-0008 §5–6).
- byward has no DPoP (ADR-0014 §5).

## Decision

1. **The broker redeems ID-JAGs, opt-in.** `/token` accepts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
   only with the setting on. The `assertion` must be an ID-JAG: header `typ` exactly `oauth-id-jag+jwt` [4, §4.4.1].
   Any other JWT is refused with `invalid_grant`, so an ID token or a client assertion can never be redeemed. With the
   setting off, the grant stays `unsupported_grant_type`, as today. The broker never calls the IdP on this path; it
   only fetches the IdP's keys.

2. **Issuer, keys and signature.**
   - `iss` must equal the **ID-JAG issuer** exactly.
   - For a generic OIDC IdP, the ID-JAG issuer is the configured IdP issuer.
   - For the `okta` preset, it is the origin of the configured custom authorization server's issuer, taken as Okta's
     org authorization server [5]. It is derived from config, never set to an arbitrary URL (invariant 3). That the
     org server's issuer is exactly that origin, also on an Okta custom domain, is unverified here; the
     implementation checks it.
   - Keys come from the `jwks_uri` of that issuer's discovery document, whose `issuer` must match exactly, as
     `discover` already requires (invariant 3) [4, §4.4.1].
   - Only asymmetric algorithms the IdP adapter already allows for ID tokens are accepted. `none` and HMAC never are,
     although the MCP spec's example assertion header decodes to `HS256` [2, §5] (RFC 8725 §3.1).
   - The verifier is the existing `idp.VerifyTypedSignature`.
   - EMA is refused at startup for the Entra adapter, which has no ID-JAG issuer [1], and so for multi-tenant
     `organizations` too. The OIDC adapter has one issuer, so the -06 tenant rule (D3) does not arise. A `tenant`
     claim is not used for trust.

   _Amended 2026-12-30 (#1353):_ an ID-JAG with a `tenant` claim is refused with `invalid_grant`; a `null` one counts
   as absent, as `cnf` does. One configured
   issuer can still be multi-tenant, so D3 does arise: such an issuer MUST send `tenant` [4, §6.1], its `sub` is
   unique only within the tenant [4, §3.1], and byward trusts no tenant [4, §4.4.1]. `aud_tenant` is ignored: it
   names a tenant of the resource authorization server, and byward has none. An issuer that several organizations
   share but that sends no `tenant` can't be detected. Descope documents one: its issuer is the project, a project
   can have several tenants, and its example ID-JAG has no `tenant` [9][10]. The guide therefore requires an issuer
   that belongs to one organization.

3. **Claims** (RFC 7521 §5.2, RFC 7523 §3, [4, §3.1, §4.4.1]):
   - `aud` is byward's issuer exactly, as a string or a one-element array (D2).
   - `exp`, and `iat` if present, are checked with ADR-0014's 30 s leeway.
   - `exp` may be at most 1 hour ahead, the longest proxy-token lifetime (ADR-0006 §5). This bounds the replay
     record in §7. Whether 1 hour covers every supported IdP's ID-JAG lifetime is unverified; Okta's pages state none [5].
   - `jti` is required.
   - `sub` is required.
   - `resource`, if present (a string or an array), must contain only byward's resource URL, compared exactly
     (`foreignResource`'s rule), else `invalid_grant` [4, §4.4.1] (D4). If absent, the resource is byward's own: one
     broker governs one protected resource, which -06 allows as a default and the MCP docs describe [1][4].
   - `scope` is granted as the authorization code grant grants it today.
   - `authorization_details` is refused with `invalid_grant`, since byward implements no RFC 9396 type.

   _Amended 2026-12-13 (#804, as built):_ with several protected resources (ADR-0035), the resource follows
   ADR-0035 §4 as at `/authorize`: the one served URL the `resource` claim names (given once or more), else
   the default resource, else the one resource the `scope` names. A URL byward does not serve, or two
   different URLs, is `invalid_grant`: a grant belongs to one resource. A `resource` form parameter that
   names another resource is `invalid_target`. A `scope` claim that is not a string is `invalid_grant`, and
   `offline_access` is dropped from the granted scope (§6).

4. **Client.**
   - The `client_id` claim must name a client registered at the broker: a static client, or a CIMD URL [2, §5].
   - DCR client IDs are random per registration, so an IdP cannot name one in advance. A DCR client is refused.
   - The client must authenticate as that client: `private_key_jwt`, single use as today, or a static client's secret.
   - A client with `none` is refused with `invalid_client`. -06 allows that only for a sender-constrained ID-JAG [4, §4.4],
     and byward has no DPoP or mTLS binding (ADR-0014 §5). This meets -04's "confidential clients" too (D1). The MCP
     spec's "optionally authenticate using private_key_jwt" for CIMD clients [2, §5] is narrowed to "must".
   - An ID-JAG with `cnf` is refused with `invalid_grant`, since byward cannot verify the binding (D8).
   - The client's registration must list the jwt-bearer grant: the static clients file, or the CIMD document's
     `grant_types`.
   - The client denylist (ADR-0008 §9) applies.

5. **Access gate and errors.** The ID-JAG's claims become an `idp.Identity` through the adapter's claims mapping
   (roles and groups claims, ADR-0011 amendment). The access gate (ADR-0015) runs at every redemption, which takes
   the place of both "grant created" and "every refresh". A gate denial, a denylisted client or a missing
   jwt-bearer grant is `access_denied`, because a re-issued ID-JAG will not help [4, §4.4.3] (D5). Every validation
   failure in §1–§4 is `invalid_grant`. `error_description` stays a fixed string with the request ID (ADR-0021 §2,
   invariant 15). A claim the gate needs but the ID-JAG lacks denies: `groups`, or `email_verified` for an email
   domain rule. Whether each IdP puts roles or groups in its ID-JAGs is unverified; Okta's claim table lists neither [5].

   _Amended 2026-12-13 (#804, as built):_ a client the denylist refuses at lookup is `invalid_client`, as
   every grant at `/token` answers it, and so is a request with no client credential (§4). A denial found
   after the client authenticated is `access_denied`: a client without the jwt-bearer grant, a client
   denied by its redirect host, a gate denial, and a resource whose upstream gets the user's IdP token
   (On-Behalf-Of or token exchange), which an ID-JAG does not carry (ADR-0036 §7). The IdP's keys out of
   reach is `503 temporarily_unavailable` with `Retry-After`, as a store failure is.

6. **What is issued.** Each redemption creates a grant with no refresh-token family and no IdP tokens. It lasts one
   proxy-token lifetime, and one proxy token is issued under it (ADR-0006 §2). No refresh token is issued
   [3, §4.4.3][4, §4.4.4] (D7). The response carries the granted `scope` (D6). The grant is what `/revoke`, the
   deny list, `revoke-user` and the audit stream already act on. The grant record notes that it came from an ID-JAG.

   _Amended 2026-12-13 (#804, as built):_ the grant record has no origin column. The `token_issued` audit
   record carries `grant_origin: "id-jag"` instead. With the `okta` preset, the grant's issuer is the org
   authorization server, not the configured issuer a sign-in's grant has; `revoke-user` and the access gate
   key on the user key alone, so both cover such grants.

7. **Replay.** An ID-JAG is single use. Its replay key is the hash of `iss` and `jti`, spent atomically in the store
   until the ID-JAG's `exp` across replicas, on the pattern of `ClientAssertions`. RFC 7523 §3 lets the AS keep "the set
   of used "jti" values" to refuse a replay, and -06 lets it "accept each ID-JAG only once by tracking its jti" [4, §4.4.4]. A client whose
   re-submission is refused "SHOULD request a new ID-JAG" [4, §4.4.4].

8. **User key.** The user key is the ID-JAG's `sub`, as for an OIDC ID token (CONTEXT.md, **user key**). -06 lets an
   IdP select `sub` per audience (D9) [4, §5.2]. If the IdP gives byward's IdP app and byward's issuer different
   subjects for one person, that person gets two user keys. They would then have two stdio processes, and
   `revoke-user` on one key misses the other. The docs tell the operator to check this per IdP; for Okta it is
   unverified [5].

   _Amended 2026-12-13 (#804, maintainer decision):_ `BYWARD_ID_JAG` is refused at startup unless
   `BYWARD_OIDC_SUBJECT_CLAIM` is `sub`, the default, so the ID-JAG's `sub` and the ID token's user key
   are the same claim. Relaxing this later is not breaking.

9. **Discovery.** With the setting on, AS metadata adds `authorization_grant_profiles_supported`:
   `["urn:ietf:params:oauth:grant-profile:id-jag"]`, and adds `urn:ietf:params:oauth:grant-type:jwt-bearer` to
   `grant_types_supported`, as -04 and -06 §7.2 require together [3][4]. The EMA spec names AS metadata as the
   discovery mechanism [2, §6]. MCP extensions are also declared in the MCP server's capabilities [7], but byward
   does not rewrite the upstream's responses (ADR-0003), so that declaration stays the upstream's.

10. **Consent.** No consent page is shown on this path. The page protects the IdP redirect from the confused deputy,
    which needs all of these: a proxy that uses a "static client ID with a third-party authorization server", clients
    that "dynamically register", a "consent cookie", and no "per-client consent before forwarding" [8]. EMA has no
    redirect and no cookie. The IdP evaluates its admin policy per client and user and names the client
    in `client_id` [2, §4.1, §7.2], and §4 requires the client to authenticate as that client. The operator's opt-in
    (§1), the access gate (§5) and the denylist (§4) remain byward's own controls. Invariant 5 keeps its meaning for
    the redirect flow.

11. **Trigger.** Build this when the first mainstream MCP client ships EMA: Claude, VS Code GitHub Copilot, Cursor
    or ChatGPT, per the client matrix [6] or that client's own docs. Until then the jwt-bearer grant stays refused.
    The coordinating session re-checks [6] at each release cut.

    _Amended 2026-12-13 (#804):_ built in v0.8, opt-in, without waiting for a mainstream client (maintainer
    decision 2026-12-05, ROADMAP "Release sequence"). The re-check at each release cut stays, to run that
    client when one ships.

12. **First IdPs.** First, the generic OIDC IdP with the issuer rule of §2, tested against the fake IdP
    (`internal/testutil/fakeidp`) issuing ID-JAGs. Second, the `okta` preset, with the derived org issuer. Okta
    issues ID-JAGs, and byward has a verified Okta guide (`docs/how-to/okta.md`). Ping Identity, Descope,
    ThunderID, Janssen and Athenz go through the generic OIDC adapter [1]. Entra is out until Microsoft documents
    ID-JAG issuance.

## Consequences

- **Amendments when this is built:**
  - Invariant 19: jwt-bearer is accepted for ID-JAGs only, opt-in.
  - Invariant 5: per-client consent applies before the IdP redirect, and the IdP's policy stands in for it on
    this path.
  - ADR-0015 §1: the gate also runs at each ID-JAG redemption.
  - ADR-0022 §9: jwt-bearer is no longer always refused.
- **Revocation:** revoking a user at the IdP stops new ID-JAGs, but a proxy token already issued lives out its
  lifetime (1 h at most), as ADR-0015's consequence says of refresh. The MCP docs' "taking effect immediately"
  [1] holds for byward only through its own revoke commands (ADR-0006 §9).
- **Who can use it:** clients without a key cannot use EMA until byward supports DPoP. DCR clients cannot use it at
  all.
- **Audit:** ADR-0021 §3 gains an event per redemption (accepted, refused with its reason class, gate denial),
  carrying the `jti`, the client and the user key, never the ID-JAG (invariant 2).
  _Amended 2026-12-13 (#804, as built):_ an accepted redemption is the `token_issued` record with
  `grant_origin: "id-jag"`, and a gate denial is the gate's own audit record, as at sign-in. A refused
  ID-JAG is logged at Info with the client ID and the reason, never the ID-JAG itself; there is no audit
  record or metric for it yet. _(Corrected 2026-12-30, #1353: it is also audited as `token_rejected`, with the OAuth
  error code as the reason, and counted with the other audit events.)_
- **A fourth assertion:** "assertion" alone already means three things (CONTEXT.md, flagged ambiguities). The
  ID-JAG becomes a fourth, and CONTEXT.md gains an **ID-JAG** entry when this is built.
- The MCP spec still cites -04. A later spec revision citing -06 or an RFC needs a re-read of the table above.

## Considered options

- **Accept the ID-JAG at the MCP endpoint, as ADR-0022 accepts app-only tokens:** rejected. The ID-JAG's `aud` is
  the authorization server, not the resource [4, §3.1], and the spec has it redeemed at the token endpoint [2, §5].
- **Bound the proxy token by the ID-JAG's `exp`:** rejected. Short ID-JAGs (300 s in the spec's example [2, §4.2])
  would send clients back to the IdP every few minutes. The spec leaves the access token lifetime to the AS
  (example: 86400 s) [4, §4.4.2].
- **Allow re-submission until `exp`:** rejected. Single use costs a client one exchange at the IdP, which -06
  expects [4, §4.4.4], and leaves a stolen ID-JAG a single redemption.
- **Accept public clients:** rejected without sender-constraining [4, §4.4, §9.1].
- **A separately configured ID-JAG issuer URL:** rejected. The issuer is derived from the IdP config (invariant 3).
- **A setting for the tenant to trust at a multi-tenant issuer** (2026-12-30, #1353): not now. In the docs
  read for the IdPs that the MCP docs' table [1] lists as issuing ID-JAGs, none shows a `tenant` claim. Not every
  one of them shows an example or a claim list (Athenz has neither), so this doesn't prove that none sends it.
  ThunderID's unreleased docs only reserve the name [11]. It can be added later without breaking the refusal (§2).

## Sources

All read 2026-12-04, except 9 to 11, read 2026-12-30, and the table in 1, read again that day.

1. MCP docs, Enterprise-Managed Authorization, <https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization>
   (source: `modelcontextprotocol/modelcontextprotocol`, `docs/extensions/auth/enterprise-managed-authorization.mdx`,
   last changed 2026-11-16).
2. MCP ext-auth, Enterprise-Managed Authorization, Protocol Revision 2026-07-28,
   <https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization/2026-07-28/enterprise-managed-authorization.mdx>
   (commit f58587c413, 2026-10-23).
3. draft-ietf-oauth-identity-assertion-authz-grant-04, <https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-04.txt>.
4. draft-ietf-oauth-identity-assertion-authz-grant-06, <https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.txt>
   (its Document History lists the -05 and -06 changes).
5. Okta, Validate an ID-JAG, <https://developer.okta.com/docs/guides/xaa-validate-id-jag/main/>, and Cross App
   Access, <https://developer.okta.com/docs/concepts/xaa/>.
6. MCP docs, Extension client matrix, <https://modelcontextprotocol.io/extensions/client-matrix> (source:
   `docs/extensions/client-matrix.mdx`, last changed 2026-12-03).
7. MCP docs, Extensions overview, <https://modelcontextprotocol.io/extensions/overview>.
8. MCP 2026-07-28, Security Best Practices, Confused Deputy Problem,
   <https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices>.
9. Descope, How XAA and ID-JAG Work, <https://docs.descope.com/agentic-identity-hub/enterprise-managed-authorization/how-xaa-works>.
10. Descope, Tenants, <https://docs.descope.com/management/tenant-management>.
11. ThunderID, Issue Identity Assertions ("next", unreleased),
    <https://thunderid.dev/docs/next/guides/protocols/oauth-oidc/identity-assertion-grant/issue-identity-assertions/>.
