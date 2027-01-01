# OWASP ASVS 5.0.0 self-assessment

byward's self-assessment against the [OWASP Application Security Verification Standard
5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0), levels 1 and 2, for the chapters byward
implements. **This is self-assessed: no one has audited or certified it.** OWASP certifies no one.
Independent assurance is tracked in [#268](https://github.com/byward-dev/byward/issues/268).

- **Assessed:** 2026-12-04, on `main` at commit `3c2309c9` (after v0.6.0). Each status was checked
  in the code, a test, a doc or a setting at that commit. `mise run check`, which runs every test
  named here, passes at that commit.
- **Updated:** 14.3.2 was re-rated Met after #811 made every MCP endpoint answer `no-store`.
- **Updated:** #810 added the missing documents. It re-rated 6.1.1, 6.1.3, 7.1.1, 7.1.3, 11.1.2,
  13.1.1, 13.3.1, 14.1.1, 14.1.2, 14.2.4, 16.1.1, 16.2.2 and 16.4.2 to Met, and 7.1.2 to Partly met;
  11.1.1 and 11.2.2 stay Partly met for what the code does.
- **Updated:** #1075 capped a user's live sign-in grants at 100. 7.1.2 stays Partly met: ID-JAG
  exchanges' grants have no per-user maximum.
- **Requirements:** from the standard's
  [CSV](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv).
  Each is paraphrased, so read the standard for the full text. IDs drop the leading `V`, as in the
  [security posture](../security-posture.md). Each requirement's level is in brackets.
- **Chapters assessed:** V6–V11, V13, V14 and V16.
- **Not assessed yet:**
  - V1–V5 (encoding, validation, web frontend, API, files): byward relays MCP bodies without
    parsing them, and its own pages are two.
  - V12 (secure communication): one finding is noted under 11.3.2.
  - V15 (secure coding and architecture).
  - V17 (WebRTC): byward has none.

## Result

| Chapter | Met | Partly met | Not met | Not applicable | Total |
|---|---|---|---|---|---|
| V6 Authentication | 6 | 0 | 1 | 28 | 35 |
| V7 Session Management | 11 | 3 | 1 | 3 | 18 |
| V8 Authorization | 3 | 1 | 0 | 3 | 7 |
| V9 Self-contained Tokens | 7 | 0 | 0 | 0 | 7 |
| V10 OAuth and OIDC | 20 | 2 | 2 | 5 | 29 |
| V11 Cryptography | 9 | 3 | 0 | 2 | 14 |
| V13 Configuration | 8 | 5 | 0 | 0 | 13 |
| V14 Data Protection | 8 | 1 | 0 | 0 | 9 |
| V16 Security Logging and Error Handling | 15 | 1 | 0 | 0 | 16 |
| **Total** | **87** | **16** | **4** | **41** | **148** |

- **Not met:**
  - Users have no page to review or revoke what they granted (7.5.2, 10.4.9, 10.7.3).
  - byward neither requires nor checks MFA (6.3.3).
- **Partly met:** each is a behaviour gap in the security posture's Known gaps, a choice an ADR
  accepts, or a design decision not taken. Every gap is listed under [Gaps](#gaps).

**What byward authenticates.** byward has no passwords and no user accounts of its own. Users sign
in at the **IdP**, Entra ID or an OIDC IdP, one per proxy.

- Toward the IdP, byward is an OIDC relying party.
- Toward MCP clients, it is an OAuth 2.1 authorization server (the **broker**).

Password, MFA and account recovery requirements are therefore the IdP's. Each such row says either
that byward has no such feature (Not applicable) or how it does its part.

**What "session" means here.** byward's session is the **grant**: one user's authorization of one
MCP client. The grant owns the refresh-token family and the stored IdP tokens, and revoking it ends
every proxy token issued under it.

- **Its tokens:** the sealed access token, which is self-contained, and the refresh token, a
  reference token.
- **The browser state** exists only while a sign-in is in progress: the sealed login cookie and the
  consent flow (10 minutes). There is also the `__Host-` consent hint cookie, which only lets
  `/authorize` skip the consent page.
- **The MCP session** (`Mcp-Session-Id`) is the upstream's, not an authentication session.

**Which byward role each V9 and V10 section is about:**

| ASVS section | byward's role there |
|---|---|
| V9 Self-contained tokens | **Issuer and verifier** of its own sealed tokens (AES-256-GCM, not JWTs; `internal/token`). **Verifier** of the IdP's ID tokens, of Entra app-only access tokens (opt-in) and of client assertions (`private_key_jwt`), all JWS through go-jose. **Issuer** of the ES256 identity assertion to the upstream (`internal/assertion`). |
| 10.2 OAuth client, 10.5 OIDC client | The broker as the IdP's client and relying party (`internal/idp`, `internal/broker/authorize.go`). |
| 10.3 Resource server | The MCP endpoint (`internal/resource`, `internal/token/validator.go`). |
| 10.4 Authorization server, 10.7 Consent | The broker toward MCP clients (`internal/broker`, `internal/registration`). |
| 10.6 OpenID Provider | None: byward issues no ID tokens. `response_types_supported` is `code`, and the `openid` scope is refused. |

## V6 Authentication

### 6.1 Authentication documentation

| Requirement | Status | Evidence |
|---|---|---|
| **6.1.1** (L1) Documented anti-automation against credential stuffing and brute force, without malicious lockout | Met | [Ways to authenticate](../security-posture.md#ways-to-authenticate) says that password guessing and credential stuffing are the IdP's to stop, since byward never sees a password, and that byward has no lockout of its own, so none can be triggered. The OAuth endpoints' per-address token buckets, their defaults and the setting that raises them are in [rate limits](../reference/rate-limits.md) and [ADR-0018](../adr/0018-hardening.md) §6–§8. The one credential byward checks itself, a static client's secret, is limited per address only, by decision: a per-client limit would be a lockout anyone who knows a client ID could trigger ([Accepted, #939](../security-posture.md#ways-to-authenticate)). Re-rated by #810. |
| **6.1.2** (L2) Documented list of context-specific words banned in passwords | Not applicable | byward has no passwords; users' passwords are set at the IdP. |
| **6.1.3** (L2) All authentication pathways documented with their controls and strength | Met | [Ways to authenticate](../security-posture.md#ways-to-authenticate) lists every pathway in one table, with its credential, who checks it and its controls: user sign-in at the IdP, the byward access token, the Entra app-only token, client authentication at `/token` and `/revoke`, the stdio token socket, the operator commands, the internal listener and `--insecure-no-auth`. The [HTTP endpoints](../reference/endpoints.md) row for the MCP endpoint names the app-only token. Re-rated by #810. |

### 6.2 Password security

byward stores, sets and checks no user password, and its pages have no password field (no
`type="password"` in `internal/`). A static confidential client's secret is a client credential the
operator sets, read from a file, not a user password.

| Requirement | Status | Evidence |
|---|---|---|
| **6.2.1** (L1) Passwords at least 8 characters, 15 recommended | Not applicable | No user passwords; the IdP sets the policy. |
| **6.2.2** (L1) Users can change their password | Not applicable | No user passwords; changed at the IdP. |
| **6.2.3** (L1) Password change needs the current and new password | Not applicable | No user passwords. |
| **6.2.4** (L1) New passwords checked against the top 3000 passwords | Not applicable | No user passwords. |
| **6.2.5** (L1) No composition rules | Not applicable | No user passwords. |
| **6.2.6** (L1) Password fields are `type=password` | Not applicable | byward's pages (consent, errors) have no password field; the IdP's sign-in page does ([page.go](../../internal/broker/page.go)). |
| **6.2.7** (L1) Paste and password managers allowed | Not applicable | No password field. |
| **6.2.8** (L1) Password verified exactly as received | Not applicable | byward verifies no user password. |
| **6.2.9** (L2) Passwords of 64 characters or more allowed | Not applicable | No user passwords. |
| **6.2.10** (L2) No periodic password rotation | Not applicable | No user passwords. |
| **6.2.11** (L2) Context-specific word list enforced | Not applicable | No user passwords. |
| **6.2.12** (L2) New passwords checked against breached passwords | Not applicable | No user passwords. |

### 6.3 General authentication security

| Requirement | Status | Evidence |
|---|---|---|
| **6.3.1** (L1) Anti-stuffing and brute-force controls implemented as documented | Met | The budgets in [rate limits](../reference/rate-limits.md) are what [ratelimit](../../internal/ratelimit) applies on `/authorize`, `/consent`, `/callback/{idp}`, `/token`, `/revoke` and `/register`, IPv6 by /64 (`TestBudgetsArePerAddressAndPerEndpoint`, `TestIPv6IsGroupedBy64`, `TestEveryEndpointHasADefaultBudget`, `TestThrottledTokenIsRefusedBeforeItsBodyIsRead`). There is no per-client throttle, by the decision recorded in [ways to authenticate](../security-posture.md#ways-to-authenticate) (#939). User password attacks happen at the IdP. |
| **6.3.2** (L1) No default accounts | Met | byward has no user or admin accounts. No client ships with it: the static clients file is the operator's and optional ([settings.go](../../internal/config/settings.go), `static-clients-file`), and the image copies only the binary and licences ([Dockerfile](../../Dockerfile)). |
| **6.3.3** (L2) MFA, or a combination of single factors, is required for access | Not met | byward neither requires nor checks MFA: it reads no `acr` or `amr` (they are listed only to refuse them as gate claims, [config_idp.go](../../internal/config/config_idp.go) `protocolClaims`), and sends no `acr_values`. Whether users need MFA is decided by the operator's IdP policy (Entra Conditional Access, an OIDC IdP's flows). No document tells the operator to require it or gives the rationale the requirement asks for. |
| **6.3.4** (L2) No undocumented pathways; controls consistent across them | Met | Every pathway listed under 6.1.3 is documented. The MCP endpoint takes only a sealed proxy token, or with `BYWARD_APP_TOKENS=entra` an Entra app-only token chosen by format and never by fallback (`TestTheValidatorIsChosenByFormatAndNeverFallsBack`, [dispatch](../../internal/resource)), checked on every request with a pinned issuer, audience and a required app role (`TestAnAppOnlyTokenFailingAnyCheckIsRefused`). `/token` offers no `client_credentials`, jwt-bearer or token-exchange grant (invariant 19). Every route is listed in [HTTP endpoints](../reference/endpoints.md), pinned by `TestTheEndpointsReferenceListsEveryRoute`. |

### 6.4 Authentication factor lifecycle and recovery

| Requirement | Status | Evidence |
|---|---|---|
| **6.4.1** (L1) Initial passwords or activation codes are random, short-lived, single use | Not applicable | byward issues no initial passwords or activation codes. DCR issues no client secret ([DCR](../how-to/dcr.md)). |
| **6.4.2** (L1) No password hints or secret questions | Not applicable | byward has no passwords and no account recovery. |
| **6.4.3** (L2) Secure password reset that keeps MFA | Not applicable | Password reset happens at the IdP. |
| **6.4.4** (L2) Lost MFA factor needs identity proofing at enrolment level | Not applicable | byward enrols no factors; the IdP does. |

### 6.5 General multi-factor authentication

| Requirement | Status | Evidence |
|---|---|---|
| **6.5.1** (L2) Lookup secrets, out-of-band codes and TOTPs are single use | Not applicable | byward has no lookup secrets, out-of-band codes or TOTPs; MFA is the IdP's. |
| **6.5.2** (L2) Low-entropy lookup secrets stored with a salted password hash | Not applicable | As 6.5.1. |
| **6.5.3** (L2) Lookup secrets, OOB codes and TOTP seeds from a CSPRNG | Not applicable | As 6.5.1. |
| **6.5.4** (L2) Lookup secrets and OOB codes have 20 bits of entropy or more | Not applicable | As 6.5.1. |
| **6.5.5** (L2) OOB requests last at most 10 min, TOTPs 30 s | Not applicable | As 6.5.1. |

### 6.6 Out-of-band authentication

| Requirement | Status | Evidence |
|---|---|---|
| **6.6.1** (L2) SMS or phone OTP only to validated numbers, with stronger options | Not applicable | byward sends no OTPs. |
| **6.6.2** (L2) OOB codes bound to their authentication request | Not applicable | byward has no out-of-band authentication. |
| **6.6.3** (L2) OOB codes rate-limited against brute force | Not applicable | byward has no out-of-band authentication. |

### 6.8 Authentication with an identity provider

| Requirement | Status | Evidence |
|---|---|---|
| **6.8.1** (L2) With several IdPs, identity cannot be spoofed across them | Not applicable | One IdP per proxy; several IdPs per proxy are out of scope ([ADR-0011](../adr/0011-idp-adapters.md) §8). Why, and the alternatives (federate at the IdP, one byward per IdP), are in [several identity providers](../how-to/several-identity-providers.md). With Entra the user key is `tid:oid`. A subject claim users can change (`email`, `preferred_username`) logs a warning at every start ([OIDC](../how-to/oidc.md), [harden a deployment](../how-to/harden-a-deployment.md#an-oidc-idp)). |
| **6.8.2** (L2) Signatures on authentication assertions always validated; unsigned refused | Met | Every IdP JWT goes through [idtoken.go](../../internal/idp/idtoken.go): `none` and `HS*` are always removed from the allowlist, exactly one signature, key from the IdP's JWKS by `kid`, then `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` and `sub`. Entra allows RS256 only ([entra.go](../../internal/idp/entra/entra.go)); an OIDC IdP RS256, ES256, PS256 ([oidc.go](../../internal/idp/oidc/oidc.go)). Tests: `TestVerifyJWT` (tampered signature, `alg: none`, HS256 signed with the public key, claim cases), `TestIssuerMustMatchTokenTenantAndAllowlist`, `TestAnAppOnlyTokenFailingAnyCheckIsRefused`. |
| **6.8.3** (L2) SAML assertions used once | Not applicable | byward speaks no SAML. An IdP that brokers a SAML source does the SAML processing itself. |
| **6.8.4** (L2) Required authentication strength checked from IdP claims (`acr`, `amr`, `auth_time`), else a documented fallback | Not applicable | No byward function expects a particular strength, method or recentness, so there is nothing to check. byward reads none of these claims (see 6.3.3, where the absence of an MFA requirement is the gap). |

## V7 Session Management

### 7.1 Session management documentation

| Requirement | Status | Evidence |
|---|---|---|
| **7.1.1** (L2) Idle and absolute lifetimes documented, with any deviation from NIST SP 800-63B justified | Met | Grant lifetimes are documented: 30 days absolute, 14 days idle, access token 1 h, each a bounded setting ([ADR-0006](../adr/0006-token-model.md) §5 and its 2026-11-28 amendment, [Token model](../security-posture.md#token-model), [settings](../reference/settings.md)). [Sessions and re-authentication](../security-posture.md#sessions-and-re-authentication) compares them with NIST SP 800-63B-4 (§2.1.3, §2.2.3): the defaults are within AAL1, longer than AAL2's on purpose (an unattended MCP client), and the settings that meet AAL2's 24 h and 1 h are named. Re-authentication is the IdP's. Re-rated by #810. |
| **7.1.2** (L2) Documented number of concurrent sessions per account and what happens at the maximum | Partly met | Documented in [Sessions and re-authentication](../security-posture.md#sessions-and-re-authentication): a user holds at most 100 live redeemed sign-in grants (`MaxGrantsPerSubject`) and 20 unredeemed ones (`MaxPendingGrantsPerSubject`, [broker.go](../../internal/broker/broker.go)); a redemption or sign-in past its cap ends the user's oldest of that kind, audited as `grant_revoked` with reason `grant_cap` ([ADR-0006, amendments 2026-12-18 and 2026-12-27](../adr/0006-token-model.md#amendment-2026-12-27-unredeemed-sign-ins-capped-apart-and-at-most-5-login-cookies-1179); `TestARedemptionPastTheGrantCapEndsTheUsersOldestRedeemedGrant`, `TestASignInPastThePendingCapEndsTheUsersOldestUnredeemedSignIn`). `byward revoke-user` ends them all. An ID-JAG exchange's grant has no per-user maximum: only the per-address `/token` budget bounds it. Re-rated from Not met by #810; the cap added by #1075. |
| **7.1.3** (L2) Federated systems that manage sessions documented, with how lifetimes, termination and re-authentication are coordinated | Met | [Sessions and re-authentication](../security-posture.md#sessions-and-re-authentication) lists the IdP session, the grant and the client's tokens, how each ends, and how they are coordinated: each refresh also refreshes the IdP tokens, so an IdP that has ended the session refuses the next refresh and the grant is revoked (ADR-0006 §5–§6); byward supports no front-channel or back-channel logout; re-authentication is the IdP's policy. ADR-0006 §7 now notes that revocation at the IdP is not built ([revoke.go](../../internal/broker/revoke.go)). Re-rated by #810. |

### 7.2 Fundamental session management security

| Requirement | Status | Evidence |
|---|---|---|
| **7.2.1** (L1) Session tokens verified by a trusted backend | Met | Every MCP request's token is opened and checked by byward itself: AEAD open with the resource URL and token type as associated data, then time, then deny list ([validator.go](../../internal/token/validator.go), [resource.go](../../internal/resource/resource.go)). Refresh tokens are checked against the store ([refresh.go](../../internal/broker/refresh.go)). Tests: `TestAnyTamperedByteIsRejected`, `TestTokenForOneResourceNeverOpensForAnother`, `TestRefusesEverythingBeforeTheFirstSync`. |
| **7.2.2** (L1) Dynamic self-contained or reference tokens, not static keys | Met | Access tokens are sealed per grant with `iat` and `exp`; refresh tokens are random and rotate on every use ([ADR-0006](../adr/0006-token-model.md)). No static API key gives a user access. |
| **7.2.3** (L1) Reference tokens unique, from a CSPRNG, 128 bits or more | Met | The refresh token is 32 bytes from `crypto/rand`, stored only as its SHA-256 hash ([token/refresh.go](../../internal/token/refresh.go)). Grant IDs, login state, nonce and flow IDs are 128 bits or more from `crypto/rand` (`randomID`, [broker.go](../../internal/broker/broker.go)). The access token, login cookie, consent flow, consent hint and `Mcp-Session-Id` are self-contained sealed values (AES-256-GCM, random 96-bit nonce). |
| **7.2.4** (L1) New session token on authentication; the old one ended | Met | Each sign-in creates a new grant with a new random ID and new tokens; nothing from before the sign-in becomes a session token. The login cookie that carried the sign-in is deleted and recorded as spent in the store before the IdP is called ([authorize.go](../../internal/broker/authorize.go), `spendLogin`, #150; `TestACallbackReplayedWithAKeptLoginCookieGetsTheExpiredPageAndNeverReachesTheIdP`). Refresh rotates the refresh token and reuse past 30 s revokes the grant (`TestRetryWithinGraceSucceedsAndReuseAfterGraceRevokes`). A new sign-in does not end the user's other grants, which belong to other clients or devices, except, past the caps in 7.1.2, the oldest sign-in whose code was never redeemed; only a redemption past the cap of 100 ends the oldest grant in use (#1179). |

### 7.3 Session timeout

| Requirement | Status | Evidence |
|---|---|---|
| **7.3.1** (L2) Inactivity timeout enforces re-authentication as decided | Met | A refresh token unused for the idle lifetime (14 days by default, `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME`) is refused, so the user signs in again; decided in [ADR-0006](../adr/0006-token-model.md) §5. Tests: `TestIdleExpiryOfRefreshTokens`, `TestARefreshTokenIdleExpiresAfterTheConfiguredIdleLifetime`. |
| **7.3.2** (L2) Absolute lifetime enforces re-authentication as decided | Met | A grant ends at its absolute lifetime (30 days by default, 1 h to 89 days, `BYWARD_REFRESH_TOKEN_LIFETIME`), access tokens are capped at it, and a grant keeps the end it was given ([ADR-0006](../adr/0006-token-model.md), 2026-11-28 amendment). Tests: `TestAGrantEndsAtTheConfiguredAbsoluteLifetime`, `TestAnExistingGrantKeepsItsLifetimeAcrossARestart`. Whether the IdP then asks for credentials again is its own session policy (see 7.6.1). |

### 7.4 Session termination

| Requirement | Status | Evidence |
|---|---|---|
| **7.4.1** (L1) A terminated session cannot be used again | Met | Clients end a grant with `/revoke` (RFC 7009), whichever of its tokens is sent; the refresh tokens and IdP tokens are deleted and the grant goes on the deny list, which every replica resyncs every 5 s and which refuses every token when more than 30 s stale ([revoke.go](../../internal/broker/revoke.go), [denylist.go](../../internal/denylist/denylist.go)). Expiry is checked on every token. Tests: `TestRevokeEitherTokenEndsTheGrant`, `TestRevocationReachesAnotherReplicaThroughTheStore`, `TestListIsFreshThroughMaxStalenessAndStaleAfterUntilResynced`. |
| **7.4.2** (L1) All sessions end when the account is disabled or deleted | Partly met | Accounts live at the IdP. A disabled user's grants end at their next refresh, when the IdP refuses it or the gate no longer admits the user (`TestIdPEndingTheSessionRevokesTheGrant`, `TestRefreshRevokesWhenTheUserNoLongerChecksOut`), but an access token keeps working until it expires, up to 1 h. That is a documented choice ([ADR-0006](../adr/0006-token-model.md), Consequences; [revoke access](../how-to/revoke-access.md#one-user)). Ending them at once needs the operator to run `byward revoke-user`. |
| **7.4.3** (L2) Option to end other sessions after an authentication factor changes | Not applicable | byward holds no authentication factor; factors change at the IdP. If the IdP revokes its refresh tokens on such a change, byward's next refresh ends the grant (`TestIdPEndingTheSessionRevokesTheGrant`). |
| **7.4.4** (L2) Visible logout on every authenticated page | Not applicable | byward serves no page after authentication: its pages are the consent page and error pages of the sign-in in progress. The MCP client owns the user's interface and ends the grant with `/revoke`. |
| **7.4.5** (L2) Administrators can end one user's or every user's sessions | Met | `byward revoke-user <user key>` and `byward revoke-all --yes`, beside a running proxy ([revoke.go](../../internal/server/revoke.go), [revoke access](../how-to/revoke-access.md)). Tests: `TestRevokeUserEndsOnlyThatUsersAccessBesideARunningProxy`, `TestRevokeAllEndsEveryUsersAccessBesideARunningProxy`, `TestDeniesRevokedGrantsAndTokensIssuedUpToTheSubjectCutOff`. |

### 7.5 Defenses against session abuse

| Requirement | Status | Evidence |
|---|---|---|
| **7.5.1** (L2) Full re-authentication before changing attributes that affect authentication | Not applicable | byward keeps no account attributes (email, phone, MFA, recovery); they are managed at the IdP. |
| **7.5.2** (L2) Users can view and end their active sessions | Not met | No user-facing page lists or ends a user's grants; only operators can ([revoke access](../how-to/revoke-access.md)). Already a Known gap (ASVS 5.0.0 10.7.3), planned in [ADR-0010](../adr/0010-consent-screen.md) §11 as a "connected apps" page. A client can end its own grant with `/revoke`. |

### 7.6 Federated re-authentication

| Requirement | Status | Evidence |
|---|---|---|
| **7.6.1** (L2) RP and IdP session lifetimes and termination behave as documented; re-authentication when the maximum time between IdP authentications is reached | Partly met | Behaves as documented: each refresh goes to the IdP, and an IdP that ends the session (a logout, a disabled user, a sign-in frequency policy) ends the grant at that refresh (`TestIdPEndingTheSessionRevokesTheGrant`, [refresh.go](../../internal/broker/refresh.go); the Entra codes in [quickstart](../how-to/quickstart-entra.md)). Missing: byward sets no maximum time between IdP authentication events of its own. It sends no `max_age` or `prompt=login` and does not read `auth_time`, so a new sign-in after the grant's 30 days may be completed by the IdP's single sign-on without credentials; the IdP's policy alone decides, and that is not written down. |
| **7.6.2** (L2) A session is created only with the user's consent or an explicit action | Met | A grant is created only after the user answers the consent page (invariant 5; `TestAuthorizeShowsTheConsentPageBeforeTheIdP`), or on a consent the same user gave earlier and that is remembered, for static clients and trusted CIMD hosts only, for 30 days, checked again for the user who actually signed in ([remember.go](../../internal/broker/remember.go); `TestADifferentUserBehindAStaleHintGetsThePageAndNoCode`, `TestAnUnverifiedClientIsAskedEveryTime`). Allow within 1 s of showing the page is refused (`TestAllowWithinTheDelayShowsThePageAgain`). The accepted exception, a local process reusing a remembered loopback client, is described under **Remembered consent** in the [security posture](../security-posture.md#token-model). |

## V8 Authorization

| Requirement | Status | Evidence |
|---|---|---|
| **8.1.1** (L1) Documented function- and data-level access rules | Met | Who may use the proxy: the access gate ([ADR-0015](../adr/0015-access-gate.md), [access gate how-to](../how-to/access-gate.md)) and, for app-only tokens, a required app role ([ADR-0022](../adr/0022-machine-to-machine.md)). What byward does not authorize (tools, resources): [security posture](../security-posture.md#what-it-is), ADR-0015 §6. Data binding: grants per user and client, refresh tokens per client, MCP sessions per user ([ADR-0004](../adr/0004-spec-revisions-pass-through.md), invariant 13), in the [token model](../security-posture.md#token-model). |
| **8.1.2** (L2) Documented field-level read/write rules | Not applicable | byward exposes no data objects whose fields a consumer reads or writes. MCP bodies are relayed byte for byte and never parsed ([security posture](../security-posture.md#what-it-is), "Inspect content"); field rules belong to the upstream. The one object a consumer writes, a DCR registration, is checked field by field (10.4.7). |
| **8.2.1** (L1) Function access only with explicit permission | Partly met | Every MCP request needs a valid proxy token ([resource.go](../../internal/resource/resource.go), `TestGuardMissingToken`, `TestGuardBadTokens`), and the gate runs at sign-in and every refresh ([gate.go](../../internal/gate/gate.go), `TestGateAdmitsOnlyUsersMeetingEveryRuleAndNamesTheFailingRule`, `TestGateDecidesAtTheCallbackBeforeAnyGrant`). An app-only token always needs an app role (`TestAnAppWithoutTheRoleIsForbiddenAndNeverReachesTheUpstream`). **Gap:** with single-tenant Entra an empty gate is allowed, so every tenant user (guests included) may sign in without an explicit grant; it is only a startup warning (`TestOnlyAnEmptyGateWarnsAtStartup`). An OIDC IdP refuses an empty gate unless `BYWARD_GATE_ALLOW_EMPTY`. Per-tool authorization is left to the upstream by design (ADR-0015 §6). |
| **8.2.2** (L1) Data access only with explicit permission (IDOR, BOLA) | Met | A refresh token works only for its client (`TestRefreshIsBoundToItsClient`); `/revoke` refuses another client's token (`TestRevokeRefusesAnotherClientsToken`, `TestADeniedClientCannotRevokeAnotherClientsGrant`); a legacy MCP session ID is sealed to its user (`TestALegacySessionIsBoundToTheUserWhoStartedIt`); a stdio process serves one user (`TestKeyIsBoundToOneUser`); remembered consent is per user, client, redirect URI and resource ([remember.go](../../internal/broker/remember.go), `TestADifferentUserBehindAStaleHintGetsThePageAndNoCode`). The upstream's own data is the upstream's to authorize, from the identity assertion. |
| **8.2.3** (L2) Field access only with explicit permission (BOPLA) | Not applicable | As 8.1.2: no object fields are exposed to consumers. DCR metadata a client sends is validated per field, and a client cannot give itself a secret, other grants or other scopes (`TestARegisteredClientIsPublicWithOnlySupportedScopesAndGrants`). |
| **8.3.1** (L1) Authorization enforced server-side | Met | Every decision is in the Go server: token checks, the gate, consent, client binding. The consent page runs no script (`script-src 'none'`) and its answer is checked on the server: `Origin`, a `__Host-` binding cookie and a sealed flow ([consent.go](../../internal/broker/consent.go), `TestConsentRefusesAnAnswerFromOutsideItsPage`, `TestConsentRefusesAnAnswerWhoseBrowserFlowOrClientChanged`). |
| **8.4.1** (L2) Cross-tenant controls in multi-tenant apps | Not applicable | One deployment serves one IdP and, with Entra, one tenant (`BYWARD_ENTRA_TENANT` is a GUID, ADR-0012 §2; [several IdPs](../how-to/several-identity-providers.md#why-one-idp-per-proxy)). An ID token from another tenant is refused (`TestIssuerMustMatchTokenTenantAndAllowlist`). Several organizations mean several deployments, each with its own keys and store. |

## V9 Self-contained Tokens

| Requirement | Status | Evidence |
|---|---|---|
| **9.1.1** (L1) Signature or MAC checked before the content is used | Met | Proxy tokens: AES-256-GCM open before any claim is decoded ([token.go](../../internal/token/token.go) `Open`, `TestAnyTamperedByteIsRejected`, `TestHeaderFieldsAreBoundToTheSeal`). IdP ID tokens, Entra app-only tokens and client assertions: go-jose signature check before claims ([idtoken.go](../../internal/idp/idtoken.go) `verifySignature`, `TestVerifyJWT` "tampered signature"). |
| **9.1.2** (L1) Algorithm allowlist, no `none` | Met | Allowlists per context, asymmetric only: ID tokens RS256 (Entra) or RS256, ES256, PS256 (OIDC); app-only tokens RS256; client assertions RS256, PS256, ES256 ([clientauth.go](../../internal/registration/clientauth.go)). `HS*` and `none` are dropped from any list (`verifySignature`; `TestVerifyJWT` "HS256 token signed with the public modulus", "alg none", "RS256 not in allowlist"). Proxy tokens have one fixed AEAD and no algorithm field. The assertion is signed with ES256 only. |
| **9.1.3** (L1) Keys only from trusted, pre-configured sources | Met | IdP keys come from the JWKS of the configured issuer's discovery document, whose `issuer` must match exactly; Entra's from the fixed authority (invariant 3, `TestDiscoveryIssuerMustMatchExactly`). Client keys come from the client's registration: a static JWKS, or a registered `jwks_uri` fetched through the SSRF guard (`TestARegisteredClientsKeysAreFetchedThroughTheGuard`). A key is found only by `kid` in that set ([jwks.go](../../internal/idp/jwks.go)); the `jku`, `x5u`, `jwk` and `x5c` headers are never read. Pinned per verifier: a token signed by an attacker's key, with the trusted `kid`, is refused whichever of the four headers offers that key, and no URL in it is fetched. The tables cover the OIDC ID token (`TestIDTokenIgnoresKeysTheTokenOffers`), the Entra ID and app-only tokens (`TestTokensIgnoreKeysTheTokenOffers`), the `private_key_jwt` client assertion (`TestClientAssertionIgnoresKeysTheAssertionOffers`) and that assertion at `/token` and `/revoke` (`TestClientAssertionAtTokenAndRevokeIgnoresKeysTheAssertionOffers`). The token-exchange response carries no JWS that byward verifies: the issued token is passed on as received. Sealing keys come from the operator's key directory (invariant 11). |
| **9.2.1** (L1) Validity time span enforced | Met | Proxy tokens: `iat` and `exp` with 30 s leeway ([validator.go](../../internal/token/validator.go), `TestExpiryAndIssuedAtHonourTheLeeway`); codes 60 s (`TestExpiredCodeIsRejected`). IdP tokens: `exp`, `iat`, `nbf` (`TestVerifyJWT` "expired beyond leeway", "nbf in the future"; app-only: `TestAnAppOnlyTokenFailingAnyCheckIsRefused`). Client assertions: `exp` required and at most 5 min ahead, `nbf` and `iat` ([clientauth.go](../../internal/registration/clientauth.go)). |
| **9.2.2** (L2) Token type and purpose checked | Met | The proxy token type is sealed as associated data, so a code never opens as an access token (`TestTypesNeverCross`). The MCP endpoint picks the validator by format and never falls back (`TestTheValidatorIsChosenByFormatAndNeverFallsBack`); an Entra app-only token needs `typ: JWT`, `idtyp=app` and no `scp`, so a user's token is refused (`TestAUsersEntraTokenIsRefusedAtTheMCPEndpoint`). ID tokens are taken only from the IdP's token endpoint response, over TLS, with the login's `nonce`. The assertion carries `typ: at+jwt` (`TestTheAssertionIsTypAtJWT`). |
| **9.2.3** (L2) Only tokens meant for this service (audience) | Met | Proxy tokens: the resource URL is associated data (`TestTokenForOneResourceNeverOpensForAnother`). ID tokens: `aud` must be the client ID alone, `azp` too if present (`TestVerifyJWT` "aud with extra audience", "azp other"). App-only tokens: `aud` our client ID alone. Client assertions: `aud` must contain our token endpoint, or be our issuer alone (RFC 10070 §4, [ADR-0008](../adr/0008-client-registration.md) §6; `TestAuthenticate` "jwt aud …", `TestClientAssertionAudIsTheTokenEndpointOrTheIssuerAlone`). |
| **9.2.4** (L2) One key, many audiences: each token names its audience | Met | The identity assertion always carries `aud` = the configured upstream, one per deployment (`TestAnAssertionCarriesExactlyTheDocumentedHeaderAndClaims`). The sealing key ring is shared by several purposes, but each token binds its type and resource URL as associated data (`TestTypesNeverCross`, `TestTokenForOneResourceNeverOpensForAnother`). No audience is provisioned dynamically. |

## V10 OAuth and OIDC

### 10.1 Generic

| Requirement | Status | Evidence |
|---|---|---|
| **10.1.1** (L2) Tokens go only where they are needed | Met | IdP tokens stay sealed in the broker, never sent to a client or the upstream (invariant 8). A client's token never reaches the upstream (invariant 1, `TestRelayForwardsBodyVerbatimAndStripsProxyHeaders`, `TestValidTokenIsRelayedWithoutIt`). An On-Behalf-Of token goes only to the upstream, in its own header, or to the stdio process through its socket ([ADR-0017](../adr/0017-delegation-obo.md), [ADR-0029](../adr/0029-stdio-downstream-token-socket.md)). The browser holds no token: the consent and login state are sealed `HttpOnly` cookies (`TestCookiePolicy`). |
| **10.1.2** (L2) Client accepts only values from its own flow (state, nonce, PKCE) | Met | As the IdP's client: a fresh 256-bit `state`, 128-bit `nonce` and 256-bit PKCE verifier per login ([authorize.go](../../internal/broker/authorize.go), `randomID` in [broker.go](../../internal/broker/broker.go)), kept in a sealed `__Host-` cookie named after the state and checked at the callback (`openLogin`; `TestCallbackRejectsALoginItCannotTrust`). A login is spent once on the server (`TestACallbackReplayedWithAKeptLoginCookieGetsTheExpiredPageAndNeverReachesTheIdP`). The ID token's `nonce` must match (`TestVerifyJWT` "nonce mismatch", "nonce missing"). |

### 10.2 OAuth client (byward toward the IdP)

| Requirement | Status | Evidence |
|---|---|---|
| **10.2.1** (L2) CSRF protection on the code flow (PKCE or state) | Met | Both: PKCE S256 and `state` on every login, for Entra and OIDC IdPs (`TestAuthCodeURLCarriesPKCEStateNonceAndPresetParams`, [entra.go](../../internal/idp/entra/entra.go) `AuthCodeURL`). |
| **10.2.2** (L2) Mix-up defence when several authorization servers are used | Not applicable | One IdP per proxy ([ADR-0011](../adr/0011-idp-adapters.md) §8, [several IdPs](../how-to/several-identity-providers.md#why-one-idp-per-proxy)). The defences are in place anyway: a callback path per IdP and `iss` required when the IdP advertises RFC 9207, and compared with its issuer whenever it is sent (`TestCallbackRequiresIssWhenAdvertised`, `TestCallbackChecksAnIssItWasNotPromised`; RFC 9700 §4.4.2). As an authorization server, byward sends `iss` in every authorization response for its own clients (invariant 6). |

### 10.3 Resource server (the MCP endpoint)

| Requirement | Status | Evidence |
|---|---|---|
| **10.3.1** (L2) Only access tokens for this audience | Met | A proxy token opens only for this resource URL (`TestTokenForOneResourceNeverOpensForAnother`); `/authorize` and `/token` refuse another `resource` with `invalid_target` (`TestForeignResource`). An app-only token must name only our client ID in `aud`. |
| **10.3.2** (L2) Decisions use the token's delegation claims (`sub`, `scope`) | Met | Each request uses the token's grant (revocation), subject (per-user cut-off) and client (client denylist) ([validator.go](../../internal/token/validator.go), `TestDenyListIsConsultedAndFailsClosed`, `TestATokenOfADeniedClientIsInvalid`). The subject goes to the upstream in the assertion. The token carries no scope: the broker grants only the one resource scope (plus `offline_access`, which concerns refresh only), so there is no narrower scope to enforce. |
| **10.3.3** (L2) User identified by claims that cannot be reassigned | Met | The user key is Entra `tid:oid` (both GUIDs, [entra.go](../../internal/idp/entra/entra.go) `identity`), or by default the OIDC `sub`, from the one issuer the proxy trusts. An operator may choose another claim with `BYWARD_OIDC_SUBJECT_CLAIM`; a claim users can change (`email`, `preferred_username`, `upn`, `name`) logs a warning (`TestNonSubSubjectClaimWarnsAndKeysOnThatClaim`), and a claim of the sign-in itself other than `sub` (`iss`, `aud`, `exp`…) stops startup (`TestAClaimOfTheSignInItselfIsRefusedByEveryClaimSetting`), as does one that many users share, `hd`, `tid`, `org_id`, `org_name` or `organization` (`TestAClaimSharedByManyUsersIsRefusedOnlyAsTheSubjectClaim`). |
| **10.3.4** (L2) Authentication strength checked when required | Not applicable | byward requires no authentication strength, method or age; it reads no `acr`, `amr` or `auth_time`. MFA and similar policy are left to the IdP (for Entra, Conditional Access). |

### 10.4 Authorization server (the broker)

| Requirement | Status | Evidence |
|---|---|---|
| **10.4.1** (L1) Redirect URIs: per-client allowlist, exact string match | Partly met | Each client's registered URIs, matched exactly, and checked again at `/token` (invariant 10; [redirect.go](../../internal/registration/redirect.go) `MatchRedirect`; `TestMatchRedirect`, `FuzzMatchRedirect`, `TestTokenEndpointRechecks`). **Departure:** an `http` loopback URI matches whatever its port, a deliberate deviation in [ADR-0009](../adr/0009-redirect-uri-policy.md) (§2, Consequences): RFC 8252 §7.3 and RFC 9700 §4.1.3 require it, and Claude Code registers loopback URIs without a port. |
| **10.4.2** (L1) Code used once; reuse revokes its tokens | Met | Single-use row in the store; a reused code revokes the grant ([token.go](../../internal/broker/token.go) `redeemCode`; `TestReusedCodeRevokesTheGrant`, `TestFailedBindingAfterConsumeRevokesTheGrant`). |
| **10.4.3** (L1) Code is short-lived (at most 10 min) | Met | 60 s (`CodeLifetime` in [broker.go](../../internal/broker/broker.go); `TestExpiredCodeIsRejected`). |
| **10.4.4** (L1) Only the grants each client needs; no implicit or password | Met | `response_type=code` only (`TestAuthorizeErrors`: `token` refused); `/token` serves only `authorization_code` and `refresh_token` (`TestTokenServesEveryGrantTypeRegistrationSupports`); refresh only for a client that registered it (`TestRefreshNeedsTheRefreshTokenGrant`). No `password`, `client_credentials`, jwt-bearer or token-exchange grant (invariant 19). |
| **10.4.5** (L1) Refresh token replay mitigated for public clients | Partly met | No sender-constrained tokens (DPoP is later, [ADR-0014](../adr/0014-token-validation.md)); rotation instead, which L1 and L2 allow. Rotated on every use; reuse outside the grace revokes the grant ([refresh.go](../../internal/broker/refresh.go); `TestRetryWithinGraceSucceedsAndReuseAfterGraceRevokes`, `TestReuseReportedByTheStoreDeniesAtOnce`). **Departure:** the previous token stays usable for 30 s by default (`BYWARD_REFRESH_GRACE`, 0 s to 60 s, [ADR-0006](../adr/0006-token-model.md) §4), for clients that retry a lost response; ASVS asks for invalidation on use. `BYWARD_REFRESH_GRACE=0s` gives exact rotation. RFC 9700 §4.14.2 defines no grace. |
| **10.4.6** (L2) PKCE required, `plain` refused, verifier checked | Met | `code_challenge` with S256 required at `/authorize`, `plain` refused (`TestAuthorizeErrors`); the verifier is checked at `/token` in constant time, and a wrong one revokes the grant (`TestPKCE`). Metadata advertises S256 only. |
| **10.4.7** (L2) Open DCR: validate metadata, consent and warn | Met | DCR is on by default; `BYWARD_DCR=false` turns it off. Redirect URIs follow ADR-0009, `jwks_uri` must be https on 443 and is fetched through the SSRF guard, no secret is issued, unsupported scopes and grants are dropped ([metadata.go](../../internal/registration/metadata.go), `TestRegistrationsThatBreakTheRulesAreRefused`, `TestARegisteredClientIsPublicWithOnlySupportedScopesAndGrants`). Every DCR sign-in shows the consent page, labelled "Not verified" (`TestAnUnverifiedClientIsAskedEveryTime`, `TestAnUnverifiedAppShowsItsCleanedNameLabelledNotVerified`). Rate limit, cap and expiry: [DCR](../security-posture.md#token-model). |
| **10.4.8** (L2) Refresh tokens have an absolute expiry | Met | The grant's end is fixed at redemption (30 days by default, 1 h to 89 days); the 14-day idle expiry never passes it ([refresh.go](../../internal/broker/refresh.go) `minTime`; `TestAGrantEndsAtTheConfiguredAbsoluteLifetime`, `TestIdleExpiryOfRefreshTokens`). |
| **10.4.9** (L2) Users can revoke refresh tokens in the AS's UI | Not met | There is no user-facing page. Clients revoke with `/revoke` (RFC 7009); operators with `byward revoke-user` and `revoke-all` ([revoke access](../how-to/revoke-access.md)). The same gap as 10.7.3 (ADR-0010 §11). |
| **10.4.10** (L2) Confidential clients authenticated on back-channel requests | Met | `/token` and `/revoke` authenticate every client by its registered method: a secret compared in constant time, or `private_key_jwt` with `aud`, a 5-minute `exp` cap and a `jti` replay check ([clientauth.go](../../internal/registration/clientauth.go); `authenticateClient` in [token.go](../../internal/broker/token.go)). No PAR endpoint is offered. |
| **10.4.11** (L2) Clients get only the scopes they need | Met | Two scopes exist: the resource scope and `offline_access`; any other is `invalid_scope` (`TestAuthorizeErrors`). `offline_access` is granted only to a client that registered the refresh grant ([authorize.go](../../internal/broker/authorize.go) `grantScopes`; `TestARememberedClientWithoutTheRefreshGrantKeepsItsOneHourConsent`); DCR drops unsupported scopes. |

### 10.5 OIDC client (byward as the IdP's relying party)

| Requirement | Status | Evidence |
|---|---|---|
| **10.5.1** (L2) ID token replay mitigated (nonce) | Met | A fresh `nonce` per login, compared in constant time, required at sign-in ([idtoken.go](../../internal/idp/idtoken.go) `checkClaims`; `TestVerifyJWT` "nonce mismatch", "nonce missing"). |
| **10.5.2** (L2) User identified by a non-reassignable claim | Met | As 10.3.3: Entra `tid:oid`, OIDC `sub` by default, with a warning for a claim users can change. |
| **10.5.3** (L2) Metadata issuer must match the configured issuer exactly | Met | OIDC discovery is refused unless its `issuer` equals the configured one ([oidc.go](../../internal/idp/oidc/oidc.go) `discover`; `TestDiscoveryIssuerMustMatchExactly`); Entra's endpoints are built from the fixed authority (`TestIssuerMustMatchTokenTenantAndAllowlist`). |
| **10.5.4** (L2) ID token `aud` is our client ID | Met | `aud` must be the client ID alone; a second audience is refused (`TestVerifyJWT` "aud other", "aud with extra audience", "no aud"). |
| **10.5.5** (L2) Back-channel logout tokens checked | Not applicable | byward implements no OIDC back-channel logout ([ADR-0011](../adr/0011-idp-adapters.md) §8: IdP logout is out of scope). |

### 10.6 OpenID Provider

| Requirement | Status | Evidence |
|---|---|---|
| **10.6.1** (L2) Only safe response modes | Not applicable | byward issues no ID tokens and is no OpenID Provider. Its authorization server accepts only `response_type=code` (`TestAuthorizeErrors`). |
| **10.6.2** (L2) Forced-logout DoS mitigated | Not applicable | No OpenID Provider and no logout endpoint. |

### 10.7 Consent

| Requirement | Status | Evidence |
|---|---|---|
| **10.7.1** (L2) Consent for each request; always ask when the client is not assured | Met | The consent page comes before the IdP (invariant 5, `TestAuthorizeShowsTheConsentPageBeforeTheIdP`). Only static clients and trusted CIMD hosts are remembered, 30 days; domain CIMD hosts and DCR clients are asked every time (`TestAnUnverifiedClientIsAskedEveryTime`, [remembered consent](../security-posture.md#token-model)). |
| **10.7.2** (L2) Consent page shows what, who and how long | Met | The app's name and trust label, its publisher, where it returns, what it can do (the operator's scope text, with the raw scopes behind a disclosure), the upstream, and the lifetime ([consentpage.go](../../internal/broker/consentpage.go); `TestConsentPageLifetimeFollowsWhatTheGrantWillLast`, `TestTechnicalDetailsListTheClientsScopesThenTheIdPsEachOnce`, `TestCIMDConsentNamesThePublisherAndWarnsWhenTheAppReturnsElsewhere`). |
| **10.7.3** (L2) Users can review, change and revoke consents | Not met | No user-facing page; operators revoke ([Known gaps](../security-posture.md#known-gaps), ADR-0010 §11). |

## V11 Cryptography

| Requirement | Status | Evidence |
|---|---|---|
| **11.1.1** (L2) A documented key-management policy and key lifecycle (NIST SP 800-57 style); keys not overshared | Partly met | [Keys and secrets](../reference/keys.md) gives the policy: the operator makes every long-term key and byward none, secrets only as files with mode rules, read at start, one use per key, and cryptoperiods from NIST SP 800-57 Part 1 Rev. 5, Table 1, with how to rotate each. Oversharing remains: one key ring seals seven purposes (ADR-0006 §8 not built), and a stdio upstream process can read the keys because it runs as byward's uid ([Known gaps](../security-posture.md#known-gaps), #182). Every replica holds the same keys by design. Documentation added by #810. |
| **11.1.2** (L2) A maintained cryptographic inventory of keys, algorithms and certificates, with where each key may be used | Met | [Keys and secrets](../reference/keys.md) lists every key, certificate and secret: its algorithm, where it comes from, what it may be used for, its cryptoperiod and its rotation, from the sealing keys to the PostgreSQL password, and the trust anchors, hashes and in-memory tokens that are not keys. A change that adds or removes a key or secret setting updates it. Re-rated by #810. |
| **11.2.1** (L2) Industry-validated crypto implementations | Met | Go standard library only for byward's own crypto: `crypto/aes`, `crypto/cipher` GCM, `crypto/sha256`, `crypto/rand`, `crypto/ecdsa`, `crypto/tls` ([dependencies](../security-posture.md#dependencies-and-supply-chain)); JOSE through go-jose v4.1.9 only ([ADR-0026](../adr/0026-idp-adapters-go-jose-only.md)). byward writes no primitives of its own. The standard build makes no FIPS 140-3 claim; the [FIPS 140-3 variant](../how-to/fips.md) uses the FIPS 140-3 validated Go Cryptographic Module (certificate #5581). |
| **11.2.2** (L2) Crypto agility: algorithms and keys can be swapped, data re-encrypted | Partly met | Keys: the key ID sits in every sealed token's header and in the assertion's `kid`; rotation needs no downtime ([`../../internal/token/keyring.go`](../../internal/token/keyring.go), `TestRotationKeepsOldTokensUntilTheirKeyIsRemoved`; assertion keys published in the JWKS, `TestTheKeyWhoseIDSortsLastSignsAndAllArePublished`). Algorithms: [changing an algorithm](../reference/keys.md#changing-an-algorithm) gives the path for each area: the sealed format's version byte (`TestAVersion1AccessTokenIsRefused`), a separate JWKS for ML-DSA assertion keys (#789), and IdP keys of an unknown algorithm skipped. Still missing, as design: an operator cannot change the algorithm by configuration, and there is no command to re-seal everything; stored IdP tokens are re-sealed at each refresh. |
| **11.2.3** (L2) Every primitive gives at least 128 bits of security | Partly met | 128 bits or more: AES-256 (`KeySize = 32`, [`../../internal/token/keyring.go`](../../internal/token/keyring.go)), ES256 on P-256 only for the assertion (`errNotP256`, [`../../internal/assertion/keys.go`](../../internal/assertion/keys.go), `TestLoadKeysRefusesWhatCannotSign`), SHA-256, 128- to 256-bit random values. Below 128 bits: RSA keys of 2048 bits (about 112 bits) are accepted for the Entra certificate, OIDC and OBO client keys (`MinRSABits = 2048`, [`../../internal/idp/clientauth.go`](../../internal/idp/clientauth.go), `TestOnlyAP256OrMinRSABitsRSAKeyIsAClientKey`) and for client assertions ([`../../internal/registration/clientauth.go`](../../internal/registration/clientauth.go)). The docs and the setup script generate `rsa:2048` ([Entra certificate](../how-to/entra-certificate.md)). byward sets no minimum size for the IdP's own signing keys, which the IdP chooses. |
| **11.3.1** (L1) No insecure block modes (ECB) or weak padding (PKCS#1 v1.5) | Met | byward's only encryption is AES-256-GCM (`cipher.NewGCMWithRandomNonce`, [`../../internal/token/keyring.go`](../../internal/token/keyring.go)). It does no RSA encryption, so no encryption padding. RS256 (RSASSA-PKCS1-v1_5) is accepted as a signature, from IdPs that issue it; see 11.6.1. |
| **11.3.2** (L1) Only approved ciphers and modes (such as AES-GCM) | Met | AES-256-GCM for every sealed artifact ([token model](../security-posture.md#token-model)); `TestAnyTamperedByteIsRejected`. Note for V12 (TLS, not assessed here): byward sets `MinVersion: TLS12` and no `CipherSuites` ([`../../internal/server/wire_tls.go`](../../internal/server/wire_tls.go), [`../../internal/ssrfguard/ssrfguard.go`](../../internal/ssrfguard/ssrfguard.go)). Go 1.27.4's default TLS 1.2 list still enables the ECDHE AES-CBC-SHA suites, after the GCM and ChaCha20-Poly1305 ones (read in the toolchain's `crypto/tls/cipher_suites.go`). |
| **11.3.3** (L2) Encrypted data is protected against modification (AEAD or encrypt-then-MAC) | Met | AES-GCM is authenticated encryption. The header (version, key ID), the resource URL and the token type are bound as associated data ([`../../internal/token/token.go`](../../internal/token/token.go)); `TestAnyTamperedByteIsRejected`, `TestHeaderFieldsAreBoundToTheSeal`, `TestTypesNeverCross`, `TestTokenForOneResourceNeverOpensForAnother`. |
| **11.4.1** (L1) Only approved hash functions; no MD5 for any cryptographic purpose | Met | SHA-256 for refresh-token hashes ([`../../internal/token/refresh.go`](../../internal/token/refresh.go)), in ES256, RS256 and PS256, and for `x5t#S256`. No production code imports `crypto/md5` or `crypto/sha1`; SHA-1 appears only in the test fake IdP's `x5t` ([`../../internal/testutil/fakeidp/jose.go`](../../internal/testutil/fakeidp/jose.go)). `gosec` runs in golangci-lint. |
| **11.4.2** (L2) Passwords stored with a slow password-hashing KDF | Not applicable | byward stores no passwords. Users sign in at the IdP. Static clients' secrets are random values of at least 32 bytes (`MinSecretBytes`, [`../../internal/registration/static.go`](../../internal/registration/static.go)), read from files; DCR issues no secret. |
| **11.4.3** (L2) Hashes for signatures and integrity are collision-resistant, at least 256 bits | Met | SHA-256 in every signature (ES256, RS256, PS256) and in the refresh-token hash; GHASH inside GCM for integrity. |
| **11.4.4** (L2) Keys derived from passwords use an approved stretching KDF | Not applicable | No key is derived from a password. Keys are random files from the operator, and are never derived from the IdP client secret (invariant 11, [`../../internal/token/keyring.go`](../../internal/token/keyring.go), `TestMissingOrEmptyKeyDirectoryRefusesToStart`). |
| **11.5.1** (L2) Non-guessable values come from a CSPRNG with at least 128 bits | Met | `crypto/rand` everywhere: refresh tokens 256 bits ([`../../internal/token/refresh.go`](../../internal/token/refresh.go)); grant IDs, the IdP `nonce`, the consent binding 128 bits, the IdP `state` and PKCE verifier 256 bits (`randomID`, [`../../internal/broker/broker.go`](../../internal/broker/broker.go), [`../../internal/broker/authorize.go`](../../internal/broker/authorize.go)); DCR client IDs 128 bits ([`../../internal/registration/dcr.go`](../../internal/registration/dcr.go)); assertion `jti` 128 bits ([`../../internal/assertion/mint.go`](../../internal/assertion/mint.go)); stdio session IDs 256 bits; GCM nonces by `NewGCMWithRandomNonce`. `math/rand` is used only for retry jitter. The request ID is a UUIDv4, a correlation ID that is not meant to be secret. |
| **11.6.1** (L2) Approved algorithms for key generation and signatures; no weak keys | Met | byward generates no long-term keys; the operator does, with the commands the docs give. It signs with ES256 (P-256 only) and PS256 or RS256 (RSA at least 2048 bits). It verifies RS256, PS256 and ES256, refuses `HS*` and `none` for IdP tokens ([`../../internal/idp/idtoken.go`](../../internal/idp/idtoken.go)), and accepts client assertions in the advertised algorithms only (`TestAClientAssertionIsAcceptedForTheAdvertisedAlgorithmsOnly`). A sealing key made of one repeated byte is refused (`TestBadKeyFilesFailTheLoadNamingTheFile`). |

## V13 Configuration

| Requirement | Status | Evidence |
|---|---|---|
| **13.1.1** (L2) Every communication need is documented, including external services and user-supplied locations | Met | Inbound: [HTTP endpoints](../reference/endpoints.md), pinned by `TestTheEndpointsReferenceListsEveryRoute`. Outbound: [outbound connections](../reference/outbound-connections.md) lists every connection in one table, with its destination, when it happens, protocol, byward's credential and guards: the IdP's discovery, JWKS and token endpoints; On-Behalf-Of and token exchange; the upstream; CIMD and `jwks_uri` behind the SSRF guard; PostgreSQL; the OTLP collector; `doctor`'s probes; DNS. Re-rated by #810. |
| **13.2.1** (L2) Backend connections are authenticated with short-lived or certificate credentials, not static secrets | Partly met | To an HTTP upstream: a 60 s ES256 identity assertion ([ADR-0016](../adr/0016-identity-propagation.md)). To Entra: a certificate or a federated token is offered and recommended (ADR-0012 §5, [Entra certificate](../how-to/entra-certificate.md)); OIDC IdPs can use `private_key_jwt`. Static secrets are still accepted: an IdP client secret, the [upstream credential](../how-to/upstream-credential.md) (an API key the upstream asks for), and the PostgreSQL role's password in the DSN ([postgres](../how-to/postgres.md)). |
| **13.2.2** (L2) Backend connections use least-privilege accounts | Partly met | The image runs as uid 65532, non-root, distroless ([`../../Dockerfile`](../../Dockerfile)). The deploy guide drops all capabilities and sets `allowPrivilegeEscalation: false` ([deploy](../how-to/deploy.md)). The PostgreSQL role only owns its own database ([postgres](../how-to/postgres.md)). The Entra app needs no API permissions. Gap: stdio upstream processes run as byward's uid and can read its keys, store and secret files (Known gap, #182). |
| **13.2.3** (L2) Service credentials are not defaults | Met | byward ships no credential. It refuses to start without an IdP and a sealing key ([secure defaults](../security-posture.md#secure-defaults)), and every secret comes from an operator's file. The postgres guide uses a placeholder (`<a generated password>`). Static client secrets must be at least 32 bytes. |
| **13.2.4** (L2) An allowlist defines the external systems the application may talk to | Partly met | Operator-set destinations are fixed by configuration: the IdP (Entra's authority is fixed; an OIDC issuer's endpoints must match its discovery, invariant 3), the upstream, PostgreSQL and OTLP. Client-supplied URLs pass the [SSRF guard](../../internal/ssrfguard): `https` on 443, public addresses only, no redirects. That guard blocks private addresses; it is not an allowlist. CIMD hosts can be allowlisted (`BYWARD_CIMD_ALLOWED_HOSTS`, empty by default, which allows any host; [settings](../reference/settings.md)). A DCR client's `jwks_uri` may be any public https host, and DCR is on by default. |
| **13.2.5** (L2) The server has an allowlist of resources it may send requests to or load from | Partly met | As 13.2.4. Files are read only from configured paths: key directories, secret files and the static clients file. Network egress to arbitrary public hosts is limited only by `BYWARD_CIMD_ALLOWED_HOSTS`, or by turning CIMD and DCR off. |
| **13.3.1** (L2) A secrets manager creates, stores, controls and destroys backend secrets; none in source or builds | Met | Secrets are read from files by default; a scalar secret may come from a variable a secrets manager sets, read once and unset (ADR-0036 §2), and any other inline secret refuses to start outside `--dev` ([secure defaults](../security-posture.md#secure-defaults), [`../../internal/secretfile/secretfile.go`](../../internal/secretfile/secretfile.go)). The [hardening checklist](../how-to/harden-a-deployment.md#sealing-keys-and-secret-files) asks for a secrets manager that writes them as files (the Kubernetes Secrets Store CSI driver, or Kubernetes Secrets encrypted at rest): it creates, controls and destroys them, and byward only reads them. Nothing secret is in the source or the image: GitHub secret scanning and push protection are on ([OSPS BR-07.01](osps-baseline.md)), and private keys in the repository are test fixtures only. Re-rated by #810. |
| **13.3.2** (L2) Access to secrets follows least privilege | Partly met | A secret file, the TLS key or a sealing or assertion key with any group or other permission is refused unless it is on a read-only mount (`TestSecretFilesOthersCanReachAreRefusedUnlessReadOnly`, `TestAKeyFileOthersCanReadFailsTheLoadNamingIt`, `TestWorldWritableKeysAreRejected`). Gap: a stdio upstream process runs as byward's uid and can read every one of them (Known gap, #182). |
| **13.4.1** (L1) No source-control metadata is deployed | Met | The image holds the binary, `LICENSE` and the third-party licence texts only ([`../../Dockerfile`](../../Dockerfile)); the archives hold the binary, `LICENSE` and `README.md` ([`../../.goreleaser.yaml`](../../.goreleaser.yaml)). No `.git` is shipped. |
| **13.4.2** (L2) Debug modes are off in production | Met | No `pprof` or `expvar` handler is in the code (ADR-0021 §12). `--dev` is off by default; when on, each relaxation is logged as a warning at every start (invariant 12, `TestDevModeLogsEachRelaxation`), and the [hardening checklist](../how-to/harden-a-deployment.md) says never to run production with it. |
| **13.4.3** (L2) No directory listings | Met | No `http.FileServer` or `http.Dir`. The one static asset, `/assets/page.css`, is served from a single embedded file ([`../../internal/broker/page.go`](../../internal/broker/page.go)). |
| **13.4.4** (L2) HTTP TRACE is not supported | Met | The MCP endpoint takes GET, POST and DELETE only (`mcpMethods`, [`../../internal/server/server.go`](../../internal/server/server.go)); `TestOnlyStreamableHTTPMethodsReachTheUpstream`. `TestTheEndpointsReferenceListsEveryRoute` sends TRACE to every route on both listeners and requires 405. |
| **13.4.5** (L2) Internal docs and monitoring endpoints are not exposed unless intended | Met | `/metrics`, `/livez`, `/readyz` and `/doctor/hidden-names` are served only on the internal listener, which binds to `127.0.0.1:9090` by default ([endpoints](../reference/endpoints.md), `TestNewConfiguresHardenedLimitsAndLoopbackBind`). The public metadata and the JWKS are public on purpose (RFC 8414, RFC 9728, ADR-0016). |

## V14 Data Protection

| Requirement | Status | Evidence |
|---|---|---|
| **14.1.1** (L2) Sensitive data is identified and classified into protection levels, including encoded data and regulations | Met | [Data classification](../security-posture.md#data-classification) puts everything byward handles in one of five levels: Secret, Personal, MCP content, Internal and Public, with where each is kept. It names the personal data in the identity assertion's claims, readable on the upstream's hop because the assertion is signed, not encrypted, and the personal data in logs (GDPR). Re-rated by #810. |
| **14.1.2** (L2) Each protection level has documented requirements (encryption, integrity, retention, logging, access) | Met | Each level in [Data classification](../security-posture.md#data-classification) has its requirements: storage form (files, sealed, hashed), logging (never for secrets; email and name not as such), who may receive it, transport, and retention (the token lifetimes; logs at the operator's). Re-rated by #810. |
| **14.2.1** (L1) Sensitive data only in bodies or headers, never in URLs | Met | Tokens are read from `Authorization: Bearer` only ([threat model](../security-posture.md#threat-model)); the relay drops `access_token` from the query (invariant 1); the consent answer is a POST. Request logs never contain the query string (`TestMiddlewareLogsRequestWithoutQueryOrHeaders`). The authorization code and `state` travel in the redirect query, as OAuth 2.1 requires; the code is single-use, bound to its client and PKCE, and lives 60 s (invariant 9). |
| **14.2.2** (L2) Sensitive data is not cached in server components, or is purged after use | Met | Every response byward makes with a token, secret or page sends `Cache-Control: no-store`: `/token`, `/revoke`, `/register`, the 401 challenge, the HTML pages (`pageHeaders`) ([`../../internal/broker/token.go`](../../internal/broker/token.go), [`../../internal/broker/page.go`](../../internal/broker/page.go); `TestStaticClientSignsInWithEntraAndGetsAProxyToken`, `TestRefreshRotatesAndKeepsWorking`, `TestBrokerPagesCannotRunScriptsBeFramedOrCachedAndAreStyled`). Every MCP request carries `Authorization`, which shared caches must not reuse without an explicit directive (RFC 9111 §3.5). byward's one in-memory cache of downstream tokens is bounded and drops each token before it expires ([`../../internal/downstream/downstream.go`](../../internal/downstream/downstream.go), ADR-0017 §4). |
| **14.2.3** (L2) Sensitive data is not sent to untrusted parties | Met | No telemetry and no update check; traces are off unless the operator sets `OTEL_TRACES_EXPORTER`, and `baggage` is not propagated ([observability](../reference/observability.md#traces)). The consent and error pages load nothing from another origin (CSP `default-src 'none'`, `style-src 'self'`). Identity goes only to the configured upstream, in the assertion. |
| **14.2.4** (L2) Controls for each protection level are implemented as documented | Met | Each requirement of [Data classification](../security-posture.md#data-classification) points to its control, and the controls are implemented and tested: the [invariants](../security-posture.md#security-invariants), sealing (`TestAnyTamperedByteIsRejected`), log redaction (`TestRedaction`, `TestEveryPrintingSurfaceDecidesEveryKindAsPinned`). Re-rated by #810. |
| **14.3.1** (L1) Authenticated data is cleared from client storage when the session ends | Partly met | byward has no browser session beyond sign-in and consent, and no logout. The login cookie is deleted at the callback (`expireLogin`, [`../../internal/broker/authorize.go`](../../internal/broker/authorize.go)); the consent binding cookie expires after 10 min. The sealed consent-hint cookie lasts 30 days ([`../../internal/broker/remember.go`](../../internal/broker/remember.go), ADR-0010 §3). It is cleared when the callback finds another user or no consent, but not when the grant is revoked, since revocation has no browser request. byward sends no `Clear-Site-Data`. Every cookie value is sealed, and `HttpOnly`. |
| **14.3.2** (L2) Anti-caching headers stop browsers caching sensitive data | Met | byward's own sensitive responses send `no-store` (see 14.2.2). Every answer of the MCP endpoint carries `Cache-Control: no-store`, for both upstream kinds: the relay drops an HTTP upstream's own cache headers (`Cache-Control`, `Expires`, `Pragma`, `Surrogate-Control`, every `*-Cache-Control` field and those only one product's cache reads, #1305), and byward's refusals there carry it too ([`../../internal/server/nostore.go`](../../internal/server/nostore.go), [`../../internal/upstream/relay/relay.go`](../../internal/upstream/relay/relay.go); `TestEveryMCPEndpointAnswerIsNoStore`, `TestEveryStdioAnswerIsNoStore`, `TestAnUpstreamsCacheAndOriginScopedHeadersNeverReachTheClient`, `TestAnUpstreamCannotSteerAProxyInFrontOfByward`). Re-rated from Partly met by #811. |
| **14.3.3** (L2) Browser storage holds no sensitive data except session tokens | Met | byward's pages run no script (CSP `script-src 'none'`), so nothing goes into localStorage, sessionStorage or IndexedDB. Its cookies (login, consent binding, consent hint) are sealed with AES-256-GCM, and are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Lax` ([`../../internal/broker/cookie.go`](../../internal/broker/cookie.go), ADR-0010 §10). |

## V16 Security Logging and Error Handling

| Requirement | Status | Evidence |
|---|---|---|
| **16.1.1** (L2) A log inventory: what each layer logs, formats, storage, use, access control, retention | Met | [Observability](../reference/observability.md) documents what byward logs: where (stderr, JSON, UTC; OTLP traces if on), every audit event and field, the OCSF mapping, the request-log fields, the metrics, and which fields hold personal data. byward keeps no logs itself; the [hardening checklist](../how-to/harden-a-deployment.md#logs-and-the-audit-stream) asks the operator to record where they are kept, who can read them and for how long. Re-rated by #810. |
| **16.2.1** (L2) Each entry has when, where, who and what | Met | Every audit record carries `time`, `event`, `outcome`, `request_id`, `remote_ip`, and `user_key`, `client_id`, `grant_id`, `idp` and `reason` where they apply ([audit stream](../reference/observability.md#audit-stream), `TestAuditRecordsMatchTheGoldenSchema`). There is no replica or host field; the log pipeline adds it. |
| **16.2.2** (L2) Clocks are synchronized; timestamps in UTC or with an offset | Met | Timestamps are UTC ([`../../internal/logging/logging.go`](../../internal/logging/logging.go), `TestTimeIsUTC`). byward uses the host clock, and the [hardening checklist](../how-to/harden-a-deployment.md#logs-and-the-audit-stream) asks the operator to keep it synchronized, since token checks allow only 30 s of skew and the upstream checks the 60-second assertion. With PostgreSQL, byward warns when its clock is more than 15 s from the database's (#1317). Re-rated by #810. |
| **16.2.3** (L2) Logs go only to documented destinations | Met | Standard error only, with no file sink ([harden](../how-to/harden-a-deployment.md#logs-and-the-audit-stream)); traces only to the OTLP collector the operator names. The OpenTelemetry span-limit warning also goes to stderr (Known gap). |
| **16.2.4** (L2) Logs are in a common, machine-readable format | Met | JSON lines (`slog`), with `log.type=audit` and `schema_version=1`, and an OCSF 1.9.0 mapping ([observability](../reference/observability.md#events-and-ocsf-mapping)). |
| **16.2.5** (L2) Sensitive data is logged by its protection level (no credentials; tokens masked) | Met | Invariant 2: attribute allowlist, redaction of Bearer, Basic, JWT and every catalogued secret kind, URLs without query or user info, file paths named by setting, `Opaque` setting values ([`../../internal/logging/logging.go`](../../internal/logging/logging.go), [`../../internal/logging/secretkind.go`](../../internal/logging/secretkind.go)); `TestRedaction`, `TestEveryKindTheCatalogueRefusesIsRedacted`, `TestEveryPrintingSurfaceDecidesEveryKindAsPinned`. Email and name are never logged. |
| **16.3.1** (L2) Every authentication operation is logged, success and failure | Partly met | Logged: `login` (IdP sign-in, success or failure), `token_issued`, `token_rejected` (including failed client authentication at `/token` and `/revoke`), `access_token_rejected`, `app_token_accepted` and `app_token_rejected`, and `mcp_request_handled` for each admitted request ([events](../reference/observability.md#events-and-ocsf-mapping)). Failures from unauthenticated senders are rate-limited at 10 per minute per source, event and outcome, and the rest are counted as `suppressed=N` (ADR-0021 §5). When the limiter's 10,000-key table is full, records with a new key share one overflow budget, and what it drops is counted in its next record's `suppressed=N` (Known gap). |
| **16.3.2** (L2) Failed authorization is logged | Met | `access_denied` (the access gate at sign-in and refresh, naming the rule, not rate-limited), `app_token_rejected` with `denied_role`, `denied_client` or `denied_tenant`, `session_rejected`, `consent_denied`, and `mcp_request_handled` with the reason `upstream_refused` for the upstream's 401 or 403 (in a gateway resource, to the call itself) ([events](../reference/observability.md#events-and-ocsf-mapping)). |
| **16.3.3** (L2) Documented security events and attempts to bypass controls are logged | Met | In the audit log: `host_rejected`, `origin_rejected`, `rate_limited`, reuse of a code or refresh token (`grant_revoked`), `session_rejected`, `client_registered` failures, and `authorization_refused` for every request `/authorize` refuses and every consent answer `/consent` refuses by its own checks, by reason class: a cross-origin or missing `Origin`, a binding cookie from another browser, an expired or forged flow, an Allow too soon after the page, an unknown, denied or refused client, a redirect URI it may not use, a missing PKCE challenge and the other invalid requests ([events](../reference/observability.md#events-and-ocsf-mapping); [`../../internal/broker/refused.go`](../../internal/broker/refused.go), `TestEveryAuthorizationRefusalIsAuditedByItsReason`). Like the other events of unauthenticated senders, it is rate-limited per source (16.3.1). |
| **16.3.4** (L2) Unexpected errors and security-control failures (such as backend TLS) are logged | Met | Upstream transport errors, TLS included, are logged as `upstream error` ([`../../internal/upstream/relay/relay.go`](../../internal/upstream/relay/relay.go)); IdP failures log the IdP's error code, and `IdP alert` lines are logged at error level ([logs](../reference/observability.md#logs)); panics are logged and answered with a bare 500 (`recoverer`, `TestRecovererHidesPanicDetails`); store failures turn `/readyz` to 503 and are logged. No test pins a TLS failure to the upstream as such. |
| **16.4.1** (L2) Log data is encoded to prevent injection | Met | JSON encoding by default. Format and other non-printable characters are escaped in both formats ([`../../internal/logging`](../../internal/logging); `TestAFormatCharacterIsLoggedEscapedAndTheValueIsKept`, `TestEveryDefaultIgnorableRuneIsEscaped`, `TestAKeyFileNamedWithANewlineCannotForgeALine`). Each stdio stderr line becomes one record, truncated at 8 KiB (ADR-0021 §6). |
| **16.4.2** (L2) Logs are protected from unauthorized access and modification | Met | byward keeps no log files: it writes to stderr and never reads logs back, so it has none to protect inside the process. The [hardening checklist](../how-to/harden-a-deployment.md#logs-and-the-audit-stream) asks to ship logs off the host and to protect the sink: read access only for incident responders, and no change or deletion before retention ends, byward's host included. Re-rated by #810. |
| **16.4.3** (L2) Logs go to a logically separate system | Met | One stream on stderr, built to be shipped. The hardening checklist requires shipping logs and audit records off the host, citing this requirement ([harden](../how-to/harden-a-deployment.md#logs-and-the-audit-stream), [observability](../reference/observability.md#where-things-go)). |
| **16.5.1** (L2) A generic message for unexpected or sensitive errors | Met | Invariant 15: fixed error strings; upstream errors become 502 `upstream unavailable`; panics give a bare 500; the IdP's `error_description` is never shown ([`../../internal/broker/token.go`](../../internal/broker/token.go), [`../../internal/upstream/relay/relay.go`](../../internal/upstream/relay/relay.go)); `TestRelayHidesUpstreamErrors`, `TestRecovererHidesPanicDetails`, `TestErrorPageEscapesInputAndIsLockedDown`. |
| **16.5.2** (L2) Stays secure when external resources fail (graceful degradation) | Met | An IdP outage does not affect readiness, since MCP requests are validated locally ([health](../reference/observability.md#health)). The IdP key set keeps the last good set (`TestKeySetKeepsLastGoodSetWhileTheIdPIsDownAndRecovers`). A refresh during an outage gets 503 and keeps the refresh token (`TestIdPOutageAnswers503AndKeepsTheRefreshToken`). A stalled upstream gets a timeout error (`TestStalledUpstreamIsAnsweredAndDropped`). In-flight caps answer 503. Transient metadata failures get 503 (`TestTransientMetadataFailuresAreServiceUnavailable`). |
| **16.5.3** (L2) Fails securely, never open | Met | A deny list that is stale or has not yet synced refuses every access token ([`../../internal/denylist/denylist.go`](../../internal/denylist/denylist.go), `TestRefusesEverythingBeforeTheFirstSync`, `TestListIsFreshThroughMaxStalenessAndStaleAfterUntilResynced`). `/revoke` answers 503 on a store failure, never a false 200. A failed binding after the code is consumed revokes the grant (`TestFailedBindingAfterConsumeRevokesTheGrant`). A sealing failure during refresh drops the tokens, failing closed (Known gap). The gate refuses a user it cannot decide (`groups_unavailable`). |

## Gaps

Every row that is Partly met or Not met.

- **A behaviour gap** is a row in the security posture's [Known gaps](../security-posture.md#known-gaps).
- **Design** marks a decision not yet taken; the row says what it is.
- **Accepted** marks a choice an ADR made on purpose.

| Requirement | Status | What is missing | Where it is tracked |
|---|---|---|---|
| 6.3.3 | Not met | byward neither requires nor checks MFA: it reads no `acr` or `amr` and sends no `acr_values`. No document tells the operator to require MFA at the IdP | Known gap "MFA and re-authentication are the IdP's" |
| 7.1.2 | Partly met | ID-JAG exchanges' grants have no per-user maximum; only the per-address `/token` budget bounds them. Sign-in grants are capped at 100 per user | Accepted ([ADR-0006, amendment 2026-12-18](../adr/0006-token-model.md#amendment-2026-12-18-a-cap-of-100-live-sign-in-grants-per-user-1075)) |
| 7.4.2 | Partly met | A user disabled at the IdP keeps working access tokens for up to the access-token lifetime (1 hour by default), unless the operator runs `revoke-user` | Known gap "A user disabled at the IdP keeps access for one access-token lifetime" |
| 7.5.2, 10.4.9, 10.7.3 | Not met | Users cannot view or end their own grants | Known gap "ASVS 5.0.0 10.7.3" (ADR-0010 §11) |
| 7.6.1 | Partly met | No maximum time between sign-ins at the IdP: byward sends no `max_age` and never reads `auth_time`, so the IdP's single sign-on decides | Known gap "MFA and re-authentication are the IdP's" |
| 8.2.1 | Partly met | With Entra, an empty access gate admits every user of the tenant, guests included, with only a startup warning. An OIDC IdP refuses an empty gate unless it is allowed explicitly | Known gap "An empty access gate with Entra admits every user of the tenant" |
| 10.4.1 | Partly met | A loopback redirect URI matches any port. Kept by choice: RFC 8252 §7.3 requires it ([ADR-0009](../adr/0009-redirect-uri-policy.md)) | Accepted (ADR-0009) |
| 10.4.5 | Partly met | Refresh tokens are not bound to the client's key (no DPoP), and a rotated one stays usable for the 30 s grace (ADR-0006 §4) | Known gap "Refresh tokens are not sender-constrained" |
| 11.1.1 | Partly met | Stdio upstream processes can read the keys. Each sealing purpose has its own derived key (ADR-0006 §8) | Known gap "stdio upstream processes share byward's uid" (#182) |
| 11.2.2 | Partly met | An operator cannot switch the sealing algorithm, and there is no command to re-seal. The format version byte lets a release change it ([changing an algorithm](../reference/keys.md#changing-an-algorithm)) | Design |
| 11.2.3 | Partly met | RSA keys of 2048 bits (about 112-bit security) are accepted, and the docs make them | Known gap "RSA keys of 2048 bits are accepted" |
| 13.2.1 | Partly met | Static backend secrets are accepted: the IdP client secret, the upstream credential and the PostgreSQL password | Known gap "Static backend credentials are accepted" |
| 13.2.2, 13.3.2 | Partly met | stdio upstream processes run as byward's uid and can read its secret files | Known gap "stdio upstream processes share byward's uid" (#182) |
| 13.2.4, 13.2.5 | Partly met | The SSRF guard refuses private addresses but allows any public host: CIMD hosts by default, and any DCR client's `jwks_uri` | Known gap "Client-supplied URLs may name any public host" |
| 14.3.1 | Partly met | The consent hint cookie stays in the browser after a revocation, and byward sends no `Clear-Site-Data` | Known gap "The consent hint cookie outlives a revocation" |
| 16.3.1 | Partly met | Records of unauthenticated events are limited per source; when the key table is full, new keys share one overflow budget | Known gap "The audit log's limit on unauthenticated events is per replica and tracks at most 10,000 keys" |

## Not verified

- **Refresh tokens after a credential change:** whether each IdP revokes its refresh tokens when a
  user changes their password or MFA method. 7.4.3 relies on the IdP doing so. This assessment
  checked only byward's side: a refused IdP refresh revokes the grant.
- **Larger RSA keys at Entra:** whether Entra accepts client certificates with RSA keys of 3072 bits
  or more. This matters for closing 11.2.3.
- **TLS settings of some connections:** the PostgreSQL (pgx) and OTLP connections set none of their
  own. Their TLS falls under V12, which this assessment does not cover.
- **FIPS 140-3:** the standard build claims no validation. The [FIPS 140-3 variant](../how-to/fips.md)
  uses the validated Go Cryptographic Module v1.26.0 (CMVP certificate #5581); the certificate
  covers the module, not byward. 11.2.1 rests on the standard library and go-jose, not on a
  certificate.
