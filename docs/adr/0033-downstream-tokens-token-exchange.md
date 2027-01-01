# ADR-0033: Downstream tokens by RFC 8693 token exchange

- Status: Accepted
- Date: 2026-12-03
- Issue: #430; amends ADR-0017 §1 and its 2026-11-07 settings note

## Context

ADR-0017 §1 gave On-Behalf-Of to Entra only and said "A generic RFC 8693 adapter (Keycloak, Okta)
comes later". With the other IdPs, the upstream gets the identity assertion but no downstream token.

**Standards:**
- **The request.** RFC 8693 §2.1 defines it: `subject_token` and `subject_token_type` are required, and `audience`, `resource`, `scope` and `requested_token_type` are optional.
- **The answer.** §2.2.1 says a refresh token will "typically not" be issued, and makes `expires_in` RECOMMENDED.
- **The subject token.** RFC 9068 §6: "The client MUST NOT inspect the content of the access token."
- **Client authentication.** RFC 6749 §3.2.1 requires it of a client holding credentials.
- **MCP.** The 2026-07-28 spec does not mention token exchange. Its no-passthrough rules are unchanged.

**IdPs** (official docs, read 2026-12-02):
- **Keycloak** ("Configuring and using token exchange", and the 26.2.0 release and migration notes): Standard token exchange V2, added in 26.2.0 and enabled by default. The requester must be a confidential client, and "The `subject_token` sent to the token exchange endpoint must have the requester client set as an audience in the `aud` claim", except when "client exchanges his own token, which was issued to it". `resource`: not supported (docs).
- **Okta:** "On-Behalf-Of Token Exchange" on a custom authorization server. The guide uses a separate API Services app.
- **Auth0:** "On-Behalf-Of Token Exchange", only for "Custom API clients associated with a resource server". The sign-in must ask for an `audience`, or the login token is an opaque `/userinfo` token.
- **Google:** no user token exchange.

**A spike on Keycloak 26.8.2** (a throwaway realm, 2026-12-02):
- **The login token works.** With an Audience mapper adding byward to its own login token (`aud` [byward, account]), byward's client exchanges it (the documented rule). Without the mapper it also passes, under the documented own-token exception. Another client is refused (403 "Client is not within the token audience").
- **Three things to configure:** an Audience mapper adding byward to its own login token, the client's "Standard token exchange" switch, and a client scope with an Audience mapper for the target.
- **What byward sends:** `audience` and `scope` together. `resource` is ignored silently (measured).
- **The answer:** no refresh token, and the exchanged token's `exp` equals the subject token's.
- **Errors:** every subject-token fault is 400 `invalid_request` "Invalid token"; the exchange switch turned off is 400 `invalid_request` too, with its own description.
- **Errors for byward's real request** (`audience` plus `scope`, measured by an integration test on the same version): a client scope not assigned to byward's client is 400 `invalid_scope`; an assigned client scope without its Audience mapper is 400 `invalid_request` "Requested audience not available".
- **Client authentication:** client secret and `private_key_jwt` both work.
- **Lifetime:** the default access token lifetime is 5 minutes; a per-client override works.

**Discovery** (GET, 2026-12-02): Keycloak and Auth0 list `urn:ietf:params:oauth:grant-type:token-exchange`.
The Okta custom authorization server does not, in either metadata document.

**Competitors** (their source, read 2026-12-02):
- **Who exchanges:**
  - agentgateway, ToolHive and ContextForge exchange the client's inbound token or their own.
  - fastmcp uses Entra OBO only; ToolHive has separate RFC 8693 and Entra OBO paths.
  - babs and oauth2-proxy pass the IdP token through.
- **Common gaps:**
  - none checks discovery;
  - none has one configuration for Entra and RFC 8693;
  - ToolHive's RFC 8693 path answers 401 for every failure;
  - none invalidates on sign-out.

## Decision

1. **One RFC 8693 exchange for every OIDC IdP but Google, beside Entra's On-Behalf-Of.**
   - The IdP adapter decides the grant: Entra keeps jwt-bearer On-Behalf-Of (ADR-0017); `oidc` (Keycloak, Okta, Auth0, plain) uses `urn:ietf:params:oauth:grant-type:token-exchange`.
   - Google is refused at startup.
2. **The request:**
   - `subject_token` = the grant's stored IdP access token, the one On-Behalf-Of uses;
   - `subject_token_type` and `requested_token_type` = `urn:ietf:params:oauth:token-type:access_token`;
   - `audience` = `BYWARD_OBO_AUDIENCE`;
   - `scope` = `BYWARD_OBO_SCOPES`, space-joined, when set;
   - **never `resource`**, which Keycloak ignores silently;
   - **never the ID token**, nor the MCP client's token;
   - authenticated as the exchange client.
3. **The answer:**
   - `access_token` must not be empty;
   - `token_type` must be `Bearer`, case-insensitive;
   - `issued_token_type`, when present, must be an access token;
   - **`expires_in` must be above 0.** This deviates from RFC 8693's RECOMMENDED: a token of unknown lifetime is refused, never cached. All three IdPs send it.
   - byward never inspects the token. _Amended (#1321):_ an answer that is the very token byward sent is refused,
     so the user's own IdP token never reaches the upstream (invariant 1). Entra's On-Behalf-Of too.
4. **Settings: the `BYWARD_OBO_*` family, one group "Downstream tokens".**
   - **`BYWARD_OBO_AUDIENCE` (new):** turns the exchange on for an `oidc` IdP. It names the downstream API as the IdP does: a Keycloak client ID, an Okta authorization server audience, or an Auth0 API identifier. It is refused with Entra.
   - **`BYWARD_OBO_SCOPES` (existing):** with `oidc` it holds plain scope names, and OIDC sign-in scopes are refused. Keycloak requires it, since the audience is only available through a client scope.
   - **`BYWARD_OBO_HEADER` (existing):** unchanged.
   - **`BYWARD_OBO_CLIENT_ID` and `BYWARD_OBO_CLIENT_SECRET_FILE` (new):** the exchange client, when it is not the sign-in client (Okta's API Services app, Auth0's Custom API client). Unset means the sign-in client, with its own authentication. `private_key_jwt` for a separate exchange client is deferred.
     - *2026-12-04 (#775):* `BYWARD_OBO_CLIENT_KEY_FILE`, `BYWARD_OBO_CLIENT_KEY_ID` and `BYWARD_OBO_CLIENT_KEY_ALG` give the exchange client `private_key_jwt` instead of its secret, signed as the sign-in client's key is. Exactly one of the secret and the key goes with `BYWARD_OBO_CLIENT_ID`.
   - **`BYWARD_OIDC_AUDIENCE` (new):** sent as `audience` at `/authorize`. Auth0 requires it.
   - **Startup refuses:**
     - Google;
     - Keycloak without scopes;
     - Auth0 without the exchange client or a sign-in audience (from #747; until then Auth0 is refused outright, see Delivery);
     - any of the new settings with Entra.

     Each refusal names the fix. A discovery document without the grant is a warning and a `doctor` finding, not a refusal: the Okta custom authorization server does not advertise the grant it supports.
5. **The downstream path is shared.** The cache, the token socket, the capped access tokens, the outcome codes, the metric and the audit event all serve both exchanges (ADR-0017, ADR-0029).
   - The cache key becomes user key + audience + scopes. _Amended 2027-01-01 (#1310):_ and the grant (ADR-0017).
   - The metric operation label stays `on_behalf_of`.
6. **Errors map onto the existing outcomes:**
   - transport errors, 5xx and 429 → `unavailable`;
   - 401 `unauthorized_client` or `invalid_client` → `failed`, with the credential alert;
     - *2026-12-04 (#747):* also Auth0's 401 `access_denied`, its answer to a wrong exchange client secret (measured), as on sign-in;
   - `access_denied`, `invalid_target` and `invalid_scope` → `consent_required`, with a fix for each preset (Keycloak: a client scope not assigned to byward's client);
   - every other answer, `invalid_request` and `invalid_grant` included → `failed`.

   The IdP's `error_description` is neither logged nor parsed (ADR-0021 §7). The operator hint names every cause the preset's code can mean. For Keycloak's 400 `invalid_request`: the exchange switch is off, the audience client scope has no Audience mapper, or the IdP session ended. The client message for `consent_required` becomes IdP-neutral. The answer shapes stay ADR-0025's, never 401 or 403. The admin-consent URL stays Entra's.
7. **Entra is unchanged in behaviour.** `downstream.Exchange` takes the user key; the Entra adapter splits the tenant out of `tid:oid` itself.

## Consequences

- **Keycloak** needs 2 settings and 3 console steps (the requester audience mapper, the switch, the target client scope). The how-to uses the mapper rather than the own-token exception, so the same setup holds with a separate exchange client. Its 5-minute default token lifetime makes byward's own access tokens last about 4 minutes (the cap at the IdP token's expiry minus 60 s). The how-to recommends the client's "Access Token Lifespan" at 15 minutes or more.
- **Okta and Auth0** each need a second client, and Auth0 needs an API for byward. Their how-tos list the console steps.
- **Quality lenses** (`docs/quality-lenses.md`):
  - fail closed on an unavailable IdP and on a missing lifetime;
  - no passthrough;
  - the narrowest audience;
  - nothing stored or logged;
  - 4 new settings, 0 renamed.
- **Unverified until the live runs:**
  - Okta's and Auth0's exchange error codes;
  - whether Okta's Web app may exchange its own token;
  - `private_key_jwt` on Okta's and Auth0's exchange clients.

  The mapping falls back to `failed` with the per-preset hint, so an unmeasured code cannot fail open.
- **Delivery:**
  - #746: Keycloak and plain OIDC, with the sign-in client, plus `BYWARD_OBO_AUDIENCE`, verified by an integration test pinned to Keycloak 26.8.2.
  - #747: Okta and Auth0, after live runs on both: the exchange client and `BYWARD_OIDC_AUDIENCE`.
  - Until #747 lands, startup refuses Auth0 outright, because the exchange client it needs is not built yet. The refusal for Auth0 without the exchange client or a sign-in audience applies from #747 on.
  - *2026-12-04 (#747):* Okta's live run found its exchange needs the NHI Authentication Tokens SKU (every exchange answered `400 invalid_grant` without it), so startup refuses Okta with `BYWARD_OBO_AUDIENCE` until #774. Auth0 was verified live, `private_key_jwt` on its exchange client included (#775).
- **`CONTEXT.md`** changes with the code (#746): "Downstream token" will say "obtained by On-Behalf-Of or token exchange", and **exchange client** becomes a new term.

## Considered options

- **A new `BYWARD_TOKEN_EXCHANGE_*` family.** Rejected: two families for one concept, and Okta and Auth0 call it On-Behalf-Of.
- **`resource` instead of `audience`.** Rejected: Keycloak ignores it silently.
- **Refusing startup when discovery lacks the grant.** Rejected: it would refuse Okta.
- **Mapping Keycloak's "Invalid token" to `sign_in_expired`.** Rejected: the same code reports setup errors, and parsing descriptions is fragile. The client's next refresh signs the user in again.
- **Passing the IdP's sign-in token or a scopes-at-sign-in token to the upstream** (babs, oauth2-proxy, the only route for Google). Rejected: token passthrough.
