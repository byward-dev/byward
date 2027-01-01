# Sign users in with Auth0

Step by step: an Auth0 application for byward, roles in the ID token for the
[access gate](access-gate.md), and the proxy settings. The general OIDC guide is [oidc.md](oidc.md);
every setting is in the [settings reference](../reference/settings.md). The steps to run the proxy
itself are in [run byward](run-byward.md).

> Verified on 2026-12-02 with byward v0.5.0-rc.1 and an Auth0 Free plan
> tenant: sign-in, the email domain gate (allowed and refused), refresh, revoke, a client secret, and
> the role gate through `BYWARD_OIDC_ROLES_CLAIM` (a user with the role admitted, one without refused,
> and the role still there after a refresh). `private_key_jwt` was not tested. Use the image `ghcr.io/byward-dev/byward:v0.10.0` or a later release.
>
> The downstream API (section 6) was verified on 2026-12-04 with a build of `main` plus #747 (11888836)
> and the same tenant: a downstream token for the API, with an `act` claim naming the exchange client
> and then byward's sign-in client, verified by the upstream; a wrong exchange client secret answered
> `failed` with the `credential_rejected` alert. Every Auth0 answer in the table of section 6 was
> measured on that tenant. The tenant objects were created through the Management API; the console
> steps below follow Auth0's documentation.

## 1. The application

In the Auth0 Dashboard, **Applications › Applications**:

1. Create an application of type **Regular Web App**. byward is a confidential client: it holds a
   secret or a key, and a public client is refused.
2. **Allowed Callback URLs**: `https://<public host>/callback/auth0`. byward logs the exact URI at
   startup.
3. **Advanced Settings › Grant Types**: the authorization code and refresh token grants.
4. Authentication method: **Client Secret**, Auth0's default. byward sends the secret in the request
   body (`client_secret_post`). Copy the secret into a file only the proxy's user can read.
5. Enable a connection for the application (for example the Username-Password database) so your
   users can sign in.

byward asks for `offline_access`, so Auth0 returns a refresh token with the ID token. On a refresh,
Auth0 returns a new ID token, which byward needs to recheck the access gate.

## 2. Roles in the ID token

byward reads the ID token, not an access token for an API, so no Auth0 API or audience is needed.

Auth0 reserves the claim names `roles` and `groups` and does not add a custom claim with either
name ([Create Custom Claims](https://auth0.com/docs/secure/tokens/json-web-tokens/create-custom-claims)).
A role gate on the default `roles` claim therefore admits nobody. Send the roles under a namespaced
claim instead:

1. **User Management › Roles › Create Role**, for example `byward.user`, and assign it to the users
   (**User Management › Users**, **Assign Roles**).
2. **Actions › Library › Create Action › Build from scratch**, trigger **Login / Post Login**, with the
   code below (Auth0's sample "Add user roles to tokens",
   [Actions with authorization](https://auth0.com/docs/manage-users/access-control/sample-use-cases-actions-with-authorization)).
   The namespace is any `http` or `https` URL that is not an Auth0 domain; it need not resolve.

   ```js
   exports.onExecutePostLogin = async (event, api) => {
     const namespace = 'https://byward.example.com';
     if (event.authorization) {
       api.idToken.setCustomClaim(`${namespace}/roles`, event.authorization.roles);
     }
   };
   ```

3. **Deploy** the Action, then add it to the login flow: **Actions › Flows › Login**, drag it into
   the flow, **Apply**.

A deployed Action can take a few seconds to reach new tokens: a sign-in right after the deploy may
not carry the claim yet.

## 3. Configure byward

```sh
BYWARD_IDP=auth0
BYWARD_OIDC_ISSUER=https://<tenant>.auth0.com/
BYWARD_OIDC_CLIENT_ID=<client id>
BYWARD_OIDC_CLIENT_SECRET_FILE=/run/secrets/auth0-client-secret
# v0.3.0 and later:
BYWARD_OIDC_ROLES_CLAIM=https://byward.example.com/roles
BYWARD_GATE_ROLES=byward.user
```

- **The issuer ends with a slash**, exactly as the tenant's discovery document
  (`https://<tenant>.auth0.com/.well-known/openid-configuration`) states it; without the slash byward
  refuses to start. A tenant in a region has the region in its domain
  (`https://<tenant>.<region>.auth0.com/`).
- The `auth0` preset asks for `openid profile email offline_access`; add others with
  `BYWARD_OIDC_SCOPES`.
- `BYWARD_OIDC_ROLES_CLAIM` needs v0.3.0 or later. With v0.2.0, gate by email domain
  (section 4).

## 4. Who may sign in

An empty access gate refuses to start with an OIDC IdP, so set at least one of:

- `BYWARD_GATE_ROLES` (since v0.3.0, with `BYWARD_OIDC_ROLES_CLAIM` set as above): Auth0 role names,
  matched exactly against the namespaced claim. A user without one of them gets "You don't have access
  to this server." and the audit records `access_denied` with `reason` `role`. The identity assertion
  and `X-Byward-Roles` carry the same roles. Without `BYWARD_OIDC_ROLES_CLAIM`, byward reads the
  top-level `roles` claim, which Auth0 never sends, so every sign-in and every refresh is refused.
- `BYWARD_GATE_EMAIL_DOMAINS`: verified email domains. A user whose email Auth0 has not verified is
  refused with `reason` `email_domain`. A verified address doesn't prove membership of a company, for
  example when users sign in through Auth0's Google connection ([why](google.md#3-who-may-sign-in)):
  gate on a role you assign for that.

`BYWARD_OIDC_GROUPS_CLAIM` does the same for a groups claim an Action sets; that was not tested with
Auth0. The gate lists are explained in [the access gate](access-gate.md).

A user an Action refuses with `api.access.deny(reason)` reads as a user who declined: the client gets
`access_denied` and the audit records a failed `login` with `reason` "the user declined to sign in".
Auth0 sends the Action's refusal as `access_denied` with the Action's reason as the description
([Troubleshooting the access_denied error](https://support.auth0.com/center/s/article/troubleshooting-the-access-denied-error)),
the same error as a user's decline, so byward cannot tell them apart (#1034). When a user reports
being turned away, check the tenant's logs and the Post Login Actions that call
`api.access.deny`; byward's own gate refuses with "You don't have access to this server." instead.

## 5. A key instead of the secret (`private_key_jwt`)

Not tested with Auth0. Auth0 offers Private Key JWT on its Enterprise plan only, and accepts RS256,
RS384 and PS256 assertions ([Configure Private Key JWT Authentication](https://auth0.com/docs/get-started/applications/configure-private-key-jwt)).
byward signs an RSA key with PS256 by default and an EC key with ES256, so:

- Use an RSA key of 2048 to 4096 bits, not an EC key.
- Register its public key (PEM) on the application with the algorithm byward signs with: **PS256**,
  or Auth0's default **RS256** if you set `BYWARD_OIDC_CLIENT_KEY_ALG=RS256` (since
  v0.3.0).
- Replace the secret with `BYWARD_OIDC_CLIENT_KEY_FILE` and `BYWARD_OIDC_CLIENT_KEY_ID` (the `kid`
  Auth0 generates for the credential).

## 6. Downstream API

Since v0.6.0, byward can get the user a token for another API of yours, by Auth0's On-Behalf-Of
token exchange (RFC 8693, [ADR-0033](../adr/0033-downstream-tokens-token-exchange.md)). It reaches the
upstream as described in [downstream APIs](downstream-apis.md#6-keycloak-and-other-oidc-idps-token-exchange).
Auth0 exchanges only a JWT access token for an API, and only by that API's **Custom API client**,
never byward's sign-in application. So byward needs an API of its own, which the sign-in asks for,
and a second client, the **exchange client**.

1. **byward's API.** Applications, APIs, **Create API**. Its identifier is any URI of yours, such as
   `https://byward.example.com/api`; it never needs to resolve.
2. **The exchange client.** On byward's API, **Add Application**: Auth0 creates a Custom API client
   of the API. Note its client ID and secret, or give it a key instead (below).
3. **Turn on the exchange.** On the exchange client, **Token Exchange**, turn on **On-Behalf-Of
   Token Exchange**, and save.
4. **The downstream API** (the API the upstream calls): turn on **Allow Skipping User Consent for
   Verifiable First-Party Clients**. Without it, Auth0 refuses every exchange for it.
5. **Its access policy.** The API the live run created had the user access policy that lets every
   application get user tokens for it (`allow_all`, the Management API's default). If you require a
   client grant for user access instead, grant the exchange client
   user-delegated access to the downstream API (the exchange client, **API Access**, the API,
   **Edit**, **User-Delegated Access**), with the permissions byward asks for. byward's sign-in
   application then needs one for byward's own API, too: without it, the sign-in itself fails.

```sh
BYWARD_OIDC_AUDIENCE=https://byward.example.com/api         # byward's API: the sign-in asks for it
BYWARD_OBO_AUDIENCE=https://downstream.example.com/api      # the downstream API's identifier
BYWARD_OBO_SCOPES=read:things                               # optional: its permissions
BYWARD_OBO_CLIENT_ID=<the exchange client's ID>
BYWARD_OBO_CLIENT_SECRET_FILE=/run/secrets/auth0-exchange-secret
```

- byward refuses to start with `BYWARD_OBO_AUDIENCE` but without the exchange client, or without
  `BYWARD_OIDC_AUDIENCE`: without it, Auth0 gives the sign-in an opaque access token, which it cannot
  exchange.
- The exchanged token lasts the downstream API's token lifetime, and carries an `act` claim naming
  the exchange client, then byward's sign-in client. Auth0 returns no refresh token.
- A permission in `BYWARD_OBO_SCOPES` that the user or the client grant does not hold is dropped
  without an error: the token comes back without it (measured: `200` with an empty `scope`).

**A key instead of the secret** (since v0.7.0). The exchange client can authenticate with
`private_key_jwt`, as the sign-in client can (§2; Auth0 offers Private Key JWT on its Enterprise
plan only):

1. Make an RSA key of 2048 bits or more, and its public half:

   ```sh
   (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out exchange-key.pem)
   openssl pkey -in exchange-key.pem -pubout -out exchange-key.pub.pem
   ```

2. On the exchange client, **Credentials**, set the authentication method to **Private Key JWT**, and
   add `exchange-key.pub.pem` with the algorithm **RS256**. Auth0 then refuses the client's secret.
3. Replace `BYWARD_OBO_CLIENT_SECRET_FILE` with:

   ```sh
   BYWARD_OBO_CLIENT_KEY_FILE=/run/secrets/auth0-exchange-key.pem
   BYWARD_OBO_CLIENT_KEY_ALG=RS256                 # required: the credential's algorithm
   BYWARD_OBO_CLIENT_KEY_ID=<the credential's key ID>   # optional
   ```

   Set `BYWARD_OBO_CLIENT_KEY_ALG=RS256`: byward signs an RSA key with PS256 by default, and Auth0
   refuses an assertion in another algorithm than the credential's (`401 invalid_client`, measured).
   The key ID is optional: Auth0 took the assertion without one. If you set it, use the one Auth0
   shows on the credential (on the measured credential, the key's RFC 7638 JWK thumbprint); a key ID
   Auth0 does not know is refused.

byward refuses to start with both the secret and the key, or with either one without
`BYWARD_OBO_CLIENT_ID`. Verified through byward on a live tenant (#775): the upstream got the same
exchanged token as with the secret, with and without the key ID; a wrong key ID and PS256 each got
`401 invalid_client`, and the secret, once the client uses a key, `401 access_denied`, each reported
as `failed` with the `credential_rejected` alert and a fix naming the exchange client's settings.

What Auth0 answers, and what byward makes of it:

| Cause | Auth0's answer | Reason in byward's log and audit |
|---|---|---|
| A wrong exchange client secret, or the secret of a client that uses a key | `401 access_denied` | `failed`, with the `credential_rejected` alert |
| A key, key ID or algorithm the exchange client's credential does not have | `401 invalid_client` | `failed`, with the `credential_rejected` alert; the fix names `BYWARD_OBO_CLIENT_KEY_FILE`, the key ID and the algorithm |
| On-Behalf-Of Token Exchange off on the exchange client | `400 invalid_request` | `failed` |
| No client grant to a downstream API that requires one | `400 invalid_request` | `failed` |
| The downstream API does not allow skipping consent | `400 invalid_request` | `failed` |
| A subject token that is opaque (no `BYWARD_OIDC_AUDIENCE`), expired or invalid | `400 invalid_request` | `failed` |
| `BYWARD_OBO_AUDIENCE` names no API of the tenant | `400 invalid_target` | `consent_required` |
| Auth0's rate limit | `429 access_denied` | `unavailable` |

Every `invalid_request` gets one fix in the log, which names each of these causes: Auth0's
description, which could tell them apart, is never read or logged.

## 7. Check it

- `byward check --offline`, then `byward doctor`: "discovery … matches the configured issuer". Since
  v0.3.0, doctor also checks that Auth0 accepts the client ID and the secret; the doctor in
  v0.2.0 does not, and a wrong secret shows only at the first sign-in.
- Sign in from an MCP client ([run byward](run-byward.md#6-connect-a-client)): byward's consent page,
  then Auth0's login page. The user's `sub` looks like `auth0|…`.
- Refresh: byward gives a refresh token to every client that registered the `refresh_token` grant, whether or not it asks for `offline_access` ([ADR-0006](../adr/0006-token-model.md), amended for #287).

## See also

- [Serve users from several identity providers](several-identity-providers.md): federate at the IdP, or run one byward per IdP.
