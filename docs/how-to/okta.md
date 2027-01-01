# Sign users in with Okta

Step by step: an Okta app and authorization server for byward, groups for the
[access gate](access-gate.md), and the proxy settings. The general OIDC guide, with every setting, is
[oidc.md](oidc.md).
The data directory, the keys and starting the proxy are in [run byward](run-byward.md).

> Verified on 2026-12-02 with byward v0.5.0-rc.1 and an Okta Integrator Free
> Plan org: sign-in, the group gate (allowed and refused), refresh, revoke, and `private_key_jwt` with an
> EC key and with an RSA key and `BYWARD_OIDC_CLIENT_KEY_ALG=RS256` (section 5). The client secret
> was last verified on 2026-11-13 with the byward v0.2.0-rc.1 code.
> Use the image `ghcr.io/byward-dev/byward:v0.10.0` or a later release.

## 1. The app

In the Okta admin console:

1. **Applications › Create App Integration**: **OIDC - OpenID Connect**, **Web Application**.
2. **Grant types**: Authorization Code and **Refresh Token**.
3. **Sign-in redirect URIs**: `https://<public host>/callback/okta`. byward logs the exact URI at
   startup.
4. **Client authentication**: **Client secret** (copy it into a file only the proxy's user can read),
   or **Public key / Private key** (section 5).
5. **Assignments**: the users or groups that may use it.

The app's authentication policy decides which factors users need; byward accepts whatever Okta
enforces.

## 2. The authorization server

byward needs a **custom authorization server**: the org authorization server (`https://<domain>`) is
refused. Every org has one called `default`; its issuer is `https://<domain>/oauth2/default`.

**Security › API › Authorization Servers › default**:

- **Access Policies**: a policy that includes the byward app, with a rule allowing the Authorization
  Code grant. Refresh tokens come from the `offline_access` scope that byward asks for.
- **Claims › Add Claim**, for the group gate: name `groups`, include in **ID Token**, value type
  **Groups**, a filter such as *Starts with* `byward-`, include in **any scope**.

## 3. Configure byward

```sh
BYWARD_IDP=okta
BYWARD_OIDC_ISSUER=https://<domain>/oauth2/default
BYWARD_OIDC_CLIENT_ID=<client id>
BYWARD_OIDC_CLIENT_SECRET_FILE=/run/secrets/okta-client-secret
BYWARD_GATE_GROUPS=byward-users
```

Use the org's own domain in the issuer (`https://<org>.okta.com/...`), not the admin console's
(`https://<org>-admin.okta.com`).

## 4. Who may sign in

- `BYWARD_GATE_GROUPS`: Okta group **names**, matched exactly against the `groups` claim. A user
  outside them gets "You don't have access to this server." and the audit records `access_denied`
  with `reason` `group`.
- `BYWARD_GATE_EMAIL_DOMAINS`: verified email domains. Okta reports a user's email as unverified until
  the user has confirmed it, so users created by an admin or the API may not pass this gate, and their
  email is left out of the identity assertion.

A user Okta itself refuses, for example one not assigned to the app, reads as a user who declined:
the client gets `access_denied` and the audit records a failed `login` with `reason` "the user
declined to sign in". Okta documents one `access_denied` on the redirect for both ("The resource
owner or authorization server denied the request.",
[Okta error codes](https://developer.okta.com/docs/reference/error-codes/), OpenID Connect
examples), so byward cannot tell them apart (#1034). When a user reports being turned away, check
the user's assignment to the app (directly or through a group) and the authorization server's access
policy rules: Okta's
[OpenID Connect reference](https://developer.okta.com/docs/reference/api/oidc/) says a user must
be assigned to the client, and a request no rule allows fails.

## 5. A key instead of the secret (`private_key_jwt`)

**Use an EC P-256 key, or an RSA key with RS256.** byward signs EC keys with ES256, which Okta accepts.
By default it signs RSA keys with PS256, which Okta refuses ("The client_assertion JWT signature
algorithm is invalid."); with an RSA key, set `BYWARD_OIDC_CLIENT_KEY_ALG=RS256` (since v0.3.0).

1. `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out okta-client.pem`, readable only
   by the proxy's user.
2. On the app, **Client authentication › Public key / Private key**: add the public key (as a JWK)
   with a key ID.
3. Settings: replace the secret with

   ```sh
   BYWARD_OIDC_CLIENT_KEY_FILE=/run/secrets/okta-client.pem
   BYWARD_OIDC_CLIENT_KEY_ID=<the key ID>
   ```

A refused key fails `doctor`'s client credential check (section 6) and shows at the first sign-in as
an IdP alert, `credential_rejected`; an RSA key on PS256 also warns at startup and in `check`.

## 6. Downstream API

byward refuses to start with `BYWARD_IDP=okta` and `BYWARD_OBO_AUDIENCE` until a live run verifies
Okta's token exchange ([#774](https://github.com/byward-dev/byward/issues/774)).
Okta's On-Behalf-Of token exchange needs its **NHI Authentication Tokens** SKU. On 2026-12-04, an
Okta Integrator Free Plan org without it answered every exchange by an API Services app with
`400 invalid_grant`, whatever the request. What was measured:

- an API Services app needs the Client Credentials grant beside Token Exchange;
- a wrong secret on the exchange app: `401 invalid_client`;
- byward's sign-in Web app, which lacks the Token Exchange grant, asking for an exchange:
  `400 unauthorized_client`.

## 7. Check it

`byward check --offline`, then `byward doctor`: "discovery … matches the configured issuer", and
"client credential": Okta accepted the client ID and the secret or key. A wrong one fails, with the
setting to fix. (The client credential check is new in v0.3.0; the doctor in v0.2.0 does not have
it, and a wrong secret or key shows at the first sign-in as an IdP alert.) Then sign in from an MCP
client ([oidc.md](oidc.md#5-check-it)).

## See also

- [Serve users from several identity providers](several-identity-providers.md): federate at the IdP, or run one byward per IdP.
