# Sign users in with an OpenID Connect IdP (Google, Okta, Auth0, Keycloak)

Instead of Microsoft Entra, the proxy can sign users in with any OpenID Connect IdP. It uses the
authorization code flow with PKCE and validates the ID token per OIDC Core §3.1.3.7. Presets carry the
quirks of Google, Okta, Auth0 and Keycloak. Background: [ADR-0011](../adr/0011-idp-adapters.md). One
IdP per proxy. The data directory, the keys and starting the proxy are in [run byward](run-byward.md).

> Needs byward v0.2.0 or later; use the image `ghcr.io/byward-dev/byward:v0.10.0`. v0.1.1 and earlier
> have no OIDC IdPs.
> `BYWARD_OIDC_ROLES_CLAIM` and `BYWARD_OIDC_GROUPS_CLAIM` need v0.3.0 or later.

## 1. Register the proxy at the IdP

Create a **confidential** web application (the proxy holds a secret or a key; a public client is
refused) with:

- **Redirect URI:** `https://<public host>/callback/<idp>`, where `<idp>` is the `BYWARD_IDP` value
  below, for example `https://mcp.example.com/callback/keycloak`. The proxy logs the exact URI at
  startup.
- **Grant types:** authorization code and refresh token. The IdP must return an ID token when the
  proxy refreshes (OIDC Core §12.2 makes it optional): the [access gate](access-gate.md) is checked
  on fresh claims at every refresh, so a refresh without one ends the grant, and the log says "the IdP
  returned no ID token on refresh". Entra, Keycloak, Google and Okta return one (Keycloak is checked
  by the integration test; Google and Okta in the runs their guides record, 2026-11-13), and so did
  Auth0 in a live run on 2026-11-14; for other IdPs check that the refresh response carries `id_token`.
- **Scopes:** `openid`, plus what the preset asks for (below).
- **Client authentication:** with a secret, `client_secret_post`: the proxy sends the secret in the
  request body. An IdP that holds an app to one method, such as Janssen, refuses it otherwise, as
  if the secret were wrong; `byward doctor`'s client credential fix then names the method.

## 2. Configure the proxy

| Setting | Default | Meaning |
|---|---|---|
| `BYWARD_IDP` | `entra` | `oidc` for any OIDC IdP, or a preset: `google`, `okta`, `auth0`, `keycloak`. Also names the callback path, the `idp` field of audit records and the `idp` metric label. |
| `BYWARD_OIDC_ISSUER` | — (`google`: `https://accounts.google.com`) | The issuer, exactly as the IdP's discovery document (`/.well-known/openid-configuration`) states it. `https` only. |
| `BYWARD_OIDC_CLIENT_ID` | — | The application's client ID. |
| `BYWARD_OIDC_CLIENT_SECRET_FILE` | — | A file holding the client secret. |
| `BYWARD_OIDC_CLIENT_KEY_FILE` | — | Instead of a secret: a PEM private key (RSA of 2048 bits or more, or EC P-256) for `private_key_jwt`; a shorter RSA key refuses to start (since v0.3.0). byward signs with `BYWARD_OIDC_CLIENT_KEY_ALG` (by default PS256 for an RSA key, ES256 for an EC key), so the IdP's client must accept that algorithm. |
| `BYWARD_OIDC_CLIENT_KEY_ALG` | PS256 for an RSA key, ES256 for an EC key | The client assertion's signing algorithm: `PS256` or `RS256` for an RSA key, `ES256` for an EC P-256 key. An algorithm the key cannot sign with refuses to start. Okta refuses PS256: use `RS256` there, or an EC key; with `BYWARD_IDP=okta` and an RSA key on PS256, startup and `check` warn, and `doctor`'s client credential check reports it unless the IdP accepted the key: a refused key fails, its fix leading with the algorithm (since v0.3.0). Auth0's discovery listed RS256, RS384 and PS256 but not ES256 (measured 2026-11-13). `byward check` and `doctor` name the algorithm in use. |
| `BYWARD_OIDC_CLIENT_KEY_ID` | — | The key ID (`kid`) the IdP registered for that key. |
| `BYWARD_OIDC_SCOPES` | — | Extra scopes, comma-separated, besides `openid` and the preset's. |
| `BYWARD_OIDC_SUBJECT_CLAIM` | `sub` | The claim that identifies a user. A claim users can change (`email`, `preferred_username`, `upn`, `name`) logs a warning at every start: someone could take over another user's grants by changing it. A claim of the sign-in itself other than `sub`, such as `iss`, `aud` or `exp`, stops startup: it would make every user one user, give a user a new identity at each sign-in, or let nobody sign in. A claim that many users share stops startup too, since it would make them all one user: `hd` (a Google Workspace domain), `tid` (an Entra tenant), `org_id` and `org_name` (an Auth0 Organization), and `organization` (a Keycloak one). |
| `BYWARD_OIDC_ROLES_CLAIM` | `roles` | Since v0.3.0. The ID token claim the access gate (`BYWARD_GATE_ROLES`) and the identity assertion read roles from, for every preset. Name another claim only when the IdP cannot send `roles`, such as Auth0's namespaced `https://<namespace>/roles` ([Auth0](auth0.md#2-roles-in-the-id-token)). |
| `BYWARD_OIDC_GROUPS_CLAIM` | `groups` | Since v0.3.0. The same for groups (`BYWARD_GATE_GROUPS`). |
| `BYWARD_OIDC_NAME` | the preset's name, or the issuer's host | The IdP's name on the consent page ("You'll sign in with … next"), up to 80 characters. |

Give exactly one of the secret and the key. `BYWARD_ENTRA_*` settings with an OIDC IdP, or
`BYWARD_OIDC_*` settings with Entra, refuse to start and name both sides.

**Network:** the IdP is yours, so the proxy reaches it directly, not through the SSRF guard that
client-supplied URLs go through. A self-hosted Keycloak or Okta on a private address works. The
issuer and every endpoint in its discovery document must use `https`; only `--dev` accepts `http` on
a loopback host, and logs it at startup as a relaxation ([what `--dev` relaxes](deploy.md#what---dev-relaxes); a whole local trial with
Keycloak: [try it on your machine](keycloak.md#try-it-on-your-machine)). The proxy checks the issuer
at the first sign-in and `byward doctor` checks it on demand.

## 3. Presets

| `BYWARD_IDP` | Issuer | Scopes asked | Notes |
|---|---|---|---|
| `google` | `https://accounts.google.com` | `profile email` | Refresh tokens come from `access_type=offline` with `prompt=consent` (see below). `email_verified` may be a string. Step by step: [google.md](google.md). |
| `okta` | `https://<domain>/oauth2/<server>` | `profile email offline_access` | Only a custom authorization server issues tokens for the proxy; the org server (`https://<domain>`) is refused. With `private_key_jwt`, use `BYWARD_OIDC_CLIENT_KEY_ALG=RS256` or an EC key: Okta refuses PS256. Step by step: [okta.md](okta.md). |
| `auth0` | `https://<tenant>.auth0.com/` | `profile email offline_access` | The issuer ends with a slash. Auth0 drops custom `roles` and `groups` claims: send roles under a namespaced claim and name it in `BYWARD_OIDC_ROLES_CLAIM`. Step by step: [auth0.md](auth0.md). |
| `keycloak` | `https://<host>/realms/<realm>` | `profile email` | Enable "Client authentication" on the client. Step by step: [keycloak.md](keycloak.md). |
| `oidc` | any | `profile email offline_access` | No quirks. For Google, use `google`: only it can check the Workspace domain and get refresh tokens. `oidc` also asks for `offline_access`, which Google's discovery document doesn't list, so Google may refuse the sign-in. |

**Google shows its consent screen at every sign-in.** Google returns a refresh token only on the
first code exchange for a user and the proxy's app; without one, a grant cannot refresh, and the user
would sign in again every hour. So the `google` preset sends `prompt=consent`, which makes Google
issue a new refresh token each time. Remembered consent ([ADR-0010](../adr/0010-consent-screen.md))
skips only the proxy's own consent page, never Google's. If an IdP still returns no refresh token for
a client that registered the `refresh_token` grant, the proxy issues no refresh token of its own either (it
could not refresh), and logs a warning, "the IdP returned no refresh token, so this grant cannot
refresh", naming the IdP.

A silent sign-in (the client sent `prompt=none`) is the exception. `none` may not be combined with
other values (OIDC Core §3.1.2.1), so Google gets `prompt=none` alone. Google may then return no new
refresh token, and that grant cannot refresh: the client signs in again when its access token
expires.

**Single-use refresh tokens.** Some IdPs can accept each refresh token only once. byward keeps the new
one even when the MCP client disconnects while the IdP answers, or when byward can't fetch the IdP's
signing keys to check the answer (from v0.10; before, each could make the user sign in again). An
answer lost between the IdP and byward still can: byward then asks again with the old token, which
works only if the IdP allows some reuse. So does a client that disconnects and retries at once at
another replica, which doesn't have the new token yet: with several replicas, let the IdP allow some
reuse. From each IdP's documentation, read on 2026-12-28:

| IdP | Single use? | Reuse it allows |
|---|---|---|
| Entra | No: a used refresh token is [not revoked](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens) | Not needed |
| Google | No: it is [valid until the user revokes access or it expires](https://developers.google.com/identity/protocols/oauth2/web-server) | Not needed |
| Okta | Only with [**Rotate token after every use**](https://developer.okta.com/docs/guides/refresh-tokens/main/); web apps don't rotate by default | 30 s by default, 0 to 60 s. Keep it above 0. |
| Auth0 | Only with [**Allow Refresh Token Rotation**](https://auth0.com/docs/secure/tokens/refresh-tokens/configure-refresh-token-rotation) | None by default. With rotation on, set a **Rotation Overlap Period**: Auth0 offers it for this case, and recommends no value; its API example uses 3 s. |
| Keycloak | Only with the realm's [**Revoke Refresh Token**](https://www.keycloak.org/docs/latest/server_admin/index.html) | No period, only a count: the realm setting **Refresh Token Max Reuse**, which the guide doesn't describe. |
| Another IdP | Unknown: see its documentation | Unknown |

## 4. Who may sign in

An OIDC IdP usually lets anyone with an account sign in, so an empty
[access gate](access-gate.md) refuses to start unless `BYWARD_GATE_ALLOW_EMPTY=true`. Useful lists:

- `BYWARD_GATE_EMAIL_DOMAINS`: verified email domains. The IdP decides what "verified" means, and an
  address can outlive its owner's job. With `google`, use the next list for a company
  ([why](google.md#3-who-may-sign-in)).
- `BYWARD_GATE_HOSTED_DOMAINS` (`google` only): Google Workspace domains (`hd`). With exactly one
  domain the proxy also asks Google to show only that Workspace's accounts.
- `BYWARD_GATE_ROLES` and `BYWARD_GATE_GROUPS`: they read the top-level `roles` and `groups` claims
  (or the claims named by `BYWARD_OIDC_ROLES_CLAIM` and `BYWARD_OIDC_GROUPS_CLAIM`), and each value
  must match a claim value exactly. Keycloak's Group Membership mapper sends full paths
  (`/byward-users`) unless "Full group path" is off.
  Keycloak puts realm roles under `realm_access.roles` by default; add a "User Realm Role" mapper
  with the token claim name `roles` (and a "Group Membership" mapper for `groups`) so the gate sees
  them. The integration test checks this against Keycloak 26.8.2
  (`TestIntegrationKeycloakSignsAUserInAndRefreshes`), as did the manual run in the
  [Keycloak guide](keycloak.md).
- `BYWARD_OIDC_ROLES_CLAIM` and `BYWARD_OIDC_GROUPS_CLAIM` (since v0.3.0) name another claim for an IdP
  that cannot send `roles` or `groups`, such as Auth0
  ([roles in the ID token](auth0.md#2-roles-in-the-id-token)). Either claim must be an array of
  strings; a single string is ignored. Naming a claim about the sign-in itself, such as `aud` or
  `sub`, refuses to start. The defaults stay `roles` and `groups` for every preset, so nothing
  changes until you set them. The identity assertion's `roles` and `groups` come from the same
  claims as the gate's. With Entra, whose `roles` and `groups` claims are fixed, these settings
  refuse to start.

## 5. Check it

`byward check --offline` validates the settings; `byward doctor` fetches discovery and checks that
its issuer matches, then that the IdP accepts the client ID and the secret or key (it sends a made-up
authorization code, so no user is needed; this check is new in v0.3.0). The
consent page says "You'll sign in with `<name>` next".

Then connect an MCP client, sign in and call a tool. For Claude Code, as in the
[Entra quickstart](quickstart-entra.md#4-connect-claude-code):

```sh
claude mcp add --transport http my-mcp https://mcp.example.com/mcp
```

## See also

- [Serve users from several identity providers](several-identity-providers.md): federate at the IdP, or run one byward per IdP.
