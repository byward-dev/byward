# Let an agent use byward with an ID-JAG (Enterprise-Managed Authorization)

With Enterprise-Managed Authorization, a user signs in once at the company IdP. Their agent (an
MCP client) then asks that IdP for an **ID-JAG**: a short-lived JWT, signed by the IdP, that says
"this user may use this client at byward". The agent redeems it at byward's `/token` for an access
token, with no byward sign-in page and no consent page. The IdP's admin policy decides who gets an
ID-JAG; byward still runs its own checks and the access gate at every redemption. Decisions:
[ADR-0034](../adr/0034-enterprise-managed-authorization-id-jag.md). Off by default.

## What you need

- **An OIDC IdP that issues ID-JAGs**, set as byward's IdP (`BYWARD_IDP=oidc` or a preset other
  than Entra), with `BYWARD_OIDC_SUBJECT_CLAIM` left at `sub`. byward refuses to start with
  `BYWARD_ID_JAG` on and Entra, or with another subject claim: the ID-JAG's `sub` must name the
  user exactly as a sign-in does (ADR-0034 §8).
- **An ID-JAG issuer that belongs to your organization only.** byward trusts every ID-JAG the issuer
  signs for it. If the issuer also serves other organizations, their users can get in too, unless the
  [access gate](access-gate.md) stops them, and two of them with the same `sub` are one user to byward.
  byward refuses an ID-JAG with a `tenant` claim, which the ID-JAG draft requires of such an issuer.
  **It cannot detect a shared issuer that sends no `tenant`**: check this at the IdP. With Descope the
  issuer is the project, for all its tenants: use a project whose tenants are all yours. The `google`
  preset can't meet this: every Google organization shares one issuer.
- **The IdP's `sub` for a user must be the same for every client**, a public subject identifier,
  not a pairwise one. With pairwise `sub`s, the agent's client at the IdP and byward's own app see
  different `sub`s for one user: the ID-JAG's user is then a different user to byward, with no
  sign-in of their own. Check this at the IdP; byward cannot.
- **An agent that redeems ID-JAGs**, for example mcpc 0.8.0 (`mcpc login <server> --grant id-jag`).
- **A client at byward with a credential and the jwt-bearer grant**, and the same client ID inside
  the ID-JAG's `client_id` claim. Both the IdP and byward must know the agent by that ID.

## 1. Register the agent at byward

Either kind works:

- **A static client** with a secret or a key, and the jwt-bearer grant
  ([static clients file](../reference/static-clients.md)):

  ```json
  {"clients":[{"client_id":"<the agent's ID>","client_name":"Agent",
    "token_endpoint_auth_method":"client_secret_basic",
    "grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],
    "client_secret_file":"secrets/agent"}]}
  ```

  Add `authorization_code` (and its `redirect_uris`) only if the agent also signs in the usual way.
  The client may send its secret either way, HTTP Basic or the form body. While a static client
  uses a secret, byward's metadata lists both, so an agent that picks its method from the metadata
  sends its secret.
- **A CIMD client** whose document lists `private_key_jwt` and the jwt-bearer grant. Its
  document must list `authorization_code` too, as every CIMD document does.

A public client (`none`) cannot redeem an ID-JAG, and neither can a DCR client, whose ID no IdP
can know in advance.

## 2. Turn it on

```sh
BYWARD_ID_JAG=true
```

byward then advertises the jwt-bearer grant and `authorization_grant_profiles_supported`
`urn:ietf:params:oauth:grant-profile:id-jag` in its metadata, and serves the grant at `/token`.

Run `byward doctor`. With the setting on, it adds a line for the issuer ID-JAGs are redeemed from:

```text
pass  idp    ID-JAG issuer: ID-JAGs are redeemed from the configured issuer: its discovery matches and its key set has 18 signing key(s)
```

With the `okta` preset, the ID-JAG issuer is Okta's org authorization server, the origin of
`BYWARD_OIDC_ISSUER`, not the custom authorization server you sign in with; the doctor line names
it. Doctor also warns for each resource that refuses ID-JAGs (below).

## What byward checks at each redemption

- The ID-JAG: `typ` `oauth-id-jag+jwt`, the signature by the ID-JAG issuer's keys, `iss` that
  issuer, `aud` byward's issuer only, `exp` at most an hour ahead, no `iat` in the future, `jti`,
  `sub` and `client_id` present, no `cnf` (byward cannot verify a sender binding), no `tenant` (it cannot
  tell an issuer's organizations apart), `scope` a string.
- The client: it authenticates with its own secret or key, and its ID is the ID-JAG's `client_id`.
- Each ID-JAG is redeemed once, by its issuer and `jti`, until it expires.
- The access gate and the client denylist, as at a sign-in. The denylist never applies to a
  static client.

It issues one access token for one resource, and no refresh token: the agent asks the IdP for a
new ID-JAG when the token expires. The `token_issued` audit record has `grant_origin: id-jag`.

| What went wrong | `/token` answers |
|---|---|
| The client is unknown, its ID is on the denylist, or it presents no credential or a wrong one | `invalid_client` |
| A CIMD client's redirect host is on the denylist, or the client is not registered for the jwt-bearer grant | `access_denied` |
| A check on the ID-JAG fails, or it was redeemed before | `invalid_grant` |
| The access gate refuses the user, or the resource needs a sign-in (below) | `access_denied` |
| The ID-JAG names two resources | `invalid_grant` |
| The ID-JAG issuer's keys cannot be fetched | 503 with `Retry-After` |

An `invalid_grant` is audited as `token_rejected`, with that code as its `reason`, at most 10 a minute per source
([rate-limited records](../reference/observability.md#audit-stream)). When a check on the ID-JAG
itself fails (the first item of the list above), the log line `an ID-JAG was refused` says which, with the same `request_id`.
For an ID-JAG of another client, two resources, a resource byward does not serve or a second use, the
`error_description` of `/token`'s answer says so.

## Resources that refuse ID-JAGs

A resource whose upstream gets the user's IdP token (On-Behalf-Of or token exchange,
[downstream APIs](downstream-apis.md)) refuses every ID-JAG with `access_denied`: an ID-JAG carries
no IdP token to exchange ([ADR-0036](../adr/0036-resource-modes.md) §7). Users of such a resource sign
in the usual way.

## Revoking a user

`byward revoke-user` and the access gate key on the user (the `sub`), not on the issuer. With the
`okta` preset, a grant from an ID-JAG records the org authorization server as its issuer, and a
sign-in's grant the configured one; [revoke-user](../reference/commands.md#byward-revoke-user) ends
both. It does not stop the next ID-JAG: to keep a user out, remove them at the IdP or through the
[access gate](access-gate.md).

## Example: mcpc with Janssen

Recorded on 2026-12-13 with mcpc 0.8.0 (its MCP TypeScript SDK 2.3.1) and Janssen 2.7.1 as both
byward's IdP and the ID-JAG issuer, an HTTP upstream behind byward:

1. **Janssen:** the `IDENTITY_ASSERTION_AUTHZ_GRANT` feature flag on (its discovery then lists
   `urn:ietf:params:oauth:grant-profile:id-jag`). The agent's client at Janssen has the grants
   `authorization_code` and `urn:ietf:params:oauth:grant-type:token-exchange`, subject type
   `public`, and is a **public client** (`none`): mcpc authenticates its IdP client with HTTP Basic
   at the code exchange but with `client_secret` in the body at the token exchange, and Janssen holds
   a client to one method. `none` must be in Janssen's `tokenEndpointAuthMethodsSupported`.
2. **byward's own app at Janssen** uses `client_secret_post`: byward sends its client secret in the
   request body ([#929](https://github.com/byward-dev/byward/issues/929)).
3. **byward:** `BYWARD_IDP=oidc`, `BYWARD_OIDC_ISSUER` Janssen's issuer, `BYWARD_ID_JAG=true`, and a
   static client whose `client_id` is the agent's client ID at Janssen (Janssen puts its own client
   ID in the ID-JAG's `client_id`), with `client_secret_basic` and the jwt-bearer grant.
4. **mcpc:**

   ```sh
   mcpc login https://mcp.example.com/mcp --grant id-jag \
     --idp https://<janssen host> --idp-client-id <agent's client ID> \
     --client-id <agent's client ID> --client-secret <its secret at byward>
   ```

   After the user's sign-in at Janssen, mcpc got an ID-JAG for byward and redeemed it:
   `Authentication successful`. A tool call reached the upstream with byward's identity assertion,
   `principal_type` `user` and `sub` the user's Janssen `sub`. With `BYWARD_ID_JAG` off, byward
   refused the same redemption.

`byward doctor` passed its `ID-JAG issuer` line against Janssen in the same run.
