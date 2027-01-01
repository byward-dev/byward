# Sign users in with Google

Step by step: a Google Cloud OAuth client for byward, who may sign in, and the proxy settings. The
general OIDC guide, with every setting, is [oidc.md](oidc.md).
The data directory, the keys and starting the proxy are in [run byward](run-byward.md).

> Verified on 2026-11-28 with a build of `main` at 394659d (after v0.4.1) and a personal Gmail account:
> sign-in, refresh, revoke, and the email-domain gate (allowed, then refused for the same account). The
> Workspace domain gate (`BYWARD_GATE_HOSTED_DOMAINS`) is tested against a simulated Google only, a refresh
> included: a real run needs a Workspace account. [Try it with one account first](upgrade.md#v010-google-use-hosted-domains-for-a-company).
> Use the image `ghcr.io/byward-dev/byward:v0.10.0` or a later release.

## 1. The OAuth client

In the [Google Cloud console](https://console.cloud.google.com), in a project of its own (no billing
needed):

1. **Google Auth Platform › Branding** (older consoles: **APIs & Services › OAuth consent screen**): app
   name, support and developer email.
2. **Audience**: **External** for any Google account, or **Internal** to allow only your Google
   Workspace organisation. While the app is in **Testing**, only the accounts listed under **Test
   users** can sign in, and Google shows them a "Google hasn't verified this app" screen; choose
   **Continue**. Publish the app (and go through Google's verification if it asks for it) before real
   users sign in.
3. **Clients › Create client**: type **Web application**, authorised redirect URI
   `https://<public host>/callback/google`. byward logs the exact URI at startup.
4. Copy the client secret into a file only the proxy's user can read.

## 2. Configure byward

```sh
BYWARD_IDP=google
BYWARD_OIDC_CLIENT_ID=<client id>.apps.googleusercontent.com
BYWARD_OIDC_CLIENT_SECRET_FILE=/run/secrets/google-client-secret
BYWARD_GATE_HOSTED_DOMAINS=example.com      # your Google Workspace domain
```

The `google` preset fills in the issuer (`https://accounts.google.com`).

## 3. Who may sign in

Anyone with a Google account can sign in to Google, so an empty access gate refuses to start (unless
`BYWARD_GATE_ALLOW_EMPTY=true`). Choose one:

- **A company on Google Workspace: `BYWARD_GATE_HOSTED_DOMAINS`**, its Workspace domains (the `hd` claim).
  With one domain in this setting, Google also shows only that Workspace's accounts. A user outside them gets "You don't
  have access to this server." and the audit records `access_denied` with `reason` `hosted_domain`.
- **Gmail accounts: `BYWARD_GATE_EMAIL_DOMAINS=gmail.com`**, which admits everyone with a Gmail address. A
  user outside it is refused with `reason` `email_domain`.

**Don't use `BYWARD_GATE_EMAIL_DOMAINS` alone for a company.** A personal Google Account can have an address
at the company's domain, and it stays verified when its owner leaves the company. Google's documentation says so:

- "You also can't rely on the domain of the `email` claim to identify users of Google Workspace or Cloud
  organizations; use the `hd` claim instead."
  ([ID token payload](https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload))
- Without `hd` and outside `gmail.com`, Google is not authoritative for the address: `email_verified` can be true
  because Google verified it when the account was created, "however ownership of the third party email
  account may have since changed."
  ([verify the ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token))

byward warns at every start, and `byward check` and `byward doctor` report it, when the list has a domain other
than `gmail.com` and no hosted domains are set. It still starts. It warns with `BYWARD_IDP=oidc` and Google's
issuer too, where hosted domains can't be set: [switch to `google`](upgrade.md#from-byward_idpoidc-with-googles-issuer).

- **A Workspace's users and Gmail users:** a user must pass both lists, and Gmail users have no `hd`, so one gate
  can't admit both. Give each audience its own resource in a
  [resources file](several-resources.md), or its own byward. Both resources may front the same MCP server:

  ```json
  {"resources": [
    {"name": "company", "path": "/mcp", "upstream-url": "http://files:9000/mcp",
     "gate-email-domains": ["example.com"], "gate-hosted-domains": ["example.com"]},
    {"name": "gmail", "path": "/gmail", "scope": "gmail", "upstream-url": "http://files:9000/mcp", "gate-email-domains": ["gmail.com"]}
  ]}
  ```

  `BYWARD_GATE_EMAIL_DOMAINS=gmail.com,example.com` stays as the proxy's own gate. Each audience connects to its
  own URL. The [scopes differ](several-resources.md), so a client that sends no `resource` parameter can sign in too.
- **No Google Workspace:** there is no `hd` to check. Use an identity provider the company controls.
- **An Internal app** (step 1) is limited to your organisation by Google already. Set the hosted domains all the
  same: byward can't see that setting, and the gate then holds if it changes.

Google has no roles or groups claims for this; use the domain gates.

## 4. What users see

- Google's consent screen at **every** sign-in: the preset sends `prompt=consent`, because Google
  returns a refresh token only on the first consent otherwise ([oidc.md](oidc.md)). byward's own consent
  page is remembered; Google's is not.
- byward gives a refresh token to every client that registered the `refresh_token` grant, whether or not it asks for `offline_access` ([ADR-0006](../adr/0006-token-model.md), amended for #287).

## 5. Check it

`byward check --offline`, then `byward doctor`: "discovery at https://accounts.google.com matches the
configured issuer", and "client credential": Google accepted the client ID and the secret. A wrong
secret fails, with the setting to fix. (The client credential check is new in v0.3.0; the doctor in
v0.2.0 does not have it, and a wrong secret shows at the first sign-in as an IdP alert.) Then sign in from an MCP client
([oidc.md](oidc.md#5-check-it)).

## See also

- [Serve users from several identity providers](several-identity-providers.md): federate at the IdP, or run one byward per IdP.
