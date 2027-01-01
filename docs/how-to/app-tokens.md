# Let headless callers in with Entra app-only tokens

CI jobs, scheduled tasks, managed identities and agents cannot open a browser to sign in. With
`BYWARD_APP_TOKENS=entra`, they can call the MCP endpoint with an **app-only token** that Entra issued
to their own app registration or managed identity (client credentials), sent as
`Authorization: Bearer <token>`. Users keep signing in through byward as before. Decision:
[ADR-0022](../adr/0022-machine-to-machine.md).

This works with Entra only (`BYWARD_IDP=entra`, the default). It is off by default.

## 1. Give the caller a role on the proxy's app

`byward init entra` already creates the app role `byward.app` for applications, turns on
**assignment required**, and adds the `idtyp` optional claim to access tokens
([commands](../reference/commands.md#byward-init-entra)). With an app registration made by hand, add
all three:

- an app role whose allowed member types include **Applications**;
- the `idtyp` optional claim on access tokens. Without it, an app-only token cannot be told from a
  user's, and byward refuses it; `byward doctor` fails its "entra idtyp claim" check while app-only
  tokens are on;
- `requestedAccessTokenVersion: 2`, as the quickstart sets for users.

Then assign the role to each caller: the caller's service principal or managed identity gets the
`byward.app` role on the proxy's enterprise application. A caller without a role still gets a token
from Entra unless assignment required is on, and byward then refuses it with `403`.

## 2. Turn it on

| Setting | Example | What it does |
|---|---|---|
| `BYWARD_APP_TOKENS` | `entra` | accept Entra app-only tokens at the MCP endpoint (default `off`) |
| `BYWARD_APP_ROLES` | `byward.app` | required: the caller needs at least one of these app roles |
| `BYWARD_APP_CLIENT_IDS` | `<caller's application ID>` | optional: only these callers (`azp`), each also needing a role |

`BYWARD_GATE_TENANTS`, when set, applies to app-only callers too. The user [access gate](access-gate.md)'s
roles and groups do not: users and apps have their own lists.

byward refuses to start with app-only tokens on and no app role, since a token proves only that some
service principal of the tenant got it. The startup log says that app-only tokens are accepted and
for which roles.

### Beside a resources file

With [`BYWARD_RESOURCES_FILE`](../reference/settings.md#resources-file), app-only callers are named per
gateway resource ([ADR-0036](../adr/0036-resource-modes.md) §7), not by `BYWARD_APP_ROLES` and
`BYWARD_APP_CLIENT_IDS`, which are refused there. `BYWARD_APP_TOKENS=entra` still turns them on.

1. Define a caller set of app-only callers in the file's `callers`. `app-roles` is required, and
   `app-client-ids` only narrows it.
2. Name the set in a gateway resource's `gate-app-callers`.
3. The resource's tool permissions may name the set too.

```json
{"callers": {"ci": {"app-roles": ["byward.app"], "app-client-ids": ["<caller's application ID>"]}},
 "resources": [
  {"name": "tools", "path": "/mcp", "gate-app-callers": ["ci"], "upstreams": [
    {"name": "files", "upstream-url": "http://files:9000/mcp",
     "tools": [{"callers": ["ci"], "allow": ["list", "get"]}]}
  ]}
]}
```

- **Only that resource admits the set.** Every app-only token has the same audience, the proxy's app
  ID, at every resource. Microsoft documents that a v2.0 token's `aud` is "always the client ID of the
  API". The gate is therefore what keeps an app out of other resources. A resource whose
  `gate-app-callers` does not name the app's set answers 403, and so does a direct resource.
- **Tenants.** `gate-tenants` applies to app-only callers too: the proxy's, and the resource's own when
  it gives one.
- **On-Behalf-Of upstreams are hidden.** An upstream with `obo-scopes` or `obo-audience` acts for a
  user, so it is hidden from app-only callers: missing from their lists, and unknown when called.
  `byward check --offline` names each such upstream.
- **No roles claim, no entry.** Entra can issue an app-only token without a `roles` claim, to an app
  with no role assigned ([ADR-0022](../adr/0022-machine-to-machine.md)). No such
  token passes, since every set needs an app role.

## 3. Get a fresh token on every run

The caller asks Entra for a token for the scope `api://<proxy's client ID>/.default` and sends it to
the MCP endpoint. Tokens last 60 to 90 minutes
([Microsoft](https://learn.microsoft.com/entra/identity-platform/access-tokens)), so fetch one per
run rather than storing it.

**Claude Code** runs a `headersHelper` command at every connection and takes the JSON object it
prints as the request headers. When a tool call gets a `401` or `403`, it runs the helper again,
reconnects and retries the call once; a credential refused while connecting fails the connection
([Claude Code MCP docs](https://code.claude.com/docs/en/mcp)). So a role missing from the start
shows up as a failed connection, not a retry loop. In `.mcp.json`:

```json
{
  "mcpServers": {
    "byward": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headersHelper": "./get-byward-token.sh"
    }
  }
}
```

`get-byward-token.sh`, with the Azure CLI signed in as the caller:

```sh
#!/bin/sh
set -eu
token=$(az account get-access-token --scope "api://<proxy's client ID>/.default" --query accessToken -o tsv)
printf '{"Authorization":"Bearer %s"}' "$token"
```

Claude Code removes environment variables whose names look like credentials (`TOKEN`, `SECRET`,
`KEY`, …) before running the helper of a project `.mcp.json`, so the helper should get its token
from the Azure CLI's own sign-in, not from such a variable.

**A managed identity** (an Azure VM, container or function) signs the Azure CLI in with
`az login --identity` (`--client-id <id>` for a user-assigned one), then runs the same helper.
Role changes for a managed identity can take **several hours** to show in its tokens, because Azure
caches them ([Microsoft](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/managed-identity-best-practice-recommendations)).
To cut an identity off within seconds, use `revoke-user` (below).

**GitHub Actions** signs in to Entra with OIDC, with no secret in the repository: give an app
registration a federated credential for the repository
([Microsoft](https://learn.microsoft.com/azure/developer/github/connect-from-azure-openid-connect)),
assign that app the role from step 1, and log in with
[`azure/login`](https://github.com/Azure/login):

```yaml
permissions:
  id-token: write
steps:
  - uses: azure/login@v3
    with:
      client-id: ${{ vars.AZURE_CLIENT_ID }}
      tenant-id: ${{ vars.AZURE_TENANT_ID }}
      allow-no-subscriptions: true
  - run: claude -p "..."   # .mcp.json with the headersHelper above
```

Other clients that take a static header can use `${VAR}` in `.mcp.json` headers, with the variable
set from `az account get-access-token` just before the run. A token in a variable expires within the
hour, so set it per run.

## What byward checks

Every request, since an app has no grant (ADR-0022 §3, §4):

- the token is at most 16 KiB: a longer one is refused unread. That is room for several hundred short app roles,
  or some 90 of Entra's longest (120 characters);
- the signature, from the tenant's keys, with `alg` `RS256` and header `typ` `JWT`;
- `iss`: the v2 issuer of the configured tenant, and
  `ver` 2.0; `aud`: the proxy's client ID only;
- `exp`, `iat` and `nbf`, with 30 seconds of clock skew;
- the token was issued (`iat`) less than 29 hours ago, whatever its `exp`: see
  [cut a caller off](#cut-a-caller-off);
- `idtyp` is `app` and there is no `scp`, so a user's token is never taken as an app's;
- the caller holds one of `BYWARD_APP_ROLES`, is in `BYWARD_APP_CLIENT_IDS` when set, and its tenant
  is in `BYWARD_GATE_TENANTS` when set;
- `revoke-user` has not cut the caller off.

byward loads the tenant's signing keys again every hour while tokens arrive, so a key Entra withdraws is refused
within the hour. While the keys can't be fetched, it uses the ones it has for at most a day after the last load.

The token's format picks the check: a token starting `byw_` is a proxy token and is checked only as
one; a three-part JWT is checked only as an app-only token; a token that fails is never tried the
other way.

| Answer | When |
|---|---|
| `401 invalid_token` | the token is invalid, longer than 16 KiB, expired, issued 29 hours ago or more, a user's, or revoked, or the tenant's keys could not be fetched, or the revocation list could not be checked |
| `403 insufficient_scope` | the token is valid, but the caller lacks a role or is not on a list |

## What the upstream sees

The caller's token never reaches the upstream. An HTTP upstream gets byward's
[identity assertion](identity-assertion.md) with `principal_type: client`, `sub` the service
principal's `tid:oid`, `client_id` the caller's application ID, and, with `roles` in
`BYWARD_ASSERTION_CLAIMS` (the default), `roles` its app roles; with
[plain identity headers](plain-identity-headers.md) on, `X-Byward-Principal-Type: client` says the
same. A stdio
upstream gets one process per caller, with `BYWARD_PRINCIPAL_TYPE=client` and `BYWARD_SUBJECT` its
`tid:oid`; users get `BYWARD_PRINCIPAL_TYPE=user`. A user and an app never share a process or an MCP
session.

There is no consent page, refresh or On-Behalf-Of for app-only callers.

## Cut a caller off

Remove its role assignment in Entra; tokens it already holds keep working until they expire (an hour
or more, several hours for managed identities), and some open streams of a direct resource go on after
that ([known gaps](../security-posture.md#known-gaps)). To end its access [within seconds](revoke-access.md#how-fast-a-revocation-takes-effect):

```sh
byward revoke-user <tenant ID>:<service principal object ID>
```

It warns that no grant was deleted, as an app-only caller never has one: check the key against `user_key` in an `app_token_accepted` record.

Tokens issued before that moment are refused for good. byward keeps the revocation for 29 hours and
6 minutes, and accepts no app-only token 29 hours or more after its issue, so none outlives it. That bound is
byward's own: Microsoft states no maximum lifetime for an app-only token or a managed identity's. For
comparison, its [longest-lived access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes)
of any kind last up to 28 hours, and a token lifetime policy allows at most a day.

A token Entra issues after it works again unless the
role is gone too. Expect the caller to stay out until the tokens it holds expire: about an
hour by default, and for a managed identity several hours, up to about a day, since Azure
[caches its tokens for around 24 hours](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq). In the real-tenant test (2026-11-13), both the Azure CLI 2.92.0 (even after `az logout` and
`az login`) and Entra's token endpoint itself kept returning tokens issued before the revocation.
Remove the role assignment as well when the caller must stay out. byward assumes an object ID is never both a user's and a service principal's in one
tenant; Microsoft describes `oid` as identifying "the user or service principal" but does not state
that the two never share a value [unverified].

## Watch it

- Audit: `app_token_accepted` once per token (by Entra's `uti`), and `app_token_rejected` with the
  reason ([observability](../reference/observability.md)).
- Metrics: `byward_app_tokens_total{outcome}` counts every request.
