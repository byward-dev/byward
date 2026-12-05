# Argo CD MCP behind byward

> Verified on 2026-12-05 with mcp-for-argocd 0.9.0 (npm `argocd-mcp`, released 2026-08-11, its
> newest release), Argo CD v3.6.4 in kind 0.33.0, Keycloak 26.8.2 and byward built from `main`
> (per-user access: from #827's branch, which adds `BYWARD_OBO_HEADER_VALUE`), as described in
> [How this was verified](#how-this-was-verified). Not run: Claude Code or another real
> MCP client (a scripted client signed in instead), another IdP, and Argo CD outside kind.
>
> On this page, **(run)** marks a result seen in that run, **(source)** something read in
> mcp-for-argocd's v0.9.0 code or docs or in Argo CD's v3.6.4 code, and **(not run)** a claim
> nobody checked here.

[mcp-for-argocd](https://github.com/argoproj-labs/mcp-for-argocd) (Apache-2.0, an argoproj-labs
project, not archived, last push 2026-11-24) lets an MCP client list, inspect, sync and delete
Argo CD applications. Its own README says that `ARGOCD_API_TOKEN` "does not protect it": that token
is what the server uses to call Argo CD, and it says nothing about who the caller is.

byward adds the users, in front of mcp-for-argocd:
- every user signs in through your IdP, approves the client and passes the
  [access gate](../access-gate.md);
- byward's audit records who sent each request;
- mcp-for-argocd accepts only byward, which holds its inbound token.

```text
MCP client ──► byward ──► mcp-for-argocd ──► Argo CD API
  (sign-in, gate, audit)   (one Argo CD account)
```

> **Every user acts as one Argo CD account.** mcp-for-argocd calls Argo CD with one API token, so
> Argo CD's RBAC and its audit apply to that account, never to the user **(run)**. Give it a
> read-only account and run mcp-for-argocd read-only (steps 1 and 2). The record per user is
> byward's [audit stream](../../adr/0021-observability.md) (`mcp_request_handled`, with the user key and the
client; not run here). For Argo CD's own RBAC per user, see
> [Per-user access](#per-user-access) **(run)**.

## 1. A read-only Argo CD account

In `argocd-cm` and `argocd-rbac-cm`:

```yaml
# argocd-cm
data:
  accounts.mcp: apiKey
# argocd-rbac-cm
data:
  policy.csv: |
    g, mcp, role:readonly
```

Then create its token, logged in as an administrator:

```sh
argocd account generate-token --account mcp --id byward --expires-in 2160h
```

The run created the token with the API call behind that command (`POST /api/v1/account/mcp/token`),
and the account listed both applications **(run)**. `role:readonly` is Argo CD's built-in role with
`get` only (not run: a write as this account).

## 2. Run mcp-for-argocd where only byward reaches it

```sh
MCP_AUTH_TOKEN=<random, e.g. openssl rand -hex 32>
ARGOCD_BASE_URL=https://argocd.example.internal
ARGOCD_API_TOKEN=<the mcp account's token>
MCP_READ_ONLY=true

argocd-mcp http --stateless --bind-address 0.0.0.0 --allowed-host-header argocd-mcp
```

- **`MCP_AUTH_TOKEN`.** With it set, every request must carry `Authorization: Bearer <token>`.
  A request without it, or with a wrong one, got 401 "Missing or invalid inbound bearer token"
  **(run)**. mcp-for-argocd refuses to start on a non-loopback address without it, unless
  `--allow-unauthenticated` is given (source: `src/server/security.ts`). Don't give that flag: the
  token is what keeps everyone else on the network out.
- **`MCP_READ_ONLY=true`.** `create_application`, `update_application`, `delete_application`,
  `sync_application` and `run_resource_action` are then not registered. The run listed 11 read tools, and a
  `delete_application` call got "Tool delete_application not found" **(run)**. The read-only
  Argo CD account is the second layer.
- **`--allowed-host-header`** names the host in byward's upstream URL (`argocd-mcp` here). It checks
  the `Host` header and does not decide who may connect (source: the README's "Network Exposure").
- **`--stateless`.** Each request is served with the credentials of that request; without it,
  mcp-for-argocd reads them once, at `initialize` (source: `src/server/transport.ts`). It makes no
  difference with one shared token, and the per-user path needs it.
- **Reachable only by byward.** In the run it was a container on a Docker network that byward
  shared, with no host port **(run)**. In a cluster, a NetworkPolicy that admits only byward does
  the same (not run).
- **The `Origin` check passes.** byward removes `Origin` before every upstream request, so
  mcp-for-argocd's check never sees a browser's origin (source: `internal/upstream/relay`; a request
  with `Origin: http://localhost:18790` went through, **run**).
- mcp-for-argocd publishes no container image; the run installed the npm package
  (`npm install -g argocd-mcp@0.9.0`, its integrity hash checked) on `node:24-slim`.

## 3. Configure byward

```sh
BYWARD_UPSTREAM_URL=http://argocd-mcp:3000/mcp
BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/upstream-credential   # holds: Bearer <MCP_AUTH_TOKEN>
BYWARD_ASSERTION_HEADER=X-Byward-Assertion
BYWARD_UPSTREAM_STRIP_HEADERS=x-argocd-base-url,x-argocd-api-token
BYWARD_GATE_ROLES=argocd-operator
```

- **The credential in `Authorization`.** mcp-for-argocd reads its inbound token only from
  `Authorization: Bearer` (source: `bearerAuth`), so the [upstream credential](../upstream-credential.md)
  takes the default header, and the identity assertion moves to another header. mcp-for-argocd
  ignores the assertion.
- **The access gate.** User B, without the `argocd-operator` role, got byward's access-denied page
  and no token, so none of B's requests could reach mcp-for-argocd. byward's audit recorded
  `access_denied`, reason `role` **(run)**.

### Strip the headers that redirect the Argo CD token

mcp-for-argocd takes its Argo CD URL and token from the client's request headers
`x-argocd-base-url` and `x-argocd-api-token` before its environment (source: `resolveCredentials`,
`src/server/transport.ts`). byward passes a client's headers on unless told otherwise, so without
the strip list:

- **A signed-in user can send the shared token to any host.** A request through byward with
  `x-argocd-base-url: http://sink:8000` made mcp-for-argocd call `http://sink:8000/api/v1/applications`
  with `Authorization: Bearer <the mcp account's token>` **(run)**. The user can then call Argo CD
  as that account directly, outside byward.
- **A user can act as another Argo CD account** by sending its token in `x-argocd-api-token`
  (source).

`BYWARD_UPSTREAM_STRIP_HEADERS=x-argocd-base-url,x-argocd-api-token` removes both from every
request. With it, the same request reached the real Argo CD and nothing reached the other host;
`X_ARGOCD_BASE_URL` was removed too, since byward reads `_` as `-` **(run)**.

The per-call `argocdBaseUrl` tool argument is safe without help: for any host other than
`ARGOCD_BASE_URL`, mcp-for-argocd sends the token only if a token registry names that host, so
the call failed with "Missing required ArgoCD API token" and sent nothing **(run)**. Don't
configure `ARGOCD_TOKEN_REGISTRY_PATH` behind byward unless every user may reach every Argo CD it
lists.

## Per-user access

Argo CD can enforce each user's own RBAC. byward exchanges the user's sign-in for a token Argo CD
accepts, and mcp-for-argocd passes it on in place of its shared token **(run)**:

1. byward's token exchange ([Keycloak](../keycloak.md#6-downstream-api)) gives each user a Keycloak
   access token with `aud` `argocd`, `azp` `byward` and the user's groups **(run)**.
2. Argo CD, with `oidc.config` pointing at the same Keycloak realm and `scopes: '[groups]'` in
   `argocd-rbac-cm`, accepts such a token and applies RBAC to the user's groups **(run)**.
3. mcp-for-argocd reads the token from `x-argocd-api-token` and adds its own `Bearer ` in front of
   it (source: `src/argocd/http.ts`), so byward sends the token alone:

```sh
BYWARD_OBO_AUDIENCE=argocd
BYWARD_OBO_SCOPES=argocd
BYWARD_OBO_HEADER=x-argocd-api-token
BYWARD_OBO_HEADER_VALUE=bare
BYWARD_UPSTREAM_STRIP_HEADERS=x-argocd-base-url
```

Run mcp-for-argocd without `ARGOCD_API_TOKEN`, as in the run, so it holds no shared Argo CD
account. byward always removes a client's own `x-argocd-api-token` once it is the
On-Behalf-Of header, so the strip list no longer needs it.

With `argocd-rbac-cm` giving `/byward-users` `role:readonly` and `/others` only `get` on
`default/guestbook`, through byward **(run)**:

| User | Group | `list_applications` | `get_application helm-guestbook` |
|---|---|---|---|
| A | `/byward-users` | `guestbook`, `helm-guestbook` | the application |
| B | `/others` | `guestbook` | "permission denied" |

> **Warning: without `BYWARD_OBO_HEADER_VALUE=bare` the failure is silent.** byward's default form,
> `Bearer <token>`, reaches Argo CD as `Bearer Bearer <token>`. Argo CD answers 401, "token is
> malformed", and mcp-for-argocd turns that into an **empty application list with no error**
> (`is_error` false) **(run)**. A user sees "no applications", not "access denied". If every user
> sees an empty list, check the setting and Argo CD's server log for `Unauthenticated`.

## How this was verified

On 2026-12-05, on one machine:

| Part | Version | How it ran |
|---|---|---|
| mcp-for-argocd | 0.9.0, npm `argocd-mcp`, SHA-512 matched the registry's integrity | Docker (`node:24-slim`), on the kind Docker network, no host port |
| Argo CD | v3.6.4, the release's `install.yaml` | kind 0.33.0 (Kubernetes v1.37.0), `server.insecure`, a NodePort; two applications from `argocd-example-apps` |
| Keycloak | 26.8.2 | Docker, `start-dev` with https on a test CA |
| byward | `main` (7c955137) | Docker, same network, with `--dev` (public URL `http://localhost:…/mcp`) |

A scripted MCP client (Python `mcp` 1.30.0) registered with byward, signed in through byward's
consent page and Keycloak's login, and called tools through byward. User A had the gate's role;
user B did not.

1. **Shared token** (steps 1–3): A listed 11 read tools; `list_applications` returned both
   applications and `get_application` returned `helm-guestbook`. `delete_application` was not
   found.
2. **User B:** denied by the gate (`access_denied`, reason `role`).
3. **Straight to mcp-for-argocd from the same network, without byward:** 401 with no token and with
   a wrong one.
4. **Redirect:** without the strip list, `x-argocd-base-url` sent the `mcp` account's token to a
   listener on another container. With it, the listener received nothing. The `argocdBaseUrl`
   argument sent nothing either.
5. **Per-user, without the bare form** (`main` 7c955137): token exchange as in
   [Per-user access](#per-user-access), with mcp-for-argocd `--stateless` and no
   `ARGOCD_API_TOKEN`. Both users got an empty list, and Argo CD logged `Unauthenticated`. A
   listener in Argo CD's place received `Bearer Bearer <token>`. The same tokens sent to Argo CD
   with one `Bearer` were accepted, with each user's RBAC.
6. **Per-user, re-run on 2026-12-05** with byward built from #827's branch (e2f282d8), a fresh
   kind 0.33.0 cluster (Kubernetes v1.37.0) with Argo CD v3.6.4, mcp-for-argocd 0.9.0 and
   Keycloak 26.8.2, and the settings in [Per-user access](#per-user-access):
   - with `BYWARD_OBO_HEADER_VALUE=bare`, users A and B got the results in its table;
   - with the default (`bearer`), both got an empty list, `get_application` answered "token is
     malformed", and Argo CD logged `Unauthenticated`.
