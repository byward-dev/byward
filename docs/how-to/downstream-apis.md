# Call a downstream API as the user: On-Behalf-Of and token exchange

An upstream MCP server that calls an API such as Microsoft Graph for the signed-in user can get a
token for that API from byward. byward exchanges the user's sign-in for it with Entra's
On-Behalf-Of flow and sends it with every request to the upstream, in a header of its own
([ADR-0017](../adr/0017-delegation-obo.md)). The upstream never needs Entra credentials, and never
sees the user's sign-in token.

Supported: Microsoft Entra (`BYWARD_IDP=entra`, the default), and, by RFC 8693 token exchange,
Keycloak and other OIDC IdPs that let byward's sign-in client exchange the user's token
([section 6](#6-keycloak-and-other-oidc-idps-token-exchange)), with an HTTP upstream or a stdio
one. A stdio upstream asks its token socket for the token instead of reading a header
([section 5](#5-a-stdio-upstream)). An app-only caller ([app-only tokens](app-tokens.md)) acts for no user, so its requests
reach the upstream without a downstream token; the assertion's `principal_type` says so.

> Verified against a real tenant on 2026-11-13: Microsoft Graph `User.Read` over HTTP and stdio, with
> consent missing and then granted.

## 1. Grant the API permissions

On the app registration byward signs users in with (see the [Entra quickstart](quickstart-entra.md)):

1. **API permissions → Add a permission**: the downstream API's **delegated** permissions, for
   example Microsoft Graph `User.Read`.
2. **Grant admin consent** for the tenant. Users cannot consent to these themselves through
   byward: On-Behalf-Of has no screen to ask them on.

Granting consent through the admin-consent URL that byward logs (section 4) also assigned the
consenting administrator to the enterprise application, with default access, in the real-tenant test
(2026-11-13). With assignment required, that administrator can then sign in through byward. If only
users with a role may use it, set `BYWARD_GATE_ROLES` ([access gate](access-gate.md)) or remove that
assignment.

Without consent, Entra refuses the exchange (AADSTS65001), and byward tells the operator how to fix
it (section 4).

## 2. Configure the scopes

```sh
BYWARD_OBO_SCOPES="https://graph.microsoft.com/User.Read"
```

- Give the scopes of **one** API (Entra issues a token for one API per request), in one of three
  forms:
  - a scope URI, for example `https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Read`;
  - `api://<app ID>/<scope>` for an API of your own;
  - `<app ID>/<scope>` for an API known by its application ID, for example
    `6dae42f8-4368-4678-94ff-3960e28e3630/.default` for the Azure Kubernetes Service server app,
    whose ID Microsoft lists as the token audience in
    [its kubelogin guide](https://learn.microsoft.com/en-us/azure/aks/kubelogin-authentication).
    Use one form for all of an API's scopes: `api://<app ID>/…` and `<app ID>/…` are not mixed.
- Several MCP servers that each need a token for their own API: give each its own `obo-scopes`
  (and `obo-audience`, outside Entra) in a
  [resources file](several-resources.md), at its own URL or in [gateway mode](gateway.md). Or put an
  aggregator behind byward that exchanges the token once per server
  ([agentgateway behind byward](behind-byward/agentgateway.md)).
- Never give sign-in scopes (`openid`, `offline_access`): byward requests those itself.
- Empty (the default) turns On-Behalf-Of off.

## 3. Read the token in the upstream

Every request to the upstream carries:

```
X-Byward-Downstream-Token: Bearer <token for the downstream API>
```

- Use the value as the `Authorization` header of your call to the downstream API.
- `BYWARD_OBO_HEADER_VALUE=bare` sends the token alone, without `Bearer `; see
  [below](#an-upstream-that-adds-bearer-itself).
- The header name is `BYWARD_OBO_HEADER`. It must differ from the identity assertion's header
  (`BYWARD_ASSERTION_HEADER`) and from the upstream credential's (`BYWARD_UPSTREAM_CREDENTIAL_HEADER`).
- A client can never supply it. Every inbound copy is removed, even while On-Behalf-Of is off.
- The token is for the user who made the MCP request, obtained in the sign-in the request belongs to.
  Another sign-in of the same user, from a second client say, gets its own. byward keeps it in memory,
  per replica, until a minute before it expires. It is never stored or logged.
- While On-Behalf-Of is on, byward's own access tokens expire a minute before the user's Entra token
  does. The client's normal refresh then renews both, so every request has a valid sign-in to
  exchange.

### An upstream that reads the user's token from `Authorization`

Many Entra-protected MCP servers expect the user's token in `Authorization: Bearer`, and call the
downstream API with it. Give them the downstream token there, and move the identity assertion to a
header of its own:

```
BYWARD_ASSERTION_HEADER=X-Byward-Assertion
BYWARD_OBO_HEADER=Authorization
```

The upstream then gets exactly one `Authorization`, `Bearer <token for the downstream API>`; the
client's own `Authorization` (byward's access token) is always removed first. An app-only caller
([app-only tokens](app-tokens.md)) gets no downstream token, so its requests reach the upstream
without `Authorization`.

### An upstream that adds `Bearer` itself

Some MCP servers read the user's token from a header of their own and put `Bearer ` in front of it
themselves when they call the downstream API. With byward's default form, the downstream API then
gets `Bearer Bearer <token>` and refuses it. Send such a server the token alone:

```
BYWARD_OBO_HEADER=x-argocd-api-token
BYWARD_OBO_HEADER_VALUE=bare
```

| Server | Header | Adds `Bearer ` itself |
|---|---|---|
| argocd-mcp 0.9.0 | `x-argocd-api-token` | yes (`src/argocd/http.ts`) |
| mcp-grafana 2.5.0 | `X-Grafana-Service-Account-Token` | yes (`mcpgrafana.go`) |

- `bearer` (the default) sends `Bearer <token>`; `bare` sends the token alone. Any other value is
  refused at startup.
- Only `BYWARD_OBO_HEADER` changes. The identity assertion keeps `Bearer <JWT>` in
  `BYWARD_ASSERTION_HEADER`, and inbound copies of the header are still removed.
- A stdio upstream's token socket already answers with the token alone, so setting
  `BYWARD_OBO_HEADER_VALUE` with a stdio upstream is refused.

## 4. When Entra refuses

The MCP client never gets a 401 or 403 for these, which would send it into a sign-in loop. It gets
an answer it can show the user, as for an [upstream refusal](../adr/0025-upstream-refusal.md):

- a tool call returns a tool error;
- any other request gets a JSON-RPC error with `data.downstream` set to the reason.

Nothing reaches the upstream. byward gets the token before every request, `initialize` included, so
while a reason lasts the client cannot open a session at all: its first request, `initialize`, gets
the JSON-RPC error. Some clients show only that they failed to connect. Look in byward's error log for
the reason; for `consent_required`, the line carries the admin-consent URL.

| Reason | Cause | What to do |
|---|---|---|
| `consent_required` | AADSTS65001: the API permissions are not consented | Open the admin-consent URL from the error log (`admin_consent_url`) as a tenant administrator, or grant consent in the portal |
| `interaction_required` | Conditional Access wants a step the proxy cannot complete for the downstream API | Check the sign-in log for the policy. The proxy does not pass the policy's challenge on to the client ([ADR-0012 §9](../adr/0012-entra-specifics.md)) |
| `unavailable` | Entra did not answer, or not within byward's own time limit for the request, or byward could not use its own credential (the `credential_unusable` alert, such as an unreadable key file) | Check Entra's service health, or follow the alert's fix |
| `failed` | Entra refused byward's own credential (`invalid_client`, such as AADSTS7000215 or 7000222), with the `credential_rejected` alert, or anything else | For a refused credential, check the client secret or certificate ([respond to the alert](respond-to-alerts.md#credential_rejected)). Otherwise the error log names the AADSTS code and Entra's trace and correlation IDs |

Each refusal is in the audit stream as `downstream_token_refused`, and is counted in
`byward_downstream_tokens_total{outcome}`
([observability reference](../reference/observability.md)).

The admin-consent URL returns to byward's `/callback/entra`, which shows a confirmation or error
page. That redirect cannot be verified, so it changes nothing: the next request simply exchanges
again. Entra itself records the consent.

## 5. A stdio upstream

A [stdio upstream](stdio-upstream.md) process asks byward for the token when it needs it, on a Unix
socket named in its environment. The socket accepts only that process and the processes it starts
(a launcher such as `npx` or `uvx` included).

```
BYWARD_DOWNSTREAM_TOKEN_SOCKET=/tmp/byward-session-1234/token.sock
```

The socket is in a directory under byward's temporary directory (`TMPDIR`). A socket path may be
at most 107 bytes on Linux and 103 on macOS, so with a long `TMPDIR` byward refuses to start, and
`byward check --offline` and `byward doctor` fail, naming the limit; set a shorter `TMPDIR`.

Connect, write one JSON object on one line, and read one line back:

```
→ {}
← {"access_token":"eyJ0eXAi...","expires_at":"2026-11-08T13:00:00Z"}
← {"error":"consent_required"}
```

Use `Bearer <access_token>` for the downstream API, and ask again before `expires_at`. Each answer
is for the user this process serves, from the sign-in of the request it served last. If the user has
several clients at once, that can be another sign-in than the one whose call you are serving. byward answers
up to 16 connections at once and gives each at most 40 s, so close a connection you don't use.

| `error` | Meaning |
|---|---|
| `consent_required`, `interaction_required`, `unavailable`, `failed` | As in [section 4](#4-when-entra-refuses). The client's request was already answered by byward, so this happens only when a token expired between requests. `unavailable` also means that byward had too few file descriptors to check who asks: ask again. |
| `sign_in_expired` | The user's sign-in has expired since their last request, or they signed out or were revoked. Their next request renews it; ask again then. |
| `no_user` | The process serves an app-only caller, which acts for no user. |
| `refused` | The connection came from a process outside this upstream process's tree. Rarely, a process inside it: if one between the two exits during the check, and the tree has a subreaper of its own (such as `tini -s`), byward refuses once. Ask again. |
| `bad_request` | The request was not one JSON object on one line. |

Python:

```python
import json, os, socket

def downstream_token() -> str:
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(os.environ["BYWARD_DOWNSTREAM_TOKEN_SOCKET"])
        s.sendall(b"{}\n")
        answer = json.loads(s.makefile().readline())
    if "error" in answer:
        raise RuntimeError("no downstream token: " + answer["error"])
    return answer["access_token"]
```

TypeScript (Node):

```ts
import { createConnection } from "node:net";
import { createInterface } from "node:readline";

export function downstreamToken(): Promise<string> {
  return new Promise((resolve, reject) => {
    const s = createConnection(process.env.BYWARD_DOWNSTREAM_TOKEN_SOCKET!, () => s.write("{}\n"));
    createInterface({ input: s }).once("line", (line) => {
      s.end();
      const a = JSON.parse(line);
      a.error ? reject(new Error("no downstream token: " + a.error)) : resolve(a.access_token);
    });
    s.on("error", reject);
  });
}
```

- A server that reads a fixed environment variable needs this change. A token that expires within
  the hour cannot reach it any other way without restarting it, which would end the session.
- `BYWARD_OBO_HEADER` and `BYWARD_OBO_HEADER_VALUE` have no effect for a stdio upstream, and
  setting either is refused.
- A server started with `docker run -i` cannot reach the socket: its process does not descend from
  the one byward started. Nor can a process that detached by forking twice (`(cmd &)`, a daemon):
  the kernel gives it a new parent, so it no longer descends from the upstream process.
- Every upstream process runs as byward's uid. On a host that lets processes of one uid read each
  other's memory (`kernel.yama.ptrace_scope` 0, Debian's default), another user's process could read
  the token from memory. byward warns at startup and in `doctor`; see
  [Harden a deployment: Isolate stdio upstream processes](harden-a-deployment.md#isolate-stdio-upstream-processes).
- On Linux before 6.5, and on macOS (for development only), a narrow race remains: a process that
  hands its connection to another and exits, with its process ID reused inside the upstream's tree
  before byward checks it, would pass the check ([ADR-0017](../adr/0017-delegation-obo.md), amendment of 2026-11-08).
  On macOS, so would a process that gets the upstream process's ID in the moment that process is reaped
  ([Known gaps](../security-posture.md#known-gaps)).

A server or SDK that takes a command printing a token (a credential command) can run
`byward downstream-token` instead. It asks the socket as above and prints the access token alone on
standard output; with `--json` it prints the token and its expiry (UTC) as one JSON line,
`{"access_token":"...","expires_at":"..."}`. An error code still goes alone to standard error. The
socket accepts it because the server starts it, so it descends from the upstream process. It needs
the `byward` binary on the process's `PATH`, as in the byward image (`/usr/local/bin/byward`).

```sh
TOKEN=$(byward downstream-token) || exit 1
curl -H "Authorization: Bearer $TOKEN" https://graph.microsoft.com/v1.0/me
```

| Exit code | Meaning |
|---|---|
| 0 | the token is on standard output |
| 1 | no token: the socket's `error` code alone on standard error (table above), or `byward: downstream-token: <reason>` when the socket could not be asked, its answer was not one, or the token could not be written |
| 2 | `BYWARD_DOWNSTREAM_TOKEN_SOCKET` is not set, or the arguments are wrong |

It reads no other setting and logs nothing; the token is only ever on standard output.

## 6. Keycloak and other OIDC IdPs: token exchange

With an OIDC IdP (`BYWARD_IDP=keycloak`, `auth0` or `oidc`), byward gets the downstream token by an
RFC 8693 token exchange (ADR-0033): byward's sign-in client, or its exchange client, presents the
user's stored access token and asks for a token for one audience. The token reaches the upstream exactly as above: in
`BYWARD_OBO_HEADER`, or on the token socket for a stdio upstream.

```sh
BYWARD_OBO_AUDIENCE=downstream-api   # the downstream API, as the IdP names it
BYWARD_OBO_SCOPES=downstream-api     # plain scope names; Keycloak: the client scope that adds the audience
```

- `BYWARD_OBO_AUDIENCE` turns the exchange on. It names the downstream API as the IdP does: a
  Keycloak client ID, or an Auth0 API identifier.
- `BYWARD_OBO_SCOPES` holds plain scope names here, never sign-in scopes. Keycloak needs it, and
  byward refuses to start with Keycloak and an audience but no scope.
- byward sends the audience and the scopes, never `resource` (which Keycloak ignores), the ID token
  or the client's token, authenticated as its sign-in client with the secret or key it signs in
  with. An answer without a Bearer access token of a known lifetime (`expires_in`) is refused.
- **The exchange client** (since v0.6.0): `BYWARD_OBO_CLIENT_ID` and `BYWARD_OBO_CLIENT_SECRET_FILE`,
  set together, make the exchange as another client of the IdP, with its own secret. Auth0 requires
  it. Since v0.7.0, `BYWARD_OBO_CLIENT_KEY_FILE` (with `BYWARD_OBO_CLIENT_KEY_ID` and
  `BYWARD_OBO_CLIENT_KEY_ALG`) is its `private_key_jwt` key instead of the secret, read as
  `BYWARD_OIDC_CLIENT_KEY_FILE` is; give one of the two. `BYWARD_OIDC_AUDIENCE` is sent as `audience` when users sign in, so the stored access token is
  for that API.
- **Keycloak:** three console steps and the token lifetime advice are in
  [Keycloak: Downstream API](keycloak.md#6-downstream-api). Set byward's client's Access Token
  Lifespan to 15 minutes or more, or byward's own access tokens last about 4 minutes.
- **Auth0** (since v0.6.0): byward's own API, its Custom API client as the exchange client, and the
  On-Behalf-Of switch, in [Auth0: Downstream API](auth0.md#6-downstream-api), with what Auth0 answers.
- **Not supported:** Google has no user token exchange. Okta's needs its NHI Authentication Tokens
  SKU and awaits a live run ([Okta: Downstream API](okta.md#6-downstream-api),
  [#774](https://github.com/byward-dev/byward/issues/774)). byward refuses
  to start with `BYWARD_OBO_AUDIENCE` and either.
- **Discovery:** an IdP whose discovery document does not list the token-exchange grant gets a
  warning at the first exchange and in `byward doctor`'s discovery check, never a refusal: Okta's
  custom authorization server supports the grant without listing it.

Refusals reach the client as in section 4, with the same reasons. Which IdP answer gives which:

| IdP answer | Reason |
|---|---|
| 403 `access_denied`, `invalid_target`, `invalid_scope` | `consent_required`: the IdP does not let byward's client get a token for the audience; no admin-consent URL |
| 401 `invalid_client`, `unauthorized_client`; Auth0's 401 `access_denied` | `failed`, with the `credential_rejected` alert: the IdP refuses byward's credential, or the exchange client's |
| no answer, or none in time, 5xx, 429 | `unavailable` |
| anything else, `invalid_request` and `invalid_grant` included | `failed` |

The error log carries the reason, the IdP's error code and a fixed hint that names every cause the
IdP reports with that code. It never carries the IdP's description, which can name the user. For
Keycloak and Auth0, the causes behind each answer are in their tables
([Keycloak](keycloak.md#6-downstream-api), [Auth0](auth0.md#6-downstream-api)).
