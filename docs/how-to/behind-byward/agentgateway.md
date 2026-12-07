# agentgateway behind byward: On-Behalf-Of per MCP server

> Verified on 2026-12-07 with agentgateway 1.8.1 (released 2026-12-01), Keycloak 26.8.2,
> Microsoft Entra ID and byward built from `main`, as described in
> [How this was verified](#how-this-was-verified). Small test MCP servers stood behind agentgateway.
> Not run:
> - on Entra: revocation and a Conditional Access or MFA challenge at the second hop;
> - another IdP, real third-party MCP servers, and stdio targets in agentgateway.
>
> On this page, **(run)** marks a result seen in those runs, **(source)** something read in
> agentgateway's 1.8.1 code or docs, and **(not run)** a claim nobody checked here.

byward gets each user one downstream token, for one API
([downstream APIs](../downstream-apis.md)). When several MCP servers each need a token for their own
API, put [agentgateway](https://github.com/agentgateway/agentgateway) (Apache-2.0) behind byward
and chain the exchanges:

1. byward exchanges the user's sign-in for a token for **agentgateway's** API (On-Behalf-Of on
   Entra, RFC 8693 token exchange on Keycloak). It sends that token in `Authorization`.
2. agentgateway checks that token, then exchanges it again, once per MCP server, for a token for
   **that server's** API.

Each MCP server gets a token addressed to itself, naming the user. No server sees the token byward sent
**(run)**, nor, with one app per server, another server's token (run on Keycloak; the Entra run
had one server app). byward needs no code for this, only settings.

```text
MCP client ──► byward ──────────────────────► agentgateway ──(exchange per server)──► MCP server A (aud = A)
  sign-in,       token for agentgateway's API    checks aud = its API;              ──► MCP server B (aud = B)
  consent,       in Authorization                one token per server
  gate, audit
```

| | byward | agentgateway |
|---|---|---|
| Sign-in at the IdP, client registration (CIMD and DCR), consent page | yes | no |
| [Access gate](../access-gate.md) and the audit record per request (`mcp_request_handled`, with the user key) | yes | no |
| One exchange, for agentgateway's API | yes | no |
| Checks the IdP token's audience at its MCP endpoint | no | yes (`mcpAuthentication`) |
| One MCP endpoint for several servers; tool names prefixed with the server's name (`a_whoami`) | no | yes |
| One exchange per MCP server | no | yes (`backendAuth.oauthTokenExchange` per target) |

## When this setup is useful

- **Useful when:** several MCP servers each need a token for the user, for their own API
  (On-Behalf-Of on Entra, token exchange on Keycloak), and clients should see them behind one
  endpoint.
- **Not the best fit when:**
  - **One MCP server:** byward alone gets the user a token for its API
    ([downstream APIs](../downstream-apis.md)).
  - **Revocation must take effect at once:** a revoked user keeps access until the cached
    second-hop token expires ([Limits](#limits)).
  - **Clients need the IdP's error or MFA challenge:** they get a bare 400 (for an MFA challenge,
    by agentgateway's code; [Limits](#limits)).
- **What it costs:**
  - a second service to run and secure, reachable only by byward ([step 2](#2-configure-byward));
  - an app or client per MCP server at the IdP ([step 1](#1-register-agentgateway-and-the-mcp-servers-with-the-idp));
  - the [Limits](#limits) below.

## Limits

- **Revocation waits for the second hop's tokens to expire.** byward keeps each user's downstream
  token until a minute before it expires. agentgateway caches each exchanged token until 15 s
  before it expires (source: `http/auth/oauth/cache.rs`). The IdP refuses a new exchange at once
  after the user's session ends, so access lasts until the cached second-hop token expires.
  - **Keycloak:** the second-hop tokens lasted 5 minutes, Keycloak's default. A user whose
    session was ended kept full access on the cached tokens; every call failed by 5 min 49 s
    after the logout **(run)**.
  - **Entra:** the second-hop tokens lasted about an hour in the run **(run**, from their `exp`).
    Expect a revoked user to keep access for up to that long **(not run)**.
  - **Shorter:** `cache: { maxEntries: 0 }` on each target turns agentgateway's cache off, so
    every call is exchanged again at the IdP **(not run)**.
- **The client sees a bare 400.** Every refused second-hop exchange in the runs (a 400 from the
  IdP) reached the client as HTTP 400 "invalid request", without the IdP's error code **(run)**.
  - That covers a missing permission or resource and, by agentgateway's code, a Conditional
    Access or MFA claims challenge, which Entra answers with 400 **(source**: a 4xx other than
    401 and 403 from the token endpoint becomes `InvalidRequest`, and the IdP's body is logged
    only at debug level, `http/auth/oauth/transport.rs`).
  - A 401 or 403, such as a wrong agentgateway client secret, takes another error path
    **(source**; not run).
  - A client cannot answer the challenge.
- **On Entra, `sub` differs per app.** The user's `sub` at an MCP server is not the one byward
  or agentgateway sees. Use `oid` and `tid` as the user's key **(run)**.

## 1. Register agentgateway and the MCP servers with the IdP

### Entra

Create one app registration for agentgateway and one per MCP server. byward's own app stays as it
is.

| App | Settings |
|---|---|
| agentgateway | **Expose an API**: Application ID URI `api://<agentgateway app ID>`, one delegated scope (the run used `access`). Manifest: `"requestedAccessTokenVersion": 2`. **Authorized client applications**: byward's app, for that scope. A client secret. |
| each MCP server | **Expose an API**: `api://<server app ID>`, one delegated scope, `requestedAccessTokenVersion` 2. **Authorized client applications**: agentgateway's app, for that scope. |

- **No consent grant:** with both preauthorizations in place, both exchanges worked without one
  **(run)**.
- **requiredResourceAccess:** the run also listed the MCP server's scope under agentgateway's API
  permissions. Whether the second hop's `.default` works without that was not tried **(not run)**.
- **First hop:** byward's `.default` request for agentgateway's API worked although byward's app
  lists no such permission **(run)**.

### Keycloak

In byward's realm, with [Keycloak's standard token exchange](../keycloak.md#6-downstream-api):

| Client | Settings |
|---|---|
| byward's client | **Standard Token Exchange** on. An audience client scope for agentgateway's client, added as **Optional**. |
| `agentgateway` | Confidential, no login flows, **Standard Token Exchange** on. An audience mapper that adds itself. One audience client scope per MCP server, each added as **Optional**. |
| one per MCP server, e.g. `mcp-a`, `mcp-b` | No flows; it only names an audience. |

- **Audience client scope:** a client scope of type None whose one Audience mapper adds that
  client to access tokens, as in [Keycloak: Downstream API](../keycloak.md#6-downstream-api).
- **Optional scopes add their audience only when asked for.** agentgateway must therefore send
  `scopes` along with `audiences` (step 3) **(run)**. byward does the same with
  `BYWARD_OBO_SCOPES`.
- **What Keycloak refuses:** asking for an MCP server that agentgateway's client cannot reach gives
  400. With the scope, the error is `invalid_scope`; without it, `invalid_request` "Requested
  audience not available" **(run)**.
- **No `act` claim:** Keycloak refuses to exchange a token that carries `act` or `may_act`
  (Keycloak 26.8.2, `StandardTokenExchangeProvider.java`, source). So use no delegation (`actor_token`) at
  byward's hop. byward sends none. The token byward passed on had no `act` **(run)**.

## 2. Configure byward

Entra:

```sh
BYWARD_UPSTREAM_URL=http://agentgateway:3000/mcp
BYWARD_OBO_SCOPES=api://<agentgateway app ID>/.default
BYWARD_OBO_HEADER=Authorization
BYWARD_ASSERTION_HEADER=X-Byward-Assertion
```

Keycloak:

```sh
BYWARD_UPSTREAM_URL=http://agentgateway:3000/mcp
BYWARD_OBO_AUDIENCE=agentgateway        # agentgateway's client ID
BYWARD_OBO_SCOPES=agentgateway          # the client scope that adds that audience
BYWARD_OBO_HEADER=Authorization
BYWARD_ASSERTION_HEADER=X-Byward-Assertion
```

- **The token goes in `Authorization`,** where agentgateway reads it. The identity assertion
  moves to a header of its own ([downstream APIs](../downstream-apis.md#an-upstream-that-reads-the-users-token-from-authorization)).
  byward accepted both settings **(run)**.
- **The token byward sends:** its only `aud` is agentgateway's API. It names the user, and
  carries no `act`. Its `azp` is byward's client or app **(run)**.
- **Reachable only by byward:** put agentgateway on a network only byward shares. agentgateway
  checks the token itself, but a token for its API is a bearer: anyone holding one is served
  **(run)**.

## 3. Configure agentgateway

Entra, with one MCP server shown. Repeat the target for each server.

```yaml
config:
  session:
    key: <64 hex characters, e.g. from: openssl rand -hex 32>
binds:
- port: 3000
  listeners:
  - name: default
    protocol: HTTP
    routes:
    - name: mcp
      matches:
      - path: { pathPrefix: /mcp }
      - path: { exact: /.well-known/oauth-protected-resource/mcp }
      policies:
        mcpAuthentication:
          mode: strict
          issuer: https://login.microsoftonline.com/<tenant ID>/v2.0
          audiences: [<agentgateway app ID>, api://<agentgateway app ID>]
          provider: { entra: {} }
          resourceMetadata:
            resource: http://agentgateway:3000/mcp
      backends:
      - mcp:
          failureMode: failOpen          # or failClosed; see below
          targets:
          - name: a
            mcp: { host: http://mcp-a:9000/mcp }
            policies:
              requestHeaderModifier:
                remove: [x-byward-assertion]
              backendAuth:
                oauthTokenExchange:
                  host: login.microsoftonline.com:443
                  path: /<tenant ID>/oauth2/v2.0/token
                  policies:
                    backendTLS: { hostname: login.microsoftonline.com }
                  grantType: jwtBearer
                  clientAuth:
                    clientId: <agentgateway app ID>
                    clientSecret: { file: /secrets/agentgateway-client-secret }
                    method: clientSecretPost
                  scopes: [api://<server A app ID>/.default]
                  additionalParams:
                    requested_token_use: '"on_behalf_of"'
                  subjectToken:
                    source: { expression: jwt.rawToken.unredacted() }
```

Keycloak: the same, with these in place of the Entra lines:

```yaml
        mcpAuthentication:
          mode: strict
          issuer: https://<keycloak host>/realms/<realm>
          audiences: [agentgateway]
          jwks: { url: https://<keycloak host>/realms/<realm>/protocol/openid-connect/certs }
          resourceMetadata:
            resource: http://agentgateway:3000/mcp
# ... and per target:
                oauthTokenExchange:
                  host: <keycloak host>:443
                  path: /realms/<realm>/protocol/openid-connect/token
                  policies:
                    backendTLS: { hostname: <keycloak host> }
                  clientAuth:
                    clientId: agentgateway
                    clientSecret: { file: /secrets/agentgateway-client-secret }
                    method: clientSecretBasic
                  audiences: [mcp-a]
                  scopes: [mcp-a]
                  subjectToken:
                    source: { expression: jwt.rawToken.unredacted() }
```

**The run's Keycloak setup:**
- Keycloak was on a private test CA, so the run gave `jwks: { file: … }` (Keycloak's keys,
  saved) and `backendTLS: { root: <CA file> }`.
- No `grantType` is set: agentgateway's default is the RFC 8693 token exchange (source: `OAuthGrantType`,
  `http/auth/oauth/mod.rs`).
- Write the secret file without a trailing newline: agentgateway's trimming of the file was not
  checked **(not run)**.

What each setting is for:

- **`requestHeaderModifier.remove: [x-byward-assertion]` on every target.** agentgateway copies
  every inbound header to every target, except `Content-Encoding`, `Content-Length` and the
  session ID (source: `mcp/upstream/mod.rs`).
  - Without this line, every MCP server received byward's identity assertion **(run)**. Its
    `aud` is agentgateway's URL, and it names the user.
  - With the line, the servers received no assertion: only `Authorization`, the MCP headers and
    standard HTTP headers **(run)**.
- **`subjectToken.source: jwt.rawToken.unredacted()`.** `mcpAuthentication` removes the token it
  checked (source: `preserve_token: false`, `types/agent.rs`), so the exchange reads it from the
  checked JWT. The inbound token never reached an MCP server **(run)**.
- **`failureMode`.** The default, `failClosed`, fails `initialize` for the whole session when one
  server's exchange is refused, so every server is unusable for that user **(run)**. With
  `failOpen`, that server's tools drop out of `tools/list`, a call to one of them gets 400, and the
  other servers keep working **(run)**. Choose one deliberately.
- **`config.session.key`** (or the `SESSION_KEY` environment variable).
  - Without it, agentgateway's MCP session IDs are readable base64 JSON naming each target and its
    session ID at that server, and they reach the client through byward **(run)**.
  - agentgateway also warns "MCP session IDs are not encrypted". It tried to write a generated
    key into its own config file, which was read-only in the run **(run)**; a writable config file
    gets the key saved in it (source: `config.session.key` in its schema).
- **`scopes` along with `audiences`** (Keycloak): without the scope, Keycloak does not add the
  audience (step 1).
- **Both audience forms** (Entra): v2 tokens carry the app ID **(run)**. The `api://` form covers a
  v1 token **(not run)**.
- **Cache.** Each target caches its exchanged tokens: up to 8,192 entries, each until 15 s before
  the token endpoint's `expires_in`, and never past the expiry of the token byward sent (source:
  `http/auth/oauth/cache.rs`). `cache.defaultTtl` (300 s) applies only when the token endpoint
  sends no `expires_in`; Keycloak and Entra send one. `cache.maxEntries: 0` turns the cache off
  **(not run)**.

## 4. Check the token in each MCP server

Each MCP server must accept only a token addressed to itself:
- **Entra:** `aud` = its own app ID (v2), and `iss` = `https://login.microsoftonline.com/<tenant ID>/v2.0`.
- **Keycloak:** `aud` = its own client ID.

What the servers received, on every request (`initialize`, `notifications/initialized`,
`tools/list`, `tools/call`, the GET stream and DELETE) **(run)**:

| | Entra | Keycloak |
|---|---|---|
| `aud` | the server's app ID | the server's client ID |
| `azp` | agentgateway's app ID (v2 tokens carry `azp`, not `appid`) | `agentgateway` |
| the user | `oid` and `tid`, the same as in byward's hop; `sub` differs per app | `sub`, and Keycloak's session ID `sid` |
| `act` | none | none |

- **Per-session fan-out:** agentgateway opens a session at every server for each client session,
  and sends `initialize` and `tools/list` to every server **(run)**. Each server can therefore
  require the user's token on every request.
- **Concurrent users:** in 16 concurrent tool calls from two users on each IdP, every server saw the
  caller's own user **(run)**.
- **The wrong token at agentgateway:** a valid IdP token whose `aud` is an MCP server, byward's
  own access token, a malformed token and no token all got 401 there **(run)**.

## How this was verified

On 2026-12-07, on one machine:

| Part | Version | How it ran |
|---|---|---|
| agentgateway | 1.8.1, `agentgateway-linux-arm64`, SHA-256 checked against the release's `.sha256` file (the release has no GitHub attestation) | Docker (`debian:13-slim`), the configs above |
| Test MCP servers | Python `mcp` 1.30.0 (FastMCP, streamable HTTP) and PyJWT 2.10.1. Each checked the signature, `iss` and its own `aud`, refused anything else with 401, and logged the header names and the token's claims | Docker, same network, no host port |
| Keycloak | 26.8.2 | Docker, `start-dev`, https on a test CA |
| Microsoft Entra ID | a test tenant: byward's existing app, plus one app for agentgateway and one for the MCP servers | users with password and TOTP |
| byward | `main` (7caa0a1b) | Docker, same network, with `--dev` for Keycloak (public URL `http://localhost:…/mcp`); for Entra, a public URL through a tunnel |

A scripted MCP client (Python `mcp` 1.30.0) signed in through byward as two test users and listed
and called tools.

1. **Keycloak** (three servers, each with its own client; agentgateway may reach two of them):
   - every server received only its own token: 338 requests to two servers;
   - 16 concurrent calls from two users were kept apart;
   - a third server that agentgateway's client could not reach gave the `failClosed` and `failOpen`
     results of step 3;
   - after the user's sessions were ended at Keycloak:
     - calls kept working on the cached tokens;
     - Keycloak at once refused a new exchange of the token byward had sent;
     - by 5 min 49 s every call failed with 400, and the other user was unaffected.
2. **Entra** (three servers: two with the one MCP server app's audience, and one whose exchange
   always fails):
   - chained On-Behalf-Of worked with preauthorization alone, with both
     `api://<server app ID>/.default` and the named scope `api://<server app ID>/access`;
   - claims at the servers as in step 4; 16 concurrent calls kept apart;
   - an exchange for a resource that does not exist (AADSTS500011, seen when sent directly) gave the
     `failClosed` and `failOpen` results of step 3.
3. **Direct to agentgateway:** the 401 rows of step 4 on both IdPs. As a control, the token byward
   had sent got 200.
4. **byward's audit:** `mcp_request_handled` for every request, with the user key, the grant and the
   status, a 400 included.

To separate MCP servers by audience on Entra, give each its own app, as on Keycloak. The Entra run
had one app for both servers **(run)**.
