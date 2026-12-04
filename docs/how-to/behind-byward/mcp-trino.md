# mcp-trino behind byward: every query runs in Trino as the signed-in user

> Verified on 2026-12-03 with mcp-trino 4.3.1 (released 2026-04-01), Trino 484, Keycloak 26.8.2
> and the byward v0.5.0 image, as described in [How this was verified](#how-this-was-verified).
> Not run: Entra, Okta and the other IdPs, Trino authenticators other than a password file, and
> mcp-trino's stdio transport.

[mcp-trino](https://github.com/tuannvm/mcp-trino) (MIT) lets an MCP client query Trino. Behind
byward, **every query runs as the signed-in user**, under that user's Trino access rules, not as a
shared service account:

1. byward signs the user in at the IdP and sends mcp-trino its
   [identity assertion](../identity-assertion.md) as `Authorization: Bearer <JWT>`.
2. mcp-trino verifies the assertion against byward's published keys, and takes the user from its
   `sub` claim.
3. mcp-trino connects to Trino as its own service user and sets `X-Trino-User` to that `sub`. Trino
   checks that the service user may impersonate that user, then runs the query as the user.

No On-Behalf-Of and no IdP-specific setup in mcp-trino or Trino: both see only byward's assertion,
so this works with every IdP byward supports.

> **Check mcp-trino after every start.** If mcp-trino cannot fetch byward's discovery document when
> it starts, it logs an error and serves **without checking tokens**. Read
> [Check mcp-trino before you use it](#check-mcp-trino-before-you-use-it).

## byward

```sh
BYWARD_UPSTREAM_URL=http://mcp-trino:8080/mcp
# BYWARD_ASSERTION_HEADER stays unset: the assertion goes in Authorization, where mcp-trino reads it
```

- byward removes every copy of `Authorization` the client sends before setting its own, so a client
  can never pass mcp-trino a token of its choosing.
- `sub` is the user key: for an `oidc` IdP the ID token's `sub` (with Keycloak, the user's ID, such
  as `35dfd16a-…`), for Entra `tid:oid`
  ([identity assertion reference](../../reference/identity-assertion.md#the-user-key-sub)). It
  becomes the Trino user name.
- mcp-trino discovers byward's keys from byward's public URL, so that URL must be reachable from
  mcp-trino over https with a certificate it trusts. byward's discovery document lists `jwks_uri` only
  with an HTTP upstream, which this is.

## mcp-trino

```sh
MCP_TRANSPORT=http
MCP_PORT=8080
OAUTH_ENABLED=true
OAUTH_MODE=native
OAUTH_PROVIDER=okta                          # picks the generic OIDC validator; nothing Okta-specific
OIDC_ISSUER=https://mcp.example.com          # byward's public origin: no /mcp, no trailing slash
OIDC_AUDIENCE=http://mcp-trino:8080/mcp      # BYWARD_UPSTREAM_URL, exactly
TRINO_HOST=trino
TRINO_PORT=8443
TRINO_SCHEME=https
TRINO_SSL=true
TRINO_SSL_INSECURE=false                     # the default is true: no certificate check
TRINO_USER=mcp-trino                         # the service user Trino lets impersonate
TRINO_PASSWORD=<its password>
TRINO_ENABLE_IMPERSONATION=true
TRINO_IMPERSONATION_FIELD=subject            # the default, username, is always empty behind byward
```

- **The validator** (oauth-mcp-proxy v1.0.1, which mcp-trino 4.3.1 uses): the `okta`, `google` and
  `azure` providers are one go-oidc verifier. At start it fetches
  `<OIDC_ISSUER>/.well-known/openid-configuration`, which byward serves, and requires its `issuer` to
  equal `OIDC_ISSUER` exactly. On each tool call it checks the ES256 signature against byward's
  `jwks_uri`, the issuer, the expiry, and that `aud` equals `OIDC_AUDIENCE` exactly
  (`provider/provider.go`, `Initialize` and `ValidateToken`). It does not check the `typ` header.
- **Trust for byward's certificate:** the validator verifies TLS with the system roots. With a
  private CA, add it to the container's roots, for example by mounting it into a directory and
  setting `SSL_CERT_DIR=/etc/ssl/certs:<that directory>`.
- **`TRINO_IMPERSONATION_FIELD=subject`:** mcp-trino's choices are `username`
  (`preferred_username`), `email` and `subject` (`sub`). byward never asserts `preferred_username`,
  so with the default every user's principal is empty: mcp-trino logs "Impersonation enabled but
  username field is empty" and runs the query as `TRINO_USER` (`internal/mcp/handlers.go`,
  `prepareImpersonationContext`). Use `subject`, the claim byward says to authorize on. `email` is
  asserted only with `BYWARD_ASSERTION_CLAIMS` including `email` and the IdP vouching for it, and it
  can change: never use it as a Trino identity.
- **TLS to Trino:** the Trino Go client sends a password only over https, and Trino accepts password
  authentication only over TLS. mcp-trino defaults to `TRINO_SSL_INSECURE=true`, which skips the
  certificate check; set it to `false` and trust Trino's CA as above.
- **The image** is `ghcr.io/tuannvm/mcp-trino:4.3.1` (the tag has no `v`). It reports itself to
  Trino with the source `mcp-trino/dev`; set `TRINO_SOURCE` to name it.

## Trino

Trino must authenticate mcp-trino and allow it to impersonate users. With a password file
([Trino: password file](https://trino.io/docs/current/security/password-file.html)) and file-based
access control ([Trino: file-based access control](https://trino.io/docs/current/security/file-system-access-control.html)):

`config.properties` (with TLS set up as in [Trino: TLS](https://trino.io/docs/current/security/tls.html)):

```properties
http-server.authentication.type=PASSWORD
internal-communication.shared-secret=<random>
```

`password-authenticator.properties` and `access-control.properties`:

```properties
password-authenticator.name=file
file.password-file=/etc/trino/password.db      # htpasswd -B -C 10 password.db mcp-trino
```

```properties
access-control.name=file
security.config-file=/etc/trino/rules.json
```

`rules.json`:

```json
{
  "impersonation": [
    {"original_user": "mcp-trino",
     "new_user": "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
     "allow": true}
  ],
  "catalogs": [
    {"user": "35dfd16a-44c3-453e-844f-b514d0f386d6", "catalog": "tpch", "allow": "read-only"},
    {"catalog": "system", "allow": "none"}
  ]
}
```

- **Impersonation:** `mcp-trino` may act only as a user whose name has the shape of a Keycloak user
  ID. In the run the pattern had to match the whole name: a token with `sub` = `admin`, or the ID
  with extra characters around it, got "Access Denied: User mcp-trino cannot impersonate user …".
  With Entra, `sub` is `tid:oid`, so match that instead, for your tenant (not run):
  `"<tenant-id>:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"`.
- **The service user reads nothing itself:** no catalog rule names `mcp-trino`, and Trino denies
  access when no rule matches. mcp-trino still starts (it lists the catalogs it can see: none). This
  limits the damage if mcp-trino ever runs a query without a user (below).
- **Rules name users by `sub`**, the IdP's stable ID, not by email or user name. Find a user's ID in
  the IdP (Keycloak: Users → the user → ID), or in byward's audit log: the `user_key` of the user's
  `login` event.

## Check mcp-trino before you use it

mcp-trino 4.3.1 sets up token validation once, at start. If that fails, it logs

```text
ERROR: Failed to create OAuth server: failed to create validator: failed to initialize OIDC provider: …
```

and **keeps serving with no token check** (`internal/mcp/server.go`, `createMCPServer`): any
request with any `Authorization: Bearer …` runs tool calls, as `TRINO_USER` with no impersonation.
It fails like this whenever byward's discovery document cannot be fetched at that moment: byward not
yet up, a DNS or network fault, or a certificate mcp-trino does not trust.

In the run, mcp-trino was started before byward was reachable. It logged the line above, and a tool
call with the bearer token `garbage-token` ran `select current_user` and got `mcp-trino`. The same
call for `tpch` got Trino's "Access Denied: Cannot access catalog tpch", only because the service
user has no catalog rights of its own.

So:

1. **Start mcp-trino after byward** is serving, and restart it if byward's public URL or certificate
   changes.
2. **After each start, check** that it refuses a forged token, and do not route users to it until it
   does. This script does that; run it where mcp-trino is reachable, for example as a readiness or
   post-start check:

   ```sh
   #!/bin/sh
   # Exit 0 only if mcp-trino refuses a tool call with a token nobody signed.
   set -u
   url=$1        # e.g. http://mcp-trino:8080/mcp
   h1='Content-Type: application/json'
   h2='Accept: application/json, text/event-stream'
   auth='Authorization: Bearer not-a-real-token'
   sid=$(curl -sS -D - -o /dev/null -X POST "$url" -H "$h1" -H "$h2" -H "$auth" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"auth-check","version":"1"}}}' |
     tr -d '\r' | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: //p')
   [ -n "$sid" ] || { echo "mcp-trino: no MCP session; is it up?" >&2; exit 1; }
   curl -sS -o /dev/null -X POST "$url" -H "$h1" -H "$h2" -H "$auth" -H "Mcp-Session-Id: $sid" \
     -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
   answer=$(curl -sS -X POST "$url" -H "$h1" -H "$h2" -H "$auth" -H "Mcp-Session-Id: $sid" \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_catalogs","arguments":{}}}')
   case $answer in
     *'"authentication failed'*) echo "mcp-trino: token validation is on"; exit 0 ;;
     *) echo "mcp-trino accepted a forged token: check its log for 'Failed to create OAuth server'" >&2; exit 1 ;;
   esac
   ```

   In the run it exited 1 for a mcp-trino started with an unreachable `OIDC_ISSUER`, and 0 after a
   normal start.
3. **Give `TRINO_USER` no data access** of its own, as in the rules above, so a query that runs
   without a user reads nothing.

## Keep mcp-trino reachable only by byward

mcp-trino checks the token on tool calls only. Its `/mcp` handler asks only that a request carry
`Authorization: Bearer` with anything after it, so `initialize` and `tools/list` answer any such
request (`internal/mcp/server.go`, `createMCPHandler`; the check runs in oauth-mcp-proxy's tool
middleware). byward checks every client request in full before it reaches mcp-trino.

- Put mcp-trino on a private network that only byward reaches, or bind it to localhost on byward's
  host. Never publish its port.
- `OIDC_AUDIENCE` set to `BYWARD_UPSTREAM_URL` makes mcp-trino refuse assertions byward made for any
  other upstream.

## How long an assertion is accepted

byward's assertion lives 60 seconds. mcp-trino checks each token once and then keeps the result,
by the token's hash, for 5 minutes (oauth-mcp-proxy `middleware.go`, `Middleware`): later tool
calls with the same token are not checked again, expiry included.

In the run, an assertion signed with byward's key and valid for 20 seconds was accepted on its
first use, still accepted 40 and 290 seconds later, and refused as expired 315 seconds later. So a
token mcp-trino has accepted once stays usable **until 5 minutes after that first use**, even past
its own `exp`. One more reason to keep the traffic between byward and mcp-trino private.

## How this was verified

On 2026-12-03, on one machine, all in Docker on one network except the client:

| Part | Version | How it ran |
|---|---|---|
| byward | v0.5.0 (`ghcr.io/byward-dev/byward:v0.5.0`) | Docker, public URL through an https tunnel, `BYWARD_ASSERTION_CLAIMS=roles,email`, `BYWARD_GATE_ALLOW_EMPTY=true` (so that a user without Trino rights still reaches Trino; set a [gate](../access-gate.md) in a real deployment) |
| mcp-trino | 4.3.1 (`ghcr.io/tuannvm/mcp-trino:4.3.1`) | Docker, with the settings above, no published port |
| Trino | 484 (`trinodb/trino:484`) | Docker, TLS from a private CA, password file, the rules above, the `tpch` catalog |
| Keycloak | 26.8.2 | Docker, as in [Keycloak](../keycloak.md#try-it-on-your-machine) |

A scripted MCP client signed in to byward as two Keycloak users, A (with a `tpch` rule) and B
(without), and called `execute_query` through byward:

| User | `select current_user` | `select count(*) from tpch.tiny.nation` |
|---|---|---|
| A | A's Keycloak ID | `25` |
| B | B's Keycloak ID | Trino's "Access Denied: Cannot access catalog tpch" |

Trino's query log (`system.runtime.queries`, read as an administrator) listed each query under the
user's ID, with B's as `PERMISSION_DENIED`. B was refused by Trino, not by byward.

Requests that did not come through byward, sent to mcp-trino from another container on the network:

| Request | Answer |
|---|---|
| no `Authorization` | 401 at `initialize` |
| `Bearer garbage-token` | `initialize` 200; the tool call: "authentication failed: … malformed jwt" |
| an assertion signed with byward's key, `aud` another upstream | "oidc: expected audience \"http://mcp-trino:8080/mcp\" got [\"http://other:8080/mcp\"]" |
| an assertion signed with byward's key, expired 10 s earlier, never used before | "oidc: token is expired" |
| the same mcp-trino started with an unreachable `OIDC_ISSUER`, `Bearer garbage-token` | the tool call ran, as `mcp-trino` |

The signed test assertions were made with byward's assertion key from the run's data directory,
with the claims byward sets.

With `TRINO_IMPERSONATION_FIELD=username` (the default), A's `select current_user` returned
`mcp-trino`, and mcp-trino logged "Impersonation enabled but username field is empty for user".
