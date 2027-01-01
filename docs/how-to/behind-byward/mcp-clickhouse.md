# mcp-clickhouse behind byward: each user queries with their own ClickHouse role

> Verified on 2026-12-03 with mcp-clickhouse 0.8.0 (released 2026-11-30) on FastMCP 4.1.8,
> ClickHouse 26.11.9.22, Keycloak 26.8.2 and byward built from `main`, as described in
> [How this was verified](#how-this-was-verified). Not run: Entra, Okta and the other IdPs, the
> public https JWKS (the run fetched the internal listener's over loopback), a key rotation, a
> client that sends `Origin`, ClickHouse over https, and per-user ClickHouse credentials instead of
> roles.

[mcp-clickhouse](https://github.com/ClickHouse/mcp-clickhouse) (Apache-2.0) is ClickHouse's own
MCP server. It connects to ClickHouse as one configured user. Behind byward, each tool call runs
**with the ClickHouse role the signed-in user's IdP roles map to**:

1. byward signs the user in at the IdP and sends mcp-clickhouse its
   [identity assertion](../identity-assertion.md) in `Authorization`.
2. FastMCP's `JWTVerifier`, which mcp-clickhouse loads from its settings, verifies the assertion
   against byward's keys. Any request that did not come through byward gets `401`.
3. A small middleware maps the assertion's `roles` claim to a ClickHouse role and sets it as
   `settings.role` for that call. The ClickHouse user has no default role, so a call without a
   mapped role can read nothing.

If ClickHouse does not need to tell users apart, the [shared identity](#simplest-one-shared-clickhouse-identity)
setup at the end is shorter.

## byward

```sh
BYWARD_UPSTREAM_URL=http://mcp-clickhouse:8000/mcp
BYWARD_ASSERTION_CLAIMS=roles          # the default
BYWARD_GATE_ROLES=clickhouse-analyst,clickhouse-viewer
```

- The assertion goes in `Authorization`, the default `BYWARD_ASSERTION_HEADER`. No upstream
  credential is needed: mcp-clickhouse accepts only assertions byward signed.
- The [access gate](../access-gate.md) lets in only users with one of the IdP roles the middleware
  maps. In the run, a user with neither role got byward's "You don't have access to this server"
  page and an `access_denied` audit event with `reason` `role`.
- No `BYWARD_UPSTREAM_STRIP_HEADERS`: mcp-clickhouse 0.8.0 takes no ClickHouse settings or
  credentials from request headers. It reads only `Host`, `Origin` and, from the proxies in
  `CLICKHOUSE_MCP_TRUSTED_PROXIES` (leave it unset), `X-Forwarded-*`.

## mcp-clickhouse

```sh
CLICKHOUSE_MCP_SERVER_TRANSPORT=http
CLICKHOUSE_MCP_BIND_HOST=0.0.0.0
CLICKHOUSE_MCP_BIND_PORT=8000
CLICKHOUSE_MCP_ALLOWED_HOSTS=mcp-clickhouse:8000     # the host:port of BYWARD_UPSTREAM_URL
FASTMCP_SERVER_AUTH=fastmcp.server.auth.providers.jwt.JWTVerifier
FASTMCP_SERVER_AUTH_JWT_JWKS_URI=https://mcp.example.com/.well-known/jwks.json
FASTMCP_SERVER_AUTH_JWT_ISSUER=https://mcp.example.com
FASTMCP_SERVER_AUTH_JWT_AUDIENCE=http://mcp-clickhouse:8000/mcp
FASTMCP_SERVER_AUTH_JWT_ALGORITHM=ES256
MCP_MIDDLEWARE_MODULE=byward_roles                   # byward_roles.py below, on PYTHONPATH
CLICKHOUSE_HOST=clickhouse
CLICKHOUSE_USER=mcp
CLICKHOUSE_PASSWORD=<password>
# no CLICKHOUSE_ROLE: the middleware sets the role per call
# no CLICKHOUSE_ALLOW_WRITE_ACCESS: queries run with readonly=1

uv run --no-project --python 3.13 --with mcp-clickhouse==0.8.0 --with fastmcp==4.1.8 mcp-clickhouse
```

- **What `JWTVerifier` checks:** the ES256 signature against the JWKS, `exp` (with no leeway),
  `iss` and `aud`. It does not check `typ`
  ([Verifying](../../reference/identity-assertion.md#verifying)). Over HTTP, mcp-clickhouse refuses
  to start with no authentication configured (its README).
- **`aud`** is `BYWARD_UPSTREAM_URL` exactly as you set it, and **`iss`** is byward's public
  origin, without the `/mcp` path. A wrong value gives `401` on every request.
- **Keys:** fetch the public JWKS over https, or the internal listener's only on the same host or
  pod ([which one](../identity-assertion.md#2-point-the-upstream-at-the-public-keys)).
  `JWTVerifier` caches the keys for an hour and fetches them again when an assertion names a key
  ID it has not seen, so a [rotation](../identity-assertion.md#5-rotate-the-signing-key) needs no
  restart (read in FastMCP's source, not run).
- **`CLICKHOUSE_MCP_ALLOWED_HOSTS`** must list the `Host` byward sends, the host and port of
  `BYWARD_UPSTREAM_URL`; anything else gets `421`. A `0.0.0.0` bind needs it set.
- **`/health`** answers without authentication. Every other path needs the assertion.
- **Pin FastMCP.** mcp-clickhouse 0.8.0 needs FastMCP 4.1.x, and it reads the per-call settings
  through FastMCP internals that it says to re-check before a minor upgrade.
- mcp-clickhouse also reads the first `.env` file it finds above its installed package directory.
  Keep none there, so the settings above are the only ones.

## The role middleware

`byward_roles.py`, on mcp-clickhouse's `PYTHONPATH`:

```python
"""Run each mcp-clickhouse tool call under the ClickHouse role byward's identity assertion maps to."""

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token, get_context
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from mcp_clickhouse.mcp_server import CLIENT_CONFIG_OVERRIDES_KEY

# IdP role (byward's `roles` claim) -> ClickHouse role, most privileged first.
ROLE_MAP = {
    "clickhouse-analyst": "ch_analyst",
    "clickhouse-viewer": "ch_viewer",
}


class BywardRoleMiddleware(Middleware):
    async def on_call_tool(self, context: MiddlewareContext, call_next: CallNext):
        token = get_access_token()  # already verified by JWTVerifier
        claims = token.claims if token else {}
        roles = claims.get("roles") or []
        role = next((ch for idp, ch in ROLE_MAP.items() if idp in roles), None)
        if role is None:
            raise ToolError("no ClickHouse role for this user")
        await get_context().set_state(
            CLIENT_CONFIG_OVERRIDES_KEY,
            {"settings": {"role": role, "log_comment": f"byward sub={claims.get('sub')} role={role}"}},
            serializable=False,  # request-scoped, as mcp-clickhouse requires
        )
        return await call_next(context)


def setup_middleware(mcp):
    mcp.add_middleware(BywardRoleMiddleware())
```

- `get_access_token()` returns the assertion `JWTVerifier` accepted, and `claims` holds its
  [claims](../../reference/identity-assertion.md#the-jwt). A user with no mapped role gets the tool
  error, and ClickHouse is never called.
- The override must be request-scoped (`serializable=False`); mcp-clickhouse refuses one stored for
  the session. It takes the role only as `settings.role`, and refuses a top-level `role`.
- `log_comment` writes byward's `sub` and the role into ClickHouse's `system.query_log`, which
  records neither itself (see [ClickHouse](#clickhouse)). byward records each tool call too, as
  `mcp_request_handled` in its [audit stream](../../reference/observability.md#audit-stream). To
  join a query to that record exactly, add the assertion's `jti` (`claims.get("jti")`) to
  `log_comment`: the record carries it as `assertion_id` (not run).
- Roles in the assertion can be up to an hour old. To end a user's access at once, use
  [`byward revoke-user`](../revoke-access.md#one-user).
- With Entra, a headless caller with an [app-only token](../app-tokens.md) carries app roles too.
  To map only people, also require `claims.get("principal_type") == "user"`.

## ClickHouse

```sql
CREATE ROLE ch_analyst;
GRANT SELECT ON sales.* TO ch_analyst;
CREATE ROLE ch_viewer;
GRANT SELECT(id, amount) ON sales.orders TO ch_viewer;   -- no customer_email

CREATE USER mcp IDENTIFIED BY '<password>';
GRANT ch_analyst, ch_viewer TO mcp;
SET DEFAULT ROLE NONE TO mcp;
```

- **`SET DEFAULT ROLE NONE`** is what makes a call without the middleware's role safe: in the run,
  `mcp` with no `role` setting was refused `SELECT` on `sales.orders`.
- **`settings.role`** makes only that role current for the query. ClickHouse refuses a role not
  granted to `mcp` (`SET_NON_GRANTED_ROLE`) or one that does not exist (`UNKNOWN_ROLE`).
- **`system.query_log`** names the user `mcp` for every query and has no column for the role. To
  see who ran what, read `log_comment` (written by the middleware) next to `used_privileges` and
  `missing_privileges` (written by ClickHouse):

  ```sql
  SELECT event_time, log_comment, type, used_privileges, missing_privileges, query
  FROM system.query_log
  WHERE user = 'mcp' AND type != 'QueryStart'
  ORDER BY event_time DESC
  ```

  To give each user their own ClickHouse user instead, the middleware can set `username` and
  `password` in the same override, from a mapping the operator keeps (not run).

## Simplest: one shared ClickHouse identity

When ClickHouse does not need to tell users apart, byward sends mcp-clickhouse a static token as
its [upstream credential](../upstream-credential.md), and every call runs as one ClickHouse user and
role:

```sh
# byward
BYWARD_UPSTREAM_URL=http://mcp-clickhouse:8000/mcp
BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/mcp-clickhouse-token   # holds: Bearer <token>
BYWARD_ASSERTION_HEADER=X-Byward-Assertion                          # Authorization carries the token

# mcp-clickhouse: as above, without FASTMCP_SERVER_AUTH* and MCP_MIDDLEWARE_MODULE
CLICKHOUSE_MCP_AUTH_TOKEN=<token>                                    # openssl rand -hex 32
CLICKHOUSE_ROLE=ch_viewer
```

- Requests without the token get `401`, so only byward can call mcp-clickhouse.
- ClickHouse sees one identity, so its `system.query_log` cannot tell users apart. byward's
  [audit stream](../../reference/observability.md#audit-stream) does: by default it records each
  MCP request as `mcp_request_handled`, with the user (`user_key`), the client, the tool's name
  (`mcp_name`, from a client that sends `Mcp-Name`), the status and the time. Match it to
  `query_log` by time. Keep `BYWARD_AUDIT_MCP_METHODS` at its default, `all`: with
  `tools/call`, a call from a client that doesn't send `Mcp-Method` gets no record. `none` turns it off. byward was
  at `main` 795df9c7 for the run below, before this record existed.

## How this was verified

On 2026-12-03, on one machine:

| Part | Version | How it ran |
|---|---|---|
| ClickHouse | 26.11.9.22 (`clickhouse/clickhouse-server`) | Docker, with the SQL above and three rows in `sales.orders` |
| mcp-clickhouse | 0.8.0, with FastMCP 4.1.8, clickhouse-connect 1.14.0, Python 3.13.12 | on the host with `uv run` as above, the middleware above, and ClickHouse over http |
| Keycloak | 26.8.2 | Docker, `start-dev` over https with a test CA, as in [Keycloak](../keycloak.md) |
| byward | `main` at 795df9c7 | Docker, with `--dev` (an http public URL on loopback); the JWKS from its internal listener over loopback |

The Keycloak realm had a realm-role mapper named `roles` on byward's client ([OIDC](../oidc.md)),
the realm roles `clickhouse-analyst` and `clickhouse-viewer`, user C with `clickhouse-analyst`,
user D with `clickhouse-viewer`, and user B with neither. A scripted MCP client registered with
byward, signed in as each user through byward's consent page and Keycloak's login, and called
mcp-clickhouse's tools through byward:

1. `SELECT currentUser(), currentRoles()` returned `mcp`, `['ch_analyst']` for C and `mcp`,
   `['ch_viewer']` for D.
2. `SELECT * FROM sales.orders` returned all three columns for C. For D, ClickHouse refused it with
   `ACCESS_DENIED` (missing `SELECT(id, customer_email, amount) ON sales.orders`), and
   `SELECT id, amount` worked.
3. In `system.query_log`, each query had `log_comment` `byward sub=<the user's Keycloak ID>
   role=<the mapped role>`, and `used_privileges` or `missing_privileges` matched that role.
4. User B could not sign in: byward's access gate refused them.
5. Requests straight to mcp-clickhouse got `401` with no `Authorization` header, with a value that
   is not a JWT, with an assertion signed by another key under byward's key ID, and with
   assertions signed by byward's key but with the public URL as `aud`, another `iss`, or an
   expired `exp`. An assertion with the right claims got `200`; with no `roles` claim, its tool
   call returned "no ClickHouse role for this user".
6. With the [shared identity](#simplest-one-shared-clickhouse-identity) setup, a call through
   byward ran as `mcp` with `['ch_viewer']`, and a request without the token, or with another one,
   got `401`.
