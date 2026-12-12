# MCP Toolbox for Databases behind byward: each user sees only their own rows

> Verified on 2026-12-04 with MCP Toolbox for Databases 1.19.0 (released 2026-12-04),
> PostgreSQL 18.7, Keycloak 26.8.2 and byward v0.6.0, as described in
> [How this was verified](#how-this-was-verified). Not run: Entra, Okta and the other IdPs, byward
> over https, Toolbox in a container, a key rotation, and the other databases Toolbox supports.

[MCP Toolbox for Databases](https://github.com/googleapis/mcp-toolbox) (Apache-2.0) serves SQL
tools you define in a YAML file. A tool parameter can take its value from a claim of the caller's
token instead of from the client, so behind byward each tool call runs **for the signed-in user**:

1. byward signs the user in at the IdP and sends Toolbox its
   [identity assertion](../identity-assertion.md) in `Authorization`.
2. Toolbox's `generic` auth service, in MCP mode, verifies the assertion against byward's keys.
   Any request that did not come through byward gets `401`.
3. Each tool binds the assertion's `sub`, the [user key](../../reference/identity-assertion.md#the-user-key-sub),
   to a SQL parameter. Postgres then returns only that user's rows: through the tool's `WHERE`
   clause, or, the stronger variant, through a [row-level security policy](#stronger-row-level-security).

## byward

```sh
BYWARD_UPSTREAM_URL=http://toolbox:5000/mcp
```

- The assertion goes in `Authorization`, the default `BYWARD_ASSERTION_HEADER`. No upstream
  credential is needed: Toolbox accepts only assertions byward signed.
- `sub` is the user key per IdP: `tid:oid` with Entra, the ID token's `sub` with an OIDC IdP. Store
  that value as each row's owner.

## Toolbox

`tools.yaml`:

```yaml
kind: authService
name: byward
type: generic
mcpEnabled: true
authorizationServer: https://mcp.example.com      # byward's public origin, its issuer
audience: http://toolbox:5000/mcp                 # BYWARD_UPSTREAM_URL exactly
---
kind: source
name: tickets-db
type: postgres
host: postgres
port: 5432
database: app
user: toolbox
password: ${PG_PASSWORD}
---
kind: tool
name: my_tickets
type: postgres-sql
source: tickets-db
description: The signed-in user's tickets.
statement: SELECT id, title FROM tickets WHERE owner = $1 ORDER BY id
authRequired: [byward]
parameters:
  - name: user_key
    type: string
    description: The signed-in user, from the identity assertion.
    authServices:
      - name: byward
        field: sub
```

```sh
./toolbox --config tools.yaml --address 0.0.0.0 --port 5000 \
  --toolbox-url http://toolbox:5000 --allowed-hosts toolbox
```

- **`authorizationServer`** is byward's public origin, without `/mcp`. Toolbox reads
  `/.well-known/openid-configuration` there once, at start, and takes the issuer and the JWKS URL
  from it. byward serves that document on its public listener only, so Toolbox must reach the
  public URL, and byward must be up first: in the run, Toolbox exited at start when it could not
  fetch the document.
- **`audience`** is `BYWARD_UPSTREAM_URL` exactly as you set it. In the run, any other value gave
  `401` on every request, which the client saw as byward's "The upstream MCP server rejected the
  proxy's credentials".
- **No `scopesRequired`.** The assertion has no `scope` claim, so any required scope fails: in the
  run, `scopesRequired: [mcp]` gave `403` on every request. A tool-level `scopesRequired` fails the
  same way (read in the source, not run). Restrict who can sign in with byward's [access gate](../access-gate.md) instead.
- **`--toolbox-url`** (or `TOOLBOX_URL`) is required in MCP mode; Toolbox refuses to start without
  it. It is the `resource` of the metadata Toolbox serves, which MCP clients never see behind byward.
- **`--allowed-hosts`** lists the host byward sends, the host of `BYWARD_UPSTREAM_URL`; anything else
  gets `403`. The default, `*`, logs a warning at every start.
- **`--config`**: `--tools-file` still works in 1.19.0 but is deprecated.

### What Toolbox checks

Whether Toolbox accepts byward's assertion as it is, from the run and from Toolbox 1.19.0's source
(`internal/auth/generic`):

| Check | Toolbox in MCP mode |
|---|---|
| Signature | against byward's JWKS. ES256 is accepted: the run's assertions were ES256. Only ES256: Toolbox's key library (keyfunc v3.9.2) refuses a token whose `alg` differs from the key's, and byward's JWKS sets `alg` to `ES256` (read in the source, not run) |
| `typ: at+jwt` | not checked, and accepted ([Verifying](../../reference/identity-assertion.md#verifying)) |
| `iss` | must equal the `issuer` of byward's discovery document |
| `aud` | must contain `audience` |
| `exp` | checked, with no leeway. In the run, an assertion replayed 65 seconds after it was issued got `401`; replayed after 3 seconds it got `200`, as byward's 60-second lifetime allows |
| `scope` | only with `scopesRequired` (above) |
| No `Authorization`, or not a JWT | `401` |

- **Keys:** Toolbox fetches the JWKS again every hour, and at once (at most every 5 minutes) when
  an assertion names a key ID it has not seen, so a
  [rotation](../identity-assertion.md#5-rotate-the-signing-key) needs no restart (read in the
  source of keyfunc v3.9.2, which Toolbox uses; not run).
- **The bound parameter** is filled from the claim only. A client that sends `user_key` itself is
  ignored: in the run, user B passing user A's `sub` still got only B's rows.
- **`principal_type`:** with Entra, a headless caller with an [app-only token](../app-tokens.md)
  has its service principal's `tid:oid` as `sub`. It owns no rows unless you give it some.

## Stronger: row-level security

With the `WHERE` clause, each tool must remember to filter. With a Postgres
[row-level security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) policy, the
database filters every query of Toolbox's database user, so a tool written without the filter
returns nothing instead of every user's rows.

The policy reads the user from a setting, which the tool sets for its own transaction with
`set_config(..., true)`. Toolbox 1.19.0 runs each tool as one statement, outside any transaction
it opens, so the setting and the query must be one statement: a SQL function that sets it, then
selects.

```sql
CREATE ROLE toolbox LOGIN PASSWORD '<password>';   -- not the table's owner, not BYPASSRLS
ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_rows ON tickets TO toolbox
  USING (owner = current_setting('app.user', true));
GRANT SELECT ON tickets TO toolbox;

CREATE FUNCTION my_tickets(sub text) RETURNS SETOF tickets
LANGUAGE sql SECURITY INVOKER AS $$
  SELECT set_config('app.user', sub, true);
  SELECT * FROM tickets;
$$;
REVOKE ALL ON FUNCTION my_tickets(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION my_tickets(text) TO toolbox;
```

The tool calls the function, with the same `user_key` parameter as above:

```yaml
statement: SELECT id, title FROM my_tickets($1) ORDER BY id
```

- **The policy is the only filter.** The function selects every row; Postgres returns the user's.
  In the run, user A got A's two rows and user B got B's one, and a tool with
  `SELECT id, title FROM tickets`, no filter and no setting, returned no rows for either.
- **`set_config(..., true)`** lasts until the statement's transaction ends, so the setting never
  reaches the next query on the same pooled connection. In the run, the tool without the filter,
  called after the function had run on the same Toolbox connection pool, still returned no rows.
  `current_setting('app.user', true)` is empty when nothing set it, which matches no owner.
- **`SECURITY INVOKER`** (the default) keeps the policy on: the function runs as `toolbox`. A
  `SECURITY DEFINER` function owned by the table's owner would skip it.
- **Policies do not apply** to the table's owner, a superuser or a role with `BYPASSRLS`. Toolbox's
  user must be none of these.
- **What it does not stop:** a tool that calls `set_config('app.user', ...)` with another value.
  The policy protects against a tool that forgets the filter, not against whoever writes
  `tools.yaml`. Keep that file as reviewed as the schema.

## How this was verified

On 2026-12-04, on one machine:

| Part | Version | How it ran |
|---|---|---|
| MCP Toolbox for Databases | 1.19.0 (`toolbox version 1.19.0+binary.darwin.arm64.e396fc7`) | the release binary on the host, the `tools.yaml` above with three tools, two sources (one Postgres user per variant), `--allowed-hosts`, and byward over http (`--dev`) as `authorizationServer` |
| PostgreSQL | 18.7 (`postgres:18`) | Docker, with three tickets, two owned by user A and one by user B, in a plain table for the `WHERE` tool and in a copy under the policy above for the row-level security tools |
| Keycloak | 26.8.2 | Docker, `start-dev` over https with a test CA, as in [Keycloak](../keycloak.md) |
| byward | v0.6.0 (`ghcr.io/byward-dev/byward:v0.6.0`) | Docker, with `--dev` (an http public URL on loopback) and an access gate on two realm roles <!-- docs-lint: allow: the version the verified run used --> |

A scripted MCP client registered with byward, signed in as users A and B through byward's consent
page and Keycloak's login, and called each tool through byward:

1. The `WHERE` tool and the row-level security tool each returned A's two tickets to A and B's
   one ticket to B.
2. The tool without a filter, under the policy, returned no rows to either user.
3. User B passing user A's `sub` as `user_key` still got only B's ticket.
4. Requests straight to Toolbox got `401` with no `Authorization` header and with a forged JWT, and `403` with a `Host` not in `--allowed-hosts`.
5. An assertion captured on its way to Toolbox got `200` when replayed after 3 seconds and `401`
   after 65 seconds. Its header was `alg: ES256`, `typ: at+jwt`.
6. With `scopesRequired: [mcp]`, every request got `403`; with the public URL as `audience`, `401`.
7. Toolbox started with byward stopped exited at once: it could not fetch byward's discovery
   document.
