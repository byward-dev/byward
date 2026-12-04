# OpenSearch MCP behind byward: each user searches with their own OpenSearch roles

> Verified on 2026-12-04 with opensearch-mcp-server-py 0.12.0 (released 2026-09-17), OpenSearch
> 3.10.1 (released 2026-11-24), Keycloak 26.8.2 and byward built from `main`, as described in
> [How this was verified](#how-this-was-verified). Not run: Entra, Okta and the other IdPs, the
> public https JWKS (the run fetched the internal listener's over a Docker network), a pinned
> `signing_key`, Amazon OpenSearch Service, OpenSearch Serverless, the server's multi mode, and a
> tool call that runs longer than the assertion lives.

[opensearch-mcp-server-py](https://github.com/opensearch-project/opensearch-mcp-server-py)
(Apache-2.0, about 157,000 PyPI downloads a month in December 2026) is the OpenSearch project's own
MCP server. Behind byward, **OpenSearch itself enforces the signed-in user's roles** on every tool
call:

1. byward signs the user in at the IdP and sends the MCP server its
   [identity assertion](../identity-assertion.md) in `Authorization`.
2. With `OPENSEARCH_HEADER_AUTH=true`, the MCP server copies that `Authorization: Bearer` header to
   every OpenSearch request of the call.
3. OpenSearch Security's `jwt` authenticator verifies the assertion against byward's keys, takes
   the user from `sub`, and maps the `roles` claim to OpenSearch roles. A user with no mapped role
   gets OpenSearch's 403, which the client sees as a tool error.

The MCP server holds no OpenSearch credential of its own.

## byward

```sh
BYWARD_UPSTREAM_URL=http://opensearch-mcp:9900/mcp
BYWARD_ASSERTION_CLAIMS=roles          # the default
# the headers the MCP server reads from a client per call (see below):
BYWARD_UPSTREAM_STRIP_HEADERS=opensearch-url,opensearch-cluster-name,aws-region,aws-access-key-id,aws-secret-access-key,aws-session-token,aws-service-name
```

- The assertion goes in `Authorization`, the default `BYWARD_ASSERTION_HEADER`. byward uses the
  client's `Authorization` for its own token and never passes it on, so the only `Authorization`
  the MCP server sees is the assertion. No upstream credential is needed.
- **Strip the seven headers.** With `OPENSEARCH_HEADER_AUTH=true`, the MCP server also reads the
  OpenSearch URL, a cluster name and AWS credentials from request headers, and a header URL
  replaces `OPENSEARCH_URL`. In the run, without `BYWARD_UPSTREAM_STRIP_HEADERS`, a client's
  `opensearch-url: http://capture:8080` sent the MCP server's requests, with the user's assertion,
  to that host instead of OpenSearch. Whoever holds the assertion can use it against OpenSearch
  directly until it expires: replayed straight to OpenSearch, it worked. With the setting, the same
  client headers changed nothing: the call went to OpenSearch, and the other host got no request.
- The [access gate](../access-gate.md) can admit only the users with a mapped role
  (`BYWARD_GATE_ROLES`). The run left the gate open (`BYWARD_GATE_ALLOW_EMPTY=true`) so that a user
  without a role reached OpenSearch and got its 403.

## The MCP server

```sh
opensearch-mcp-server-py --transport stream --host 0.0.0.0 --port 9900
OPENSEARCH_URL=https://opensearch:9200
OPENSEARCH_HEADER_AUTH=true
OPENSEARCH_CA_CERT_PATH=/etc/opensearch-mcp/opensearch-ca.pem
# no OPENSEARCH_USERNAME, OPENSEARCH_PASSWORD or AWS credentials: the assertion is the only credential
# OPENSEARCH_DYNAMIC_CONNECTION unset: a tool call cannot name another cluster in its arguments
```

- **Reachable only from byward.** The MCP server checks no caller. Bind it to a network only byward
  reaches, such as the same pod or a NetworkPolicy that admits only byward. OpenSearch still
  verifies every assertion, so a direct caller cannot act as a user without a valid one. In the
  run, direct calls without one failed:
  - with no credential, the tool call failed;
  - with an `opensearch-url` header and no credential, the server refused the call ("No
    caller-supplied credentials for the requested URL");
  - with `opensearch_url` in the tool arguments, it refused the call ("Per-call connection
    overrides are disabled").
- **No ambient AWS credentials.** A call without a bearer token falls back to AWS credentials: an
  instance role, environment variables or a profile. Behind byward every call carries the
  assertion, which comes first, but a direct caller would act with whatever AWS identity the
  server's host has. Run it where it has none.
- **Writes.** `OPENSEARCH_SETTINGS_ALLOW_WRITE` defaults to `true`, and `GenericOpenSearchApiTool`
  can send any request. The user's OpenSearch roles decide what a write may change. Set it to
  `false` to keep the tools read-only for every user.
- **TLS.** Give the server OpenSearch's CA in `OPENSEARCH_CA_CERT_PATH`. The run used
  `OPENSEARCH_SSL_VERIFY=false` against OpenSearch's demo certificates; don't do that in production.
- The package has no image of its own. The run built one: `uv pip install --system
  opensearch-mcp-server-py==0.12.0` on a Python 3.13 image, with `opensearch-mcp-server-py` as the
  entrypoint.

## OpenSearch

The `jwt` authentication domain in `config.yml` (OpenSearch Security):

```yaml
jwt_auth_domain:
  http_enabled: true
  transport_enabled: false
  order: 0
  http_authenticator:
    type: jwt
    challenge: false
    config:
      jwks_uri: "https://mcp.example.com/.well-known/jwks.json"
      jwt_header: "Authorization"
      jwt_clock_skew_tolerance_seconds: 30
      required_issuer: "https://mcp.example.com"
      required_audience: "http://opensearch-mcp:9900/mcp"
      subject_key: sub
      roles_key: roles
  authentication_backend:
    type: noop
```

A role and its mapping from the IdP role (`roles.yml`, `roles_mapping.yml`):

```yaml
logs_reader:
  cluster_permissions:
    - cluster_composite_ops_ro
    - cluster:monitor/main
  index_permissions:
    - index_patterns: ["logs"]
      allowed_actions: ["read", "indices:admin/mappings/get", "indices:monitor/*"]
---
logs_reader:
  backend_roles:
    - "logs-reader"
```

- **`jwks_uri`** works since OpenSearch 3.3. Pick the keys' source as
  [Point the upstream at the public keys](../identity-assertion.md#2-point-the-upstream-at-the-public-keys)
  says: the public https JWKS, or a pinned key (`signing_key`, the public key as PEM; not run). The internal listener's JWKS is plain http: use it only on the same host or pod. It answers
  only a `Host` that is an IP address, `localhost` or a name in `BYWARD_ALLOWED_HOSTS`. A
  `jwks_uri` such as `http://byward:9190/…` gets `421 Misdirected Request`, and OpenSearch then
  refuses every assertion until the name is in `BYWARD_ALLOWED_HOSTS`.
- **The assertion as OpenSearch sees it:** `alg` ES256, `typ` `at+jwt` and a `kid`. OpenSearch
  3.10.1 accepted all three with no extra setting.
- **`required_issuer`** is byward's public origin, without the `/mcp` path. **`required_audience`**
  is `BYWARD_UPSTREAM_URL` exactly as set.
- **`roles_key: roles`** gives OpenSearch the user's IdP roles as backend roles; `roles_mapping.yml`
  maps them to OpenSearch roles.
- **`cluster:monitor/main`:** before each tool, the MCP server reads the OpenSearch version (`GET
  /`). Without that permission, the check fails and the server treats every tool as supported for
  the version, so the tool runs anyway, but the audit log records a missing privilege on every
  call.
- **The 403 text reaches the client.** OpenSearch's 403 names the user's `sub` and backend roles,
  and the MCP server returns it as the tool's error, so the client sees the user's IdP roles.

## The assertion's 60 seconds

byward mints a new assertion for each request to the MCP server, so each tool call gets one that
lives 60 seconds ([identity assertion](../../reference/identity-assertion.md)). OpenSearch checks
`exp` on each request, with `jwt_clock_skew_tolerance_seconds` (30 above) on top. In the run, an
assertion replayed straight to OpenSearch was accepted 15 seconds after its `exp` and refused 35
seconds after it.

A tool call makes its OpenSearch requests within milliseconds of each other, so 60 seconds is
plenty. OpenSearch authenticates each request when it arrives, so only a tool call that sends a new
request more than 60 seconds plus the skew after it began would get a 401.

## Amazon OpenSearch Service

**Not verified.** Amazon OpenSearch Service documents
[JWT authentication](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/JSON-Web-tokens.html)
from OpenSearch 2.11, and a JWKS URL (`JwksUrl`) from 3.3, with RSA and ECDSA keys and `SubjectKey`
and `RolesKey`. Read on 2026-12-04, the page names no setting for a required issuer or audience.
Without an audience check, an assertion byward minted for another upstream would also be accepted. Its
domain access policy must also let JWT users in. OpenSearch Serverless is not mentioned.

## How this was verified

On 2026-12-04, on one machine:

| Part | Version | How it ran |
|---|---|---|
| OpenSearch | 3.10.1 (`opensearchproject/opensearch`) | Docker, single node, the demo TLS certificates, the `jwt` domain above with `jwks_uri: http://byward:9190/.well-known/jwks.json`, and audit logging of `AUTHENTICATED` and `GRANTED_PRIVILEGES` |
| opensearch-mcp-server-py | 0.12.0 (MCP Python SDK 2.3.0) | Docker, with the settings above and `OPENSEARCH_SSL_VERIFY=false` |
| Keycloak | 26.8.2 | Docker, `start-dev` with https on a test CA |
| byward | `main` | Docker, on the same network, with `--dev` (public URL `http://localhost:…/mcp`) and `BYWARD_ALLOWED_HOSTS=byward` for the JWKS fetch |

The Keycloak realm had a realm-role mapper named `roles` on byward's client ([OIDC](../oidc.md)).
User A had the realm role `logs-reader`; user B had none that OpenSearch maps. The index `logs`
held three documents. A scripted MCP client registered with byward, signed in as each user through
byward's consent page and Keycloak's login, and called all nine tools the server lists:

1. As A, `SearchIndexTool`, `CountTool`, `MsearchTool`, `IndexMappingTool` and
   `GenericOpenSearchApiTool` (`GET /logs/_search`) returned results from `logs`. `ExplainTool`
   reached OpenSearch and got its 404 for a missing document. `ListIndexTool`, `ClusterHealthTool`
   and `GetShardsTool` got OpenSearch's 403, because the role grants neither `indices:admin/get` nor
   cluster monitoring. Every tool reached OpenSearch as A: none got a 401.
2. As B, every tool got OpenSearch's 403, such as "no permissions for [indices:data/read/search]",
   returned as a tool error.
3. OpenSearch's audit log (`security-auditlog-*`) recorded both users by their `sub`:
   `AUTHENTICATED` and `GRANTED_PRIVILEGES` for A's reads, `AUTHENTICATED` and `MISSING_PRIVILEGES`
   for each of B's calls.
4. The header and lifetime results are in [byward](#byward) and
   [The assertion's 60 seconds](#the-assertions-60-seconds). The other host in the strip check was
   a small server on the Docker network that logged each request's header names and the
   assertion's claims.
