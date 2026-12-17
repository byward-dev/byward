# HTTP endpoints

Every route byward serves, read from the code. `TestTheEndpointsReferenceListsEveryRoute`
(`internal/server`) compares the table below with the routes the server registers, so a route that
is added or removed fails the test until this page changes. The Listener and Methods columns are
generated too: the test asks both listeners for each route, and reads its methods from the `Allow`
of the `405` a method it does not take gets.

- **Two listeners:** the public one (`BYWARD_LISTEN`, the address users and MCP clients reach) and
  the internal one (`BYWARD_INTERNAL_LISTEN`, default `127.0.0.1:9090`, empty to turn it off), for
  health, metrics, the JWKS and the names doctor reads ([observability](observability.md)).
- **`{path}`** is the path of `BYWARD_PUBLIC_URL`, for example `/mcp`; with a resources file
  (`BYWARD_RESOURCES_FILE`), each resource's `path`, one MCP endpoint and one path-inserted metadata
  document per resource ([ADR-0035](../adr/0035-several-protected-resources.md)). **`{idp}`** is the
  identity provider's name (`BYWARD_IDP`).
- **Without authentication** (`BYWARD_INSECURE_NO_AUTH`), only the MCP endpoint and the internal
  listener exist: no OAuth route, no metadata and no JWKS ([ADR-0027](../adr/0027-insecure-no-auth.md)).
- **Rate limits** apply per client address to `/authorize`, `/consent`, `/callback/{idp}`,
  `/token`, `/revoke` and `/register` ([rate limits](rate-limits.md)). The MCP endpoint is never
  rate-limited, only capped in flight. Metadata, the JWKS, the stylesheet and the internal routes are
  not limited.
- **Every public route** sits behind the Host check, so a request for any other host is refused
  ([ADR-0018](../adr/0018-hardening.md) §1–2). A method a route does not take gets `405` with `Allow`.

## Routes

| Route | Listener | Methods | What it does | Notes |
|---|---|---|---|---|
| `GET /.well-known/jwks-ml-dsa.json` | public and internal | GET, HEAD | The ML-DSA public keys of the identity assertion (`kty` `AKP`), apart from the EC keys | Only while an ML-DSA key is in the assertion key directory. `jwks_uri` names it while an ML-DSA key signs. No authentication. [ADR-0016](../adr/0016-identity-propagation.md) §3; [identity assertion](identity-assertion.md) |
| `GET /.well-known/jwks.json` | public and internal | GET, HEAD | The public keys of the identity assertion, for an upstream to verify it | Only with an HTTP upstream (a stdio upstream gets no assertion). No authentication. [ADR-0016](../adr/0016-identity-propagation.md) §3; [identity assertion](identity-assertion.md) |
| `/.well-known/oauth-authorization-server` | public | GET, HEAD, OPTIONS | Authorization server metadata | RFC 8414. No authentication; CORS for browser clients; cached 1 h. [ADR-0013](../adr/0013-discovery-and-errors.md) |
| `/.well-known/oauth-protected-resource` | public | GET, HEAD, OPTIONS | Protected resource metadata, at the root | RFC 9728. No authentication; CORS; cached 1 h. With a resources file, 404: no one resource owns it (ADR-0035 §5). [ADR-0013](../adr/0013-discovery-and-errors.md) |
| `/.well-known/oauth-protected-resource{path}` | public | GET, HEAD, OPTIONS | The same document, path-inserted for the MCP endpoint | RFC 9728 §3.1. As the root one |
| `/.well-known/openid-configuration` | public | GET, HEAD, OPTIONS | The authorization server metadata again, at the OpenID discovery path | OpenID Connect Discovery 1.0, for clients that look there. As above |
| `/assets/page.css` | public | GET, HEAD | The stylesheet of byward's own pages (consent, errors) | No authentication. [ADR-0010](../adr/0010-consent-screen.md) |
| `/authorize` | public | GET | Starts a sign-in: checks the client and its redirect URI, shows the consent page or goes straight to the IdP | OAuth 2.1 authorization endpoint, PKCE required. Rate-limited. [ADR-0009](../adr/0009-redirect-uri-policy.md), [ADR-0010](../adr/0010-consent-screen.md) |
| `/callback/{idp}` | public | GET, HEAD | The IdP's redirect back: redeems the IdP's code and gives the MCP client its authorization code | Rate-limited. [ADR-0011](../adr/0011-idp-adapters.md) |
| `/consent` | public | POST | The consent page's answer (allow or deny) | Body up to 16 KiB; only from byward's own page. Rate-limited. [ADR-0010](../adr/0010-consent-screen.md) |
| `GET /doctor/hidden-names` | internal | GET, HEAD | The tools, prompts and resources this replica's gateway resources hid for their names since it started, each once and up to 1,000, as JSON (`names`: `kind`, `resource`, `upstream`, `name` as the log shows it; `dropped`: how many more), for `byward doctor`. An empty list without a gateway resource. No authentication | [ADR-0036](../adr/0036-resource-modes.md) §6; [commands](commands.md#byward-doctor) |
| `GET /doctor/unserved-names` | internal | GET, HEAD | For each gateway upstream and kind with a rule that allows names exactly, as JSON (`upstreams`: `resource`, `upstream`, `kind`; `listed`: whether this replica has seen a list of the kind since it started; `allowed`: the names the rules allow exactly; `unserved`: those no list has held), each name as the log shows it, for `byward doctor`. Only names the configuration gives, never one an upstream sent. An empty list without such a rule. No authentication | [ADR-0036](../adr/0036-resource-modes.md) §24; [commands](commands.md#byward-doctor) |
| `GET /livez` | internal | GET, HEAD | Liveness: 200 while the process serves | [ADR-0021](../adr/0021-observability.md); [observability](observability.md) |
| `GET /metrics` | internal | GET, HEAD | Prometheus metrics | [ADR-0021](../adr/0021-observability.md); [metrics](observability.md#metrics) |
| `GET /readyz` | internal | GET, HEAD | Readiness: 503 while the store or another check fails, and while byward drains at shutdown | [ADR-0021](../adr/0021-observability.md); [observability](observability.md) |
| `/register` | public | POST, OPTIONS | Dynamic Client Registration | RFC 7591. Only with `BYWARD_DCR` (on by default). Body up to 64 KiB; CORS. Rate-limited. [ADR-0008](../adr/0008-client-registration.md); [DCR](../how-to/dcr.md) |
| `/revoke` | public | POST, OPTIONS | Token revocation: ends the grant behind a refresh or access token | RFC 7009. Client authentication as the client registered. Body up to 64 KiB; CORS. Rate-limited. [ADR-0006](../adr/0006-token-model.md) |
| `/token` | public | POST, OPTIONS | Issues access and refresh tokens: an authorization code, or a refresh token, for tokens | OAuth 2.1 token endpoint. Client authentication as the client registered. Body up to 64 KiB; CORS. Rate-limited. [ADR-0006](../adr/0006-token-model.md) |
| `{path}` | public | GET, POST, DELETE | The MCP endpoint: each request is relayed to the upstream, HTTP or stdio, without the client's token | Needs a byward access token (`Authorization: Bearer`), or with `BYWARD_APP_TOKENS=entra` an Entra app-only token ([app tokens](../how-to/app-tokens.md)), else 401 with the challenge (RFC 9728 §5.1). OPTIONS only as a CORS preflight from an allowed origin (`BYWARD_ALLOWED_ORIGINS`). Origin check, a body cap and in-flight caps; never rate-limited. [ADR-0003](../adr/0003-upstream-kinds.md), [ADR-0004](../adr/0004-spec-revisions-pass-through.md) |
