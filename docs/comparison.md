# byward compared with MCP proxies and gateways

When byward fits, when another tool fits better, and how byward compares with the MCP proxies and
gateways you are likely to meet.

byward handles sign-in and access, not everything an MCP gateway can do: it has no policy language, no
rate limiting of MCP traffic, and no vault of third-party credentials. One byward can front several MCP
servers, each at its own URL with its own sign-in and consent
([several MCP servers](how-to/several-resources.md), since v0.7), or merged behind one URL with
allow lists of tools by role or group ([gateway mode](how-to/gateway.md), since v0.9). byward
authenticates and gates access; beyond those allow lists, your MCP server decides what each user may do.
It is pre-1.0, with no independent security audit yet ([security posture](security-posture.md)).

> **Last checked:** the other products on **2026-12-07**, each against its release named in the
> [versions table](#versions-and-licences); byward on **2026-12-28**, against `main`.
> Products change quickly. If a cell is wrong or out of date, open an
> [issue](https://github.com/byward-dev/byward/issues/new) or a pull request with the source, a
> file and line at a release tag or a documentation page and section, and we will correct it.

**How to read this page.** Every claim about another product was read in that product's code at
its release tag, or in its official documentation. The [sources](#sources) below give the file and
lines, or the page and section, for each one. **(run)** marks results seen in a live run.
"Not verified" means neither the code nor the documentation settled it; it is not a "no". The
cells describe what each product does, for MCP clients such as Claude, ChatGPT and VS Code that
connect over HTTP with OAuth. byward's cells describe `main`; what came in v0.7 or v0.9 is marked
"since v0.7" or "since v0.9" ([upgrade guide](how-to/upgrade.md)).

## When to use byward

| Your situation | What fits |
|---|---|
| One MCP server, HTTP or stdio. Users on claude.ai, ChatGPT, VS Code, Cursor or Claude Code. Entra ID or another OpenID Connect IdP. IdP tokens kept on the server. | **byward alone.** It is the authorization server the clients sign in to, so they need no IdP support for CIMD or DCR. See the [README](../README.md#how-it-works). |
| Several MCP servers, each its own trust boundary: its own URL, consent and access rules, and its own per-user token where it needs one (On-Behalf-Of on Entra, token exchange on Keycloak, Auth0 and some other IdPs; not Google or Okta). | **byward alone, with a resources file** (since v0.7): each server is its own protected resource, and a token for one is refused at the others. See [several MCP servers](how-to/several-resources.md). |
| Several MCP servers behind one URL, as one server with one tool list, with allow lists of tools by role or group, and a per-user token for each server where it needs one (same IdPs as above). | **byward alone, in gateway mode** (since v0.9): one sign-in and one consent, prefixed names, and each server gets only its own token. A server with no rules of its own shows all its tools to everyone the access gate admits. Check [what it leaves out](#what-byward-does-not-do) first. See [gateway mode](how-to/gateway.md). |
| The same, but you need a gateway's own features too, such as a policy language. | **byward in front of a gateway.** byward signs the user in and exchanges the user's token for one whose audience is the gateway. The gateway exchanges that token again for each server's audience. Verified on Keycloak and Entra with agentgateway 1.8.1 ([#854](https://github.com/byward-dev/byward/issues/854)); see [agentgateway behind byward](how-to/behind-byward/agentgateway.md). Without per-user tokens, for tool search: mcpproxy-go behind byward ([how-to](how-to/behind-byward/mcpproxy.md)). |
| A policy language, or platform features (admin UI, Kubernetes controller, LLM gateway), from a gateway your MCP clients can sign in to ([how each one signs clients in](#signing-clients-in)). | **A gateway alone.** |
| A policy language, rate limiting of MCP traffic, or a vault of per-user credentials for third-party services, from byward itself. | **Not byward.** These are permanent non-goals ([ADR-0001](adr/0001-scope-auth-only-proxy-entra-first-class.md), Decision 4 as amended). |

## Comparison

Two tables, one for how MCP clients sign in and one for what reaches the MCP servers. The products
are in the order of the [versions table](#versions-and-licences). Auth-only peers are the open-source
proxies that front MCP servers one by one, without merging them, and have had a release since 2026-09-08.

For the other products, a bare "Yes" under Aggregation means that what is merged was not compared, and
a cell under Access control that says nothing about tools means that this was not checked.

### Signing clients in

| Product | Who issues the client's token | CIMD / DCR | Refresh tokens | Consent and revocation | Access control |
|---|---|---|---|---|---|
| **byward** | byward, as its own OAuth 2.1 authorization server. Headless apps may use Entra's own app-only tokens (off by default) | Both, own registry; static clients too | The client holds byward's, rotated with reuse detection. The IdP's stays in byward, encrypted | Consent page per client. `/revoke` (RFC 7009), `revoke-user`, `revoke-all`, client deny list | Gate on tenant, app roles, groups, verified email domain or Workspace domain, at sign-in and every refresh; with several protected resources, each may narrow it with rules of its own (since v0.7). In gateway mode, allow lists of tools, prompts and resources by role, group or app, checked on each request against the roles and groups of the last sign-in or refresh (since v0.9); none in direct mode. No policy language |
| **agentgateway** | The IdP; agentgateway validates its JWTs and proxies its metadata | No CIMD of its own (the IdP's passes through). DCR proxied to the IdP, or a fixed answer with one shared client ID when `clientId` is set | The client holds the IdP's | The IdP's; none of its own | CEL rules on token claims, per request, per tool, prompt or resource |
| **LiteLLM** | A LiteLLM key; or LiteLLM's own authorization server for its aggregate `/mcp`; or an IdP JWT (enterprise licence) | No CIMD. DCR of its own, stateless | Its own, rotated. Stores per-user upstream tokens, encrypted | Sign-in, then a consent page per server. `/revoke` (RFC 7009) | Keys, teams, organizations; per-key servers and tools |
| **IBM ContextForge** | The IdP, or ContextForge's own JWTs (session or API tokens) | None inbound (its DCR is toward upstream servers) | The client holds the IdP's | No consent page found. Revokes its own API tokens; no RFC 7009 endpoint found | Roles, teams, visibility, token scopes |
| **Pomerium** | Pomerium, as its own authorization server (MCP support marked experimental) | CIMD with a domain allowlist; DCR off by default | The client holds Pomerium's, rotated. Stores the IdP's | No consent page found. `revocation_endpoint` advertised; no handler for it found in its MCP code | PPL policy per route, per request; `mcp_tool` per tool |
| **mcpproxy-go** | Its own authorization server (experimental, off by default, loopback only, personal edition), or agent tokens (server edition) | DCR, own registry. No CIMD | Its own, rotated | An administrator approves each sign-in. Revokes per login; no RFC 7009 endpoint | Agent tokens with allowed servers and tool tiers; IdP groups (server edition) |
| **Obot** | Obot, as its own authorization server | Both, own registry | The client holds Obot's. The IdP session is refreshed server-side | Consent page per client. No RFC 7009 endpoint | Email domain, users and groups at sign-in; per server and per tool by users and groups |
| **Microsoft MCP Gateway** | The IdP (Entra) | None; clients are pre-authorized on the Entra app | The client holds Entra's | Entra's; none of its own | Entra app roles per adapter and per tool |
| **Docker MCP Gateway** | A static shared bearer (`MCP_GATEWAY_AUTH_TOKEN`, or one the gateway generates) | None inbound | None inbound | None inbound | The bearer, a localhost `Origin` check, server and tool allowlists; one local user |
| **Cloudflare MCP server portals** | Cloudflare Access, as its own OAuth authorization server | DCR. CIMD not verified | Its own; policies re-checked at each refresh | Consent page not verified. Sign-out revokes the portal's grants | Access policies per server; tools on or off per portal |
| **Azure API Management** | The IdP (Entra ID or another, by a JWT validation policy), or a subscription key | Not documented for MCP: not verified | The client holds the IdP's | No consent page documented. Own revocation not verified | Policies per MCP server, for all its tools; no per-tool policy |
| **sigbit/mcp-auth-proxy** (auth-only peer) | Its own authorization server | DCR. No CIMD found | Its own, stored server-side. The IdP's not kept | Consent page on every authorization. No revocation endpoint | Allowlists of users, Google Workspaces, GitHub organizations, OIDC attributes |
| **babs/mcp-auth-proxy** (auth-only peer) | Its own authorization server, opaque sealed tokens | Both; CIMD with a host allowlist | Its own, sealed. The IdP's kept, sealed in the proxy's, only in forwarding mode | Consent page. No RFC 7009 endpoint; revokes everything issued before a time | Allowed groups; an email marked unverified is refused |

### Toward the MCP servers

| Product | Per-user downstream token for each server | Identity passed to the MCP server | stdio, per user, isolation | Aggregation |
|---|---|---|---|---|
| **byward** | One per sign-in for each HTTP upstream; a stdio process gets that of the sign-in it served last: Entra On-Behalf-Of or RFC 8693 token exchange (not with Google or Okta). Several upstreams since v0.7, each with its own audience and scopes: as separate protected resources ([several MCP servers](how-to/several-resources.md)), or behind one URL in [gateway mode](how-to/gateway.md) (since v0.9) | Signed identity assertion to an HTTP upstream (JWT, `aud` = the upstream); a stdio upstream gets the user in its environment; plain headers opt-in; the client's token never | Yes: one process per MCP session (MCP 2025-11-25) or per user (2026-07-28); in gateway mode, one or a few per user for each upstream. Never shared between users. Landlock isolation by default where the kernel has it (Linux 5.13 or later), since v0.7 | Yes, in [gateway mode](how-to/gateway.md) (since v0.9): tools, prompts and resources under prefixed names, with [parts of MCP left out](#what-byward-does-not-do) |
| **agentgateway** | RFC 8693 or RFC 7523 exchange per target; ID-JAG. Entra On-Behalf-Of behind byward (run) | The exchanged token, passthrough of the client's token, or a CEL-computed value. Other inbound headers go to every target | Yes, one process per MCP session; no isolation found | Yes |
| **LiteLLM** | RFC 8693, Entra On-Behalf-Of, ID-JAG, stored per-user OAuth, per-user API key | The exchanged or stored token, passthrough, or a signed JWT (optional guardrail) | Yes, off by default; one process per call; no isolation found | Yes |
| **IBM ContextForge** | RFC 8693 per gateway; stored per-user OAuth | The exchanged or stored token, or a separate `X-Upstream-Authorization` header passed on as `Authorization`; user headers off by default, optionally signed (HS256) | Not as a gateway backend; a separate bridge shares one process | Yes |
| **Pomerium** | Stored per-user OAuth per upstream; no exchange | The stored upstream token; a signed identity header with `pass_identity_headers` | No | No: one MCP server per route |
| **mcpproxy-go** | None (per-user credentials are a draft spec) | None authenticated; listed client headers on `tools/call` only | Yes, one shared process per server; Docker, Landlock sandbox or none (default none) | Yes |
| **Obot** | Stored per-user OAuth; per-user headers; no exchange | The stored token; unsigned user headers, opt-in | Yes, shared or one per user; containers or Kubernetes pods | Yes |
| **Microsoft MCP Gateway** | None | Unsigned `X-Mcp-UserId` and `X-Mcp-Roles`; the client's token is stripped | Through a sample image, one Kubernetes deployment per adapter, shared by its users | Yes, for tools |
| **Docker MCP Gateway** | None: one local user's stored OAuth token per server | None | Yes, in containers; one per server and session when long-lived | Yes |
| **Cloudflare MCP server portals** | Stored per-user OAuth per server, or an admin credential | The per-user upstream token | No: remote HTTP servers only | Yes, up to 120 servers |
| **Azure API Management** | Stored per-user OAuth (credential manager). On-Behalf-Of not in the MCP docs: not verified | Set by policy; request headers forwarded with some exclusions | No: remote servers only | Not verified |
| **sigbit/mcp-auth-proxy** | None | Claims as headers; optional forwarding of its own token | Yes, one process shared by all users; no isolation found | No |
| **babs/mcp-auth-proxy** | None; optional forwarding of the user's IdP access token | `X-User-Sub`, `X-User-Email`, `X-User-Groups`; the client's token is stripped | No: HTTP only | No |

### Versions and licences

| Product | Licence | Version | Released |
|---|---|---|---|
| byward | Apache-2.0 | v0.10.0, and `main` | 2027-01-01 |
| agentgateway | Apache-2.0 | v1.8.1 | 2026-12-01 |
| LiteLLM | MIT, except `litellm/enterprise/` (own licence) | v1.112.2 | 2026-12-04 |
| IBM ContextForge | Apache-2.0 | v1.1.2 | 2026-11-25 |
| Pomerium | Apache-2.0 | v0.34.2 | 2026-11-25 |
| mcpproxy-go | MIT | v0.77.0 | 2026-12-07 |
| Obot | MIT | v0.29.0 | 2026-12-04 |
| Microsoft MCP Gateway | MIT | v1.0.1 | 2026-11-16 |
| Docker MCP Gateway | MIT | v0.44.3 (pre-release) | 2026-10-26 |
| Cloudflare MCP server portals | Proprietary service | docs modified 2026-11-05 (portals) and 2026-11-03 (managed OAuth) | — |
| Azure API Management | Proprietary service | docs dated 2026-09-11 (MCP), 2026-04-28 (exposing servers) and 2026-04-10 (credential manager) | — |
| sigbit/mcp-auth-proxy | MIT | v2.11.1 | 2026-12-02 |
| babs/mcp-auth-proxy | Apache-2.0 | v2.5.0 | 2026-12-02 |

**Libraries.** Three maintained libraries build the same kind of authorization server into your own
MCP server, rather than standing in front of it: FastMCP's `OAuthProxy` (Python, Apache-2.0, v4.2.7,
2026-12-04), `cloudflare/workers-oauth-provider` (Cloudflare Workers, MIT, v1.4.0, 2026-11-25) and
`giantswarm/mcp-oauth` (Go, Apache-2.0, v1.28.0, 2026-12-07). Not compared cell by cell here.

**Left out:** Stacklok ToolHive (a platform with a gateway and a Kubernetes operator, not compared
here), oauth2-proxy (no MCP support at v7.15.6), and `tigrisdata/mcp-oidc-provider` (deprecated: its README at v2.1.3 says
it is no longer maintained).

## What byward does not do

What others do and byward does not. The first three are out of scope by design
([ADR-0001](adr/0001-scope-auth-only-proxy-entra-first-class.md)); the last two are current limits:

- **A policy language.** byward decides who may sign in, at sign-in and at every refresh
  ([access gate](how-to/access-gate.md)). In gateway mode it also decides which tools, prompts and
  resources a caller may use, by plain allow lists: exact names, named sets of them, or all. Rules with conditions, such as
  agentgateway's CEL or Pomerium's PPL, need a gateway, or the MCP server itself. In direct
  mode, one server at its own URL, byward has no tool rules; to give a single server some, run it in
  gateway mode as the only upstream.
- **A per-user OAuth connection to each server.** byward makes downstream tokens only from the
  user's IdP token, by On-Behalf-Of or token exchange, one per sign-in for each upstream. Pomerium,
  Obot, LiteLLM, ContextForge, Cloudflare and Azure API Management store a per-user OAuth
  connection to each server.
- **Platform features**: admin UI, Kubernetes controller, server catalogue, LLM gateway, guardrails,
  rate limiting of MCP traffic.
- **stdio across replicas.** byward runs stdio processes on one replica only
  ([stdio upstream](how-to/stdio-upstream.md)); several replicas need HTTP upstreams and PostgreSQL.
- **Parts of MCP in gateway mode.** Not served: resource templates (the list is empty), resource
  subscriptions, argument completion, log levels, and sampling and roots, except from a 2026-07-28 server to a 2026-07-28 client. Progress and log notifications
  during a call are not passed on. Some servers' list-change notices are not heard, so the client sees
  the change only when it lists again, and some servers' questions to the user never reach the client
  ([gateway mode](how-to/gateway.md), its first section and [known gaps](how-to/gateway.md#known-gaps)).
  Direct mode passes these through; for a stdio server, log messages and requests to the client only
  when byward can tell which client stream they belong to.

## Sources

Each line gives the product's code at its release tag (paths relative to the base), or its
documentation page and section. Every claim is **(source)** unless marked **(run)**.

### byward

- Own authorization server, CIMD, DCR, static clients, consent, no token passthrough:
  [README, How it works](../README.md#how-it-works); [security invariants](security-posture.md#security-invariants) 1, 5, 7, 8;
  [CIMD](how-to/cimd.md), [DCR](how-to/dcr.md), [ADR-0010](adr/0010-consent-screen.md).
- Refresh tokens and revocation: [token model](security-posture.md#token-model);
  [revoke access](how-to/revoke-access.md).
- Access gate: [access gate](how-to/access-gate.md).
- App-only tokens: [app-only tokens](how-to/app-tokens.md).
- Downstream tokens: [On-Behalf-Of and token exchange](how-to/downstream-apis.md).
- Gateway mode, tool permissions: [gateway mode](how-to/gateway.md);
  [security invariants](security-posture.md#security-invariants) 22, 24 and 26;
  [ADR-0036](adr/0036-resource-modes.md).
- Identity: [identity assertion](how-to/identity-assertion.md), [plain identity headers](how-to/plain-identity-headers.md).
- stdio: [stdio upstream](how-to/stdio-upstream.md), sections 1 and 7; isolation since v0.7
  ([upgrade guide](how-to/upgrade.md#v07-stdio-isolation-by-default)).
- Scope: [ADR-0001](adr/0001-scope-auth-only-proxy-entra-first-class.md).
- Chain through a gateway: [#854](https://github.com/byward-dev/byward/issues/854), runs on Keycloak
  26.8.2 and on Entra ID, 2026-12-07 **(run)**.

### agentgateway v1.8.1

Base: <https://github.com/agentgateway/agentgateway/tree/v1.8.1/crates/agentgateway/src>. Docs:
<https://agentgateway.dev/docs/standalone/latest/> (the 1.8 docs).

- Resource server, metadata proxy: `mcp/auth.rs:28-61`, `211-245`, `353-445`; docs "MCP authentication", sections
  "Authorization Server Proxy" and "Resource Server Only".
- DCR: fixed answer with `clientId` `mcp/auth.rs:581-582`, `811-845`; proxied `594-660`; Entra
  without `clientId` refused `588-593`. CIMD: no code of its own; other metadata fields pass through
  `mcp/auth.rs:456-560`.
- Refresh tokens relayed from Entra: `mcp/auth.rs:703-762`. No consent or revocation in `mcp/`.
- Authorization: `mcp/rbac.rs:14-15`; docs "MCP authorization".
- Backend auth: `http/auth/mod.rs:71-107`; `http/auth/oauth/mod.rs:39`, `426`. Passthrough
  `http/auth/mod.rs:73-78`. Inbound headers copied to every target `mcp/upstream/mod.rs:86-118`.
  The MCP-auth token is removed by default `types/agent.rs:3293`.
- stdio: `mcp/upstream/mod.rs:763-788` (start), `617-626` (reused within a session).
- Multiplexing: `mcp/upstream/mod.rs:554-560`.
- Entra On-Behalf-Of per target behind byward: **(run)**, [#854](https://github.com/byward-dev/byward/issues/854).

### LiteLLM v1.112.2

Base: <https://github.com/BerriAI/litellm/tree/v1.112.2/litellm>. Docs: <https://docs.litellm.ai/docs/mcp>.

- Own authorization server for the aggregate `/mcp`: `proxy/mcp_server/gateway_dcr_flow.py:1-36`;
  metadata `proxy/mcp_server/discoverable_endpoints.py:3209-3271` (no CIMD field); stateless DCR
  `gateway_dcr_flow.py:6-11`, `512-534`.
- IdP JWT admission needs the enterprise licence: `proxy/mcp_server/auth/user_api_key_auth_mcp.py:304-310`.
- Own refresh tokens: `proxy/mcp_server/outbound_credentials/session_token.py:1-24`. Stored user
  credentials, encrypted: `proxy/mcp_server/db.py:1636-1652`.
- Consent per server `gateway_dcr_flow.py:12-23`; `/revoke` `discoverable_endpoints.py:2642-2652`.
- Access control: docs "Overview", "Control MCP Access for End Users"; per-key servers and tools
  `proxy/mcp_server/AGENTS.md:87-91`.
- Downstream modes: `types/mcp.py:41-53`; `proxy/mcp_server/outbound_credentials/types.py:74-86`,
  `292-313` (`entra_obo`), `360-381` (ID-JAG). Passthrough `outbound_credentials/resolver.py:212-222`.
  Signed JWT guardrail `proxy/guardrails/guardrail_hooks/mcp_jwt_signer/mcp_jwt_signer.py:1-5`.
- stdio: gate `proxy/mcp_server/stdio_gate.py:7-15`; per operation `mcp_client/client.py:861-879`,
  never persistent `proxy/mcp_server/mcp_server_manager.py:6722-6727`.
- Licence: `LICENSE:1-6` in the repository root.

### IBM ContextForge v1.1.2

Base: <https://github.com/IBM/mcp-context-forge/tree/v1.1.2>.

- Token issuers: `mcpgateway/transports/streamablehttp_transport.py:6637-6652`;
  `docs/docs/manage/sso.md:604-633`; `docs/docs/manage/rbac.md` "Token Types and Use Cases".
- No inbound authorization server: `mcpgateway/routers/oauth_router.py` (per-gateway routes); DCR
  toward upstreams `docs/docs/manage/dcr.md:3-13`.
- Upstream tokens stored per gateway and user: `mcpgateway/services/token_storage_service.py:241-253`.
- Own API token revocation: `mcpgateway/routers/tokens.py:544-560`, `724-735`.
- Access control: `docs/docs/manage/rbac.md` "Token Scoping Model", "Visibility Levels".
- Token exchange: `mcpgateway/services/oauth_manager.py:283-310`; `mcpgateway/services/tool_service.py:4710`.
- Identity headers: `docs/docs/manage/identity-propagation.md:38-73`, `121-137`. Passthrough:
  `docs/docs/faq/index.md:160-180`.
- stdio: `mcpgateway/schemas.py:3791-3813`; bridge `docs/docs/using/mcpgateway-translate.md:198-219`.
- Virtual servers: `README.md:309`.

### Pomerium v0.34.2

Base: <https://github.com/pomerium/pomerium/tree/v0.34.2>. Docs:
<https://www.pomerium.com/docs/capabilities/mcp>.

- Own authorization server: `internal/mcp/DESIGN.md:27-29`, `75-77`; `internal/mcp/handler_metadata.go:147-178`.
  Experimental: `config/policy.go:204`, `220`.
- CIMD `internal/mcp/handler_authorization.go:352-370`, `handler_metadata.go:171`, allowlist
  `internal/mcp/client_id_metadata.go:173-180` and `internal/mcp/domain_matcher.go`; docs reference, "Allowed Client ID Domains"; DCR off by
  default `config/runtime_flags.go:38-40`.
- Refresh tokens: `internal/mcp/handler_token.go:291-313`; `DESIGN.md` "Downstream Token Refresh Lifecycle".
- Revocation: advertised `handler_metadata.go:169-170`; routes `internal/mcp/handler.go:166-174`.
- Policy: `pkg/policy/criteria/mcp_tool.go:19`, `69-74`.
- Upstream OAuth and token injection: `DESIGN.md` "Upstream Auth Modes", "Storage Model", "Request
  Path: Token Injection"; docs "MCP + Upstream OAuth". Signed identity header: `config/policy.go:156-162`.
- One MCP server per route: `config/policy.go:43-44` (the route's `to`), `220-246`.

### mcpproxy-go v0.77.0

Base: <https://github.com/smart-mcp-proxy/mcpproxy-go/tree/v0.77.0>.

- Own authorization server, DCR, refresh tokens, consent, revocation:
  `docs/features/client-oauth-login.md:12-31`, `55`, `64-71`, `78-125`, `150-186`;
  `internal/mcplogin/metadata.go:14-25`.
- Server edition tokens and access: `docs/development/server-edition-multiuser-auth.md:182`, `202-204`;
  `docs/features/agent-tokens.md:164-170`.
- No per-user downstream token: `docs/features/auth-broker.md:12`, `26`;
  `specs/129-per-user-upstream-credentials/spec.md:5` (Draft).
- Header forwarding and shared sessions: `docs/configuration/upstream-servers.md:450-459`.
- Isolation: `docs/features/docker-isolation.md:33-53`; `docs/features/sandbox-isolation.md:18-24`.
- Behind byward: [mcpproxy-go behind byward](how-to/behind-byward/mcpproxy.md) (v0.76.0, **run**).

### Obot v0.29.0

Base: <https://github.com/obot-platform/obot/tree/v0.29.0>.

- Own authorization server, refresh tokens, consent: `docs/docs/concepts/architecture.md:22-55`;
  `pkg/services/config.go:1234-1248`; `pkg/api/handlers/mcpgateway/oauth/handler.go:57-91`.
- IdP session refresh: `docs/docs/configuration/auth-providers.md:429`, `472`.
- Access control: `auth-providers.md:160-166`, `279`, `321`; `docs/docs/mcp-gateway/access.md:5-45`.
- Upstream credentials: `architecture.md:42-49`, `72-75`; `docs/docs/security/credentials.md:79-90`.
- Identity headers: `docs/docs/mcp-gateway/server-configuration.md:28-60`.
- stdio and isolation: `docs/docs/concepts/mcp-hosting.md:13-14`, `211-218`;
  `docs/docs/mcp-gateway/server-types.md:98-108`; `docs/docs/security/isolation.md:10-21`.
- Aggregation: `mcp-hosting.md:184-188`.

### Microsoft MCP Gateway v1.0.1

Base: <https://github.com/microsoft/mcp-gateway/tree/v1.0.1>; `S/` is `dotnet/Microsoft.McpGateway.Service/src/`.

- Entra as authorization server: `S/Program.cs:98-117`; pre-authorized clients `README.md:486-494`.
- Access control: `README.md:163-170`; `dotnet/Microsoft.McpGateway.Management/src/Contracts/AdapterData.cs:66`.
- Identity headers and stripping: `S/HttpProxy.cs:40-84`.
- stdio: `sample-servers/mcp-proxy/README.md:11-15`, `36-44`; `AdapterData.cs:28`, `48`.
- Aggregation: `README.md:157-161`, `191-206`. MCP `2026-07-28` clients only: `README.md:5`.

### Docker MCP Gateway v0.44.3

Base: <https://github.com/docker/mcp-gateway/tree/v0.44.3>.

- Shared bearer: `docs/security.md:36-44`; `pkg/gateway/auth.go:36-79`.
- Allowlists: `cmd/docker-mcp/commands/gateway.go:189`, `203`.
- Stored OAuth tokens: `pkg/oauth/mode.go:13-24`; `docs/oauth-ce-mode.md:7-43`; sent per server
  `pkg/mcp/remote.go:88-118`.
- Containers: `pkg/gateway/clientpool.go:71-139`, `324-327`, `518-560`.

### Cloudflare MCP server portals

Docs: [MCP server portals](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/)
(modified 2026-11-05) and [managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
(modified 2026-11-03).

- Own authorization server, DCR, refresh: managed OAuth, "Managed OAuth", "Token format", "Managed
  OAuth settings".
- Revocation: portals, "Sign out of a portal".
- Access: portals, "Add an MCP server" step 7 (a blocked user can still reach a server at its own
  URL), "Manage tools and prompts".
- Per-user upstream OAuth: portals, "Key features", "Create a portal".
- Remote HTTP only, 120 servers: portals, "Known limitations".

### Azure API Management

Docs, under <https://learn.microsoft.com/en-us/azure/api-management/>:

- Other identity providers: `mcp-server-overview`, "Govern MCP servers".
- Token validation and header forwarding: `secure-mcp-servers` (2026-09-11), "Token-based
  authentication", "Forward tokens to backend", "Secure outbound access".
- Policies for all tools, remote servers only: `mcp-server-overview` (2026-09-11), "Govern MCP
  servers", "Expose MCP servers in API Management".
- One API or one existing server per MCP server: `export-rest-mcp-server` and
  `expose-existing-mcp-server` (2026-04-28).
- Credential manager: `credentials-overview` (2026-04-10), "Attended (user-delegated) scenario",
  "Security considerations".

### sigbit/mcp-auth-proxy v2.11.1

Base: <https://github.com/sigbit/mcp-auth-proxy/tree/v2.11.1>.

- Authorization server, DCR, refresh tokens, consent: `pkg/idp/idp.go:57-58`, `88-140`, `184-280`,
  `485-628`.
- Allowlists `pkg/mcp-proxy/main.go:56-81`, `244-273`; backend `150-163`; forwarding flag `81`, `312`. Header mapping `pkg/proxy/proxy.go:129-172`.
- stdio: `pkg/backend/proxy.go:36-51`. Scope: `README.md:42-55`.

### babs/mcp-auth-proxy v2.5.0

Base: <https://github.com/babs/mcp-auth-proxy/tree/v2.5.0>.

- Tokens, refresh, forwarding mode: `specs.md:59-90`, `481-523`, `566-600`.
- CIMD and DCR, consent, revocation: `README.md:176-193`, `237-252`; `specs.md:86-88`, `133`.
- Groups and identity headers: `specs.md:131-132`, `392-395`, `545-556`; `proxy/proxy.go:73-79`.
- HTTP upstream only: `README.md:158`.
