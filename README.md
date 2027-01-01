<p align="center"><img src="docs/assets/byward-logo.svg" alt="byward owl logo" width="128" height="128"></p>

# byward

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/byward-dev/byward/badge)](https://scorecard.dev/viewer/?uri=github.com/byward-dev/byward)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17230/badge)](https://www.bestpractices.dev/projects/17230)
[![byward MCP server](https://glama.ai/mcp/servers/byward-dev/byward/badges/score.svg)](https://glama.ai/mcp/servers/byward-dev/byward)

**A sign-in gate for MCP servers.** byward puts any [MCP](https://modelcontextprotocol.io) server,
HTTP or stdio, behind OAuth 2.1 and your identity provider: Microsoft Entra ID first-class, Okta,
Keycloak, Google, Auth0, or any OpenID Connect provider. One Go binary, configured by environment
variables.

> **Latest release: [v0.10.0](https://github.com/byward-dev/byward/releases/tag/v0.10.0).**
> These docs follow `main`; the docs for a release are at its tag ([v0.10.0](https://github.com/byward-dev/byward/tree/v0.10.0/docs)).
> Pre-1.0, with no independent security audit yet: read the [security posture](docs/security-posture.md).

## How it works

```
MCP client ──OAuth 2.1──▶ byward ──sign-in──▶ your IdP (Entra ID, Okta, Keycloak, …)
 (Claude, ChatGPT,          │
  VS Code, Cursor…)         └──▶ MCP server (HTTP or stdio)
                                 never sees the client's or the IdP's token
```

- **MCP clients sign in with standard OAuth 2.1.** byward is the authorization server: it signs the
  user in at your IdP, shows its own consent page, and issues short-lived tokens of its own.
- **Clients connect without manual setup**, through Client ID Metadata Documents (CIMD) or Dynamic
  Client Registration (DCR). Static clients cover anything else.
- **Agents can skip the browser:** with Enterprise-Managed Authorization (ID-JAG, off by default),
  a client that holds an ID-JAG from your OpenID Connect IdP redeems it at byward for an access
  token, without a sign-in page. The access gate still runs, and each ID-JAG works once
  ([ID-JAG](docs/how-to/id-jag.md), since v0.8.0).
- **The MCP server needs no auth code.** It never gets the client's token (no token passthrough).
- **Access is gated** by tenant, app roles and groups, a verified email domain or a Google Workspace
  domain, as the IdP provides them ([access gate](docs/how-to/access-gate.md)). Refresh tokens rotate with reuse
  detection, and operators can revoke a user or everyone.
- **Built to run:** SQLite state for one replica, or PostgreSQL for several
  ([postgres](docs/how-to/postgres.md)), rate limits on the OAuth endpoints, a structured
  audit stream, Prometheus metrics, and `byward doctor` to check a deployment.

byward handles sign-in and access, not everything an MCP gateway can do: it has no policy language, no
rate limiting of MCP traffic, and no vault of third-party credentials. One byward can front several MCP
servers, each at its own URL with its own sign-in and consent
([several MCP servers](docs/how-to/several-resources.md), since v0.7), or merged behind one URL with
allow lists of tools by role or group ([gateway mode](docs/how-to/gateway.md), since v0.9). byward
authenticates and gates access; beyond those allow lists, your MCP server decides what each user may do
([scope and non-goals](docs/adr/0001-scope-auth-only-proxy-entra-first-class.md)).

## Verified clients

Signed in through byward against a real Entra tenant and called a tool:

| Client | How it registers | Last run |
|---|---|---|
| Claude Code 2.1.311 | CIMD (a static client also works; last run on the v0.2 code) | 2027-01-01, v0.10.0-rc.2, with [gateway mode](docs/how-to/gateway.md) too |
| Claude.ai (web) | CIMD | 2026-12-24, v0.9.0-rc.1 |
| ChatGPT (web, developer mode) | CIMD | 2026-12-24, v0.9.0-rc.1 |
| VS Code 1.142.0 | CIMD | 2026-11-28, `main` at 394659d, after v0.4.1. On 2026-12-24, 1.151.1 signed in and listed the tools; no tool call was seen. |
| Copilot CLI 1.0.129 | CIMD | 2026-12-24, v0.9.0-rc.1 |
| Cursor 3.32.10 | DCR | 2026-12-24, v0.9.0-rc.1 |

Only Claude Code has been run with gateway mode. The other clients were last run without it, Claude.ai and
VS Code on v0.9.0-rc.1.

How to connect each one: [connect a client](docs/how-to/connect-a-client.md).

The TypeScript, Python and Go MCP SDK clients and MCP Inspector run against byward in CI.

## Try it

**Without an IdP, on your own machine:** `--insecure-no-auth` serves an MCP server with no sign-in
at all, on loopback only, to see byward relay requests before you set up an IdP
([ADR-0027](docs/adr/0027-insecure-no-auth.md)):

```sh
byward --insecure-no-auth --public-url http://127.0.0.1:8080/mcp --upstream-url http://127.0.0.1:3001/mcp
```

**With Entra:** the [Entra quickstart](docs/how-to/quickstart-entra.md) registers the app (or
`byward init entra` prints the commands for you) and then runs byward in front of your MCP server.
For another IdP, start with its guide ([Okta](docs/how-to/okta.md), [Keycloak](docs/how-to/keycloak.md),
[Google](docs/how-to/google.md), [Auth0](docs/how-to/auth0.md), [any OIDC IdP](docs/how-to/oidc.md)); the settings below
then use `BYWARD_IDP` and `BYWARD_OIDC_*` instead of `BYWARD_ENTRA_*`.

```sh
docker run --rm -p 8080:8080 --user "$(id -u):$(id -g)" \
  -v "$PWD/byward-data:/var/lib/byward" \
  -v "$PWD/entra-client-secret:/run/secrets/entra-client-secret:ro" \
  -e BYWARD_PUBLIC_URL=https://mcp.example.com/mcp \
  -e BYWARD_UPSTREAM_URL=http://upstream:3001/mcp \
  -e BYWARD_ENTRA_TENANT="$TENANT_ID" \
  -e BYWARD_ENTRA_CLIENT_ID="$APP_ID" \
  -e BYWARD_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra-client-secret \
  -e BYWARD_LISTEN=0.0.0.0:8080 \
  ghcr.io/byward-dev/byward:v0.10.0
```

`upstream` is your MCP server's address as the container sees it (the quickstart runs both on one
Docker network).

TLS usually ends at your ingress or reverse proxy; byward can also serve it with your certificate
([TLS](docs/how-to/tls.md)). Then work through the
[hardening checklist](docs/how-to/harden-a-deployment.md).

Images and archives are signed with cosign and carry build provenance; how to verify them:
[packaging](docs/reference/packaging.md).

## Documentation

| I want to… | Read |
|---|---|
| Try it on my machine | [Try it](#try-it) above, or [Keycloak on your machine](docs/how-to/keycloak.md#try-it-on-your-machine) |
| Connect my identity provider | [Entra quickstart](docs/how-to/quickstart-entra.md) · [Okta](docs/how-to/okta.md) · [Keycloak](docs/how-to/keycloak.md) · [Google](docs/how-to/google.md) · [Auth0](docs/how-to/auth0.md) · [several identity providers](docs/how-to/several-identity-providers.md) |
| Deploy it | [deploy](docs/how-to/deploy.md) · [hardening checklist](docs/how-to/harden-a-deployment.md) |
| Put a stdio MCP server behind it | [stdio upstreams](docs/how-to/stdio-upstream.md) |
| Serve several MCP servers from one byward | [several MCP servers](docs/how-to/several-resources.md) · [grouped by team](docs/how-to/gateway.md#group-servers-by-team) |
| Control who gets in, and revoke access | [access gate](docs/how-to/access-gate.md) · [revoke access](docs/how-to/revoke-access.md) |
| Call downstream APIs as the user | [downstream APIs (On-Behalf-Of)](docs/how-to/downstream-apis.md) |
| Look up a setting, command or metric | [settings](docs/reference/settings.md) · [commands](docs/reference/commands.md) · [observability](docs/reference/observability.md) |
| Understand the security model | [security posture](docs/security-posture.md) · [decisions](docs/adr/) |

Everything else: [the docs index](docs/README.md).

## Development

`mise run check` runs everything CI runs; setup is in [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (including the AI-assistance policy) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).
If you run byward, please add yourself to [ADOPTERS.md](ADOPTERS.md). Maintainers: [MAINTAINERS.md](MAINTAINERS.md).

MCP is a trademark of LF Projects, LLC. byward is an independent project.

## License

[Apache-2.0](LICENSE)
