# byward documentation

Find your role below. Each page appears once, under the reader who needs it first.

## Evaluating byward

- [README](../README.md): what byward does, and how to try it on your machine without an IdP.
- [Try it on your machine with Keycloak](how-to/keycloak.md#try-it-on-your-machine): a local IdP, the
  reference MCP server and a short client, over http with `--dev`.
- [Security posture](security-posture.md): guarantees, threat model, security invariants, known gaps.
- [Assurance case](security/assurance-case.md): why the security claims hold, by secure design
  principle and by CWE Top 25 weakness.
- [OSPS Baseline self-assessment](security/osps-baseline.md): levels 1 and 2, each requirement with its
  evidence; also as [security-insights.yml](../security-insights.yml).
- Self-assessments (2026-12-04):
  - [OWASP ASVS 5.0.0](security/asvs.md), levels 1 and 2;
  - [OpenSSF Best Practices, silver](security/bestpractices-silver.md);
  - [OpenSSF Scorecard checks below 10](security/scorecard.md).
- [AI-run security self-review of v0.10, not an independent audit](security/self-review-v0.10.md): what it
  found, what is fixed, and what it probably missed (2026-12-30).
- [OpenID Foundation conformance runs, not certification](security/oidf-rp-conformance.md): byward as
  an OpenID Connect client, module by module (2026-12-28).
- [Scope and non-goals](adr/0001-scope-auth-only-proxy-entra-first-class.md): what byward will not do.
- [Comparison](comparison.md): when byward fits, and how it compares with MCP proxies and gateways
  (last checked 2026-12-07).
- [Packaging](reference/packaging.md): images, archives, signatures and build provenance.

## Running byward: pick your IdP

| IdP | Guide |
|---|---|
| Microsoft Entra ID | [Quickstart: Entra and Claude Code](how-to/quickstart-entra.md) |
| Google | [Sign users in with Google](how-to/google.md) |
| Okta | [Sign users in with Okta](how-to/okta.md) |
| Keycloak | [Sign users in with Keycloak](how-to/keycloak.md) |
| Auth0 | [Sign users in with Auth0](how-to/auth0.md) |
| Any other OpenID Connect IdP | [Sign users in with an OpenID Connect IdP](how-to/oidc.md) |

Users from more than one IdP: [serve users from several identity providers](how-to/several-identity-providers.md).

Then, for every deployment:

- [Run byward](how-to/run-byward.md): the data directory, the keys, the settings, the container or
  the binary, and the first checks.
- [Deploy byward](how-to/deploy.md): one replica or several, TLS, the internal listener.
  On Azure Container Apps: [deploy on Azure Container Apps](how-to/azure-container-apps.md).
  On Kubernetes with Helm: [install byward with Helm](how-to/helm.md).
- [Size a replica](how-to/size-replicas.md): the CPU and memory one replica spends, measured, and
  the command that measures it.
- [Upgrade byward](how-to/upgrade.md): the steps for every upgrade, and for each release with
  breaking changes; what changed is in the [CHANGELOG](../CHANGELOG.md).
- [Restrict who can sign in](how-to/access-gate.md) (the access gate).
- [Harden a deployment](how-to/harden-a-deployment.md): the checklist before production.
- [Run the FIPS 140-3 variant](how-to/fips.md): the build with the validated Go Cryptographic Module,
  and what FIPS 140-3 mode changes.
- [Keep the proxy's state](how-to/state.md) on SQLite (one replica), or
  [run several replicas on PostgreSQL](how-to/postgres.md).
- [Create and rotate sealing keys](how-to/sealing-keys.md).
- [Revoke access](how-to/revoke-access.md) for a user, everyone, a client or a headless caller.
- [Respond to alerts](how-to/respond-to-alerts.md): what each IdP alert, upstream refusal and full registration table means.
- [Watch byward in Grafana](how-to/grafana-dashboard.md): the dashboard over its metrics and audit stream.
- [Serve TLS at the proxy](how-to/tls.md), and [trust a private CA](how-to/private-ca.md).
- [Present a client certificate to the upstream (mTLS)](how-to/upstream-mtls.md).

### Your MCP server (the upstream)

- [Put a stdio MCP server behind byward](how-to/stdio-upstream.md)
  ([example image](examples/stdio-node/Dockerfile)).
- [Serve several MCP servers from one byward](how-to/several-resources.md), each its own protected
  resource with its own URL, consent and access rules.
- [Serve several MCP servers as one](how-to/gateway.md) (gateway mode): one URL, their tools,
  prompts and resources merged under prefixed names; an
  [example resources file per deployment shape](examples/shapes/).
- [Tell the upstream who the user is](how-to/identity-assertion.md) (the identity assertion), or
  [plain identity headers](how-to/plain-identity-headers.md) for an upstream that cannot verify a JWT.
- [Give the upstream the proxy's own credential](how-to/upstream-credential.md).
- [Call a downstream API as the user](how-to/downstream-apis.md) (Entra On-Behalf-Of, or token
  exchange with Keycloak and other OIDC IdPs), and the worked
  example [Microsoft 365 data through Graph](how-to/microsoft-365.md).
- [mcp-grafana behind byward](how-to/behind-byward/mcp-grafana.md): each user is themselves in
  Grafana, with their own role.
- [The MongoDB MCP Server behind byward](how-to/behind-byward/mongodb-mcp.md): every user signs in
  first, and gets a server process of their own.
- [DBHub behind byward](how-to/behind-byward/dbhub.md): every user signs in first, and only byward
  holds DBHub's token.
- [mcp-clickhouse behind byward](how-to/behind-byward/mcp-clickhouse.md): each user queries
  ClickHouse with the role their IdP roles map to.
- [mcp-trino behind byward](how-to/behind-byward/mcp-trino.md): every query runs in Trino as the
  signed-in user, under their own access rules.
- [MCP Toolbox for Databases behind byward](how-to/behind-byward/mcp-toolbox.md): each user sees
  only their own rows, through the tool's SQL or a Postgres row-level security policy.
- [OpenSearch MCP behind byward](how-to/behind-byward/opensearch-mcp.md): OpenSearch enforces
  each signed-in user's own roles on every tool call.
- [mcpproxy-go behind byward](how-to/behind-byward/mcpproxy.md): many MCP servers and tool search
  behind one endpoint, which only byward can reach.
- [agentgateway behind byward](how-to/behind-byward/agentgateway.md): many MCP servers behind one
  endpoint, each getting its own token for the user by a second On-Behalf-Of or token exchange.
- [Argo CD MCP behind byward](how-to/behind-byward/argocd-mcp.md): every user signs in first, and
  only byward holds the server's token; all users act as one read-only Argo CD account.
- [Slack behind byward](how-to/behind-byward/slack-mcp.md): one shared bot token, with sign-in and
  audit per user, and why per-user Slack access goes through Slack's own MCP server instead.

### Your MCP clients

- [Connect a client](how-to/connect-a-client.md): Claude Code, Claude.ai, ChatGPT, VS Code, Copilot CLI and
  Cursor, step by step, for the people who use the MCP server.
- [Client metadata documents (CIMD)](how-to/cimd.md), [dynamic registration (DCR)](how-to/dcr.md), and
  [static clients](reference/static-clients.md).
- [Headless callers with Entra app-only tokens](how-to/app-tokens.md).
- [Agents with an ID-JAG from your IdP](how-to/id-jag.md) (Enterprise-Managed Authorization).

### Reference

- [Settings](reference/settings.md), [HTTP endpoints](reference/endpoints.md), [commands](reference/commands.md) (including `check` and `doctor`),
  [observability](reference/observability.md) (logs, audit events, metrics),
  [identity assertion](reference/identity-assertion.md), [rate limits](reference/rate-limits.md),
  [outbound connections](reference/outbound-connections.md), [keys and secrets](reference/keys.md).

## Administering the IdP

The IdP guides above start with what to register at the IdP; these pages go further.

- Entra: [register the app](how-to/quickstart-entra.md#1-register-the-entra-app),
  [a certificate instead of a client secret](how-to/entra-certificate.md),
  [a federated credential instead](how-to/entra-federated-credential.md),
  [app roles for headless callers](how-to/app-tokens.md#1-give-the-caller-a-role-on-the-proxys-app),
  [API permissions for On-Behalf-Of](how-to/downstream-apis.md#1-grant-the-api-permissions),
  [the recommended gate setup](how-to/access-gate.md#entra-recommended-setup).
- Auth0: [roles in the ID token](how-to/auth0.md#2-roles-in-the-id-token).
- Keycloak: [roles and groups in the token](how-to/keycloak.md#2-roles-and-groups-in-the-token).
- Okta: [the authorization server](how-to/okta.md#2-the-authorization-server),
  [a key instead of the secret](how-to/okta.md#5-a-key-instead-of-the-secret-private_key_jwt).
- Any OIDC IdP: [what to register](how-to/oidc.md#1-register-the-proxy-at-the-idp).

## Contributing

- [CONTRIBUTING.md](../CONTRIBUTING.md): setup, the definition of done, the test and AI-assistance policies.
- [GOVERNANCE.md](../GOVERNANCE.md): the governance model, how decisions are made, and the roles.
- [ROADMAP.md](../ROADMAP.md): the direction from December 2026 to December 2027, and what byward will not do.
- [CONTEXT.md](../CONTEXT.md): the domain words, used exactly in code and docs.
- [Architecture](architecture.md): the components, the trust boundaries and the data flows.
- [Decisions (ADRs)](adr/README.md), and the [quality lenses](quality-lenses.md) used to grill a feature.
- Coding agents: [AGENTS.md](../AGENTS.md), and [issue tracker](agents/issue-tracker.md),
  [triage labels](agents/triage-labels.md) and [domain docs](agents/domain.md) for their skills.
- Reporting a vulnerability: [SECURITY.md](../SECURITY.md).

## Maintaining byward

- [Cut a release](maintainers/release.md).
- [Update a Go dependency](maintainers/dependencies.md): keep the security posture's dependency table matching `go.mod`.
- [The scheduled real-Entra lane](maintainers/real-entra-lane.md).
- [Run and read the load test](maintainers/load-test.md).
- [Run and read the benchmarks](maintainers/benchmarks.md): the hot paths, compared between two revisions.
- [Fuzz the host checks](maintainers/host-fuzz.md): on demand, against the host decision baseline.
- [Run the security self-review](maintainers/security-self-review.md): how the AI-run review works, and when it is due.
- [Agent fleet rules](maintainers/agent-fleet.md): when several coding agents work at once.

## Archive

Kept as history, not updated: the [v0.1 feature map](archive/features.md) and the
[landscape research](archive/research.md) of 2026-11-05.
