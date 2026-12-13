# Roadmap

What byward intends to do from December 2026 to December 2027, and what it will not do. It is a
statement of direction, not a promise of dates. The contents of each release are tracked in the
[milestones](https://github.com/byward-dev/byward/milestones). This page changes by pull request,
like any other change ([GOVERNANCE.md](GOVERNANCE.md)).

byward is an auth-only proxy that puts an MCP server, stdio or HTTP, behind OAuth 2.1 and OpenID
Connect, with first-class Microsoft Entra ID support
([ADR-0001](docs/adr/0001-scope-auth-only-proxy-entra-first-class.md)). Every item below passes one
test: "is this auth?"

## Direction for 2027: a mature product first

The year's priority is maturity: proof that byward works with the clients people use, under the
deployments operators run, with the evidence a security review asks for. When time is short,
maturity work wins.

### Always: keep up with the MCP authorization spec

Each new revision of the MCP specification is implemented within its release-candidate window, and
the conformance lane is updated to match ([ADR-0004](docs/adr/0004-spec-revisions-pass-through.md),
[ADR-0024](docs/adr/0024-testing-strategy.md)). This is a standing commitment, not a theme that
competes for time.

### Maturity, in this order

1. **Proven clients.** A real end-to-end run of each major MCP client: Claude Code, Claude.ai and
   Claude Desktop, VS Code, ChatGPT, Cursor, Gemini CLI and Codex. These runs wait until gateway mode
   ([ADR-0036](docs/adr/0036-resource-modes.md)) is built, because gateway mode changes what clients
   see: merged tool lists, prefixed tool names and `list_changed` notifications. Until then, the last
   real runs on record are those of 2026-11-28, after v0.4.1 ([verified clients](README.md#verified-clients):
   Claude Code, Claude.ai, ChatGPT, VS Code and Cursor), and the simulated client profiles cover each
   release. After the first run, a client is run again only when a change is expected to affect it: a
   release that changes what clients see (discovery metadata, registration, the authorization and
   token endpoints, consent), or a new client version that changes its sign-in. The
   [compatibility matrix](docs/quality-lenses.md) says which clients were run, when, and which are
   only simulated.
2. **Evidence and packaging.**
   - Benchmarks for the hot paths ADR-0024 §10 names: token open, the deny-list check and the
     request rewrite.
   - Sizing figures for CPU and memory: done ([size a replica](docs/how-to/size-replicas.md),
     [#906](https://github.com/byward-dev/byward/issues/906)).
   - A CHANGELOG in the repository and an upgrade guide.
   - A Helm chart, if operators ask for one.
3. **Several replicas done right.** The state kept per replica today moves to the shared store, with
   a test that runs two or more replicas: the audit limiter is left; the consent answers
   ([#903](https://github.com/byward-dev/byward/issues/903)) and the per-address rate limits
   ([#902](https://github.com/byward-dev/byward/issues/902)) have moved
   ([PostgreSQL](docs/how-to/postgres.md), [Known gaps](docs/security-posture.md#known-gaps)).
4. **Token hardening.**
   - A sealing key per purpose ([ADR-0006](docs/adr/0006-token-model.md) §8).
   - Failed client authentication throttled per client.
   - Sender-constrained refresh tokens (DPoP) once clients support them.
   - A page where users review and revoke their own access.

### Release sequence

The order of the next releases, with no dates promised:

- **v0.8:** internal refactors, redeeming ID-JAGs ([#804](https://github.com/byward-dev/byward/issues/804)),
  ML-DSA signatures for the identity assertion ([#817](https://github.com/byward-dev/byward/issues/817)),
  and, with PostgreSQL, the rate limits and the consent answers shared across replicas
  ([#902](https://github.com/byward-dev/byward/issues/902), [#903](https://github.com/byward-dev/byward/issues/903)).
- **v0.9:** the rest of several replicas done right (the audit limiter, tests across two replicas),
  sizing figures, and the prototype that decides whether gateway mode is accepted
  ([ADR-0036](docs/adr/0036-resource-modes.md) §17).
- **v0.10:** if the v0.9 prototype passes, gateway mode built, then the real client runs and the guide
  to connecting each client ([#869](https://github.com/byward-dev/byward/issues/869)); and Harden-Runner
  in CI ([#265](https://github.com/byward-dev/byward/issues/265)).

### Next authorization standards

Both are designed and will be built in 2027, opt-in:

- Redeeming identity assertion authorization grants, known as ID-JAGs or Enterprise-Managed
  Authorization ([#804](https://github.com/byward-dev/byward/issues/804),
  [ADR-0034](docs/adr/0034-enterprise-managed-authorization-id-jag.md)).
- Post-quantum signatures for the identity assertion, ML-DSA-65 in a separate JWKS
  ([#817](https://github.com/byward-dev/byward/issues/817)).

### Security assurance

- Keep the self-assessments current: the [assurance case](docs/security/assurance-case.md), ASVS,
  OSPS Baseline, Scorecard and [Best Practices](docs/security/bestpractices-silver.md).
- Finish the free security services ([#265](https://github.com/byward-dev/byward/issues/265)).
- Have an independent, fixed-scope audit once it can be funded
  ([#268](https://github.com/byward-dev/byward/issues/268)).
- OpenSSF Best Practices silver needs access continuity first
  ([#808](https://github.com/byward-dev/byward/issues/808)).

### Adoption, alongside

Outreach continues alongside the maturity work: listings, posts, talks and verified how-tos for
popular MCP servers ([behind byward](docs/how-to/behind-byward/)). It also includes fixes that those
how-tos turn up, such as [#827](https://github.com/byward-dev/byward/issues/827).

## 1.0

byward stays at 0.y.z ([ADR-0023](docs/adr/0023-project-governance.md)) until all of these hold, with
no date promised:

- byward knows of a production deployment;
- the public interface (ADR-0023 §1) has had no breaking change in the last two minor releases;
- the latest MCP authorization spec revision is implemented, with the conformance lane green;
- byward has OpenSSF Best Practices silver.

## What byward will not do

The permanent non-goals of [ADR-0001](docs/adr/0001-scope-auth-only-proxy-entra-first-class.md) §4,
which belong to MCP gateways, as [ADR-0036](docs/adr/0036-resource-modes.md) would narrow them:

- routing or aggregation of several upstreams. ADR-0036, still Proposed, would bring it into scope in
  gateway mode if its §17 prototype passes;
- a policy language, including per-tool authorization: byward authenticates, and the upstream or a
  gateway decides what each user may call. ADR-0036 would allow plain allow lists of tools in gateway
  mode if its prototype passes; a policy language stays a non-goal either way;
- rate limiting of MCP traffic (the proxy's own OAuth endpoints are rate-limited as abuse protection,
  [ADR-0018](docs/adr/0018-hardening.md) §8);
- credential vaulting for arbitrary third-party SaaS.

Not planned for 2027:

- **A stdio upstream on several replicas.** A stdio upstream runs on one replica
  ([ADR-0007](docs/adr/0007-state-and-storage.md) §4). To scale, run one byward per upstream.
- **Windows builds** ([ADR-0019](docs/adr/0019-packaging.md) lists them as later). byward builds for
  Linux and macOS.
- **A hosted byward.** byward is self-hosted software, with no managed service.
