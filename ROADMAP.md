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
[ADR-0024](docs/adr/0024-testing-strategy.md)). Its `schema.json` joins the ones byward's own answers
are [tested against](internal/testutil/mcpschema/testdata/README.md). This is a standing commitment, not a theme that
competes for time.

### Maturity, in this order

1. **Proven clients.** A real end-to-end run of each major MCP client: Claude Code, Claude.ai and
   Claude Desktop, VS Code, ChatGPT, Cursor, Gemini CLI and Codex. Gateway mode
   ([ADR-0036](docs/adr/0036-resource-modes.md)) changes what clients see: merged tool lists, prefixed
   tool names and `list_changed` notifications. Claude Code was run with it on 2027-01-01, on v0.10.0-rc.2;
   the other clients have not been. Their last runs are in [verified clients](README.md#verified-clients),
   and the simulated client profiles cover each release. After the first run, a client is run again only when a change is expected to affect it: a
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
   - A Helm chart ([#946](https://github.com/byward-dev/byward/issues/946), v0.9).
3. **Several replicas done right.** The state kept per replica today moves to the shared store, with
   a test that runs two replicas ([#905](https://github.com/byward-dev/byward/issues/905)). Done in
   v0.8: the consent answers ([#903](https://github.com/byward-dev/byward/issues/903)) and the
   per-address rate limits ([#902](https://github.com/byward-dev/byward/issues/902)) moved; the audit
   limiter stays per replica by decision ([#904](https://github.com/byward-dev/byward/issues/904))
   ([PostgreSQL](docs/how-to/postgres.md), [Known gaps](docs/security-posture.md#known-gaps)).
4. **Token hardening.**
   - A sealing key per purpose ([ADR-0006](docs/adr/0006-token-model.md) §8).
   - Sender-constrained refresh tokens (DPoP) once clients support them.
   - A page where users review and revoke their own access.

### Release sequence

The order of the next releases, with no dates promised:

- **v0.8 (released 2026-12-13):** redeeming ID-JAGs ([#804](https://github.com/byward-dev/byward/issues/804)),
  ML-DSA signatures for the identity assertion as a preview ([#817](https://github.com/byward-dev/byward/issues/817)),
  and, with PostgreSQL, the rate limits and the consent answers shared across replicas
  ([#902](https://github.com/byward-dev/byward/issues/902), [#903](https://github.com/byward-dev/byward/issues/903)),
  with a test that runs two replicas ([#905](https://github.com/byward-dev/byward/issues/905)), and
  sizing figures ([#906](https://github.com/byward-dev/byward/issues/906)).
- **v0.9 (released 2026-12-24):** gateway mode ([ADR-0036](docs/adr/0036-resource-modes.md)), accepted after its
  prototype ([#907](https://github.com/byward-dev/byward/issues/907)), in full: all its slices
  ([#963](https://github.com/byward-dev/byward/issues/963) to
  [#980](https://github.com/byward-dev/byward/issues/980)), on several replicas with no session
  affinity. One resource serves the tools, prompts and resources of several upstreams under prefixed
  names, including:
  - 2025-11-25 clients and upstreams, and stdio upstreams;
  - `list_changed`;
  - tool permissions;
  - app-only callers;
  - a call parked for an answer that resumes at any replica through the store.

  Also:
  - a FIPS 140-3 build ([#190](https://github.com/byward-dev/byward/issues/190));
  - mTLS to an HTTP upstream ([#189](https://github.com/byward-dev/byward/issues/189));
  - a Helm chart ([#946](https://github.com/byward-dev/byward/issues/946));
  - a sealing key per purpose ([#938](https://github.com/byward-dev/byward/issues/938), in three
    steps: [#987](https://github.com/byward-dev/byward/pull/987),
    [#985](https://github.com/byward-dev/byward/issues/985) and
    [#986](https://github.com/byward-dev/byward/issues/986)). All three ship in v0.9, since byward
    has no production users to keep through a rolling upgrade. The upgrade from v0.8 signs every user
    out once;
  - then the real client runs and the guide to connecting each client
    ([#869](https://github.com/byward-dev/byward/issues/869)).
- **v0.10 (released 2027-01-01):** hardening, from the work finished before the MCP
  2027-03-30 soft freeze. That includes:
  - gateway mode leaving preview ([#1177](https://github.com/byward-dev/byward/issues/1177)); its tool groups stay one;
  - a warning when PostgreSQL notifications don't arrive behind a transaction-mode pooler
    ([#1121](https://github.com/byward-dev/byward/issues/1121));
  - `byward doctor` loading a generic OpenID Connect provider's key set ([#1149](https://github.com/byward-dev/byward/issues/1149));
  - a fuzz target for gateway requests ([#1017](https://github.com/byward-dev/byward/issues/1017));
  - a start refusal when the subject claim names a protocol claim ([#1106](https://github.com/byward-dev/byward/issues/1106)).
- **v0.11:** the MCP 2027-03-30 specification revision ([#1067](https://github.com/byward-dev/byward/issues/1067)), shipped after that
  revision, so April 2027 at the earliest. It includes the client runs that v0.10 left
  open, Claude.ai and VS Code with gateway mode among them ([#1400](https://github.com/byward-dev/byward/issues/1400)). DPoP ([#940](https://github.com/byward-dev/byward/issues/940)) joins only once a major client sends it; tool search in
  gateway mode waits for an MCP standard.
- **Alongside both,** work toward the [1.0 criteria](#10):
  - the conformance lane green against the new revision;
  - OpenSSF Best Practices ([#265](https://github.com/byward-dev/byward/issues/265), including Harden-Runner in CI). Silver also needs
    [#808](https://github.com/byward-dev/byward/issues/808), which waits;
  - the security self-assessments ([#268](https://github.com/byward-dev/byward/issues/268)).

### Next authorization standards

Both are built, opt-in, since v0.8:

- Redeeming identity assertion authorization grants, known as ID-JAGs or Enterprise-Managed
  Authorization ([#804](https://github.com/byward-dev/byward/issues/804),
  [ADR-0034](docs/adr/0034-enterprise-managed-authorization-id-jag.md)).
- Post-quantum signatures for the identity assertion, ML-DSA-65 in a separate JWKS
  ([#817](https://github.com/byward-dev/byward/issues/817)), a preview.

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
which belong to MCP gateways, as [ADR-0036](docs/adr/0036-resource-modes.md) narrows them:

- routing or aggregation of several upstreams. ADR-0036, accepted on 2026-12-13 after its §17
  prototype, brings it into scope in gateway mode;
- a policy language, including per-tool authorization: byward authenticates, and the upstream or a
  gateway decides what each user may call. ADR-0036 allows plain allow lists of tools in gateway
  mode; a policy language stays a non-goal;
- rate limiting of MCP traffic (the proxy's own OAuth endpoints are rate-limited as abuse protection,
  [ADR-0018](docs/adr/0018-hardening.md) §8);
- credential vaulting for arbitrary third-party SaaS.

Not planned for 2027:

- **A stdio upstream on several replicas.** A stdio upstream runs on one replica
  ([ADR-0007](docs/adr/0007-state-and-storage.md) §4). To scale, run one byward per upstream.
- **Windows builds** ([ADR-0019](docs/adr/0019-packaging.md) lists them as later). byward builds for
  Linux and macOS.
- **A hosted byward.** byward is self-hosted software, with no managed service.
