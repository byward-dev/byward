# OSPS Baseline self-assessment

byward's self-assessment against the [OpenSSF OSPS Baseline](https://baseline.openssf.org),
release [v2026.08.28](https://github.com/ossf/security-baseline/releases/tag/v2026.08.28), maturity
levels 1 and 2. **This is self-assessed: no one has audited or certified it.** Independent
assurance is tracked in [#268](https://github.com/byward-dev/byward/issues/268).

- **Assessed:** 2026-11-28, on `main` at release v0.4.1. SA-02.01 updated 2026-11-29, when the
  [HTTP endpoints](../reference/endpoints.md) page was added (#733).
- **GitHub settings:** read through the GitHub API on that date. Repository rules are public at
  [byward-dev/byward/rules](https://github.com/byward-dev/byward/rules); the organization and
  repository security settings are visible to admins only.
- **Machine-readable summary:** [security-insights.yml](../../security-insights.yml) (Security
  Insights spec v2.2.0).

**Result:** of the 44 requirements at levels 1 and 2, 40 are met, 2 are not met, and 2 do not apply
(one retired, one for multi-repository projects). Every requirement that is not met is a documented
choice or a documentation gap, not a security gap in the proxy.

## Level 1

| Requirement | Status | Evidence |
|---|---|---|
| **AC-01.01** MFA for sensitive actions | Met | The `byward-dev` organization requires two-factor authentication for every member. |
| **AC-02.01** New collaborators get the lowest privileges | Met | The organization's default repository permission is `read`; anything higher is granted by hand. |
| **AC-03.01** No direct commits to the primary branch | Met | The `protect-main` ruleset requires a pull request (squash only), required status checks and the merge queue. It has no bypass actors. |
| **AC-03.02** Deleting the primary branch is blocked | Met | `protect-main` has the `deletion` and `non_fast_forward` rules; `protect-release` does the same for `release/*`. |
| **BR-01.01** CI sanitizes untrusted metadata | Met | Event data reaches scripts through `env:`, never inlined into `run:` ([ci.yml](../../.github/workflows/ci.yml)). zizmor lints every workflow for template injection in `mise run check` ([mise.toml](../../mise.toml), task `lint:workflows`). |
| **BR-01.02** | Not applicable | Retired in the Baseline ([ossf/security-baseline#443](https://github.com/ossf/security-baseline/pull/443)). |
| **BR-01.03** Untrusted code gets no privileged credentials | Met | No workflow uses `pull_request_target` or `workflow_run`. Pull requests run on `pull_request`, where a fork gets no secrets and a read-only token ([ci.yml](../../.github/workflows/ci.yml)). Only [release.yml](../../.github/workflows/release.yml) holds write or OIDC permissions, and it runs only on a `v*` tag. |
| **BR-03.01** Official channels use encryption | Met | The repository, the releases, the image registry and [byward.dev](https://byward.dev) are HTTPS only; byward.dev redirects HTTP to HTTPS. |
| **BR-03.02** Distribution channels are authenticated | Met | Releases are served by GitHub and the image by `ghcr.io`, both over HTTPS. Archives come with `checksums.txt` signed by cosign, and the image is signed by digest ([verifying a release](../reference/packaging.md#verifying-a-release)). |
| **BR-07.01** No unencrypted secrets in version control | Met | GitHub secret scanning and push protection are on. |
| **DO-01.01** User guides for basic functionality | Met | [Documentation index](../README.md), starting with the [Entra quickstart](../how-to/quickstart-entra.md) and a guide per IdP. |
| **DO-02.01** A guide for reporting defects | Met | [CONTRIBUTING.md](../../CONTRIBUTING.md#before-you-start), and the [issue templates](../../.github/ISSUE_TEMPLATE). |
| **GV-02.01** Public discussion | Met | [GitHub Issues](https://github.com/byward-dev/byward/issues) and pull requests. Discussions are off. |
| **GV-03.01** The contribution process | Met | [CONTRIBUTING.md](../../CONTRIBUTING.md#making-a-change). |
| **LE-02.01** Source licence is OSI-approved | Met | Apache-2.0 ([LICENSE](../../LICENSE)). |
| **LE-02.02** Release licence is OSI-approved | Met | Apache-2.0 for the binaries and the image. The dependency licence allowlist (Apache-2.0, BSD, MIT, ISC) is enforced by `licenses:check` in `mise run check`. |
| **LE-03.01** Licence in a well-known location | Met | [LICENSE](../../LICENSE) at the repository root. |
| **LE-03.02** Licence ships with the release | Met | Every archive and the image carry `LICENSE` and the third-party licence texts ([.goreleaser.yaml](../../.goreleaser.yaml)). |
| **QA-01.01** Source is public at a static URL | Met | <https://github.com/byward-dev/byward>. |
| **QA-01.02** Public record of every change | Met | The git history on GitHub; `main` changes only through squash-merged pull requests. |
| **QA-02.01** A list of direct dependencies | Met | [go.mod](../../go.mod), and the dependency table in the [security posture](../security-posture.md#dependencies-and-supply-chain). |
| **QA-04.01** List of codebases (multi-repository projects) | Not applicable | One codebase is compiled into releases: this repository. The website repository (`byward-dev.github.io`) is not part of a release. |
| **QA-05.01** No generated executables in version control | Met | All tracked files are text; release builds go to `dist/`, which is not tracked ([.gitignore](../../.gitignore)). |
| **QA-05.02** No unreviewable binary artifacts | Met | As QA-05.01: no tracked file is binary. |
| **VM-02.01** Security contacts | Met | [SECURITY.md](../../SECURITY.md#reporting-a-vulnerability): the contact is GitHub private vulnerability reporting, which reaches the maintainers. There is no security email address. |

## Level 2

| Requirement | Status | Evidence |
|---|---|---|
| **AC-04.01** CI tasks default to the lowest permissions | Met | The repository's default workflow token is read-only, and every workflow declares `permissions:`. [release.yml](../../.github/workflows/release.yml) starts from `{}` and grants per job. |
| **BR-02.01** Unique version per release | Met | Semantic version tags (`vX.Y.Z`, `-rc.N`); [release procedure](../maintainers/release.md). |
| **BR-04.01** A change log with each release | Met | The GitHub release notes are the change log ([release procedure](../maintainers/release.md#what-a-release-contains)). |
| **BR-05.01** Standardized dependency tooling | Met | Go modules ([go.mod](../../go.mod), `go.sum`), and tools pinned in [mise.toml](../../mise.toml). |
| **BR-06.01** Releases are signed, or hashed in a signed manifest | Met | `checksums.txt` carries every archive's SHA-256 and is signed with cosign keyless (`checksums.txt.sigstore.json`); the image is signed by digest; build provenance is attested ([verifying a release](../reference/packaging.md#verifying-a-release)). |
| **DO-06.01** A dependency management policy | Not met | How dependencies are obtained and tracked is written down: Go modules, Dependabot with a 14-day cooldown, govulncheck, the licence allowlist ([security posture](../security-posture.md#dependencies-and-supply-chain)). How a new dependency is **selected** is not; per-dependency rationale lives in ADRs such as [ADR-0026](../adr/0026-idp-adapters-go-jose-only.md). |
| **DO-07.01** Build-from-source instructions | Met | The tools and `mise run check` in [CONTRIBUTING.md](../../CONTRIBUTING.md#making-a-change); `mise run release:snapshot` builds everything a release would ([packaging](../reference/packaging.md)). |
| **GV-01.01** Members with access to sensitive resources | Met | One maintainer, named in [.github/CODEOWNERS](../../.github/CODEOWNERS) and in [security-insights.yml](../../security-insights.yml); [ADR-0023](../adr/0023-project-governance.md). |
| **GV-01.02** Roles and responsibilities | Met | [ADR-0023](../adr/0023-project-governance.md) (project governance). |
| **GV-03.02** Requirements for acceptable contributions | Met | [CONTRIBUTING.md](../../CONTRIBUTING.md): the [test policy](../../CONTRIBUTING.md#test-policy), the [security rules](../../CONTRIBUTING.md#security-rules-for-every-change) and the [AI assistance policy](../../CONTRIBUTING.md#ai-assistance-policy). |
| **LE-01.01** Every commit asserts the right to contribute | Not met | A deliberate choice: contributions are under Apache-2.0 §5, with no DCO and no CLA ([ADR-0023](../adr/0023-project-governance.md), [contribution terms](../../CONTRIBUTING.md#contribution-terms)). Coding agents write most commits and must not sign off. |
| **QA-03.01** Status checks pass before a merge | Met | `protect-main` requires the `check` and `postgres` checks, strict, through the merge queue. |
| **QA-06.01** Automated tests in CI before a change is accepted | Met | The required `check` job runs `mise run check`, which includes the unit tests ([ci.yml](../../.github/workflows/ci.yml)). |
| **SA-01.01** Design documentation of actors and actions | Met | The [ADRs](../adr/README.md), the [domain glossary](../../CONTEXT.md), and the [security posture](../security-posture.md#what-it-is). |
| **SA-02.01** Descriptions of all external interfaces | Met | Every HTTP route byward serves, with its listener, methods, purpose and the setting it needs, in [HTTP endpoints](../reference/endpoints.md), kept in step with the code by `TestTheEndpointsReferenceListsEveryRoute`; also the [settings](../reference/settings.md), the [commands](../reference/commands.md), the [image contract](../reference/packaging.md#image-contract-public-interface), the [metrics, health and audit events](../reference/observability.md), and the [identity assertion](../reference/identity-assertion.md). |
| **SA-03.01** A project security assessment | Met | The [threat model](../security-posture.md#threat-model), [security invariants](../security-posture.md#security-invariants) and [known gaps](../security-posture.md#known-gaps). |
| **VM-01.01** CVD policy with a response time | Met | [SECURITY.md](../../SECURITY.md#what-happens-next): a first response within 14 days, the fix released with the advisory. |
| **VM-03.01** Private vulnerability reporting | Met | GitHub private vulnerability reporting is on ([SECURITY.md](../../SECURITY.md#reporting-a-vulnerability)). |
| **VM-04.01** Discovered vulnerabilities are published | Met | Fixes are published as [GitHub Security Advisories](https://github.com/byward-dev/byward/security/advisories), with CVE IDs through GitHub ([SECURITY.md](../../SECURITY.md#what-happens-next)). None has been published yet. |

## Not met

- **DO-06.01:** write down how a new dependency is chosen, next to how dependencies are tracked.
- **LE-01.01:** kept by choice (ADR-0023); a DCO may come later, for human contributors.

## Level 3

Not assessed yet.
