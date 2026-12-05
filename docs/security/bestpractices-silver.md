# OpenSSF Best Practices badge, silver level: self-assessment

byward's self-assessment against the silver level of the
[OpenSSF Best Practices badge](https://www.bestpractices.dev/en/criteria/1) (55 criteria, from
`criteria/criteria.yml` and `config/locales/en.yml` of `coreinfrastructure/best-practices-badge`,
`main`). byward holds the passing badge as [project 17230](https://www.bestpractices.dev/projects/17230)
(passing since 2026-11-28; the site showed silver at 15 % on the snapshot read). **This is
self-assessed: no one has audited or certified it.**

- **Assessed:** 2026-12-04, on `main` at 3c2309c9 (after v0.6.0).
- **GitHub settings and milestones:** read through the GitHub API on that date.
- **How the badge counts:** every MUST must be Met (or N/A where allowed); a SHOULD must be Met *or*
  Unmet with a justification; a SUGGESTED must only be answered (criteria text, "Achieving a badge").
  So the SHOULD rows below that are Not met or Partly met do not block silver if the form gives the
  reason. The MUST rows that are not Met do.
- Links are relative to `docs/security/`. 

**Result:** 40 Met, 5 Partly met, 6 Not met, 4 Not applicable. Silver is blocked by 5 MUST
criteria:

- **Documentation:** governance, roles_responsibilities, documentation_roadmap and
  assurance_case.
- **Needs a second person:** access_continuity.

## Basics

| Criterion | Status | Evidence |
|---|---|---|
| **achieve_passing** (MUST) Holds the passing badge | Met | Passing since 2026-11-28 (project 17230); the badge is linked from the [README](../../README.md). |
| **contribution_requirements** (MUST) Contribution docs state what an acceptable contribution is | Met | [CONTRIBUTING.md § Making a change](../../CONTRIBUTING.md#making-a-change): `mise run check`, Conventional Commits, breaking-change marking, self-review; [§ Test policy](../../CONTRIBUTING.md#test-policy); AGENTS.md named as the style guide. |
| **dco** (SHOULD) Developers assert they may contribute (DCO, CLA or similar) | Not met | [ADR-0023](../adr/0023-project-governance.md) §4 chose no DCO and no CLA: inbound terms rest on Apache-2.0 §5, and agents must not add `Signed-off-by`. [CONTRIBUTING.md § Contribution terms](../../CONTRIBUTING.md#contribution-terms) says "Only submit work you have the right to contribute", but contributors do not assert it per commit. |
| **governance** (MUST) The governance model (how decisions are made, key roles) is documented | Partly met | The pieces exist but are spread out and the model is not named: one maintainer reviews and merges everything ([CODEOWNERS](../../.github/CODEOWNERS), [CONTRIBUTING.md § Review and merging](../../CONTRIBUTING.md#review-and-merging)); design decisions are ADRs, changed only by a later ADR or a dated amendment ([ADR index](../adr/README.md)); [ADR-0023](../adr/0023-project-governance.md) covers versioning, support and contribution terms. Missing: one page naming the model (a single maintainer), who decides what, how disagreements are settled and how a second maintainer would be added. No `GOVERNANCE.md` exists (also noted in #268). |
| **code_of_conduct** (MUST) Code of conduct in a standard location | Met | [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md) at the root (Contributor Covenant 3.0, with a reporting contact and an escalation path); linked from CONTRIBUTING.md. |
| **roles_responsibilities** (MUST) Key roles, their duties, and who holds each are documented | Partly met | Who holds the maintainer role is clear: [CODEOWNERS](../../.github/CODEOWNERS) (`@corker`, "until there is a second maintainer"). The maintainer's tasks are spread over [release.md](../maintainers/release.md), [SECURITY.md](../../SECURITY.md) (first response in 14 days) and [agent-fleet.md](../maintainers/agent-fleet.md) (weekly triage). Contributor and coding-agent duties are in CONTRIBUTING.md and AGENTS.md. No single list of roles with their responsibilities. |
| **access_continuity** (MUST) Project can continue within a week if any one person is lost | Not met | The `byward-dev` organization has one member, who is its only admin, and the repository has one admin collaborator (GitHub API, 2026-12-04). Nothing documents who else could create releases, merge or administer the org, the repository or `byward.dev`. Helps but does not close it: releases are signed keyless through GitHub OIDC ([release.yml](../../.github/workflows/release.yml)), so there is no private signing key to hand over, and the release procedure is written down ([release.md](../maintainers/release.md)). |
| **bus_factor** (SHOULD) Bus factor of 2 or more | Not met | One maintainer ([ADR-0023](../adr/0023-project-governance.md) Consequences: "Bus factor is one"). Scorecard Contributors 0, Code-Review 0/22 approved changesets (2026-12-04). |
| **documentation_roadmap** (MUST) Documented roadmap for at least the next year, including what it will not do | Not met | No roadmap file in the repository. GitHub milestones exist (v0.7 and v0.8 open; v0.8 has a one-line plan), which cover the next release or two, not a year. What byward will not do is in [ADR-0001](../adr/0001-scope-auth-only-proxy-entra-first-class.md) (scope and non-goals). |
| **documentation_architecture** (MUST) Architecture (high-level design) is documented | Met | [Architecture](../architecture.md): the components with their packages, the trust boundaries, the sign-in and MCP request flows and the state, with a diagram, linking the ADRs ([index](../adr/README.md)) for the reasons. |
| **documentation_security** (MUST) What users can and cannot expect for security | Met | [Security posture](../security-posture.md): guarantees, what it does not do, threat model, invariants, secure defaults, insecure modes, known gaps. |
| **documentation_quick_start** (MUST) Quick start guide | Met | [Quickstart: Entra and Claude Code](../how-to/quickstart-entra.md); the README's "Try it" with `--insecure-no-auth`; [Keycloak on your machine](../how-to/keycloak.md#try-it-on-your-machine). |
| **documentation_current** (MUST) Docs kept consistent with the current version; known defects fixed | Met | `lint:docs` in `mise run check` ([mise.toml](../../mise.toml)): `scripts/docs-lint.sh` fails on stale wording and on image tags or "latest" lines that do not name the latest release; `scripts/posture-tests-check.sh` fails when an invariant names a test that does not exist. The [settings reference](../reference/settings.md) is generated from the registry and checked in tests. The README says the docs follow `main` and links each release's docs at its tag. |
| **documentation_achievements** (MUST) Front page links achievements, including this badge | Met | The [README](../../README.md) carries the OpenSSF Best Practices, OpenSSF Scorecard and Glama badges with links. |
| **accessibility_best_practices** (SHOULD) Sites and results follow accessibility practice | Met | byward's only pages for people are the consent and error pages. `test:ui` checks them in Chromium with Playwright and axe against WCAG 2.2 AA ([mise.toml](../../mise.toml), [scripts/ui/pages.spec.js](../../scripts/ui/pages.spec.js)), and runs as the `ui` job in [ci.yml](../../.github/workflows/ci.yml). Pages declare `lang="en"` (`internal/broker/page.go`, `internal/broker/consentpage.go`). Docs are Markdown on GitHub. |
| **internationalization** (SHOULD) Software is internationalized for localization | Not met | The consent and error pages are English only, with strings in Go source and `lang="en"` fixed (`internal/broker/consentpage.go`, `internal/broker/page.go`); no message catalogue or locale handling. Operators can change the operator name and scope text (`BYWARD_OPERATOR_NAME`, `BYWARD_SCOPE_DESCRIPTION`), not the page language. Internationalized domain names are shown as punycode (`golang.org/x/net/idna`), which is not localization. |
| **sites_password_security** (MUST) Project sites store passwords as salted iterated hashes | Not applicable | The project sites are GitHub (repository, releases, `ghcr.io`) and `byward.dev` on GitHub Pages, a static site. The project stores no passwords for external users. |

## Change Control

| Criterion | Status | Evidence |
|---|---|---|
| **maintenance_or_update** (MUST) Maintain older versions or provide a documented upgrade path | Met | Upgrade path: breaking changes only in a minor release, each listed under "Breaking Changes" with its upgrade step ([release.md](../maintainers/release.md), [CONTRIBUTING.md § Versioning and deprecation](../../CONTRIBUTING.md#versioning-and-deprecation)); deprecated items keep working for at least one minor ([ADR-0023](../adr/0023-project-governance.md) §2); store migrations are forward-only and run at startup ([ADR-0007](../adr/0007-state-and-storage.md)), tested from a fixture per released schema ([ADR-0024](../adr/0024-testing-strategy.md) §11). Only the latest minor gets fixes ([SECURITY.md](../../SECURITY.md#supported-versions)). |

## Reporting

| Criterion | Status | Evidence |
|---|---|---|
| **report_tracker** (MUST) Uses an issue tracker | Met | [GitHub Issues](https://github.com/byward-dev/byward/issues), with triage labels ([docs/agents/triage-labels.md](../agents/triage-labels.md)). |
| **vulnerability_report_credit** (MUST) Credits reporters of vulnerabilities resolved in the last 12 months | Not applicable | No vulnerability report has been received or resolved: the repository has no security advisories (GitHub API, 2026-12-04). The security fix in v0.4.1 was found by the project itself. [SECURITY.md](../../SECURITY.md#what-happens-next) commits to crediting reporters. |
| **vulnerability_response_process** (MUST) Documented process for responding to vulnerability reports | Met | [SECURITY.md](../../SECURITY.md): private reporting, what to include, first response within 14 days, assessment, fix in a private fork, coordinated advisory and release, CVE through GitHub's CNA, credit. |

## Quality

| Criterion | Status | Evidence |
|---|---|---|
| **coding_standards** (MUST) Names the style guides for its main languages and requires compliance | Met | [CONTRIBUTING.md § Before you start](../../CONTRIBUTING.md#before-you-start) names the coding standard: `gofmt -s` and `goimports`, the linters in [.golangci.yml](../../.golangci.yml), `shellcheck` for shell scripts, and Effective Go and Go Code Review Comments beyond what the tools check. `mise run check`, which CI requires, enforces the tool part. |
| **coding_standards_enforced** (MUST) Style enforced automatically where a FLOSS tool can | Met | `fmt:check` (gofmt, goimports), `lint` (golangci-lint, both release GOOS), `lint:workflows` (actionlint, zizmor, shellcheck) in `mise run check` ([mise.toml](../../mise.toml)); CI runs them as required jobs of the `check` status ([ci.yml](../../.github/workflows/ci.yml)). |
| **build_standard_variables** (MUST) Native builds honour the standard compiler and linker variables | Met | The build is `go build ./cmd/byward` with no C toolchain (`CGO_ENABLED=0` in [.goreleaser.yaml](../../.goreleaser.yaml)). The Go toolchain reads `GOFLAGS`, `GOOS`, `GOARCH` and the `CGO_*` variables; the mise tasks set none of them. The release config sets its own `flags` and `ldflags`; that is the CI-only release pipeline. |
| **build_preserve_debug** (SHOULD) Build keeps debug info when asked | Met | `go build` keeps DWARF by default. Only the release config strips it, on purpose (`ldflags: [-s -w]`, [.goreleaser.yaml](../../.goreleaser.yaml)); a local build from source is not stripped. |
| **build_non_recursive** (MUST) No recursive build of interdependent subdirectories | Met | The Go toolchain builds from the module's package graph ([go.mod](../../go.mod)); there are no recursive Makefiles. |
| **build_repeatable** (MUST) Bit-for-bit reproducible builds | Met | `-trimpath -buildvcs=true`, commit timestamps, Go patch pinned in [mise.toml](../../mise.toml); `mise run release:reproducible` builds twice and compares sha256 ([scripts/reproducible.sh](../../scripts/reproducible.sh)), run in CI by [reproducible.yml](../../.github/workflows/reproducible.yml). |
| **installation_common** (MUST) Easy install and uninstall by a common convention | Met | A container image (`docker run ghcr.io/byward-dev/byward:<tag>`; removed with `docker rmi`) and `tar.gz` archives holding one static binary ([run byward § Start the proxy](../how-to/run-byward.md#4-start-the-proxy), [packaging](../reference/packaging.md)). Uninstalling the binary is deleting it; this is not written down. |
| **installation_standard_variables** (MUST) Installer honours standard location conventions (e.g. DESTDIR) | Not applicable | There is no installer: an archive with one binary, and an image whose paths are part of its contract ([packaging § Image contract](../reference/packaging.md#image-contract-public-interface)). |
| **installation_development_quick** (MUST) Developers can quickly install everything needed, tests included | Met | [CONTRIBUTING.md § Making a change](../../CONTRIBUTING.md#making-a-change) step 2: `mise install …` with every tool pinned in [mise.toml](../../mise.toml), then `mise run check` (what CI runs) and `mise run test:integration` with Docker. |
| **external_dependencies** (MUST) External dependencies listed machine-readably | Met | [go.mod](../../go.mod) and `go.sum`; tools in [mise.toml](../../mise.toml); npm and pip lockfiles for the test lanes; SBOMs per archive and image ([packaging](../reference/packaging.md)). |
| **dependency_monitoring** (MUST) Dependencies checked for known vulnerabilities; exploitable ones fixed | Met | `govulncheck` (pinned) for linux and darwin in `mise run check` and weekly ([mise.toml](../../mise.toml), invariant 18 in the [security posture](../security-posture.md#security-invariants)); Dependabot for Go modules, Actions, base images, and the npm and pip test lanes ([dependabot.yml](../../.github/dependabot.yml)); OpenSSF Scorecard. Residual: Scorecard (2026-12-04) reports three npm advisories (`cross-spawn` 7.0.6, `ws` 8.22.0) in the lockfiles of the integration-test clients under `internal/server/testdata/realclients/`. They are test-only and not in any release, but are not yet recorded as verified unexploitable. `scripts/ui` is not in Dependabot's npm list. |
| **updateable_reused_components** (MUST) Reused components easy to find and update | Met | Go modules only, no vendored or copied code (no `vendor/`); Dependabot opens the updates. |
| **interfaces_current** (SHOULD) Avoids deprecated APIs | Met | staticcheck is enabled in [.golangci.yml](../../.golangci.yml), and its SA1019 check fails `mise run lint` on use of a deprecated API (verified 2026-12-04 with golangci-lint 2.15.0 and this config on a probe that imports `io/ioutil`). |
| **automated_integration_testing** (MUST) Automated tests on each check-in, with a pass/fail report | Met | [ci.yml](../../.github/workflows/ci.yml) runs on every pull request, push to `main` and `release/**`, and merge-queue group; the `check` status is required by the `protect-main` ruleset. |
| **regression_tests_added50** (MUST) Regression tests for at least half the bugs fixed in the last six months | Met | Of the 143 `fix` commits since the first commit (2026-11-05), 140 change a test file (`_test.go`, a script test, a UI spec or test data); the 3 others fix the release pipeline or the Go version (counted with `git log` on 3c2309c9). Policy: [CONTRIBUTING.md § Test policy](../../CONTRIBUTING.md#test-policy). |
| **test_statement_coverage80** (MUST) FLOSS tests reach at least 80 % statement coverage | Met, narrowly | **80.4 %** of statements, for the whole module. Measured for this assessment with `go test -coverprofile=cover.out ./...` and `go tool cover -func`, with the unit tests only, Go 1.27.4 on macOS arm64, at `3c2309c9`. Linux-only files are not counted. Per package: `internal/token` 97.2 %, `internal/broker` 96.5 %, `internal/idp` 92.3 %. The project doesn't measure coverage itself: no `-cover` in [mise.toml](../../mise.toml) or the workflows. [ADR-0024](../adr/0024-testing-strategy.md) §15 sets an 80 % budget for `internal/token`, `internal/broker` and `internal/idp`, and nothing checks it, so the margin could go unnoticed. |
| **test_policy_mandated** (MUST) Formal written policy: new functionality gets tests | Met | [CONTRIBUTING.md § Test policy](../../CONTRIBUTING.md#test-policy): "New functionality comes with tests", and every bug fix a regression test; a PR without them is not merged unless it explains why. |
| **tests_documented_added** (MUST) Change-proposal instructions include the test policy | Met | Same section, linked from step 3 of [§ Making a change](../../CONTRIBUTING.md#making-a-change); the PR template ([PULL_REQUEST_TEMPLATE.md](../../.github/PULL_REQUEST_TEMPLATE.md)). |
| **warnings_strict** (MUST) Maximally strict with warnings where practical | Met | golangci-lint with errcheck, govet, staticcheck, gosec, revive, unparam, ineffassign, unused, gofmt and goimports; any finding fails `check`. The only exclusions are for test files (gosec G101, unparam), each with its reason in [.golangci.yml](../../.golangci.yml). `go vet` also runs with the integration and load tags. |

## Security

| Criterion | Status | Evidence |
|---|---|---|
| **implement_secure_design** (MUST) Secure design principles applied | Met | [Security posture](../security-posture.md): fail closed (no start without an IdP and a sealing key; a stale deny list refuses every token), least privilege (loopback binds, non-root distroless image, secrets only from files), complete mediation (every MCP request passes the token guard; Host and Origin checked before authentication), economy of mechanism (auth only, [ADR-0001](../adr/0001-scope-auth-only-proxy-entra-first-class.md)), explicit and logged relaxations (invariant 12). [ADR-0018](../adr/0018-hardening.md). |
| **crypto_weaknesses** (MUST) Defaults do not depend on weak algorithms or modes | Met | AES-256-GCM for sealing, ES256 for the assertion, PKCE `S256` only (`internal/broker/authorize.go`), TLS 1.2+. No `crypto/sha1`, `crypto/md5`, `crypto/des`, `crypto/rc4` or CBC in production code; SHA-1 appears only in a test fake (`internal/testutil/fakeidp/jose.go`, an x5t thumbprint). [Security posture § Cryptography](../security-posture.md#cryptography). |
| **crypto_algorithm_agility** (SHOULD) Supports several algorithms so users can switch | Partly met | Verifying IdP tokens and client assertions accepts RS256, PS256 and ES256 for OIDC and `private_key_jwt`. Sealing is AES-256-GCM only and the identity assertion is ES256 only; switching either needs a new release. [Security posture § Cryptography](../security-posture.md#cryptography) records the post-quantum position. |
| **crypto_credential_agility** (MUST) Credentials and keys stored in separate files, replaceable without recompiling | Met | Secrets only from files (`*_FILE`, `--*-file`); an inline secret refuses to start outside `--dev` ([§ Secure defaults](../security-posture.md#secure-defaults)). Sealing and assertion keys are key files in their own directories, rotated with verify-only keys kept (invariant 11, [sealing keys](../how-to/sealing-keys.md)). A replaced TLS key pair is served from the next handshake. |
| **crypto_used_network** (SHOULD) Secure protocols for all network traffic; insecure ones off by default | Partly met | Outbound: IdP endpoints `https` outside `--dev`; CIMD and `jwks_uri` fetches `https` on port 443 only (SSRF guard); PostgreSQL requires `sslmode=verify-full`. The public URL must be `https`, with HSTS. But the default listener is plain HTTP on `127.0.0.1:8080`, expecting TLS at an ingress (TLS at byward is optional, [TLS](../how-to/tls.md)), and an `http` upstream is accepted, with a warning when its address is public ([threat model](../security-posture.md#threat-model)). |
| **crypto_tls12** (SHOULD) Supports TLS 1.2 or later | Met | `MinVersion: tls.VersionTLS12` on the TLS listener (`internal/server/wire_tls.go`) and the SSRF guard's client (`internal/ssrfguard/ssrfguard.go`); other clients use Go's defaults, whose minimum is TLS 1.2. |
| **crypto_certificate_verification** (MUST) TLS certificates verified by default | Met | No production code sets `InsecureSkipVerify`; the PostgreSQL store refuses any configuration that has it or lacks full verification (`internal/store/postgres/dsn.go`, `postgres.go`). A private CA is added to the trust roots, not by skipping checks ([private CA](../how-to/private-ca.md)). |
| **crypto_verification_private** (MUST) Certificate verified before sending private headers | Met | Go's `crypto/tls` verifies the server certificate during the handshake, before any HTTP request bytes (and so any `Authorization` header or client assertion) are written; byward overrides no verification callback in its HTTP clients. |
| **signed_releases** (MUST) Releases signed, with documented verification; key not on distribution site | Met | cosign keyless: `checksums.txt` bundle and the image by digest, plus SLSA build-provenance attestations ([packaging § Verifying a release](../reference/packaging.md#verifying-a-release), [release.yml](../../.github/workflows/release.yml)). Keyless signing uses a short-lived certificate from GitHub OIDC, so no long-lived private key exists. Scorecard Signed-Releases 8. |
| **version_tags_signed** (SUGGESTED) Version tags are signed | Not met | Release tags are annotated but unsigned (`git cat-file -p v0.6.0` has no signature; [release.md](../maintainers/release.md) step 6 uses `git tag -a`). |
| **input_validation** (MUST) Untrusted inputs checked against an allowlist | Met | Redirect URIs matched exactly (invariant 10, `FuzzMatchRedirect`); CIMD and DCR metadata strictly validated ([ADR-0008](../adr/0008-client-registration.md)); Host and Origin allowlists (invariant 17); MCP methods limited to GET, POST, DELETE; bounded bodies, tokens and registries (invariant 14); unknown `BYWARD_*` variables refuse to start (`TestUnknownEnvSuggestsSetting`); 23 fuzz targets ([CONTRIBUTING.md § Test policy](../../CONTRIBUTING.md#test-policy)). |
| **hardening** (SHOULD) Hardening mechanisms used | Met | [ADR-0018](../adr/0018-hardening.md): every `http.Server` timeout and `MaxHeaderBytes` set, `ReverseProxy.Rewrite` with header stripping, CSP `frame-ancestors 'none'`, HSTS, loopback default binds; distroless non-root image pinned by digest ([ADR-0019](../adr/0019-packaging.md)); Go memory safety with `CGO_ENABLED=0`; [harden a deployment](../how-to/harden-a-deployment.md) for operators. |
| **assurance_case** (MUST) Assurance case: threat model, trust boundaries, design-principles argument, common weaknesses countered | Partly met | [Security posture](../security-posture.md) gives the threat model (table plus out of scope), the invariants with where each is enforced and tested, and known gaps; the [OSPS Baseline self-assessment](osps-baseline.md) covers project practices. [Architecture § Trust boundaries](../architecture.md#trust-boundaries) names the trust boundaries. Missing: an explicit argument that secure design principles were applied, and a mapping of common weaknesses (CWE Top 25 or OWASP ASVS) to their countermeasures. |

## Analysis

| Criterion | Status | Evidence |
|---|---|---|
| **static_analysis_common_vulnerabilities** (MUST) Static analysis looks for common vulnerabilities | Met | gosec and staticcheck in `mise run lint` ([.golangci.yml](../../.golangci.yml)); CodeQL default setup on pull requests, pushes and weekly (Scorecard SAST 10; a repository setting, not a file); govulncheck for reachable known vulnerabilities. |
| **dynamic_analysis_unsafe** (MUST) Memory-unsafe code gets dynamic analysis with memory checks | Not applicable | Go only, built with `CGO_ENABLED=0` ([.goreleaser.yaml](../../.goreleaser.yaml)); the SQLite driver is pure Go (`modernc.org/sqlite`). |

## Gaps

MUST rows block silver; SHOULD rows can be answered Unmet with the justification given.

| Criterion | Level | What is missing | Tracking | Cost to close |
|---|---|---|---|---|
| governance | MUST | One page naming the model (single maintainer), how decisions are made (ADRs, amendments), how disputes are settled, how a maintainer is added | #268 notes it; else new | **Cheap:** `GOVERNANCE.md`, linked from CONTRIBUTING.md |
| roles_responsibilities | MUST | One list of roles (maintainer, contributor, coding agent, security contact) with duties and who holds each | new | **Cheap:** same `GOVERNANCE.md` |
| access_continuity | MUST | A second person able to administer `byward-dev`, merge and release within a week; continuity for `byward.dev` | new (link ADR-0023 Consequences) | **Needs the maintainer and a second person:** add a trusted second org owner (or a documented lockbox and successor arrangement for GitHub org, domain and ghcr), then document it in `GOVERNANCE.md` |
| documentation_roadmap | MUST | A roadmap for the next 12 months, with what will not be done | new | **Cheap, but the maintainer writes the intents:** `ROADMAP.md` with the year's themes, pointing at the milestones and at ADR-0001's non-goals |
| test_statement_coverage80 | MUST | Met at 80.4 %, narrowly, but the project doesn't measure it | ADR-0024 §15 | **Cheap config:** a `test:cover` mise task that prints the total, so a fall below 80 % shows |
| assurance_case | MUST | A secure-design-principles argument and a weakness mapping (the trust boundaries are in [Architecture](../architecture.md#trust-boundaries)) | #797 (self-assessments, ASVS) | **Medium docs:** an "Assurance case" section in the security posture (or `docs/security/assurance-case.md`) linking the threat model, invariants, this file, the OSPS and ASVS self-assessments |
| dco | SHOULD | No per-contribution assertion of the right to contribute | ADR-0023 §4 (deliberate) | Answer **Unmet with justification**. Closing needs an ADR change (human DCO sign-off on PRs, agents still never sign) |
| bus_factor | SHOULD | One maintainer | ADR-0023 Consequences | Answer **Unmet with justification**; only a second maintainer closes it |
| internationalization | SHOULD | Consent and error pages are English only | new | Answer **Unmet with justification** (operator-facing proxy, two pages); real work to change |
| crypto_algorithm_agility | SHOULD | Sealing (AES-256-GCM) and assertion (ES256) have one algorithm each | Security posture § Cryptography | Answer **Unmet with justification**, or Met citing the verification side; real work to add alternatives |
| crypto_used_network | SHOULD | Default listener is HTTP on loopback; `http` upstreams accepted | Security posture threat model | Answer **Met** is arguable (loopback default, `https` public URL, warnings); safest is Unmet with the justification. No code change needed |
| version_tags_signed | SUGGESTED | Tags unsigned | new | **Cheap:** sign tags (`git tag -s` with an SSH or GPG key, or gitsign) and add it to release.md step 6 |
| dependency_monitoring residual (Met) | — | Three npm advisories in test-only client lockfiles; `scripts/ui` not in Dependabot | new | **Cheap:** take the Dependabot updates for `realclients/ts` and `realclients/inspector`, add `/scripts/ui` to dependabot.yml |

## Not verified

- Who holds the `byward.dev` domain registration and whether anyone else can renew it.
- CodeQL default setup is a repository setting; taken from the Scorecard SAST result and the passing
  badge's answer, not read from the API.

## Counts

Met 40 · Partly met 5 · Not met 6 · Not applicable 4 (55 criteria).
