# OpenSSF Scorecard: the checks below 10

What byward's [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/byward-dev/byward)
result says, check by check, for every check that scores below 10. **This is a self-assessment of
an automated score: no one has audited it.** Independent assurance is tracked in
[#268](https://github.com/byward-dev/byward/issues/268).

- **Assessed:** 2026-12-04, from the result Scorecard v5.7.0 published that day (16:46 UTC) for
  commit `3c2309c9`, through the [Scorecard API](https://api.scorecard.dev/projects/github.com/byward-dev/byward).
  The run is [scorecard.yml](../../.github/workflows/scorecard.yml).
- **How the checks score:** Scorecard's [check documentation](https://github.com/ossf/scorecard/blob/d7552fb3cdc05e9f6426177d3328887304fce554/docs/checks.md)
  at the commit of v5.7.0.

**Result:** 7.3 out of 10. Ten of the 18 checks score 10. Of the other eight, two can be raised by
a change in this repository, one by the badge, one by time, and three need more people. The eighth
could not be decided, and Scorecard leaves it out of the 7.3.

The score is a weighted mean: a check of High risk counts 7.5, Medium 5, Low 2.5 and Critical 10
([Scorecard README](https://github.com/ossf/scorecard/blob/d7552fb3cdc05e9f6426177d3328887304fce554/README.md#aggregate-score)).
Recomputed from the published checks without Packaging, it gives 7.3.

| Check (risk) | Score | Why | Fixable |
|---|---|---|---|
| **Vulnerabilities** (High) | 7 | Three advisories, all in npm packages of the test tools, not in byward's binary or image. [GHSA-ghv9-86vm-4v8m](https://osv.dev/GHSA-ghv9-86vm-4v8m) and [GHSA-m6qr-m48x-3xhh](https://osv.dev/GHSA-m6qr-m48x-3xhh): `cross-spawn` 7.0.6, fixed in 7.1.0, on Windows only, in the lockfiles of the real MCP clients the integration lane runs ([realclients/ts](../../internal/server/testdata/realclients/ts/package-lock.json), [realclients/inspector](../../internal/server/testdata/realclients/inspector/package-lock.json)). [GHSA-37g9-w4hg-h9qr](https://osv.dev/GHSA-37g9-w4hg-h9qr): `ws` 8.22.0, fixed in 8.23.0, in the inspector's lockfile. `govulncheck`, which covers the Go modules byward is built from, reports nothing in `mise run check`. | **Yes.** Update the two lockfiles. Dependabot watches both directories and opens the update after its 14-day cooldown ([dependabot.yml](../../.github/dependabot.yml)). |
| **Signed-Releases** (High) | 8 | Each of the last five releases carries a signature, `checksums.txt.sigstore.json`. A 10 needs a SLSA provenance file, `*.intoto.jsonl`, among the release assets. byward's provenance is a GitHub attestation (`actions/attest` in [release.yml](../../.github/workflows/release.yml)), verified with `gh attestation verify` ([verifying a release](../reference/packaging.md#verifying-a-release)), and was not a release asset when assessed. | **Yes, done in the release workflow ([#814](https://github.com/byward-dev/byward/issues/814)):** from the first release after v0.6.0, each release carries its provenance as `byward_<version>.intoto.jsonl`. Scorecard scores each of the last five releases, release candidates included, and takes the floor of their mean, so the check reads 8, 8, 9, 9 and then 10 as the first five releases with the asset come out. |
| **CII-Best-Practices** (Low) | 5 | byward holds the passing badge ([project 17230](https://www.bestpractices.dev/projects/17230)). Silver gives 7, gold 10. | **Partly.** [Silver self-assessment](bestpractices-silver.md) lists what silver still needs. Gold needs more than one developer. |
| **Maintained** (High) | 0 | The repository was created on 2026-11-05. Scorecard gives 0 to any repository younger than 90 days. | **Time only.** From 2027-02-03, a commit every week of the last 90 days gives 10. |
| **Branch-Protection** (High) | 4 | The `protect-main` ruleset blocks force pushes and deletion, requires a pull request, the status checks and the merge queue, and has no bypass actors: tier 1 in full. Tier 2 also needs at least one approving review and approval of the last push, and the higher tiers count only once tier 2 is complete. | **No, not with one maintainer:** a required approval would block every merge, since a maintainer can't approve their own pull request. |
| **Code-Review** (High) | 0 | None of the last 22 changes Scorecard found has an approving review from a second person. Reviews by bots or AI don't count. | **No, not with one maintainer.** Recruiting reviewers is part of [#268](https://github.com/byward-dev/byward/issues/268). |
| **Contributors** (Low) | 0 | The top score needs recent authors from at least three companies, as named in their GitHub profiles, with at least 5 of the last 30 commits each. | **No:** it depends on who contributes. |
| **Packaging** (Medium) | ? (-1) | Inconclusive: Scorecard found no publishing workflow it recognises. byward publishes releases and a `ghcr.io` image from [release.yml](../../.github/workflows/release.yml) through GoReleaser, which the check doesn't detect. Left out of the 7.3. | **Not needed:** the packages exist ([packaging](../reference/packaging.md)). |

The checks at 10:

- Binary-Artifacts, CI-Tests, Dangerous-Workflow, Dependency-Update-Tool, Fuzzing and License.
- Pinned-Dependencies, SAST, Security-Policy and Token-Permissions.

What the project does for each is in the [security posture](../security-posture.md#dependencies-and-supply-chain)
and the [OSPS Baseline self-assessment](osps-baseline.md).
