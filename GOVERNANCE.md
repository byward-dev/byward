# Governance

How byward is run: who decides, how, and who does what. The decisions behind it are in
[ADR-0023](docs/adr/0023-project-governance.md).

## The model: one maintainer

byward has **one maintainer**, [@corker](https://github.com/corker), named in
[CODEOWNERS](.github/CODEOWNERS) ("The maintainer reviews everything until there is a second
maintainer") and in [security-insights.yml](security-insights.yml).

The maintainer reviews and merges every pull request. `main` is protected by the `protect-main`
ruleset: squash merges only, the `check` status must be green and up to date, and there are no bypass
actors ([CONTRIBUTING.md § Review and merging](CONTRIBUTING.md#review-and-merging)). Because the
maintainer also merges their own pull requests, the ruleset and the required check are the control
until there is a second maintainer (ADR-0023, Consequences).

## How decisions are made

- **Design decisions are ADRs**, one file each in [docs/adr/](docs/adr/README.md). An ADR is changed
  only by an amendment: a later ADR, or a dated section or note in the ADR itself, with its issue.
- A change that contradicts an accepted ADR needs a new ADR or an amendment in the same pull request
  ([CONTRIBUTING.md](CONTRIBUTING.md#before-you-start)).
- **The direction for the year** is in [ROADMAP.md](ROADMAP.md), which changes by pull request like
  any other change.
- **Work items are GitHub Issues.** For anything bigger than a small fix, the approach is agreed on
  the issue before code is written.
- An ADR lands, like any change, through a pull request, so the maintainer, who reviews and merges
  every one, decides whether it is accepted.

## How disagreements are settled

1. Raise it on a GitHub issue (or on the pull request, if it is about that change), with the
   reasons and any sources.
2. The maintainer decides and records the decision on the issue.
3. When the disagreement is about a design, the decision is recorded as an ADR or an ADR amendment,
   with the options considered.

Conduct problems are not settled this way: they go to the reporting contact in the
[Code of Conduct](CODE_OF_CONDUCT.md#reporting-an-issue). Vulnerabilities go through
[SECURITY.md](SECURITY.md), never a public issue.

## Adding a maintainer

There is no second maintainer today. One would be added this way:

1. The maintainer, or a candidate with a record of reviewed contributions, proposes it in an issue.
2. The maintainer decides and records the decision on the issue.
3. The new maintainer is given merge rights on the repository and is added to
   [CODEOWNERS](.github/CODEOWNERS) (whose "until there is a second maintainer" comment is
   updated), the `administrators` and `core-team` lists in
   [security-insights.yml](security-insights.yml), and this page.
4. ADR-0023's consequences for a single maintainer (the Scorecard Code-Review deviation, a bus factor
   of one) are revisited in an amendment.

## Roles

| Role | Who | Duties |
|---|---|---|
| **Maintainer** | [@corker](https://github.com/corker) ([MAINTAINERS.md](MAINTAINERS.md), [CODEOWNERS](.github/CODEOWNERS)) | Reviews and merges every pull request, ADRs included; settles disagreements (above); evaluates `needs-triage` issues ([triage labels](docs/agents/triage-labels.md)); cuts releases ([release procedure](docs/maintainers/release.md)); handles vulnerability reports and subscribes to security alerts (ADR-0023 §6); reads conduct reports ([Code of Conduct](CODE_OF_CONDUCT.md#reporting-an-issue)) |
| **Contributor** | Anyone who opens an issue or a pull request | Follows [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md): agrees the approach on an issue first for anything bigger than a small fix, runs `mise run check`, contributes only work they have the right to contribute under Apache-2.0 §5 (no CLA, no DCO sign-off), discloses AI help with a `Co-Authored-By` trailer, and is accountable for every line they submit |
| **Coding agent** | Any AI tool a contributor or the maintainer uses | Follows [AGENTS.md](AGENTS.md) (and [agent-fleet.md](docs/maintainers/agent-fleet.md) when several work at once): works on a feature branch, runs `mise run check` and the sweeps before reporting a pull request ready, discloses itself with a `Co-Authored-By` trailer. **Agents never merge and never add `Signed-off-by`**; the human who opens the pull request is accountable for it |
| **Security contact** | The maintainer, through [GitHub private vulnerability reporting](https://github.com/byward-dev/byward/security/advisories/new) | Gives a first response within **14 days**, agrees the severity with the reporter, fixes in a private fork, publishes the advisory with the fixing release, requests CVE IDs through GitHub and credits reporters ([SECURITY.md](SECURITY.md)) |

## Continuity

byward rests on one person today. ADR-0023 records it: "Bus factor is one; the written release
procedure and ADRs reduce, not remove, that risk."

- **Written down:** the [release procedure](docs/maintainers/release.md), written so that any
  maintainer can cut a release without the original author, and the design decisions
  ([ADRs](docs/adr/README.md)).
- **No key to hand over:** releases are signed keyless with cosign through GitHub's OIDC identity in
  the release workflow, so there is no private signing key to pass on.
- **Not arranged:** no second person can administer the `byward-dev` organization, merge or release
  today, and no successor arrangement exists. The OpenSSF Best Practices `access_continuity`
  criterion stays Not met ([silver self-assessment](docs/security/bestpractices-silver.md)).
