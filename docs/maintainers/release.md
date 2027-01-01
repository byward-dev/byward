# How to cut a release

Written so that any maintainer can cut a release without the original author. Decisions:
[ADR-0019](../adr/0019-packaging.md) (packaging) and [ADR-0023](../adr/0023-project-governance.md)
(versioning, support).

Update this page in the same pull request that changes the pipeline (`.goreleaser.yaml`,
`.github/workflows/release.yml`).

## What a release contains

- Container image `ghcr.io/byward-dev/byward`, multi-arch (linux/amd64, linux/arm64), tag `vX.Y.Z`,
  and `latest` for a final release only: a pre-release (`-rc.N`) never moves `latest`
  (`.goreleaser.yaml`). Cosign keyless signature by digest, buildx provenance and SBOM.
- goreleaser archives: linux amd64/arm64 (supported), darwin amd64/arm64 (development only), with
  checksums, syft SBOM, cosign bundles and build provenance.
- Helm chart `oci://ghcr.io/byward-dev/charts/byward`, version `X.Y.Z` (a pre-release tag publishes a
  pre-release chart), its image pinned to the standard image's digest (`scripts/chart-package.sh`).
  Cosign keyless signature by digest and a provenance attestation, as the image.
- GitHub release notes, written from the version's [CHANGELOG](../../CHANGELOG.md) section and
  linking it.

## Choose the version

The project is in 0.y.z ([SemVer](https://semver.org/spec/v2.0.0.html)):

| Change since the last release | Bump |
|---|---|
| Anything breaking in the public interface (config keys, static-clients file, identity-assertion claims, audit schema, metric names, log fields, image paths or uid) | minor: `0.Y+1.0` |
| A removal of an item deprecated for at least one minor release | minor |
| New features, fixes, deprecations (old item still works, with a warning) | minor or patch |
| Security fix only | patch: `0.Y.Z+1` |

Security fixes go into the latest minor only (SECURITY.md).

## Steps

1. **`main` is green.** The latest `check` and `test:integration` runs on `main` pass, and the
   scheduled lanes (real Entra, fuzz, reproducible-build rebuild) have no open failures.
2. **Build and smoke-test locally without publishing:** `mise run release:smoke` (on Linux). It
   builds the snapshot and checks the archives, SBOMs and checksums, the image contract, and that
   the image serves, and packages the Helm chart around the snapshot's image.
3. **Security self-review: delta or full, and the trigger.** At the freeze, run the level
   [the self-review page](security-self-review.md#when-it-runs) gives, and name the trigger in the
   release notes, with the bugs that escaped since the previous run.
4. **Manual client checklist** (ADR-0024, lane "manual"): the full sign-in and a tool call through the
   proxy with Claude Code, Claude.ai, VS Code, Cursor and ChatGPT, plus OBO if it is enabled. Record
   the client versions in the release notes.
5. **Close the CHANGELOG section.** Each pull request that changes behaviour adds its entry as a file
   in [`changelog.d`](../../changelog.d/README.md); check that nothing merged since the last release is
   missing. Every pull request with `!` in its title has a `.breaking.md` file, and a release with
   breaking changes gets a section in the [upgrade guide](../how-to/upgrade.md). Then, on a branch with
   the whole git history:

   ```sh
   mise run changelog:release X.Y.Z   # dated today (UTC), or give YYYY-MM-DD after the version
   ```

   It writes the section and its links into [CHANGELOG.md](../../CHANGELOG.md), Breaking first, then Added,
   Changed, Fixed and Security, adds each missing pull request link from the merge commits, and deletes
   the files. An entry you add on this branch yourself needs its pull request link written out. Read the result, and move the entries that matter most to the top of their section: the
   task orders them by number. Merge this before you tag. A release candidate leaves the files where they are.

   For a **patch from a `release/X.Y` branch**, run it on that branch: a fix taken from `main` brings its file along.
   Afterwards bring the new section and its `[X.Y.Z]:` link to `main`, and delete there the files it holds: the
   docs lint fails until you do.

   **Draft the release notes** from that section, linking it
   (`https://github.com/byward-dev/byward/blob/vX.Y.Z/CHANGELOG.md`), with these sections in this
   order, empty ones left out:
   - **Breaking Changes**, each with the upgrade step;
   - **Schema migrations**: migrations are forward-only (ADR-0007), so say to back up the state
     directory first, because rolling back the image alone does not work;
   - **Deprecations**, with the release in which each item will be removed;
   - **Security**, linking the published advisories;
   - Features, Fixes.
6. **Wait for `ci` on the exact commit you tag.** That is `main` for a release from main, or the
   head of the `release/X.Y` branch for a patch or a release candidate cut there. `ci` runs on every
   push to `main` and to `release/**`, so the merged commit gets a run of its own; a green pull request
   before the squash merge is not enough. Check it passed:

   ```sh
   git fetch origin
   gh run list --workflow ci --commit "$(git rev-parse origin/main)"   # or origin/release/X.Y
   ```

7. **Tag that commit** with an annotated tag and push it. The tag push runs `release.yml`, which
   builds, signs and pushes the image and creates a **draft** GitHub release with the archives:

   ```sh
   git tag -a vX.Y.Z -m "vX.Y.Z" origin/main   # or origin/release/X.Y
   git push origin vX.Y.Z
   ```

8. **Verify what was published** with the commands in
   [docs/reference/packaging.md](../reference/packaging.md) (`cosign verify` for the image, the chart
   and the checksums, `gh attestation verify` for the image, the chart and an archive).
   **The first release with the chart only:** its GHCR package starts private. In the organization's
   packages, open `charts/byward`, set its visibility to public and link it to this repository, then
   check that `helm show chart oci://ghcr.io/byward-dev/charts/byward --version X.Y.Z` works signed out. Check the draft has the
   provenance asset `byward_X.Y.Z.intoto.jsonl` and that the `--bundle` form passes with it.
9. **Publish the draft release** with the notes from step 5. For a security release, publish the
   advisory at the same time (SECURITY.md).
10. **Point the docs at the new release, right after the tag**, in the first pull request you
   enqueue. From the moment a final tag is pushed, `sh scripts/docs-lint.sh` (in every pull
   request's check) reads it as the latest release, and lists each
   `ghcr.io/byward-dev/byward:<tag>` and each line naming another version beside "latest" or a
   release docs link (`/tree/vX.Y.Z/docs`, README.md's "the docs for a release are at its tag") that
   still names the old one: the check stays red until this pull request merges. Also bump the
   binary download example in [run-byward.md](../how-to/run-byward.md) (`V=`), which the lint does
   not read. A release candidate's tag never counts.

## Release candidates and patches

- **A release candidate** is a tag `vX.Y.Z-rc.N`, cut with the same steps. Its image gets only that
  tag; `latest` stays on the last final release. Check that the GitHub release is marked as a
  pre-release before you publish the draft.
- **A patch to an earlier minor** is cut from that minor's `release/X.Y` branch (for example
  `release/0.1`): open a pull request against the branch with the fix taken from `main`, wait for
  `ci` on the branch's head (step 6), and tag there. Only the latest minor gets security fixes
  (SECURITY.md).

## If something goes wrong

- Never move or reuse a published tag. Fix forward with the next patch version.
- If a broken release is out, mark the GitHub release as a pre-release or edit its notes to warn, and
  release the fix as the next patch.
