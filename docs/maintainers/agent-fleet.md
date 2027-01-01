# Agent fleet rules

Rules for when several coding agents work on this repository at once, under a coordinating
session. A single agent making one change needs only [AGENTS.md](../../AGENTS.md).

Several agents often work on this repo at once. These rules keep their work from colliding.

- **Own git worktree.** Work only in your own worktree off `origin/main`. Never `checkout`, `switch`,
  `reset`, `stash` or `pull` in the main checkout, and never touch another worktree.
- **Subagents get a unique scratch path.** Chain `cd <path> && <command>` so a failed `cd` stops the
  command instead of running it elsewhere. No `git checkout --`/`reset` in subagent briefs. Stop only
  processes you started, matched by your own scratch path, never with `kill -9` on a name pattern.
- **Gate every push on the push check.** Chain with `&&`, never `;`: `mise run check:push && git push …`.
  Capture the log with a redirect, not a pipe: `mise run check:push > check.log 2>&1 && git push …`.
  `check:push` is `check` without `vuln`, `test:fips` and the whole test suite: it tests only the
  packages the change touches and those importing them. CI runs all of `check` on every push, and
  READY, like the merge gate, needs CI green on the PR's head commit.
- **Trial until the v0.11 freeze: CI is the gate for a draft PR.** Before a push to a draft PR, these quick
  checks replace `check:push` as the push check, chained and logged the same way:
  - `mise run fmt` with no diff left, `go vet -tags integration ./...`, `mise run lint`, and
    `mise run lint:docs` when docs changed;
  - `go test` on the packages the change touches, on a Mac too when it touches platform code
    (`internal/tokensocket`, `internal/store/sqlite`, `internal/upstream/stdio`, darwin build tags), since CI
    tests on Linux;
  - the scan for made-up IDs, before every push: `go test ./internal/testutil/fakeidp/`. Target: no push fails
    in CI on that scan.

  What a merge needs doesn't change. Push once per round of fixes, not once per commit. Re-run a red CI
  without a change only for a failure you can name as infrastructure. Report each push that fails in CI and
  that `check:push` would have caught: the trial is judged by their number at the freeze.
- **Share the machine.** Sweep and mutant runs use `go test -p 4` with `GOMAXPROCS=4`, and only one
  stress or mutant run is going at a time on the machine. A test that times out while the load
  average is far above the core count is a load failure, not a finding: re-run it when the load drops.
  A pipe (`| tee`, `| grep`, `| tail`) returns the last command's status and hides a failing check.
- **Open PRs freely; merge conflicting ones one at a time.** Any number of PRs may be open and get CI. Don't
  rebase while you work, not even when `main` moves. Rebase earlier only when
  `git merge-tree --write-tree origin/main HEAD` reports a conflict. PRs that conflict neither with
  `main` nor with each other merge together: GitHub's merge queue tests up to 5 at once.
- **The merge slot.** When the sweeps are clean, report READY. Among PRs that conflict, the
  coordinating session gives the merge slot to one at a time. Holding it: rebase onto `origin/main`, keep both sides of
  any conflict, re-run the push check and any sweep a code conflict touched, push, and report again.
  Also re-run the runtime angle when `main` changed, since the merge-base, a Go package the PR
  also changes (`git diff --name-only` on both sides, compared by directory), even without a text
  conflict. The v0.9 fix review found three bugs that appeared only after such a rebase.
  The PR is then merged before the slot moves on.
- **Generated files are never hand-merged.** `docs/reference/settings.md` conflicts are resolved
  by regenerating it: `BYWARD_UPDATE_REFERENCE=1 go test ./internal/config/`.
- **Sweeps run as subagents,** through ordinary subagent calls. Multi-agent workflow tooling needs the
  maintainer's explicit opt-in. Runtime, reuse, coverage and quality get one subagent each. One takes the five
  SOLID angles together, and reports on each by name.
  **Trial until the v0.11 freeze:** one more takes names, pyramid, determinism, data-driven and structure vs
  behaviour together, and reports on each by name. Target: no byward bug missed because of it.
- **The independent review starts after sweep round 1.** For a Full-tier change, send the coordinating session
  the SHA and the range once round 1's fixes are committed. It has them reviewed by an agent that hasn't seen
  the sweeps, while the later rounds go on. Tell it when production logic changes after that SHA: it reads
  the difference, and a large one gets a second review.
- **A mutation result counts only if the run was real:** the baseline is green with the same
  toolchain (the pinned Go, not an untrusted tool setup that fails before tests run), and the killing
  test is named and seen failing on the mutant.
- **Don't poll CI in loops.** The GitHub API budget is shared by every agent on the account; let the
  coordinating session watch checks, or wait at least 60 s between polls.
- **One session files issues.** When several agents work at once, send issue drafts to the
  coordinating session instead of filing them, so nothing is filed twice.
- **Closing keywords before the queue.** Before it enqueues a PR, the coordinating session checks
  that the issues GitHub will close (`gh pr view <n> --json closingIssuesReferences`) are exactly
  the issues the PR finishes. GitHub reads "closes #N" anywhere in the body, prose included, so a
  stacked PR names a later PR's issue with "Ref #N", never "closes", "fixes" or "resolves".
- **A gate tells "passed" from "did not run".** A merge check that waits for a signal (a check run,
  a review) reports when the signal never arrived, instead of passing. A reviewer that stops
  running must show up the first time, not days later. A new or changed gate ships a test where
  its evidence step yields nothing and the gate fails, run where the gate runs (macOS `sh` and
  `dash` locally, Linux in CI). The rule came from #932 (#930); the push gate missed it in #1148
  (fixed in #1150).
- **A real client before READY.** A change to what `/token` accepts, or to what the authorization
  server metadata advertises, runs against at least one real client SDK before READY, not only the
  fakes in `internal/testutil`: clients choose their behaviour from the metadata in ways no fake
  models.
- **Trial until the v0.11 freeze: the trial runtime run has every step of the final one.** Before a release,
  the runtime run is tried out first. Steps left out there hide their script's faults until the final run, as the
  Keycloak step did for v0.10. Target: no script fault first seen in the final run.
- **Weekly triage.** The coordinating session triages `needs-triage` issues at least once a week.
- **Fix review at each release cut.** Classify the fixes since the last release by cause: a second
  copy of a rule, complexity, unrequested scope, a missing lifecycle cell, a single-instance
  assumption (#1078), or drift after a rebase (the merge slot above). A new class goes into
  a class issue, and a new rule into these docs.
- **Work review at each release cut,** beside the fix review. The coordinating session measures the time
  from finished to merged, the CI time, the sweep rounds per PR, which angles and reviews found real bugs,
  and the time spent waiting for the maintainer. It proposes at most three changes to these rules, each a
  trial with a target number and an end date, and says of each earlier trial whether to keep, change or
  drop it. The maintainer decides. Between releases, only what blocks several PRs at once is changed.
- **A rule that can be checked mechanically becomes a test** (a registry walk, a source scan or a
  golden), not prose.
