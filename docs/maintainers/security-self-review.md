# Run the security self-review

byward's security self-review is run by AI agents. It is not an independent audit (#1224). This
page says how a run works and when one is due. Two rules shape it: every finding needs a proof a
machine can check, and recall is measured, not assumed.

A run starts many agents, so it needs the maintainer's explicit opt-in, like any other multi-agent
work ([agent fleet rules](agent-fleet.md)).

## When it runs

| Level | Trigger | Runs |
|---|---|---|
| Per PR | Every Full-tier PR ([AGENTS.md](../../AGENTS.md) sweep tiers) | One unanchored Fable review of the diff |
| Delta | Every release cut, at the freeze | The ranked fan-out (step 4) on the diff since the last audited commit, a variant pass for each bug class the release fixed, the static tools, and 4–6 fresh seeds. About 20–40 agent runs. |
| Full | A trigger below | The whole method. About 130–170 agent runs; a lean variant takes about 60. |

A full run is due when any of these holds:

- A new trust boundary or protocol revision: a new IdP adapter, transport or store, or an MCP spec
  revision.
- The auditing model is a new model generation.
- About a third or more of the security-core lines have changed since the last full run.
- A High or Critical bug escaped: it was found outside a run, in code a run covered. First review why
  it was missed, then run that area in full again.
- Before 1.0, and before a funded independent audit (#1224).
- Otherwise, six months have passed since the last full run.

Each release's notes list the bugs that escaped since the previous run. Over time, they are the
measure of recall.

## Method

1. **Scope.**
   - Pin one commit.
   - Count the code the same way each time: non-test `.go` files, physical lines. Give the count with
     and without `internal/testutil` and `scripts`.
   - Turn the invariants in [the security posture](../security-posture.md#security-invariants) into
     questions ("check whether X can happen"), never into claims. A reviewer told that something is
     safe measurably finds less.
2. **Recall probes.** A seeder agent plants bugs in a copy made with `git archive`. The reviewers
   never see the seeder, and the answer key stays outside the copy.
3. **Static tools.**
   - CodeQL `security-extended` with the experimental Go queries.
   - Standalone gosec in audit mode, with `#nosec` overridden.
   - Semgrep CE with third-party Go security rules.
   - NilAway, once.
   - The fuzz targets.

   A Fable run triages each tool's output. Only step 5 closes a tool's hit.
4. **Review strategies.** Each runs in a copy with no network and no `gh`.
   - **Area passes.** Two passes per area: one without the security posture, and one driven by the
     checklists (OWASP ASVS 5.0 V10, the MCP security best practices).
   - **Ranked fan-out.** Rank the files by risk, then run one agent per high-risk file or handler chain.
   - **Variant analysis**, seeded from bug classes already fixed.
   - **Six goal questions.** Can a request:
     - use another user's token?
     - get an inbound token sent upstream?
     - put a secret in a log?
     - send a client's URL into a private network?
     - escape Landlock from a stdio upstream?
     - share store state across clients?
   - **Three fresh-context passes over the settings registry:**
     - what each default makes reachable;
     - pairs of settings that silently turn off a control;
     - code reachable before authentication.
5. **Verify.** One run per lead.
   - The verifier gets only the claimed location and the attack, never the reviewer's reasoning.
   - It must leave one of three proofs:
     - a failing Go test;
     - an HTTP reproduction against the built binary with the fake IdP;
     - a hit on a planted canary secret.
   - A lead with no reproduction is recorded as "unproven" and not filed.
   - A few planted false positives check that the verifier refutes.
6. **Severity.** An agent drafts the CVSS 4.0 vector and the difficulty; the maintainer sets the final
   ones.
7. **Variants and lasting fixes.** Each confirmed bug class gets a variant pass. It then becomes a
   rule, a golden (#656, #657, #658) or a test.
8. **Recall and coverage.**
   - Seeded recall per bug class.
   - The share of known positives found again.
   - A capture–recapture estimate across the strategies, reported only as a lower bound.
   - A coverage map built from the agents' tool-call logs.
9. **Publish.** Title the result "AI-run security self-review, not an independent audit". It gives:
   - the commit, the line counts, and the models with their versions;
   - the caveat that byward is written with help from the same vendor's models;
   - what was in scope and what was out;
   - the funnel: raw, then reproduced, then confirmed, then fixed;
   - recall per class, or "not measured";
   - negative results, and the files no agent opened;
   - what an independent audit would add.

   Exploit details stay in the fixing PR's regression test, never in the issue.

## Runs

| Date | Commit | Level | Report |
|---|---|---|---|
| 2026-12-27 | 2530afd9 | Before this method: area reviewers, then an independent verifier | Findings filed as public issues that cite the run (#268) |
| 2026-12-30 | 9ebd9461 | Full, on the v0.10 freeze commit (#1227) | [Self-review of v0.10](../security/self-review-v0.10.md) |
