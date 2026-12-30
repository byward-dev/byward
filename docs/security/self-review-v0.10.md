# AI-run security self-review of v0.10, not an independent audit

AI agents reviewed byward's v0.10 code for security bugs on 2026-12-29 and 2026-12-30. They
confirmed **119 findings**: 2 high, 35 medium, 76 low and 6 informational. 14 of them,
both high ones included, were fixed before v0.10.0; 71 are planned for v0.11, and 34 are accepted.

**No independent person or firm took part.** The project ran the review on its own code, with models
from one vendor, Anthropic, whose models also helped write that code. An independent audit is tracked in
[#1224](https://github.com/byward-dev/byward/issues/1224). The review also missed things: see
[What it probably missed](#what-it-probably-missed).

> **Maintainer sign-off.** The maintainer has read this page and confirmed the severities and outcomes
> below, which an AI agent had drafted.
>
> - Name: Michael Borisov
> - Date: 2026-12-30
> - Changes to severities or outcomes: none

## What was reviewed

- **Commit:** [`9ebd9461`](https://github.com/byward-dev/byward/commit/9ebd9461b3098b753ca227bf516c9b45e5bd2bf5),
  the v0.10 code freeze. Every fix made since is outside the reviewed commit.
- **Size:** 63,657 lines of Go, or 54,508 without the test helpers (`internal/testutil`) and `scripts`.
  These are physical lines in non-test `.go` files, comments and blank lines included.
- **In scope:** the Go code under `cmd/` and `internal/`, without `internal/testutil`.
- **Not in scope:** the Helm chart, the Dockerfile, the CI workflows and scripts, the website, the
  source of the Go modules byward uses, and the identity providers and MCP servers it talks to.

## Who reviewed

| Step | Model | Agent runs |
|---|---|---|
| Find: read the code and report leads | Claude Fable 5.2 | 73 |
| Sort the static tools' output into leads | Claude Fable 5.2 | 4 |
| Merge duplicate leads | Claude Opus 5.6 | 1 |
| Verify: try to prove or refute each lead | Claude Opus 5.6; in 18 of the runs, partly Claude Opus 4.8 | 77 |
| Recheck each proof on an unchanged copy | Claude Opus 5.6 | 32 |
| Verify one lead that was split off later | Claude Opus 5.6 | 1 |
| **Total** | | **188** |

One more Opus 5.6 run drafted the severities and outcomes, and a Claude Haiku 5.5 run read two pages of
Google's documentation for it. Agent sessions also coordinated the review, prepared the recall test and scored it.

## How it worked

The method is described in [Run the security self-review](../maintainers/security-self-review.md).

1. **Find.** Agents read a copy of the code without its git history. They built and ran nothing.
   They used six strategies:

   | Strategy | Runs | Raw leads | Findings it reported | Found by no other |
   |---|---|---|---|---|
   | One agent per high-risk file or handler chain | 35, and 1 to rank the files | 123 | 74 | 35 |
   | One agent per class of bug fixed before | 12 | 69 | 41 | 21 |
   | Eight areas, checked against the [security invariants](../security-posture.md#security-invariants) and, from the model's own knowledge, OWASP ASVS 5.0 V10, RFC 9700 and the MCP security best practices | 8 | 49 | 33 | 5 |
   | The same eight areas, without the project's own security claims | 8 | 44 | 32 | 7 |
   | Six attacker goals, such as using another user's token | 6 | 18 | 13 | 2 |
   | Settings, their combinations, and code that runs before sign-in | 3 | 18 | 9 | 1 |

   The last two columns count the 118 findings of the main run. One of those came only from the static tools.
2. **Static tools and fuzzing.** CodeQL 2.27.7 (`security-extended` and the experimental Go queries),
   gosec 2.31.0 with its suppressions ignored, Semgrep CE 1.190.0 with Trail of Bits' Go rules, and
   NilAway at `541f9f7fa021`. They gave 4 leads. Each of the 26 fuzz targets ran for up to 2 minutes, and 25 passed. The
   other stopped on a mistake in the test itself, not in byward, and passed when run again
   with all inputs that hold a comma skipped.
3. **Verify.** Another agent got each lead's location and attack, but not the finder's reasoning. To
   confirm a lead it had to leave a proof that someone else can run.
4. **Recheck.** A third agent ran each proof on an unchanged copy of the commit. The one finding added later
   was verified on that copy by a single agent.
5. **Severity.** The verifiers drafted a CVSS 4.0 vector for each finding. Another agent then drafted the
   severities on this page from the effect, who can cause it and what it needs, and sometimes disagreed with the vectors.
   The maintainer confirmed them.

### From leads to findings

| Stage | Count |
|---|---|
| Raw leads: 321 from the finders, 4 from the tools | 325 |
| Different leads after merging | 140 |
| Confirmed by a verifier | 127 |
| Refuted | 9 |
| Unproven | 4 |
| Confirmed again on the unchanged commit | 118 |
| Added: one lead split off during scoring, then confirmed | 1 |
| **Findings** | **119** |
| Fixed on `main` by 2026-12-30 | 14 |

The nine confirmed leads that did not show on the unchanged commit all came from bugs planted for the
[recall test](#what-it-probably-missed); several leads can describe one bug. One verdict was changed from
confirmed to unproven by the coordinating session, because its test had passed.

The 119 proofs are of three kinds:

- **100 Go tests.** 93 fail because of the bug. Seven pass and print the bug's effect.
- **12 sets of HTTP requests** to a running byward, at least three of them inside a test, not to the built binary.
- **7 planted secrets** that turned up where they must not.

Some proofs are weaker than others:

- For the two high findings, the first proof assumed what Google sends (#1297), and used a stand-in for
  byward (#1298). #1298 was later reproduced on the real binary.
- Five low findings show only that a check doesn't notice a problem, and one uses a stand-in for a full disk.
- For #1283 the memory growth was shown, but not the crash that was first reported.
- Some show the effect in one part only, such as the store, and not through the whole proxy.

## Findings

| Outcome | High | Medium | Low | Info | Total |
|---|---|---|---|---|---|
| Fixed before v0.10.0 | 2 | 12 | 0 | 0 | 14 |
| Planned for v0.11 | 0 | 20 | 49 | 2 | 71 |
| Accepted | 0 | 3 | 27 | 4 | 34 |
| **Total** | **2** | **35** | **76** | **6** | **119** |

Each fix's pull request also looks for the same mistake elsewhere in the code, except #1296, which doesn't
record such a search. That replaces the separate search per bug class in the method, which this run skipped.

### Fixed before v0.10.0

State on 2026-12-30.

| Issue | Findings | Effect in the reviewed commit | Fix |
|---|---|---|---|
| [#1297](https://github.com/byward-dev/byward/issues/1297) | 1 high | With Google and only an email-domain limit, as the guide showed, a personal Google account with an address at that domain could pass the access gate | Merged, [#1328](https://github.com/byward-dev/byward/pull/1328): a warning and a corrected guide; byward still starts |
| [#1298](https://github.com/byward-dev/byward/issues/1298) | 1 high | On Linux, a stdio process under isolation could change another process's limits, byward's included, and make it stop | Merged, [#1332](https://github.com/byward-dev/byward/pull/1332) |
| [#1295](https://github.com/byward-dev/byward/issues/1295) | 1 medium | A revoked Entra app-only token could work again before it expired | Merged, [#1296](https://github.com/byward-dev/byward/pull/1296) |
| [#1299](https://github.com/byward-dev/byward/issues/1299) | 2 medium | In gateway mode, a message with two spellings of one key could, with an unusual upstream, get past tool permissions, or past the limits on what an upstream may ask a client | Merged, [#1330](https://github.com/byward-dev/byward/pull/1330) |
| [#1300](https://github.com/byward-dev/byward/issues/1300) | 1 medium | A signing key the IdP withdrew could stay trusted without a time limit, for app-only tokens and ID-JAGs | Merged, [#1336](https://github.com/byward-dev/byward/pull/1336) |
| [#1301](https://github.com/byward-dev/byward/issues/1301) | 1 medium | A stream that was already open at a direct resource went on after its token was revoked or expired | Merged, [#1334](https://github.com/byward-dev/byward/pull/1334): ends the stream when the token is revoked. When it only expires, the stream goes on, by decision; see [#1331](https://github.com/byward-dev/byward/issues/1331) |
| [#1302](https://github.com/byward-dev/byward/issues/1302) | 2 medium | Client registrations without a sign-in could keep new clients out, or take much storage | Merged, [#1335](https://github.com/byward-dev/byward/pull/1335) |
| [#1303](https://github.com/byward-dev/byward/issues/1303) | 1 medium | Behind a reverse proxy byward isn't told about, all users shared one rate limit, so one sender could block sign-in | Merged, [#1342](https://github.com/byward-dev/byward/pull/1342): a warning |
| [#1304](https://github.com/byward-dev/byward/issues/1304) | 1 medium | A credential an upstream repeats in an error could be written to the log | Merged, [#1333](https://github.com/byward-dev/byward/pull/1333) |
| [#1305](https://github.com/byward-dev/byward/issues/1305) | 2 medium | An upstream's response headers could steer an nginx in front of byward: to cache one user's answer for others, or to serve an internal page | Merged, [#1329](https://github.com/byward-dev/byward/pull/1329) |
| [#1306](https://github.com/byward-dev/byward/issues/1306) | 1 medium | Requests without a sign-in could cost much processor time in the access log's secret check | Merged, [#1341](https://github.com/byward-dev/byward/pull/1341) |

### Planned for v0.11

All were open on 2026-12-30.

| Issue | Findings | Effect |
|---|---|---|
| [#1283](https://github.com/byward-dev/byward/issues/1283) | 1 medium | byward's own answers to a stdio process that doesn't read them pile up in memory |
| [#1289](https://github.com/byward-dev/byward/issues/1289) | 1 low | After a short lack of file descriptors, a stdio process can stop getting downstream tokens |
| [#1307](https://github.com/byward-dev/byward/issues/1307) | 7 low | An audit record can lack or misstate what a call did, and one upstream can silence warnings about others |
| [#1308](https://github.com/byward-dev/byward/issues/1308) | 3 low | Fetches of client documents and key sets aren't limited enough per site |
| [#1309](https://github.com/byward-dev/byward/issues/1309) | 3 low | A client's own text on the consent and error pages can mislead a user |
| [#1310](https://github.com/byward-dev/byward/issues/1310) | 1 medium | A downstream token from one of a user's sign-ins is reused in that user's others |
| [#1311](https://github.com/byward-dev/byward/issues/1311) | 2 low | A made-up callback is reported like a real IdP error |
| [#1312](https://github.com/byward-dev/byward/issues/1312) | 1 medium | One upstream's many change notices can make other users' token refreshes fail |
| [#1313](https://github.com/byward-dev/byward/issues/1313) | 1 medium, 2 low | A gateway upstream is contacted for, and gets the identity of, users who may use nothing there; such a user can notice that it exists and send it an answer |
| [#1314](https://github.com/byward-dev/byward/issues/1314) | 3 medium, 2 low | One caller or upstream can make a gateway resource use much memory, storage or processor time |
| [#1315](https://github.com/byward-dev/byward/issues/1315) | 1 medium, 5 low | In unusual file layouts, stdio isolation doesn't protect all of byward's own files, or starts another program than the one named |
| [#1316](https://github.com/byward-dev/byward/issues/1316) | 5 medium, 3 low | One signed-in user can take the request or stream slots that others need |
| [#1317](https://github.com/byward-dev/byward/issues/1317) | 2 low | A replica with a wrong clock goes unnoticed |
| [#1318](https://github.com/byward-dev/byward/issues/1318) | 2 medium, 1 low | byward can miss that a database was restored, or take a crash for a restore |
| [#1319](https://github.com/byward-dev/byward/issues/1319) | 4 low | A revocation that fails isn't retried or reported; in rare cases a remembered consent outlives a revocation, or one sign-in completes twice |
| [#1320](https://github.com/byward-dev/byward/issues/1320) | 1 low | `revoke-user` doesn't say when no user matched |
| [#1321](https://github.com/byward-dev/byward/issues/1321) | 10 low, 2 info | Separate small mistakes |
| [#1322](https://github.com/byward-dev/byward/issues/1322) | 1 medium, 1 low | Requests without a sign-in can keep the store busy |
| [#1323](https://github.com/byward-dev/byward/issues/1323) | 2 medium | One user's stdio process decides the protocol version for all users of that upstream |
| [#1324](https://github.com/byward-dev/byward/issues/1324) | 1 medium, 1 low | A stdio process's waiting messages can use up byward's memory, and its output can flood the log |
| [#1325](https://github.com/byward-dev/byward/issues/1325) | 1 medium | A request to a stdio process that stopped reading has no time limit while it is being sent |
| [#1326](https://github.com/byward-dev/byward/issues/1326) | 1 low | Another local process can delay a stdio process's downstream token |

### Accepted

These 34 follow from a decision, a standard or an operator's own setup, or have a small effect. In the
reviewed commit the docs covered 20 of them fully, 9 partly and 5 not at all. [#1350](https://github.com/byward-dev/byward/pull/1350),
merged on 2026-12-30, adds or extends the text for 19 and lists all 34. Of the other 15, 14 were already covered
and one needs no text.

| Subject | Findings | What is accepted |
|---|---|---|
| Floods | 2 medium, 3 low | A flood from very many addresses, or a few slow sites, can keep new users or clients out for a while. A flood can crowd out audit records, and each replica applies its own limit while the database is slow. byward can be made to send a GET to a public address |
| Operator choices | 1 medium, 3 low, 1 info | The internal port has no sign-in, so whoever the operator exposes it to, and any local stdio process, can read metrics and names. A subject claim many users share, secrets in environment variables on a host without Landlock, and v0.9 beside v0.10 replicas are the operator's to avoid |
| Headers from clients | 3 low | Some headers a client sets reach the upstream or the traces unchecked |
| The IdP | 3 low, 1 info | Some failed sign-ins and exchanges are tried again at the IdP. Around an IdP's key change, a stranger can delay sign-ins for about a minute. Two refreshes at once at two replicas can sign the user out |
| Restores and clocks | 3 low | A revocation can miss a token when two hosts' clocks differ or a backup is restored |
| Sign-in | 6 low, 1 info | Effects of open client registration, remembered consent and shared addresses. A hostile page can interrupt a sign-in while it is open. Many sign-ins at one client can end a user's oldest ones at others. A client's signed proof meant for two servers is accepted. An error lists the addresses of all resources |
| stdio processes | 6 low, 1 info | byward sets no memory or process limits, some file names and command lines stay visible to other processes, and a detached child can outlive its session. The check for code a process could change misses some forms. Clients of one user share a process's log messages |

### Refuted and unproven

- **Refuted: 9.** One was a planted bug that, as far as was checked, can't be reached. Of the other eight:
  - four are stopped by a check: very large log values are hidden, IPv6 addresses with a zone are never
    dialled, RSA keys over 4,096 bits are refused, and stdio upstreams can't be combined with PostgreSQL;
  - four describe real behaviour that is documented or crosses no trust boundary, though one's worst claimed
    effect didn't happen.
- **Unproven: 4.** The verifiers could not settle these:
  - whether very many stored revocations can make byward refuse all tokens;
  - whether, with an issuer that several tenants share, another tenant could get an ID-JAG accepted
    ([#1353](https://github.com/byward-dev/byward/issues/1353), planned for v0.11);
  - whether the token socket's known race on Linux before 6.5 is wider than documented;
  - whether stopping a stdio process can hit another process
    ([#1290](https://github.com/byward-dev/byward/issues/1290), found separately; fix open in
    [#1346](https://github.com/byward-dev/byward/pull/1346)).

## What it probably missed

- **Planted bugs.** Before the review, an agent planted 10 bugs in the finders' copy. The finders reported
  9, and 8 of those were confirmed. The ninth was refuted, because as far as was checked it can't be
  reached. One was never reported.
- **Planted false leads.** All 5 false leads given to the verifiers were refuted.
- **Per class of bug.** Not measured: ten bugs are too few.
- **Bugs known before.** Not measured: the test had none.
- **An estimate from the overlap.** 71 of 117 findings came from one strategy only. From that overlap, a
  standard estimate (Chao2) gives **about 87 more findings of the same kind** that nobody
  reported (95% interval: 47 to 165). Treat it as a rough lower bound. A second method (Chapman) failed: it gave
  58 in all, fewer than were already found.

**Don't read 9 of 10 as the share of real bugs found.** The planted bugs were easier: 8 of the 9 reported
came from two or more strategies, against 39% of the real findings. The same agent session planted
and scored them.

The estimate has limits too. The strategies share one model family and one codebase, which makes it too
low; some looked at chosen parts only, which makes it too high. It counts findings of every severity, not
serious bugs.

## Bugs that escaped earlier checks

Between 2026-12-26 and 2026-12-28, before this review, **34 security-relevant bugs** were found that a pull
request's own checks had missed. All 34 were fixed before the reviewed commit, about half of them before that pull
request merged. Most were found by a separate AI review of a pull request, by a model of the same vendor. Bugs found after 2026-12-28 are not
counted here, nor are the findings of the 2026-12-27 review (#1165 to #1183).

The classes are those of the [agent fleet rules](../maintainers/agent-fleet.md) and "other", assigned by an AI
agent: 22 other, 4 a second copy of a rule, 3 a missing lifecycle cell (a state or event nobody tried), 3 complexity
and 2 a single-instance assumption (true for one replica only).

| Issue or pull request | Bug | Class |
|---|---|---|
| [#1186](https://github.com/byward-dev/byward/pull/1186) | After a restore, the switch to a new epoch could fail every time on a large or busy store | missing lifecycle cell |
| [#1186](https://github.com/byward-dev/byward/pull/1186) | A restarted replica could miss a restore | missing lifecycle cell |
| [#1189](https://github.com/byward-dev/byward/pull/1189) | A link could scroll to the consent page's confirmation box and focus it | other |
| [#1190](https://github.com/byward-dev/byward/pull/1190) | One upstream's process could redirect the isolation rule for another upstream's command | second copy of a rule |
| [#1191](https://github.com/byward-dev/byward/pull/1191) | The gateway's own answers had no write deadline | other |
| [#1197](https://github.com/byward-dev/byward/pull/1197) | The per-site limit on client document fetches counted spellings of one IP address apart | second copy of a rule |
| [#1197](https://github.com/byward-dev/byward/pull/1197) | The docs called that starvation closed when it was only made harder | other |
| [#1198](https://github.com/byward-dev/byward/issues/1198), [#1209](https://github.com/byward-dev/byward/pull/1209) | One user's process could change a command that the next user's process runs | other |
| [#1198](https://github.com/byward-dev/byward/issues/1198), [#1209](https://github.com/byward-dev/byward/pull/1209) | The check for that missed relative script arguments and paths in flags | other |
| [#1198](https://github.com/byward-dev/byward/issues/1198), [#1209](https://github.com/byward-dev/byward/pull/1209) | It missed three file extensions | other |
| [#1198](https://github.com/byward-dev/byward/issues/1198), [#1209](https://github.com/byward-dev/byward/pull/1209) | It missed relative paths in flags | other |
| [#1198](https://github.com/byward-dev/byward/issues/1198), [#1209](https://github.com/byward-dev/byward/pull/1209) | It judged a relative command path as text, not as the kernel resolves it | second copy of a rule |
| [#1199](https://github.com/byward-dev/byward/pull/1199) | Invariant 16 claimed more about cookies than the code does | other |
| [#1203](https://github.com/byward-dev/byward/issues/1203) | An upstream's reporting headers reached the client from byward's origin | other |
| [#1202](https://github.com/byward-dev/byward/pull/1202) | With v0.9 and v0.10 replicas on one database, later sign-ins could end an active one; fixed in the upgrade guide | single-instance assumption |
| [#1205](https://github.com/byward-dev/byward/issues/1205), [#1220](https://github.com/byward-dev/byward/pull/1220) | One caller's capability could make byward ask an upstream for its protocol version again and again | other |
| [#1205](https://github.com/byward-dev/byward/issues/1205), [#1220](https://github.com/byward-dev/byward/pull/1220) | A wrong protocol version stayed set for every caller | complexity |
| [#1205](https://github.com/byward-dev/byward/issues/1205), [#1220](https://github.com/byward-dev/byward/pull/1220) | A refused caller that kept asking made slower callers' requests fail | complexity |
| [#1205](https://github.com/byward-dev/byward/issues/1205), [#1220](https://github.com/byward-dev/byward/pull/1220) | byward read its own answers as the upstream's, and set the version for every caller from them | other |
| [#1205](https://github.com/byward-dev/byward/issues/1205), [#1220](https://github.com/byward-dev/byward/pull/1220) | One caller's query string decided the version for every caller | other |
| [#1206](https://github.com/byward-dev/byward/pull/1206) | One caller could stop an upstream's change notices for every caller for 10 minutes | other |
| [#1192](https://github.com/byward-dev/byward/pull/1192), [#1219](https://github.com/byward-dev/byward/pull/1219) | The docs understated which files' metadata an isolated process could change | other |
| [#1192](https://github.com/byward-dev/byward/pull/1192), [#1219](https://github.com/byward-dev/byward/pull/1219) | The filter for such changes missed a newer system call | other |
| [#1236](https://github.com/byward-dev/byward/pull/1236) | A gateway call's answer was written without a deadline | missing lifecycle cell |
| [#1236](https://github.com/byward-dev/byward/pull/1236) | Lifting one write's deadline could remove another's | complexity |
| [#1239](https://github.com/byward-dev/byward/issues/1239) | An HTTP/2 client that stops reading could hold requests past the write deadline | other |
| [#1246](https://github.com/byward-dev/byward/pull/1246) | With a refresh grace of 0, two refreshes of one token at once could both succeed | other |
| [#1243](https://github.com/byward-dev/byward/issues/1243) | With a refresh grace of 0, replicas whose clocks differ could accept a used refresh token once more | single-instance assumption |
| [#1184](https://github.com/byward-dev/byward/issues/1184) | A refused `requestState` was audited as a success | other |
| [#1252](https://github.com/byward-dev/byward/issues/1252) | A call to an unavailable upstream was audited as a success | other |
| [#1255](https://github.com/byward-dev/byward/issues/1255) | A startup refusal could print a secret given as a command argument | other |
| [#1255](https://github.com/byward-dev/byward/issues/1255) | `doctor --json` printed invisible characters from remote text unescaped | second copy of a rule |
| [#1256](https://github.com/byward-dev/byward/issues/1256) | The subject claim could be set to one that a whole domain or tenant shares | other |
| [#1196](https://github.com/byward-dev/byward/issues/1196) | A test cited as evidence for an invariant never ran in CI | other |

## What was not checked

- **Code no finder saw.** At least 97% of the lines that can be told apart, about half of all lines, were
  shown to some finder; 92% with the shared test suites for stores and rate limits. To measure that, the
  output of the finders' tool calls was compared with every source line of 20 characters or more that occurs
  in one file only. One file was never shown: `internal/upstream/stdio/clock.go`, 22 lines. The least read
  were setup and diagnostic commands (`byward init`, `doctor`, the Entra setup script). Being shown is not the
  same as being examined.
- **What finders called right.** They also listed about 1,300 points they had checked and found right, by
  reading only. Nobody verified those, so they are not published here.
- **Real services.** Proofs used byward's fake IdP and upstreams. No real Entra, Google or other IdP, and
  no CDN, was attacked.
- **Tool gaps.** Semgrep could not parse part of `internal/store/postgres/postgres.go`. CodeQL and NilAway
  skipped two files used only on macOS.
- **Limits on the agents.** "No network" and "read only this copy" were instructions, not a sandbox. A
  search of the finders' and verifiers' logs found no call that broke them. All agents were also given the
  project's instruction files, which name its security rules, so no pass was wholly without them.

An independent audit would add people who did not build byward, other tools and habits, tests against real
deployments, and questions about the design that nobody here thought to ask.
