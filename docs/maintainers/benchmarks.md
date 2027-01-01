# Run and read the benchmarks

[ADR-0024 §10](../adr/0024-testing-strategy.md) asks for Go benchmarks on the hot path, compared
with the previous run. They measure what each MCP request pays in byward's own code, one path at a
time, and what the OAuth endpoints and the audit stream pay for their limits. The
[load test](load-test.md) measures the whole request against the 2 ms p99 budget; the benchmarks
show which path moved when it does. The [sizing page](../how-to/size-replicas.md) builds on both.

## What they measure

Every benchmark reports time (`sec/op`), bytes (`B/op`) and allocations (`allocs/op`).

| Benchmark | Package | Path | Rows |
|---|---|---|---|
| `BenchmarkOpen` | `internal/token` | opening a sealed access token (`Sealer.Open`) | `claims=roles`: roles, email and name, the usual token; `claims=200groups`: at Entra's group overage limit, near the largest a token gets |
| `BenchmarkDenied` | `internal/denylist` | the deny-list check (`List.Denied`) | `list=empty`, and `list=large`: 10,000 revoked grants and 1,000 subject cut-offs, all within the retention window; each with a live token, one whose grant is revoked, and one issued before its subject's cut-off |
| `BenchmarkRewrite` | `internal/upstream/relay` | the relay's `Rewrite` of an MCP tool call, with the inbound request's clone that `ReverseProxy` makes before it | `headers=none`; `headers=assertion`: an identity assertion; `headers=assertion+downstream`: and a downstream token |
| `BenchmarkMint` | `internal/assertion` | signing the identity assertion | one |
| `BenchmarkAllow` | `internal/ratelimit` | the per-address limit on the OAuth endpoints (`Limiter.Allow`), without the shared PostgreSQL budget | `table=one/addr=known`; on a full table of 100,000 addresses, every bucket draining: `addr=known`, `addr=new` (counted in the overflow bucket) and `addr=new-sweep` (a sweep of the whole table is due, at most once a second) |
| `BenchmarkAllow` | `internal/logging` | the audit stream's limit on unauthenticated events (`Limiter.Allow`) | `table=one/source=known`; on a full table of 10,000 sources, none of whose minute has ended: `source=known`, `source=new` (sharing the overflow entry) and `source=new-sweep` (a sweep of the whole table is due, at most once a minute) |

`BenchmarkRewrite` sets ready strings: minting the assertion is `BenchmarkMint`, and getting a
downstream token is a call to the IdP, cached per sign-in.

## Run them

```sh
mise run bench                 # origin/main against the working tree
mise run bench v0.7.0 HEAD     # any two revisions
```

`scripts/bench.sh` builds each package's test binary once per revision (the old one from
`git archive`, so the checkout is not touched), then runs the two in turn, one round each, flipping
the order every round so that drift on the machine falls on both. `benchstat` compares them.

- `BENCH_COUNT`: rounds, default 10; `benchstat` needs at least 6 for a confidence interval.
- `BENCH_FILTER`: a `-bench` pattern, default all.
- `BENCH_PKGS`: the packages, default the six above.
- `BENCH_OUT`: where the outputs go, default `build/bench` (`old.txt`, `new.txt`, `benchstat.txt`,
  `summary.md`).

With the defaults a run takes about 6 minutes. Run one at a time, on a machine doing little else.

The same commit twice compares nothing and says so. An old revision that cannot build a package's
benchmarks, or lacks some of them, is reported, and only the new side is measured there.

## Read the result

`benchstat` shows the median of each side with its 95 % confidence interval (`± x%`), then the
change. `~` means the difference is within the noise (p ≥ 0.05): treat it as no change.

- **Allocations** are exact: two runs of the same code agree. A change there is a real change in
  the code. **Bytes** nearly so: the 200-group token open varied by about 20 bytes in 52 KiB.
- **Time** is noisy, more so on a shared machine: in the A/A run below, the same code against
  itself, the intervals reached ±148 % on the 12 ns deny-list check and ±41 % on the 27 µs mint,
  yet the medians agreed within 3.5 % and every row read `~`. Trust a time change only when
  `benchstat` flags it and a second run agrees.

## The weekly run

`.github/workflows/bench.yml` runs on Mondays (and on demand, and on a pull request that changes
the script or the workflow). It compares main with main a week earlier (`git rev-list -1
--before=7.days`), or a pull request's base with its head, both on the same runner: GitHub's
runners change hardware between runs, so numbers from two runs do not compare.

- The job summary has the `benchstat` table; the `bench-results` artifact (kept 90 days) has the raw
  outputs.
- No commit in the week: the summary says "No change since" and the job passes.
- It never gates, and it fails only when the benchmarks cannot build or run.

A gate on time needs runner noise measured over several weeks first. One on allocations could come
sooner, as they do not vary.

## Baseline

The figures sizing builds on. Commit 61b94f88, 2026-12-05; Go 1.27.4 darwin/arm64; Apple M4 Pro
(14 cores), 48 GB, macOS 26.6.2; 10 rounds; the median, with the A/A run's interval. The machine
was shared with other work, so the time intervals are wide.

| Benchmark | Time | Bytes | Allocations |
|---|---|---|---|
| `Open/claims=roles` | 1.32 µs ± 19 % | 1.59 KiB | 15 |
| `Open/claims=200groups` | 24.3 µs ± 37 % | 51.3 KiB | 229 |
| `Denied/list=empty/token=live` | 12.1 ns ± 3 % | 0 | 0 |
| `Denied/list=empty/token=grant-revoked` | 12.2 ns ± 38 % | 0 | 0 |
| `Denied/list=empty/token=subject-cut-off` | 12.1 ns ± 137 % | 0 | 0 |
| `Denied/list=large/token=live` | 18.0 ns ± 112 % | 0 | 0 |
| `Denied/list=large/token=grant-revoked` | 14.5 ns ± 64 % | 0 | 0 |
| `Denied/list=large/token=subject-cut-off` | 20.6 ns ± 50 % | 0 | 0 |
| `Rewrite/headers=none` | 1.07 µs ± 19 % | 1.37 KiB | 7 |
| `Rewrite/headers=assertion` | 1.10 µs ± 19 % | 1.38 KiB | 8 |
| `Rewrite/headers=assertion+downstream` | 1.14 µs ± 28 % | 1.40 KiB | 9 |
| `Mint` | 26.9 µs ± 41 % | 19.2 KiB | 236 |

Per request with roles-only tokens and an identity assertion, these paths together cost about
29 µs, nearly all of it signing the assertion: under 2 % of the 2 ms budget.
