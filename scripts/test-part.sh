#!/bin/sh
# Runs part K of N of the unit tests: `mise run test`'s command (go test -race ./...), with -run
# selecting the top-level tests, fuzz targets and examples whose name's length leaves the remainder
# K mod N when divided by N. CI's `test` job runs all N parts at once; `mise run test` stays the
# whole suite.
# Why the length: every name has exactly one, so every test, in a new package too, is in exactly one
# part, with no list to keep. A subtest runs with its test. A list, or a split by package, would need
# upkeep, and internal/server alone takes most of the time.
# The parts take about the same time by measurement, not by design: a few slow tests can land in one
# part. When the parts drift apart, or grow slow, raise N: add an entry to the matrix in
# .github/workflows/ci.yml, and nothing else changes.
# Exit 1: a test failed, or the part ran no test at all. Exit 2: wrong arguments, or a GOFLAGS that
# selects tests.
# Usage: sh scripts/test-part.sh K N    (1 <= K <= N <= 99)
set -eu
usage() { echo "usage: test-part.sh K N, with 1 <= K <= N <= 99 (got: $*)" >&2; exit 2; }
[ $# -eq 2 ] || usage "$@"
for n in "$1" "$2"; do
  case $n in [1-9] | [1-9][0-9]) ;; *) usage "$@" ;; esac
done
[ "$1" -le "$2" ] || usage "$@"
# As in postgres-lane.sh and invariant-tests.sh: a -skip or -run in GOFLAGS, from the environment or
# from go env -w, would drop tests from this part that no other part runs.
goflags=$(go env GOFLAGS) || exit 2
case " $goflags " in *run* | *skip* | *short* | *list*)
  echo "test-part: GOFLAGS ($goflags) selects tests; unset it (go env -u GOFLAGS too), so that only the part does" >&2
  exit 2
  ;;
esac
pattern="^(.{$2})*.{$(($1 % $2))}\$"
echo "test-part: part $1 of $2, the tests matching $pattern; to repeat it: mise run test:part $1 $2"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The status is written whether go test passes or fails, as in invariant-tests.sh.
{ if go test -race -run "$pattern" ./... 2>&1; then s=0; else s=$?; fi; echo "$s" > "$tmp/status"; } | tee "$tmp/log"
status=$(cat "$tmp/status" 2>/dev/null) || { echo "test-part: go test left no exit status" >&2; exit 1; }
if [ "$status" -ne 0 ]; then
  echo "test-part: part $1 of $2 failed; to repeat it: mise run test:part $1 $2" >&2
  exit 1
fi
# go test exits 0 when -run matches nothing. A package may have no test in this part; all of them may not.
ran=$(grep -E '^ok[[:space:]]' "$tmp/log" | grep -Fvc '[no tests to run]' || true)
if [ "$ran" -eq 0 ]; then
  echo "test-part: part $1 of $2 ran no test in any package" >&2
  exit 1
fi
echo "test-part: part $1 of $2 passed, with tests in $ran packages"
