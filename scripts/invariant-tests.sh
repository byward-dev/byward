#!/bin/sh
# Runs every test the security posture's invariants cite (posture-tests-check.sh --list), with -v,
# and fails unless each one passed: a cited test that skipped, such as a Landlock test where
# Landlock is unavailable, or that did not run at all, is evidence that was never produced (#1196).
# A cited test in an integration-tagged file needs PostgreSQL, so it must be one test:postgres's
# -run selects; that lane fails when any of its tests skips (postgres-lane-check.sh). For CI's Linux
# `test-invariants` job: elsewhere the Linux-only tests are not built and count as not run.
# Exit 1: a cited test failed, skipped or did not run, or a cited integration test is outside the
# postgres lane. Exit 2: nothing is cited, or the run left no output.
# Usage: sh scripts/invariant-tests.sh [repository root]
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
# As in postgres-lane.sh: GOFLAGS reaches go test too, from the environment or from go env -w, and a
# -skip there drops a selected test without a --- SKIP line; -short, -run and -list are refused too.
goflags=$(go env GOFLAGS)
case " $goflags " in *run* | *skip* | *short* | *list*)
  echo "invariant-tests: GOFLAGS ($goflags) selects tests; unset it (go env -u GOFLAGS too), so that only the arguments given do" >&2
  exit 2
  ;;
esac
root=${1:-.}
here=$(cd "$(dirname "$0")" && pwd)
names=$(sh "$here/posture-tests-check.sh" --list "$root")
[ -n "$names" ] || { echo "invariant-tests: the security posture cites no test" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# "NAME DIR TAG" for each Test… or Fuzz… func in a _test.go, TAG integration or -: the scan
# posture-tests-check.sh's defined= makes, with each name's directory and tag.
find "$root" \( -name .git -o -name .claude -o -name node_modules -o -name testdata \) -prune -o -name '*_test.go' -type f -print |
  while read -r f; do
    tag=-
    head -n 1 "$f" | grep -q '^//go:build integration' && tag=integration
    d=${f%/*}
    LC_ALL=C grep -oE '^func (Test|Fuzz)[A-Za-z0-9_]+\(' "$f" | sed 's/^func //; s/($//' | awk -v d="${d#"$root"/}" -v t="$tag" '{ print $0, d, t }'
  done > "$tmp/defined"

# test:postgres's -run and package directories, read from its run line as pgtest's laneSelection
# (lane_test.go) reads them. That test, in CI's `test` job, refuses a run line with a flag that
# could drop a test -run selects (-skip), or anything but packages after -run.
runline=$(sed -n '/^\[tasks."test:postgres"\]/,/^\[/p' "$root/mise.toml" | grep '^run = ' || true)
lane=$(printf '%s\n' "$runline" | sed -n "s/^run = \".*-run '\([^']*\)'.*/\1/p")
lanedirs=" $(printf '%s\n' "$runline" | sed -n "s/^run = \".*-run '[^']*' \([^\"]*\)\"\$/\1/p") "
outside=
units=
dirs=
for n in $names; do
  rows=$(awk -v n="$n" '$1 == n' "$tmp/defined")
  for d in $(printf '%s\n' "$rows" | awk '$3 == "integration" { print $2 }'); do
    case $lanedirs in *" ./$d/ "*) inlane=1 ;; *) inlane= ;; esac
    if [ -z "$lane" ] || [ -z "$inlane" ] || ! printf '%s\n' "$n" | grep -Eq "$lane"; then outside="$outside $n"; fi
  done
  if printf '%s\n' "$rows" | grep -q ' -$'; then
    units="$units${units:+|}$n"
    for d in $(printf '%s\n' "$rows" | awk '$3 == "-" { print $2 }'); do
      case " $dirs " in *" ./$d/ "*) ;; *) dirs="$dirs ./$d/" ;; esac
    done
  fi
done
if [ -n "$outside" ]; then
  for n in $outside; do echo "invariant-tests: $n is cited from an integration-tagged file, but test:postgres, the one Docker lane whose skips are checked, does not run it: add it to that lane, or cite a test the unit suite runs"; done
  exit 1
fi
[ -n "$units" ] || { echo "invariant-tests: no cited test outside the postgres lane" >&2; exit 2; }

# Streams go test's output as it runs, as postgres-lane.sh does.
# shellcheck disable=SC2086 # $dirs is a list of package paths
# The status is written whether go test passes or fails: under set -e a bare go test would end the
# group before it could be.
{ if (cd "$root" && go test -count=1 -v -run "^($units)\$" $dirs) 2>&1; then s=0; else s=$?; fi; echo "$s" > "$tmp/status"; } | tee "$tmp/log"
[ -s "$tmp/log" ] || { echo "invariant-tests: go test printed nothing" >&2; exit 2; }
bad=
if grep -Fq 'testing: warning: no tests to run' "$tmp/log"; then bad="
a package ran none of its cited tests (testing: warning: no tests to run)"
fi
for n in $(printf '%s\n' "$units" | tr '|' ' '); do
  if grep -Eq "^[[:space:]]*--- SKIP: $n( |/|\$)" "$tmp/log"; then bad="$bad
$n skipped"
  elif ! grep -Eq "^--- PASS: $n " "$tmp/log"; then bad="$bad
$n did not pass"
  fi
done
status=$(cat "$tmp/status" 2>/dev/null || echo 2)
if [ -n "$bad" ]; then
  printf 'invariant-tests: a cited test is evidence only when it runs:%s\n' "$bad" >&2
  exit 1
fi
[ "$status" -eq 0 ] || exit "$status"
echo "invariant-tests: $(printf '%s\n' "$units" | tr '|' '\n' | wc -l | tr -d ' ') cited tests passed, none skipped"
