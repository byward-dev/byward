#!/bin/sh
# Fails when a `go test -v` log of the PostgreSQL lane shows a test that did not run: a test or
# subtest that skipped (pgtest.Require skips without BYWARD_POSTGRES=1, so a lane that lost the
# variable would skip every test and still pass), or a package where -run matched nothing. Also
# fails when the log shows no top-level test passing, so a missing -v, an empty log or a lane that
# selected nothing cannot pass by checking nothing (#1196). Part of test:postgres.
# Exit 1: a test skipped or a package ran none. Exit 2: the log is missing or shows no test passing.
# Usage: sh scripts/postgres-lane-check.sh <log>
set -eu
log=${1:?usage: postgres-lane-check.sh <log>}
[ -f "$log" ] || { echo "postgres-lane-check: $log is missing" >&2; exit 2; }
skipped=$(grep -E '^[[:space:]]*--- SKIP: ' "$log" || true)
none=$(grep -F 'testing: warning: no tests to run' "$log" || true)
if [ -n "$skipped" ] || [ -n "$none" ]; then
  [ -z "$skipped" ] || printf '%s\n' "$skipped"
  [ -z "$none" ] || printf '%s\n' "$none"
  echo "postgres-lane-check: every test in the PostgreSQL lane must run; is BYWARD_POSTGRES=1 set, and does each package have a test -run selects?" >&2
  exit 1
fi
if ! grep -Eq '^--- PASS: Test' "$log"; then
  echo "postgres-lane-check: no test passed in $log (is -v set, and does -run match?)" >&2
  exit 2
fi
echo "postgres-lane-check: $(grep -cE '^--- PASS: Test' "$log") tests ran, none skipped"
