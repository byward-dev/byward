#!/bin/sh
# Runs go test with the arguments given (test:postgres's, which include -v), shows its output as it
# runs, then fails unless the output shows the PostgreSQL tests ran: a lane whose tests all skip, or
# whose -run matches nothing, would otherwise pass (#1196). go test's own failure comes first.
# Usage: sh scripts/postgres-lane.sh <go test arguments>
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
set -u
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
{ go test "$@" 2>&1; echo $? > "$tmp/status"; } | tee "$tmp/log"
status=$(cat "$tmp/status" 2>/dev/null) || { echo "postgres-lane: go test left no exit status" >&2; exit 2; }
[ "$status" -eq 0 ] || exit "$status"
sh "$(dirname "$0")/postgres-lane-check.sh" "$tmp/log"
