#!/bin/sh
# Runs go test with the arguments given (test:postgres's, which include -v), shows its output as it
# runs, then fails unless the output shows the PostgreSQL tests ran: a lane whose tests all skip, or
# whose -run matches nothing, would otherwise pass (#1196). go test's own failure comes first.
# Usage: sh scripts/postgres-lane.sh <go test arguments>
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
set -u
# GOFLAGS reaches go test too, from the environment or from go env -w, and a -skip or -short there drops a selected test without a --- SKIP
# line, so no check of the log would see it go. -run and -list are refused with them: the arguments'
# -run wins today, and a GOFLAGS that selects tests has no place in a lane.
goflags=$(go env GOFLAGS) || exit 2
case " $goflags " in *run* | *skip* | *short* | *list*)
  echo "postgres-lane: GOFLAGS ($goflags) selects tests; unset it (go env -u GOFLAGS too), so that only the arguments given do" >&2
  exit 2
  ;;
esac
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
{ go test "$@" 2>&1; echo $? > "$tmp/status"; } | tee "$tmp/log"
status=$(cat "$tmp/status" 2>/dev/null) || { echo "postgres-lane: go test left no exit status" >&2; exit 2; }
[ "$status" -eq 0 ] || exit "$status"
sh "$(dirname "$0")/postgres-lane-check.sh" "$tmp/log"
