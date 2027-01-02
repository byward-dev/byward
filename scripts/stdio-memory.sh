#!/bin/sh
# byward's memory with stdio clients that do not read (#1324), on demand and not in CI: runs
# TestBywardStaysUpInTheChartsMemoryWithClientsThatDoNotRead in a container with the Helm chart's memory
# limit, 512 MiB, without swap. It prints a MEASURED line per era and fails when the kernel killed byward.
# BYWARD_TEST_BACKLOG_MIB tries another limit than maxBacklog, BYWARD_TEST_ANSWER another answer size (bytes).
set -eu

fail() { echo "stdio memory: FAIL: $*" >&2; exit 1; }
[ -f go.mod ] || fail "run from the repository root"
# The Go image is the assertion lane's, which that lane checks against mise.toml.
go_image=$(sed -n 's/^go_image=\(golang:.*@sha256:[0-9a-f]*\)$/\1/p' scripts/assertion/run.sh)
[ -n "$go_image" ] || fail "no pinned Go image in scripts/assertion/run.sh"
work=build/stdio-memory
mkdir -p "$work/cache"
go mod download
modules=$(go env GOMODCACHE)

run() { # docker's own flags, then --, then go's arguments
  flags=
  while [ "$1" != -- ]; do flags="$flags $1"; shift; done
  shift
  # shellcheck disable=SC2086 # the flags are this script's own words
  docker run --rm --network none --user "$(id -u):$(id -g)" $flags \
    -v "$PWD:/src:ro" -v "$PWD/$work/cache:/gocache" -v "$modules:/go/pkg/mod:ro" -w /src \
    --tmpfs /home/t:exec,mode=1777 -e HOME=/home/t -e GOCACHE=/gocache -e GOTOOLCHAIN=local -e GOFLAGS=-buildvcs=false \
    -e BYWARD_TEST_BACKLOG_MIB -e BYWARD_TEST_ANSWER "$go_image" go "$@"
}
# Built first without the limit: the compiler needs more than the chart gives byward.
run -- test -count=1 -run '^$' ./internal/upstream/stdio/ || fail "building the test"
log="$work/run.log"
run --memory=512m --memory-swap=512m -- test -count=1 -timeout 240s -v \
  -run '^TestBywardStaysUpInTheChartsMemoryWithClientsThatDoNotRead$' ./internal/upstream/stdio/ > "$log" 2>&1 \
  || { tail -n 30 "$log" >&2; fail "the test failed, or byward was killed: $log"; }
grep '^MEASURED' "$log" || fail "nothing was measured: $log"
