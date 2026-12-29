#!/bin/sh
# Runs the one test that needs root, TestKeysOnAReadOnlyTmpfsWithMode1777Load (it mounts a tmpfs),
# and fails unless it passed. `go test` skips it for any other user and exits 0, so without this no
# lane would ever run it (#1245). The test is built as the calling user and only the test binary runs under
# sudo, so root needs no Go and leaves no files in the build cache. For CI's Linux `test-invariants` job, whose
# user has sudo without a password. The log check follows postgres-lane-check.sh and
# invariant-tests.sh, whose messages and test lists are their lanes' own.
# Exit 1: the test failed, skipped or did not run. Exit 2: it did not build.
# Usage: sh scripts/root-tests.sh
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
name=TestKeysOnAReadOnlyTmpfsWithMode1777Load
cd "$(dirname "$0")/../internal/token"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go test -c -o "$tmp/token.test" . || { echo "root-tests: internal/token's tests did not build" >&2; exit 2; }
status=0
# shellcheck disable=SC2024 # the log is meant to be the calling user's
sudo -n "$tmp/token.test" -test.v -test.timeout=2m -test.run "^$name\$" > "$tmp/log" 2>&1 || status=$?
cat "$tmp/log"
if grep -Eq '^[[:space:]]*--- SKIP: ' "$tmp/log"; then
  echo "root-tests: $name skipped: it must run as root, where a tmpfs can be mounted" >&2
  exit 1
fi
if [ "$status" -ne 0 ] || ! grep -Eq "^--- PASS: $name \(" "$tmp/log"; then
  echo "root-tests: $name did not pass (exit $status)" >&2
  exit 1
fi
echo "root-tests: $name passed as root"
