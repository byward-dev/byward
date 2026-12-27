#!/bin/sh
# Table test for postgres-lane-check.sh against fixture go test -v logs (no Docker).
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
script="$(cd "$(dirname "$0")" && pwd)/postgres-lane-check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

# case name | log | want exit | want output (grep -E)
run() {
  printf '%b' "$2" > "$tmp/log"
  set +e
  out=$(sh "$script" "$tmp/log" 2>&1)
  code=$?
  set -e
  if [ "$code" -ne "$3" ] || ! printf '%s\n' "$out" | grep -Eq "$4"; then
    echo "FAIL $1: exit $code (want $3), output: $out"
    failures=$((failures + 1))
  fi
}

pass='=== RUN   TestIntegrationA\n--- PASS: TestIntegrationA (1.00s)\nok  \tx/a\t1.0s\n'
run passed       "$pass"                                                        0 '1 tests ran, none skipped'
run two-passed   "$pass--- PASS: TestIntegrationB (2.00s)\n"                    0 '2 tests ran'
run empty        ''                                                             2 'no test passed'
run no-v         'ok  \tx/a\t1.0s\n'                                            2 'no test passed'
run only-subtest '    --- PASS: TestIntegrationA/x (1.00s)\n'                   2 'no test passed'
run skipped      "$pass--- SKIP: TestIntegrationB (0.00s)\n    pgtest.go:96: set BYWARD_POSTGRES=1\n" 1 'SKIP: TestIntegrationB'
run sub-skipped  "$pass    --- SKIP: TestIntegrationA/pg15 (0.00s)\n"           1 'SKIP: TestIntegrationA/pg15'
run no-tests     "${pass}testing: warning: no tests to run\nok  \tx/b\t0.1s [no tests to run]\n" 1 'no tests to run'
run passed-name-skip "=== RUN   TestIntegrationSkipsNothing\n--- PASS: TestIntegrationSkipsNothing (1.00s)\n" 0 'none skipped'

set +e; out=$(sh "$script" "$tmp/missing" 2>&1); code=$?; set -e
[ "$code" -eq 2 ] || { echo "FAIL missing-log: exit $code (want 2), output: $out"; failures=$((failures + 1)); }
set +e; out=$(sh "$script" 2>&1); code=$?; set -e
[ "$code" -ne 0 ] || { echo "FAIL no-argument: exit 0"; failures=$((failures + 1)); }

# postgres-lane.sh with a fake go on PATH: go test's own failure comes first, and a run that
# succeeds but shows no test fails the lane.
lane="$(dirname "$script")/postgres-lane.sh"
mkdir "$tmp/bin"
# case name | what the fake go prints | its exit | want exit | want output (grep -E)
lanecase() {
  # go env GOFLAGS answers as go does: the variable, or else the go env file's value (FAKEGOENV).
  # shellcheck disable=SC2016 # the fake go expands these, not this shell
  printf '#!/bin/sh\n[ "$1" = env ] && { printf "%%s\\n" "${GOFLAGS:-${FAKEGOENV-}}"; exit 0; }\nprintf "%%b" "%s"\nexit %s\n' "$2" "$3" > "$tmp/bin/go"
  chmod +x "$tmp/bin/go"
  set +e
  out=$(PATH="$tmp/bin:$PATH" GOFLAGS="$goflags" FAKEGOENV="$goenv" sh "$lane" test -v ./x/ 2>&1)
  code=$?
  set -e
  if [ "$code" -ne "$4" ] || ! printf '%s\n' "$out" | grep -Eq "$5"; then
    echo "FAIL lane $1: exit $code (want $4), output: $out"
    failures=$((failures + 1))
  fi
}
goflags=
goenv=
lanecase ran        '--- PASS: TestIntegrationA (1.00s)\\n' 0 0 'TestIntegrationA.*|1 tests ran'
lanecase go-failed  '--- FAIL: TestIntegrationA (1.00s)\\n' 1 1 'FAIL: TestIntegrationA'
lanecase silent     ''                                    0 2 'no test passed'
lanecase all-skip   '--- SKIP: TestIntegrationA (0.00s)\\n' 0 1 'SKIP: TestIntegrationA'
for goflags in -skip=TestIntegrationB -run=TestIntegrationA '-modcacherw -short' -test.skip=B -list=.; do
  lanecase "GOFLAGS=$goflags" '--- PASS: TestIntegrationA (1.00s)\\n' 0 2 'GOFLAGS .* selects tests'
done
goflags=
goenv=-skip=TestIntegrationB
lanecase "go env -w GOFLAGS=$goenv" '--- PASS: TestIntegrationA (1.00s)\\n' 0 2 'GOFLAGS .* selects tests'
goenv=
goflags=-modcacherw
lanecase "GOFLAGS=$goflags" '--- PASS: TestIntegrationA (1.00s)\\n' 0 0 '1 tests ran'
goflags=

[ "$failures" -eq 0 ] || { echo "postgres-lane-check_test: $failures case(s) failed" >&2; exit 1; }
echo "postgres-lane-check_test: ok"
