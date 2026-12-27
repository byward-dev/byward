#!/bin/sh
# Table test for invariant-tests.sh against a fixture repository and a fake go (no network, no
# Docker): the run passes only when every cited test passed, and fails on a skip, on a cited test
# that did not run, on a run that printed nothing, and on a cited PostgreSQL test the lane misses.
set -eu
unset CDPATH
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/invariant-tests.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

# repo LANE_RUN CITED...: a fresh repository whose invariant 1 cites each CITED test, whose
# test:postgres selects LANE_RUN, with TestA and TestB in a unit file and TestIntegrationP in an
# integration-tagged one.
repo() {
  rm -rf "$tmp/r"
  mkdir -p "$tmp/r/docs" "$tmp/r/internal/x" "$tmp/r/internal/y"
  lane=$1
  shift
  cell=
  for n in "$@"; do cell="${cell:+$cell, }\`$n\`"; done
  # shellcheck disable=SC2016 # the backticks are Markdown, not a command
  printf '# Security posture\n\n## Security invariants\n\n| # | Invariant | Enforced in | Tested by |\n|---|---|---|---|\n| 1 | A token is checked. | `x.go` | %s |\n' "$cell" > "$tmp/r/docs/security-posture.md"
  printf '[tasks."test:postgres"]\nrun = "sh scripts/postgres-lane.sh -v -run '"'"'%s'"'"' ./internal/y/"\n\n[tasks.other]\nrun = "x"\n' "$lane" > "$tmp/r/mise.toml"
  printf 'package x\n\nimport "testing"\n\nfunc TestA(t *testing.T) {}\n\nfunc TestB(t *testing.T) {}\n' > "$tmp/r/internal/x/x_test.go"
  printf '//go:build integration\n\npackage y\n\nimport "testing"\n\nfunc TestIntegrationP(t *testing.T) {}\n' > "$tmp/r/internal/y/y_integration_test.go"
}

# fake OUTPUT EXIT: a go that records its arguments and prints OUTPUT (printf %b), then exits EXIT.
mkdir "$tmp/bin"
fake() {
  # go env GOFLAGS answers as go does: the variable, or else the go env file's value (FAKEGOENV).
  # shellcheck disable=SC2016 # the fake go expands these, not this shell
  printf '#!/bin/sh\n[ "$1" = env ] && { printf "%%s\\n" "${GOFLAGS:-${FAKEGOENV-}}"; exit 0; }\necho "$*" > "%s/args"\nprintf "%%b" "%s"\nexit %s\n' "$tmp" "$1" "$2" > "$tmp/bin/go"
  chmod +x "$tmp/bin/go"
}

# check NAME WANT_EXIT WANT_OUTPUT: run the script on the fixture with the fake go.
check() {
  set +e
  out=$(PATH="$tmp/bin:$PATH" GOFLAGS="$goflags" FAKEGOENV="$goenv" sh "$script" "$tmp/r" 2>&1)
  code=$?
  set -e
  if [ "$code" -ne "$2" ] || ! printf '%s\n' "$out" | grep -Eq "$3"; then
    echo "FAIL $1: exit $code (want $2), output: $out"
    failures=$((failures + 1))
  fi
}

goflags=
goenv=
pass='--- PASS: TestA (0.01s)\\n--- PASS: TestB (0.01s)\\nok  \\tx\\t0.1s\\n'
repo '^TestIntegrationP$' TestA TestB TestIntegrationP
fake "$pass" 0
for goflags in -skip=TestB -run=TestA '-modcacherw -short' -test.skip=B -list=.; do
  check "GOFLAGS=$goflags" 2 'GOFLAGS .* selects tests'
done
goflags=
goenv=-skip=TestB
check "GOFLAGS set with go env -w drops a cited test" 2 'GOFLAGS .* selects tests'
goenv=
goflags=-modcacherw
check "GOFLAGS that selects nothing" 0 '2 cited tests passed'
goflags=
check "every cited test passed" 0 '2 cited tests passed, none skipped'
grep -q -- "-v -run ^(TestA|TestB)\$ ./internal/x/" "$tmp/args" || { echo "FAIL the run's arguments: $(cat "$tmp/args")"; failures=$((failures + 1)); }

fake '--- PASS: TestA (0.01s)\\n--- SKIP: TestB (0.00s)\\n' 0
check "a cited test skipped" 1 'TestB skipped'
fake '--- PASS: TestA (0.01s)\\n--- PASS: TestB (0.01s)\\n    --- SKIP: TestB/landlock (0.00s)\\n' 0
check "a cited test's subtest skipped" 1 'TestB skipped'
fake '--- PASS: TestA (0.01s)\\n' 0
check "a cited test did not run" 1 'TestB did not pass'
fake '--- PASS: TestA (0.01s)\\n--- FAIL: TestB (0.01s)\\nFAIL\\n' 1
check "a cited test failed" 1 'TestB did not pass'
fake '' 0
check "go test printed nothing" 2 'printed nothing'
fake "$pass" 1
check "go test failed though each cited test passed" 1 'PASS: TestA'
fake "${pass}testing: warning: no tests to run\\nok  \\ty\\t0.1s [no tests to run]\\n" 0
check "a package ran none of its cited tests" 1 'no tests to run'
fake '--- PASS: TestAB (0.01s)\\n--- PASS: TestB (0.01s)\\n' 0
check "a longer name is not the cited one" 1 'TestA did not pass'

repo '^TestIntegrationQ$' TestA TestIntegrationP
fake "$pass" 0
check "a cited PostgreSQL test the lane misses" 1 'TestIntegrationP is cited from an integration-tagged file'
repo '^TestIntegrationP$' TestA TestIntegrationP
sed -i.bak 's| ./internal/y/"| ./internal/z/"|' "$tmp/r/mise.toml"
fake "$pass" 0
check "a cited integration test whose package the lane does not test" 1 'TestIntegrationP is cited from an integration-tagged file'
repo '^TestIntegrationP$' TestIntegrationP
check "only PostgreSQL tests cited" 2 'no cited test outside the postgres lane'
rm "$tmp/r/docs/security-posture.md"
check "no posture page" 2 'security-posture.md is missing'

[ "$failures" -eq 0 ] || { echo "invariant-tests_test: $failures case(s) failed" >&2; exit 1; }
echo "invariant-tests_test: ok"
