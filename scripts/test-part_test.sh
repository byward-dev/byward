#!/bin/sh
# Table test for test-part.sh (no network, no Docker). With the real go on a small module: the parts
# are disjoint and add up to the whole suite, for several N. With a fake go: the command is
# `mise run test`'s plus -run, and a part that ran nothing, a failure, wrong arguments and a GOFLAGS
# that selects tests all fail. And CI's matrix runs parts 1 to N.
set -eu
unset CDPATH
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/test-part.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
fail() { echo "FAIL $*"; failures=$((failures + 1)); }

# Two packages whose tests have names of many lengths, one name in both, subtests longer than their
# test, a fuzz target's seed, an example and a name with characters of two bytes. -v reaches the
# script's go test through GOFLAGS, so its output names each test.
mkdir -p "$tmp/mod/other"
printf 'module example.test/parts\n\ngo 1.24\n' > "$tmp/mod/go.mod"
cat > "$tmp/mod/a_test.go" <<'GO'
package parts

import (
	"fmt"
	"testing"
)

func TestA(t *testing.T) {
	t.Run("x", func(*testing.T) {})
	t.Run("a longer name/deep", func(*testing.T) {})
}
func TestAb(t *testing.T)     { t.Run("xy", func(t *testing.T) { t.Skip() }) }
func TestAbc(*testing.T)      {}
func TestAbcd(t *testing.T)   { t.Skip() }
func TestAbcde(*testing.T)    {}
func Test_ünï(*testing.T)     {}
func FuzzParts(f *testing.F)  { f.Add("s"); f.Fuzz(func(*testing.T, string) {}) }
func Example() {
	fmt.Println("a")
	// Output: a
}
GO
cat > "$tmp/mod/other/b_test.go" <<'GO'
package other

import "testing"

func TestA(*testing.T)           {}
func TestOnlyHere(t *testing.T)  { t.Run("sub", func(*testing.T) {}) }
GO
# results FILE: each test and subtest with its outcome, without its time.
results() { sed -nE 's/^ *(--- [A-Z]+: [^ ]+) .*/\1/p' "$1" | sort; }
(cd "$tmp/mod" && go test -count=1 -v ./...) > "$tmp/full.log" 2>&1 || { cat "$tmp/full.log"; fail "the fixture module does not pass"; }
results "$tmp/full.log" > "$tmp/full"
[ "$(grep -c . "$tmp/full")" -eq 15 ] || { cat "$tmp/full"; fail "the full run should show 15 tests and subtests"; }
for n in 1 2 3 5; do
  : > "$tmp/parts"
  k=1
  while [ "$k" -le "$n" ]; do
    (cd "$tmp/mod" && GOFLAGS="-v -count=1" sh "$script" "$k" "$n") > "$tmp/part.log" 2>&1 || { cat "$tmp/part.log"; fail "part $k of $n"; }
    results "$tmp/part.log" >> "$tmp/parts"
    k=$((k + 1))
  done
  # A test in two parts, or in none, is a difference: sort keeps duplicates.
  sort "$tmp/parts" | diff "$tmp/full" - || fail "the $n parts do not add up to the full run"
done

# The fake go records its arguments, prints $FAKE/output and exits with $FAKE/exit.
mkdir "$tmp/bin"
cat > "$tmp/bin/go" <<'GO'
#!/bin/sh
if [ "$1 $2" = "env GOFLAGS" ]; then echo "${GOFLAGS:-}"; exit 0; fi
echo "$*" > "$FAKE/args"
cat "$FAKE/output"
exit "$(cat "$FAKE/exit")"
GO
chmod +x "$tmp/bin/go"
# check NAME WANT_EXIT WANT_OUTPUT OUTPUT GO_EXIT [ARGUMENTS]: the script's exit and output when go prints OUTPUT.
check() {
  name=$1 want=$2 pattern=$3
  printf '%b' "$4" > "$tmp/output"
  echo "$5" > "$tmp/exit"
  shift 5
  rm -f "$tmp/args"
  code=0
  out=$(PATH="$tmp/bin:$PATH" FAKE="$tmp" sh "$script" "$@" 2>&1) || code=$?
  if [ "$code" -ne "$want" ] || ! printf '%s\n' "$out" | grep -Eq -- "$pattern"; then fail "$name: exit $code (want $want), output: $out"; fi
}
ok='ok  \tm/a\t0.1s\n'
none='ok  \tm/b\t0.1s [no tests to run]\n'
unset GOFLAGS
check "a part that passed" 0 'part 1 of 2 passed, with tests in 1 packages' "$ok$none" 0 1 2
suite=$(sed -n '/^\[tasks\.test\]/,/^\[/s/^run = "go \(.*\) \.\/\.\.\."$/\1/p' "$here/../mise.toml")
[ -n "$suite" ] || fail "mise.toml's test task is not one go test command on ./..."
[ "$(cat "$tmp/args")" = "$suite -run ^(.{2})*.{1}\$ ./..." ] || fail "part 1 of 2 ran go $(cat "$tmp/args"), and mise run test runs go $suite ./..."
check "cached results count" 0 'tests in 1 packages' 'ok  \tm/a\t(cached)\n' 0 2 2
check "the command to repeat a part" 0 'to repeat it: mise run test:part 2 3' "$ok" 0 2 3
check "no package ran a test" 1 'ran no test' "$none?   \tm/c\t[no test files]\n" 0 1 2
check "go test printed nothing" 1 'ran no test' '' 0 1 2
check "a test failed" 1 'part 1 of 2 failed; to repeat it: mise run test:part 1 2' "$ok--- FAIL: TestX (0.00s)\nFAIL\tm/b\t0.1s\n" 1 1 2
for args in "" "1" "0 2" "3 2" "1 0" "a 2" "1 b" "01 2" "1 100" "-1 2" "1 2 3"; do
  # shellcheck disable=SC2086 # $args is the argument list
  check "arguments '$args'" 2 '^usage: ' "$ok" 0 $args
  [ ! -e "$tmp/args" ] || fail "arguments '$args': go test ran"
done
for flags in "-skip=TestA" "-run=TestA" "-short" "-v -test.skip=TestA"; do
  export GOFLAGS="$flags"
  check "GOFLAGS=$flags" 2 'selects tests' "$ok" 0 1 2
  unset GOFLAGS
done

# CI runs every part: each job of the matrix takes its number and their count from GitHub
# (job-index starts at 0), so an entry added or removed changes N and leaves no part out.
job=$(sed -n '/^  test:$/,/^  [a-z]/p' "$here/../.github/workflows/ci.yml")
# shellcheck disable=SC2016 # the lines are the workflow's own text
for line in 'INDEX: ${{ strategy.job-index }}' 'TOTAL: ${{ strategy.job-total }}' 'run: mise run test:part "$((INDEX + 1))" "$TOTAL"'; do
  printf '%s\n' "$job" | grep -Fq -- "$line" || fail "ci.yml's test job has no line: $line"
done

[ "$failures" -eq 0 ] || { echo "test-part_test: $failures case(s) failed" >&2; exit 1; }
echo "test-part_test: ok"
