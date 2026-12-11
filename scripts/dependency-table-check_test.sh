#!/bin/sh
# Table test for dependency-table-check.sh against fixture repositories (no network).
# The fixtures and wanted output hold Markdown backticks, which single quotes keep literal on purpose.
# shellcheck disable=SC2016
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/dependency-table-check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

# The posture page's head and the table's header, as the real page has them.
head='# Security posture

## Dependencies and supply chain

Direct modules (`go.mod`):

| Module | Version | Purpose |
|---|---|---|'
rows='| `example.com/a` | v1.2.3 | A |
| `example.com/b`, `example.com/b/sub` | v0.4.0 | B and its sub-module |'
gomod='module example.com/byward

go 1.27.5

require (
	example.com/a v1.2.3
	example.com/b v0.4.0
	example.com/b/sub v0.4.0
)

require (
	example.com/indirect v9.9.9 // indirect
)'

# check NAME WANT_EXIT POSTURE GOMOD [WANT_OUTPUT]: a fresh repository whose
# docs/security-posture.md holds POSTURE and whose go.mod holds GOMOD; the check must exit WANT_EXIT,
# and its output match WANT_OUTPUT (grep -E) when given. An empty POSTURE or GOMOD writes no file.
check() {
  name=$1 want_code=$2 posture=$3 mod=$4 want=${5:-}
  repo="$tmp/repo"
  rm -rf "$repo"
  mkdir -p "$repo/docs"
  if [ -n "$posture" ]; then printf '%s\n' "$posture" >"$repo/docs/security-posture.md"; fi
  if [ -n "$mod" ]; then printf '%s\n' "$mod" >"$repo/go.mod"; fi
  set +e
  out=$(sh "$script" "$repo" 2>&1)
  code=$?
  set -e
  ok=1
  [ "$code" -eq "$want_code" ] || ok=0
  if [ -n "$want" ]; then printf '%s\n' "$out" | grep -Eq "$want" || ok=0; fi
  if [ "$ok" -eq 0 ]; then
    echo "FAIL $name: exit $code (want $want_code), output: $out"
    failures=$((failures + 1))
  fi
}

check "the table matches go.mod" 0 "$head
$rows" "$gomod"
check "a row with a version go.mod does not require" 1 "$head
| \`example.com/a\` | v1.2.2 | A |
| \`example.com/b\`, \`example.com/b/sub\` | v0.4.0 | B |" "$gomod" \
  '^docs/security-posture.md:9: `example.com/a` is v1.2.2 here; go.mod requires v1.2.3$'
check "a module of a shared row that go.mod requires at another version" 1 "$head
$rows" "$(printf '%s\n' "$gomod" | sed 's|example.com/b/sub v0.4.0|example.com/b/sub v0.5.0|')" \
  '`example.com/b/sub` is v0.4.0 here; go.mod requires v0.5.0$'
check "a direct requirement with no row" 1 "$head
| \`example.com/a\` | v1.2.3 | A |
| \`example.com/b\` | v0.4.0 | B |" "$gomod" \
  '^go.mod requires example.com/b/sub v0.4.0 directly; the dependency table in docs/security-posture.md has no row for it$'
check "a row for a module go.mod does not require" 1 "$head
$rows
| \`example.com/gone\` | v1.0.0 | Gone |" "$gomod" \
  '^docs/security-posture.md:11: `example.com/gone` has a row, but go.mod does not require it directly$'
check "a row for a module go.mod requires only indirectly" 1 "$head
$rows
| \`example.com/indirect\` | v9.9.9 | Indirect |" "$gomod" '`example.com/indirect` has a row, but go.mod does not require it directly'
check "a module in two rows" 1 "$head
$rows
| \`example.com/a\` | v1.2.3 | A again |" "$gomod" '^docs/security-posture.md:11: `example.com/a` has a row already, at line 9$'
check "a shortened path is no module" 1 "$head
| \`example.com/a\` | v1.2.3 | A |
| \`example.com/b\`, \`…/sub\` | v0.4.0 | B |" "$gomod" '`…/sub` has a row, but go.mod does not require it directly'
check "two versions in one cell" 1 "$head
| \`example.com/a\` | v1.2.3 | A |
| \`example.com/b\`, \`example.com/b/sub\` | v0.4.0 / v0.4.0 | B |" "$gomod" 'is v0.4.0 / v0.4.0 here; go.mod requires v0.4.0'
check "an empty version cell" 1 "$head
| \`example.com/a\` |  | A |
| \`example.com/b\`, \`example.com/b/sub\` | v0.4.0 | B |" "$gomod" '`example.com/a` is \(empty\) here; go.mod requires v1.2.3'
# Every problem is reported, not only the first: one case pins each of three kinds at once.
for want in 'is v1.2.2 here' '`example.com/gone` has a row' 'requires example.com/b/sub v0.4.0 directly'; do
  check "every problem is reported: $want" 1 "$head
| \`example.com/a\` | v1.2.2 | A |
| \`example.com/b\` | v0.4.0 | B |
| \`example.com/gone\` | v1.0.0 | Gone |" "$gomod" "$want"
done
check "a require line of its own, and a pseudo-version" 0 "$head
| \`example.com/a\` | v0.0.0-20240606120523-5a60cdf6a761 | A |" 'module example.com/byward

require example.com/a v0.0.0-20240606120523-5a60cdf6a761
require example.com/indirect v9.9.9 // indirect'
check "a direct requirement with another comment counts" 1 "$head
$rows" "$gomod
require example.com/c v1.0.0 // see #1" 'requires example.com/c v1.0.0 directly'
# An indirect comment as Go reads one (golang.org/x/mod modfile isIndirect): its words are "indirect"
# alone, or start with "indirect;". Any other comment leaves the requirement direct.
for comment in '// indirect' '//indirect' '//	indirect	' '// indirect; pinned' '// indirect; pinned for #1'; do
  check "an indirect comment: $comment" 0 "$head
$rows" "$gomod
require example.com/c v1.0.0 $comment"
done
for comment in '// indirect pinned' '// indirect;' '// see // indirect' '// indirectly'; do
  check "a direct requirement's comment: $comment" 1 "$head
$rows" "$gomod
require example.com/c v1.0.0 $comment" 'requires example.com/c v1.0.0 directly'
done
check "a comment line inside a require block" 0 "$head
$rows" "$(printf '%s\n' "$gomod" | sed 's|^	example.com/a v1.2.3|	// pinned for #1\
	example.com/a v1.2.3|')"
check "a quoted module path" 0 "$head
$rows" "$(printf '%s\n' "$gomod" | sed 's|example.com/a v1.2.3|"example.com/a" v1.2.3|')"
check "a backticked name in the purpose cell is no module" 0 "$head
| \`example.com/a\` | v1.2.3 | Used by \`internal/x\` |
| \`example.com/b\`, \`example.com/b/sub\` | v0.4.0 | B |" "$gomod"
check "another section's table is not checked" 0 "$head
$rows

## Reporting a vulnerability

| \`example.com/gone\` | v1.0.0 | Gone |" "$gomod"
check "a table before the section is not checked" 0 "# Security posture

## Cryptography

| \`example.com/gone\` | v1.0.0 | Gone |

## Dependencies and supply chain

| Module | Version | Purpose |
|---|---|---|
$rows" "$gomod"
check "a subheading does not end the section" 1 "$head

### Tests only

| \`example.com/a\` | v1.2.2 | A |" "$gomod" '`example.com/a` is v1.2.2 here'
# awk writes the carriage return the same everywhere; some BSD seds write a literal r for \r.
check "a page and go.mod with CRLF line endings" 0 "$(printf '%s\n' "$head" "$rows" | awk '{ printf "%s\r\n", $0 }')" \
  "$(printf '%s\n' "$gomod" | awk '{ printf "%s\r\n", $0 }')"
check "a section with no module rows" 2 "$head" "$gomod" 'no module rows'
check "a heading that only starts like the section" 2 "# Security posture

## Dependencies and supply chain, retired

$rows" "$gomod" 'no module rows'
check "no posture page" 2 "" "$gomod" 'security-posture.md is missing'
check "no go.mod" 2 "$head
$rows" "" 'go.mod is missing'

if [ "$failures" -ne 0 ]; then
  echo "dependency-table-check_test: $failures failed"
  exit 1
fi
echo "dependency-table-check_test: ok"
