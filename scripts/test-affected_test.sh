#!/bin/sh
# Table test for test-affected.sh --select: which packages a change selects, in a throwaway module
# (no network, no git): a importer chain, a test-only importer, and a package nothing reaches.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/test-affected.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GOCACHE="$tmp/cache" GOTOOLCHAIN=local GOFLAGS='' GOWORK=off
m="$tmp/m"
mkdir -p "$m/internal/a/testdata/fix" "$m/internal/b" "$m/internal/c" "$m/internal/h" "$m/internal/d"
printf 'module example.com/m\n\ngo 1.21\n' > "$m/go.mod"
printf 'package a\n' > "$m/internal/a/a.go"
printf 'golden\n' > "$m/internal/a/testdata/x.golden"
printf 'package fix\n' > "$m/internal/a/testdata/fix/f.go" # a fixture go list never builds
printf 'package b\n\nimport _ "example.com/m/internal/a"\n' > "$m/internal/b/b.go"
printf 'package h\n\nimport _ "example.com/m/internal/b"\n' > "$m/internal/h/h.go" # a test helper
printf 'package c\n' > "$m/internal/c/c.go"
printf 'package c\n\nimport _ "example.com/m/internal/h"\n' > "$m/internal/c/c_test.go" # reaches a only through its test
printf 'package d\n' > "$m/internal/d/d.go"
failures=0

# case name | changed paths, one per line | want, the import paths without example.com/m/internal/, space-separated
run() {
  got=$(cd "$m" && printf '%s' "$2" | sh "$script" --select | sed 's|^example.com/m/internal/||' | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" != "$3" ]; then
    echo "FAIL $1: got \"$got\", want \"$3\""
    failures=$((failures + 1))
  fi
}

nl='
'
run importers-and-test-importers "internal/a/a.go"                  "a b c h"
run nothing-imports-it           "internal/d/d.go"                  "d"
run two-packages               "internal/a/a.go${nl}internal/d/d.go" "a b c d h"
run testdata-selects-its-package "internal/a/testdata/x.golden"     "a b c h"
run go-file-in-testdata          "internal/a/testdata/fix/f.go"     "a b c h"
run docs-select-nothing          "docs/how-to/tls.md"               ""
run docs-beside-code             "docs/x.md${nl}internal/d/d.go"     "d"
run deleted-package              "internal/gone/x.go"               ""
run go-mod-selects-everything    "internal/d/d.go${nl}go.mod"       "./..."
run go-sum-selects-everything    "go.sum"                           "./..."
run mise-selects-everything      "mise.toml"                        "./..."
run last-line-without-newline    "internal/d/d.go"                  "d"
run no-change                    ""                                 ""

if [ "$failures" -ne 0 ]; then
  echo "test-affected_test: $failures failure(s)"
  exit 1
fi
echo "test-affected_test: ok"
