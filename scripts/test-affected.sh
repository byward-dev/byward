#!/bin/sh
# The Go tests of a change before it is pushed (`mise run check:push`): `go test -race` on every
# package the change touches and every package that imports one, its tests' imports included. CI
# runs the whole suite (`mise run check`); this only spares the machine the packages a change
# cannot reach.
#   test-affected.sh             the change is the working tree against its merge-base with
#                                origin/main, untracked files included; runs the tests
#   test-affected.sh --select    the changed paths come on stdin; prints the import paths (the
#                                table test), one per line, or ./... for everything
# Anything this script cannot place (go.mod, go.sum, mise.toml, a path it cannot map) selects
# everything.
set -eu

# packageDir is the nearest directory at or above $1 that holds a .go file, testdata skipped, so a
# golden file or an embedded template selects its package; empty when there is none.
packageDir() {
  d=$1
  while [ "$d" != . ] && [ "$d" != / ]; do
    case /$d/ in
      */testdata/*) ;;
      *) if ls "$d"/*.go >/dev/null 2>&1; then echo "$d"; return; fi ;;
    esac
    d=$(dirname "$d")
  done
}

# select_packages reads changed paths on stdin and prints the affected import paths, or ./... for all.
select_packages() {
  dirs=
  f=
  while IFS= read -r f || [ -n "$f" ]; do
    [ -n "$f" ] || continue
    case $f in
      go.mod | go.sum | mise.toml) echo ./...; return ;;
      internal/* | cmd/*) ;;
      *) continue ;; # docs, scripts, workflows: no Go test reads them (test:scripts and the lints do)
    esac
    d=$(packageDir "$(dirname "$f")")
    if [ -z "$d" ]; then # a deleted package: its importers no longer build, and CI says so
      continue
    fi
    dirs="$dirs ./$d"
  done
  [ -n "$dirs" ] || return 0
  # shellcheck disable=SC2086 # one argument per directory
  # One line, space-separated: BSD awk refuses a newline in a -v value (#1148). Import paths
  # hold no spaces.
  changed=$(go list $dirs | tr '\n' ' ')
  # Every package's direct imports, its tests' too; the closure below walks them back to the
  # changed packages, so a package importing one through a test helper is selected as well.
  selected=$(go list -f '{{.ImportPath}}{{range .Imports}} {{.}}{{end}}{{range .TestImports}} {{.}}{{end}}{{range .XTestImports}} {{.}}{{end}}' ./... |
    awk -v changed="$changed" '
      BEGIN { n = split(changed, c, " "); for (i = 1; i <= n; i++) if (c[i] != "") hit[c[i]] = 1 }
      { line[NR] = $0 }
      END {
        do {
          grew = 0
          for (r = 1; r <= NR; r++) {
            k = split(line[r], f, " ")
            if (f[1] in hit) continue
            for (i = 2; i <= k; i++) if (f[i] in hit) { hit[f[1]] = 1; grew = 1; break }
          }
        } while (grew)
        for (r = 1; r <= NR; r++) { split(line[r], f, " "); if (f[1] in hit) print f[1] }
      }' | sort)
  # A changed package always selects itself, so an empty selection means the walk above failed:
  # stop rather than report that nothing needs testing.
  if [ -z "$selected" ]; then
    echo "test-affected: Go packages changed but none was selected:$dirs" >&2
    exit 1
  fi
  printf '%s\n' "$selected"
}

if [ "${1:-}" = --select ]; then
  select_packages
  exit 0
fi

base=$(git merge-base origin/main HEAD)
# --no-renames: a moved file must select both its old and its new package.
pkgs=$({ git diff --no-renames --name-only "$base"; git ls-files --others --exclude-standard; } | select_packages)
if [ -z "$pkgs" ]; then
  echo "test-affected: no Go package changed since $(git rev-parse --short "$base"): no Go tests to run"
  exit 0
fi
echo "test-affected: $(printf '%s\n' "$pkgs" | wc -l | tr -d ' ') packages since $(git rev-parse --short "$base")"
# shellcheck disable=SC2086 # one argument per package
exec go test -race $pkgs
