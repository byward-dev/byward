#!/bin/sh
# Fails when the security posture's dependency table (docs/security-posture.md, "## Dependencies and
# supply chain") and go.mod's direct requirements disagree (#898): a row whose version is not the one
# go.mod requires, a direct requirement with no row, a row for a module go.mod does not require
# directly, or a module in two rows. A row names one or more modules, each its full path in
# backticks in the first cell, and the one version they share in the second. A direct requirement is
# one go.mod's require directives give without an indirect comment, as Go reads one
# (golang.org/x/mod modfile isIndirect: the comment's words are "indirect" alone, or start with
# "indirect;"). It reads the section as posture-tests-check.sh reads its own (CRLF, the "## " heading
# matched whole) and, like it, also fails when the table has no rows, so a reformatted table cannot
# pass by checking nothing. Part of `mise run check` (lint:docs); docs/maintainers/dependencies.md says
# how to update the table.
# Exit 1: the table and go.mod disagree. Exit 2: the page, the section's rows or go.mod are missing.
# Usage: sh scripts/dependency-table-check.sh [repository root]
set -eu
root=${1:-.}
posture="$root/docs/security-posture.md"
gomod="$root/go.mod"
[ -f "$posture" ] || { echo "dependency-table-check: $posture is missing" >&2; exit 2; }
[ -f "$gomod" ] || { echo "dependency-table-check: $gomod is missing" >&2; exit 2; }

# "R MODULE VERSION" for each direct requirement, in a require block or on a require line of its own.
required=$(awk '
  function req(l, f, c, w, n) {
    if (index(l, "//")) {
      c = substr(l, index(l, "//") + 2)
      n = split(c, w)
      if ((n == 1 && w[1] == "indirect") || (n > 1 && w[1] == "indirect;")) return
      l = substr(l, 1, index(l, "//") - 1)
    }
    gsub(/"/, "", l)
    sub(/^[ \t]+/, "", l)
    if (split(l, f, /[ \t]+/) >= 2) print "R", f[1], f[2]
  }
  { sub(/\r$/, "") }
  /^require[ \t]*\(/ { block = 1; next }
  block && /^[ \t]*\)/ { block = 0; next }
  block { req($0); next }
  /^require[ \t]/ { l = $0; sub(/^require[ \t]+/, "", l); req(l) }' "$gomod")

# "T LINE MODULE VERSION" for each module in a row of the section's table; the version is the rest
# of the line, spaces and all, or "(empty)" for an empty cell.
rows=$(awk '
  { sub(/\r$/, "") } # a page checked out with CRLF line endings reads as with LF
  /^## / { in_section = ($0 == "## Dependencies and supply chain"); next }
  in_section && /^\|/ {
    if (split($0, cell, "|") < 4) next
    mods = cell[2]; version = cell[3]
    gsub(/^[ \t]+|[ \t]+$/, "", version)
    while (match(mods, /`[^`]+`/)) {
      count++
      print "T", NR, substr(mods, RSTART + 1, RLENGTH - 2), (version == "" ? "(empty)" : version)
      mods = substr(mods, RSTART + RLENGTH)
    }
  }
  END { if (count == 0) print "NOROWS" }' "$posture")
[ "$rows" != NOROWS ] || { echo "dependency-table-check: no module rows under \"## Dependencies and supply chain\" in $posture" >&2; exit 2; }

problems=$(printf '%s\n%s\n' "$required" "$rows" | awk '
  $1 == "R" { want[$2] = $3; order[++n] = $2; next }
  $1 == "T" {
    at = $2; mod = $3; ver = $4
    for (i = 5; i <= NF; i++) ver = ver " " $i
    if (mod in seen) { printf "docs/security-posture.md:%s: `%s` has a row already, at line %s\n", at, mod, seen[mod]; next }
    seen[mod] = at
    if (!(mod in want)) printf "docs/security-posture.md:%s: `%s` has a row, but go.mod does not require it directly\n", at, mod
    else if (ver != want[mod]) printf "docs/security-posture.md:%s: `%s` is %s here; go.mod requires %s\n", at, mod, ver, want[mod]
  }
  END {
    for (i = 1; i <= n; i++)
      if (!(order[i] in seen)) printf "go.mod requires %s %s directly; the dependency table in docs/security-posture.md has no row for it\n", order[i], want[order[i]]
  }')
if [ -n "$problems" ]; then
  printf '%s\n' "$problems"
  echo "dependency-table-check: make the table match go.mod's direct requirements (docs/maintainers/dependencies.md)" >&2
  exit 1
fi
