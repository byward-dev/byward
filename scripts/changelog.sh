#!/bin/sh
# One changelog file per pull request, joined into CHANGELOG.md at the release (#1276).
# changelog.d/README.md gives the file's name and form; docs/maintainers/release.md says when to join.
#   changelog.sh check                         every file in changelog.d has a valid name and form, and
#                                              CHANGELOG.md's Unreleased section is empty
#   changelog.sh release <X.Y.Z> [YYYY-MM-DD]  writes the release's section and links into CHANGELOG.md
#                                              (today, UTC, without a date), then deletes the files
# release adds the pull request's link to an entry without one in the brackets after its title, from the
# subject "… (#N)" of the commit that added the file, as GitHub's squash merge writes it.
# CHANGELOG_ROOT is the repository root, default the current directory.
# Exit 1: a file, or CHANGELOG.md, is not as it must be. Exit 2: wrong usage, or a file is missing.
set -eu
LC_ALL=C
export LC_ALL

sections='breaking added changed fixed security' # in CHANGELOG.md's order
repo=https://github.com/byward-dev/byward
# The end of an entry's title and its links, as an awk regular expression.
links='[*][*] [(]\[#[0-9]+\][(][^)]*[)](, \[#[0-9]+\][(][^)]*[)])*[)]'
# An awk function: whether the line read is in a fenced code block, its fences included.
# shellcheck disable=SC2016 # awk's $0 and Markdown's backticks, not the shell's
fences='function fenced() { if ($0 ~ /^ *(```|~~~)/) { fence = !fence; return 1 } return fence }'

usage() { echo "usage: changelog.sh check | release <X.Y.Z> [YYYY-MM-DD]" >&2; exit 2; }

# name_problem FILE: what is wrong with a file's name, or nothing.
name_problem() {
  printf '%s\n' "$1" | grep -qE "^[1-9][0-9]*(-[a-z0-9]+)*\.($(echo "$sections" | tr ' ' '|'))\.md\$" ||
    echo "name it <issue or PR number>[-suffix].<section>.md, the section one of: $sections"
}

# form_problems FILE: one line for each thing wrong with a file's text.
form_problems() {
  LINKS=$links awk -v name="$1" -v repo="$repo" -v changelog="$changelog" "$fences"'
    function title(line) { return match(line, /[*][*] [(]\[#/) ? substr(line, 1, RSTART + 1) : "" }
    function bad(msg) { print "changelog.d/" name ":" NR ": " msg }
    function done_entry() {
      if (entries && name ~ /\.breaking\.md$/ && !guide) print "changelog.d/" name ":" start ": a breaking entry links its steps: /docs/how-to/upgrade.md#<section>"
      guide = 0
    }
    BEGIN {
      number = name; sub(/[^0-9].*/, "", number)
      while ((getline line < changelog) > 0) if (line ~ /^- [*][*]/ && title(line) != "") released[title(line)] = 1
    }
    /\r$/ { bad("has a CRLF line ending"); exit }
    /^- / {
      done_entry(); entries++; start = NR
      if (title($0) in released) bad("this entry is in CHANGELOG.md already: delete it here")
      if (!match($0, ENVIRON["LINKS"]) || $0 !~ /^- \*\*[^ ]/)
        bad("an entry starts \"- **What changed** ([#N](" repo "/issues/N))\", on one line, with \", \" between two links")
      else {
        rest = substr($0, RSTART, RLENGTH)
        while (match(rest, /\[#[0-9]+\]\([^)]*\)/)) {
          one = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
          n = one; sub(/^\[#/, "", n); sub(/\].*/, "", n)
          url = one; sub(/^[^(]*\(/, "", url); sub(/\)$/, "", url)
          if (url != repo "/issues/" n && url != repo "/pull/" n) bad("#" n " links " url ", not " repo "/issues/" n " or /pull/" n)
          if (n == number) linked = 1
        }
      }
    }
    /^[^ -]/ || /^-[^ ]/ || /^ [^ ]/ { bad("only entries (\"- **…\") and their text, indented by two spaces") }
    !/^- / && !/^$/ && !entries { if (!early++) bad("text before the first entry") }
    !fenced() {
      text = $0; gsub(/`[^`]*`/, "", text)
      while (match(text, /\]\([^)]*/)) {
        to = substr(text, RSTART + 2, RLENGTH - 2); text = substr(text, RSTART + RLENGTH)
        if (to !~ /^https?:\/\// && to !~ /^\/[^\/]/) bad("link " to ": a link into the repository starts with a slash, as /docs/how-to/upgrade.md")
        if (to ~ /^\/docs\/how-to\/upgrade\.md#./) guide = 1
      }
    }
    END {
      done_entry()
      if (!entries) print "changelog.d/" name ": no entry"
      else if (!linked) print "changelog.d/" name ": no entry links #" number ", the number in its name"
    }' "$root/changelog.d/$1"
}

# files: the changelog files, by number, then name.
files() { find "$root/changelog.d" -mindepth 1 -maxdepth 1 ! -name README.md | sed 's|.*/||' | sort -t . -k 1,1n -k 1; }

# problems: everything check reports.
problems() {
  files | while IFS= read -r f; do
    p=$(name_problem "$f")
    if [ -n "$p" ]; then echo "changelog.d/$f: $p"; continue; fi
    if [ ! -f "$root/changelog.d/$f" ]; then echo "changelog.d/$f: not a file"; continue; fi
    form_problems "$f"
  done
  awk '
    /^## / { inside = ($0 == "## [Unreleased]"); next }
    inside && NF { print "CHANGELOG.md:" NR ": the Unreleased section stays empty: write changelog.d/<number>.<section>.md (changelog.d/README.md)"; exit }' "$root/CHANGELOG.md"
}

check() {
  found=$(problems)
  [ -z "$found" ] || { printf '%s\n' "$found"; echo "changelog: fix the lines above; changelog.d/README.md gives the form" >&2; exit 1; }
}

# pull_of FILE: the pull request that added a file, from its commit's subject, or nothing when that
# is not certain: no such commit or number, or the commit also deleted a changelog file, so it may have
# renamed another pull request's.
pull_of() {
  commit=$(git -C "$root" log -1 --no-renames --diff-filter=A --format=%H -- "changelog.d/$1")
  [ -n "$commit" ] || return 0
  [ -z "$(git -C "$root" diff-tree -r --root --no-commit-id --no-renames --diff-filter=D --name-only "$commit" -- changelog.d)" ] || return 0
  git -C "$root" log -1 --format=%s "$commit" | sed -n 's/.*(#\([0-9][0-9]*\))$/\1/p'
}

# lacks_pull FILE: whether an entry has no pull request among the links after its title.
lacks_pull() {
  LINKS=$links awk -v url="]($repo/pull/" '
    /^- / && match($0, ENVIRON["LINKS"]) && !index(substr($0, RSTART, RLENGTH), url) { lacks = 1 }
    END { exit !lacks }' "$root/changelog.d/$1"
}

# entries_of FILE PULL: a file's entries as CHANGELOG.md holds them: each with a pull request's link,
# no empty line at either end, and repository links outside code relative to the root. An issue link
# with the pull request's own number becomes its link: a number is one or the other.
entries_of() {
  LINKS=$links awk -v pull="$2" -v repo="$repo" "$fences"'
    /^- / && match($0, ENVIRON["LINKS"]) && !index(substr($0, RSTART, RLENGTH), "](" repo "/pull/") {
      before = substr($0, 1, RSTART + 3); group = substr($0, RSTART + 4, RLENGTH - 4); after = substr($0, RSTART + RLENGTH)
      own = "[#" pull "](" repo "/issues/" pull ")"; link = "[#" pull "](" repo "/pull/" pull ")"
      if (i = index(group, own)) group = substr(group, 1, i - 1) link substr(group, i + length(own))
      else group = link ", " group
      $0 = before group after
    }
    /^$/ { if (seen) blank++; next }
    {
      for (; blank > 0; blank--) print ""
      seen = 1
      if (!fenced()) {
        n = split($0, part, "`"); line = ""
        for (i = 1; i <= n; i++) { if (i % 2) gsub(/\]\(\//, "](", part[i]); line = line (i > 1 ? "`" : "") part[i] }
        $0 = line
      }
      print
    }' "$root/changelog.d/$1"
}

release() {
  version=$1 date=$2
  printf '%s\n' "$version" | grep -qE '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || usage
  printf '%s\n' "$date" | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' || usage
  check
  all=$(files)
  [ -n "$all" ] || { echo "changelog: changelog.d has no entry to release" >&2; exit 1; }
  ! grep -qF "## [$version]" "$changelog" || { echo "changelog: CHANGELOG.md already has a section for $version" >&2; exit 1; }
  grep -q '^\[Unreleased\]: ' "$changelog" || { echo "changelog: CHANGELOG.md has no [Unreleased] link" >&2; exit 2; }

  new=$(mktemp -d)
  trap 'rm -rf "$new"' EXIT
  printf '## [%s] - %s\n' "$version" "$date" >"$new/section"
  for s in $sections; do
    of=$(printf '%s\n' "$all" | grep "\.$s\.md\$") || continue
    printf '\n### %s\n\n' "$(printf '%s' "$s" | cut -c1 | tr '[:lower:]' '[:upper:]')$(printf '%s' "$s" | cut -c2-)" >>"$new/section"
    for f in $of; do
      pull=
      if lacks_pull "$f"; then
        [ "$(git -C "$root" rev-parse --is-shallow-repository)" = false ] || { echo "changelog: the pull requests come from the git history, and this clone has only a part of it: git fetch --unshallow" >&2; exit 1; }
        pull=$(pull_of "$f")
        [ -n "$pull" ] || { echo "changelog: changelog.d/$f has an entry without a pull request, and the history doesn't say which for certain: add the link" >&2; exit 1; }
      fi
      entries_of "$f" "$pull" >>"$new/section"
    done
  done
  awk -v section="$new/section" -v v="$version" -v repo="$repo" '
    /^\[Unreleased\]: / { print "[Unreleased]: " repo "/compare/v" v "...HEAD"; print "[" v "]: " repo "/releases/tag/v" v; next }
    { print }
    $0 == "## [Unreleased]" { print ""; while ((getline line < section) > 0) print line }' "$changelog" >"$new/changelog"
  cat "$new/changelog" >"$changelog"
  printf '%s\n' "$all" | while IFS= read -r f; do rm "$root/changelog.d/$f"; done
  echo "changelog: wrote $version to CHANGELOG.md from $(printf '%s\n' "$all" | wc -l | tr -d ' ') file(s), now deleted; read it, and put the entries that matter most first"
}

root=${CHANGELOG_ROOT:-.}
changelog=$root/CHANGELOG.md
[ -d "$root/changelog.d" ] || { echo "changelog: $root/changelog.d is missing" >&2; exit 2; }
grep -qxF '## [Unreleased]' "$changelog" 2>/dev/null || { echo "changelog: $changelog is missing, or has no \"## [Unreleased]\"" >&2; exit 2; }
case ${1:-} in
  check) [ $# -eq 1 ] || usage; check ;;
  release) if [ $# -lt 2 ] || [ $# -gt 3 ]; then usage; fi; release "$2" "${3:-$(date -u +%Y-%m-%d)}" ;;
  *) usage ;;
esac
