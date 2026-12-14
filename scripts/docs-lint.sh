#!/bin/sh
# Docs lint (part of `mise run check`): fails on wording that goes stale, and on a byward release
# other than the current one, in the repository's Markdown.
#
# Stale wording, outside docs/adr/ and docs/archive/ (dated records, where it is history):
#   "not supported yet", "not yet supported"  say what is supported, or link the issue
#   "in v0.1"                                 a release qualifier that outlived its release
#   "slice 1.x"                               an internal delivery label
#   "as of YYYY-MM-DD" without a version      name the release the statement is about
#   "byward:latest"                           pin the image tag
#   "latest", or a /tree/vX.Y.Z/docs link,   the latest release is the current one
#   with another vX.Y.Z on the line           (the release docs link: README's "docs for a release")
# Image tag, everywhere but docs/archive/: every ghcr.io/byward-dev/byward:<tag> names the current
# release; vX.Y.Z (a placeholder) and snapshot-* (a local build) are allowed. Each may end in -fips,
# the FIPS 140-3 variant's image (ADR-0019, amendment of 2026-12-13).
#
# The current release comes from git, so no release needs an edit here: take the newest final tag
# (vX.Y.Z, no -suffix: a prerelease never counts) that HEAD contains, then the newest final tag of
# that minor anywhere. On main that is the latest release, a patch cut from a release/X.Y branch
# included; on a release/X.Y branch it is that line's latest patch. It needs the tags fetched.
#
# A line holding "docs-lint: allow" (e.g. <!-- docs-lint: allow: the reason -->) is not checked.
# Usage: sh scripts/docs-lint.sh [repository root]
set -eu
root=${1:-.}
# Drop every trailing slash (so rel below is relative); "/" stays as it is.
case $root in (*[!/]*) root=${root%"${root##*[!/]}"} ;; esac
newest_final() { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1; }
git -C "$root" rev-parse --git-dir >/dev/null 2>&1 || { echo "docs-lint: $root is not a git checkout; the current release comes from its tags" >&2; exit 2; }
here=$(git -C "$root" tag -l 'v*' --merged HEAD --sort=-v:refname | newest_final)
[ -n "$here" ] || { echo "docs-lint: no release tag (vX.Y.Z) in HEAD's history; fetch the tags (git fetch --tags, or actions/checkout with fetch-depth: 0)" >&2; exit 2; }
tag=$(git -C "$root" tag -l "${here%.*}.*" --sort=-v:refname | newest_final)

found=$(find "$root" \( -name .git -o -name .claude -o -name build -o -name dist -o -name node_modules -o -name testdata \) -prune -o -name '*.md' -type f -print | sort |
  while IFS= read -r f; do
    rel=${f#"$root"/}
    stale=1
    case $rel in (docs/adr/*) stale=0 ;; esac
    case $rel in (docs/archive/*) continue ;; esac
    awk -v file="$rel" -v stale="$stale" -v want="$tag" '
      /docs-lint: allow/ { next }
      {
        line = tolower($0)
        if (stale) {
          if (line ~ /not supported yet|not yet supported/) print file ":" NR ": \"not supported yet\": say what is supported, or link the issue"
          if (line ~ /in v0\.1([^0-9]|$)/) print file ":" NR ": \"in v0.1\": a release qualifier that outlived its release"
          if (line ~ /slice[ -]1\.[0-9]/) print file ":" NR ": \"slice 1.x\": an internal delivery label"
          if (line ~ /as of [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/ && line !~ /v[0-9]+\.[0-9]+/) print file ":" NR ": \"as of <date>\" without a version: name the release"
          if (line ~ /byward:latest/) print file ":" NR ": \"byward:latest\": pin the image tag"
          beside = ""
          if (line ~ /(^|[^a-z0-9_:-])latest([^a-z0-9_-]|$)/) beside = "\"latest\""
          else if (line ~ /\/tree\/v[0-9]+\.[0-9]+\.[0-9]+[^\/ ]*\/docs/) beside = "a release docs link"
          if (beside != "") {
            rest = $0
            while (match(rest, /v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]*[A-Za-z0-9])?/)) {
              t = substr(rest, RSTART, RLENGTH)
              if (t != want) print file ":" NR ": names " t " beside " beside ": bump it to " want ", the latest release"
              rest = substr(rest, RSTART + RLENGTH)
            }
          }
        }
        rest = $0
        while (match(rest, /ghcr\.io\/byward-dev\/byward:[A-Za-z0-9][A-Za-z0-9._-]*/)) {
          t = substr(rest, RSTART + 26, RLENGTH - 26)
          r = t
          sub(/-fips$/, "", r)
          if (r != want && r != "vX.Y.Z" && r !~ /^snapshot-/) print file ":" NR ": image tag " t ": bump it to " want ", the latest release"
          rest = substr(rest, RSTART + RLENGTH)
        }
      }' "$f"
  done)

if [ -n "$found" ]; then
  printf '%s\n' "$found"
  echo "docs-lint: fix the lines above, or mark one that is right with <!-- docs-lint: allow: the reason -->; the latest release, $tag, is the newest vX.Y.Z git tag of the newest release line in HEAD" >&2
  exit 1
fi
