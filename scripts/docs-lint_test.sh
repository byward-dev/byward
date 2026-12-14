#!/bin/sh
# Table test for docs-lint.sh against fixture repositories (no network).
set -eu
# shellcheck disable=SC1091 # clean-env.sh is linted on its own
. "$(dirname "$0")/clean-env.sh" # an empty environment and no git config: a hook's GIT_DIR would tag the developer's repository
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/docs-lint.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

# commit REPO TAG...: one more commit in REPO, then each TAG on it (lightweight). The message
# holds the tags: two empty commits on one parent in the same second would be the same commit.
commit() {
  r=$1
  shift
  git -C "$r" commit -q --allow-empty -m "c $*"
  for t in "$@"; do git -C "$r" tag "$t"; done
}

# check NAME WANT_EXIT FILE CONTENT [WANT_OUTPUT]: a fresh repository whose one commit carries the
# tags in TAGS (default: v1.2.3), then SETUP (a function run in it, if set), and whose FILE holds
# CONTENT; the lint, given ROOT_SUFFIX after the repository path, must exit WANT_EXIT, and its
# output match WANT_OUTPUT (grep -E) when given.
check() {
  name=$1 want_code=$2 file=$3 content=$4 want=${5:-}
  repo="$tmp/repo"
  rm -rf "$repo"
  mkdir -p "$repo/$(dirname "$file")"
  git init -q -b main "$repo"
  # shellcheck disable=SC2086 # TAGS is a list of tags
  commit "$repo" ${TAGS-v1.2.3}
  if [ -n "${SETUP:-}" ]; then "$SETUP" "$repo"; fi
  printf '%s\n' "$content" >"$repo/$file"
  set +e
  out=$(sh "$script" "$repo${ROOT_SUFFIX:-}" 2>&1)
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

check "clean prose" 0 docs/how-to/a.md "Run it with the pinned image."
check "not supported yet" 1 docs/how-to/a.md "Passing it on is Not supported yet." 'docs/how-to/a.md:1: "not supported yet"'
check "not yet supported" 1 README.md "Windows is not yet supported." 'README.md:1: "not supported yet"'
check "in v0.1" 1 docs/reference/a.md "No Windows build in v0.1." '"in v0.1"'
check "in v0.1 mid-sentence" 1 docs/reference/a.md "Fixed in v0.1, kept since." '"in v0.1"'
check "in v0.10 is another release" 0 docs/reference/a.md "Added in v0.10."
check "slice 1.x" 1 docs/how-to/a.md "Unverified (slice 1.7)." '"slice 1.x"'
check "slice-1.x" 1 docs/how-to/a.md "See slice-1.4." '"slice 1.x"'
check "a date without a version" 1 docs/security-posture.md "This page describes main as of 2026-11-14." 'without a version'
check "a date with a version" 0 docs/security-posture.md "This page describes main as of 2026-11-14: the v0.2 line."
check "byward:latest" 1 docs/how-to/a.md "docker pull byward:latest" '"byward:latest"'
check "an ADR keeps its history" 0 docs/adr/0001-x.md "# ADR-0001: broker only in v0.1 (slice 1.2), not supported yet"
check "the archive keeps its history" 0 docs/archive/research.md "As of 2026-11-05, in v0.1."
check "the allow marker" 0 docs/how-to/a.md "Not supported yet. <!-- docs-lint: allow: quoting an error message -->"
check "the docs' image tag" 0 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.3"
check "another image tag" 1 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.2" 'docs/how-to/a.md:1: image tag v1.2.2: bump it to v1.2.3, the latest release'
check "the summary names the latest release" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.2.2" 'the latest release, v1.2.3, is the newest vX.Y.Z git tag'
check "the second tag on a line" 1 docs/how-to/a.md "ghcr.io/byward-dev/byward:v1.2.3 and ghcr.io/byward-dev/byward:v0.9.0" 'image tag v0.9.0'
check "the placeholder" 0 docs/reference/a.md "Tags: ghcr.io/byward-dev/byward:vX.Y.Z"
check "a local snapshot" 0 docs/reference/a.md "Loaded as ghcr.io/byward-dev/byward:snapshot-amd64"
check "the FIPS variant's placeholder" 0 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:vX.Y.Z-fips"
check "the FIPS variant of the docs' tag" 0 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.3-fips"
check "the FIPS variant of another tag" 1 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.2-fips" 'image tag v1.2.2-fips: bump it to v1.2.3'
check "-fips only at the end" 1 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.3-fips-x" 'image tag v1.2.3-fips-x'
check "-fips only once" 1 docs/how-to/a.md "docker run ghcr.io/byward-dev/byward:v1.2.3-fips-fips" 'image tag v1.2.3-fips-fips'
check "a version placeholder in angle brackets" 0 docs/how-to/a.md "COPY --from=ghcr.io/byward-dev/byward:<version> /usr/local/bin/byward"
check "an ADR's image tag" 1 docs/adr/0019-x.md "FROM ghcr.io/byward-dev/byward:v0.1.0" 'image tag v0.1.0'
check "an archived image tag" 0 docs/archive/old.md "FROM ghcr.io/byward-dev/byward:v0.1.0"
check "a worktree is not read" 0 .claude/worktrees/x/a.md "Not supported yet."
for dir in .git build dist node_modules testdata; do
  check "$dir is not read" 0 "$dir/x/a.md" "Not supported yet."
done
check "only Markdown is read" 0 docs/a.txt "Not supported yet."
check "in v0.1 at the line's end" 1 docs/a.md "Shipped in v0.1" '"in v0.1"'
check "the docs' tag mid-line" 0 docs/a.md "Run ghcr.io/byward-dev/byward:v1.2.3 now."
check "in v0x1 is no release" 0 docs/a.md "in v0x1"
check "slice 12 is no slice label" 0 docs/a.md "slice 12 of the cake"
check "as of now has no date" 0 docs/a.md "as of now"
check "a date with only a major version" 1 docs/a.md "as of 2026-11-14 (v2)" 'without a version'
check "a tag ending in snapshot" 1 docs/a.md "ghcr.io/byward-dev/byward:v1-snapshot" 'image tag v1-snapshot'
check "slice 1x2 is no slice label" 0 docs/a.md "slice 1x2"
check "snapshot inside a tag" 1 docs/a.md "ghcr.io/byward-dev/byward:v1-snapshot-x" 'image tag v1-snapshot-x'
check "snapshot without its dash" 1 docs/a.md "ghcr.io/byward-dev/byward:snapshotx" 'image tag snapshotx'
check "docs/agents is not an ADR" 1 docs/agents/x.md "Not supported yet." '"not supported yet"'
# A VAR=value prefix on a function call may outlive the call in sh, so these set and unset it.
TAGS='v1.2.3 v1.3.0-rc.1'
check "a release candidate never counts" 0 docs/a.md "ghcr.io/byward-dev/byward:v1.2.3"
check "a release candidate's image tag" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.3.0-rc.1" 'image tag v1.3.0-rc.1: bump it to v1.2.3'
TAGS='v1.2.9 v1.2.10'
check "v1.2.10 is newer than v1.2.9" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.2.9" 'bump it to v1.2.10'
TAGS='v1.2.3 v1.3.0'
check "the newest release line in HEAD" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.2.3" 'image tag v1.2.3: bump it to v1.3.0'
TAGS='v1.9.0 v1.10.0'
check "v1.10 is newer than v1.9" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.9.0" 'bump it to v1.10.0'
TAGS='v1.2.3 v1.2.3.1 v1.2.3x v9.0.0-x'
check "only vX.Y.Z is a release" 0 docs/a.md "ghcr.io/byward-dev/byward:v1.2.3"
TAGS=''
check "no tag" 2 docs/a.md "x" 'no release tag \(vX\.Y\.Z\) in HEAD.s history; fetch the tags'
TAGS='v1.3.0-rc.1'
check "only a release candidate" 2 docs/a.md "x" 'no release tag'
unset TAGS

# A patch cut on a release branch counts on main, though main does not contain it.
patch_elsewhere() {
  git -C "$1" switch -q -c release/1.2
  commit "$1" v1.2.4
  git -C "$1" switch -q main
  commit "$1" v1.3.0-rc.1
}
SETUP=patch_elsewhere
check "a patch on a release branch" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.2.3" 'image tag v1.2.3: bump it to v1.2.4'
check "a patch on a release branch, named" 0 docs/a.md "ghcr.io/byward-dev/byward:v1.2.4"
# On a release branch the latest is that line's, not a newer minor on main.
on_release_branch() {
  git -C "$1" switch -q -c release/1.2
  commit "$1" v1.2.4
  git -C "$1" switch -q main
  commit "$1" v1.3.0
  git -C "$1" switch -q release/1.2
}
SETUP=on_release_branch
check "a release branch's line" 0 docs/a.md "ghcr.io/byward-dev/byward:v1.2.4"
check "a release branch, a newer minor" 1 docs/a.md "ghcr.io/byward-dev/byward:v1.3.0" 'image tag v1.3.0: bump it to v1.2.4'
unset SETUP

check "the latest release named" 0 README.md "> **Latest release: [v1.2.3](https://x/releases/tag/v1.2.3)**, the"
check "another release named latest" 1 README.md "> **Latest release: [v1.2.2](https://x/releases/tag/v1.2.2)**" 'README.md:1: names v1.2.2 beside "latest": bump it to v1.2.3'
check "a half-bumped latest line" 1 README.md "> **Latest release: [v1.2.3](https://x/releases/tag/v1.2.2)**" 'README.md:1: names v1.2.2 beside "latest"'
check "latest at a line's start" 1 docs/a.md "latest release is v1.2.2." 'names v1.2.2 beside'
check "latest after the version" 1 docs/security-posture.md "the v1.2 line (v1.2.2 is the latest" 'names v1.2.2 beside "latest"'
check "a release candidate named latest" 1 docs/a.md "The latest is v1.2.3-rc.1." 'names v1.2.3-rc.1 beside'
check "the latest at a sentence's end" 0 docs/a.md "Pull v1.2.3, the latest."
check "a minor beside latest" 0 docs/a.md "the latest v1.2 line"
check "later is not latest" 0 docs/a.md "Needs v1.0.0 or later."
check "latest inside a word" 0 docs/a.md "the latestness of v1.0.0, and runs-on ubuntu-latest with v1.0.0"
check "an ADR's latest" 0 docs/adr/0001-x.md "v1.0.0 was the latest release then."
check "latest, marked allowed" 0 docs/a.md "mcp-x's latest is v0.7.0. <!-- docs-lint: allow: another project -->"
# The release docs link (README's "the docs for a release are at its tag") follows the same rule.
check "the release docs at the latest tag" 0 README.md "> These docs follow main; the docs for a release are at its tag ([v1.2.3](https://x/tree/v1.2.3/docs))."
check "the release docs at a stale tag" 1 README.md "> the docs for a release are at its tag ([v1.2.2](https://x/tree/v1.2.2/docs))." 'README.md:1: names v1.2.2 beside a release docs link: bump it to v1.2.3, the latest release'
check "a half-bumped release docs link" 1 README.md "the docs for a release are at its tag ([v1.2.3](https://x/tree/v1.2.2/docs))." 'README.md:1: names v1.2.2 beside a release docs link'
check "release docs at a release candidate" 1 docs/a.md "([v1.2.3-rc.1](https://x/tree/v1.2.3-rc.1/docs))" 'names v1.2.3-rc.1 beside a release docs link'
check "a tree link outside docs" 0 docs/a.md "the script at https://x/tree/v1.2.2/scripts"
check "a tree link outside docs, then a docs path" 0 docs/a.md "[v1.2.2](https://x/tree/v1.2.2) and /docs/how-to"
check "a blob link is not the release docs link" 0 docs/a.md "see https://x/blob/v1.2.2/docs/a.md"
check "a file at a tag under another directory" 0 docs/a.md "https://x/tree/v1.2.2/scripts/docs-lint.sh"
check "the docs on main beside a version" 0 docs/a.md "v1.2.2 changed it; the docs on main: https://x/tree/main/docs"
check "a release docs link beside latest" 1 README.md "latest docs at https://x/tree/v1.2.2/docs" 'names v1.2.2 beside "latest"'
check "a trigger holds for its own line only" 0 README.md "> Latest release: v1.2.3.
Upgrading from v1.2.2: see the notes."
check "an ADR's release docs link" 0 docs/adr/0001-x.md "the docs then: https://x/tree/v1.0.0/docs"
check "a release docs link, marked allowed" 0 docs/a.md "https://x/tree/v1.0.0/docs <!-- docs-lint: allow: the old docs -->"
ROOT_SUFFIX=/
check "a root with a trailing slash" 0 docs/adr/0001-x.md "in v0.1"
ROOT_SUFFIX=//
check "a root with two trailing slashes" 0 docs/adr/0001-x.md "in v0.1"
unset ROOT_SUFFIX

# Not a git checkout: the fixture's repository loses its .git.
no_git() { rm -rf "$1/.git"; }
SETUP=no_git
check "not a git checkout" 2 docs/a.md "x" 'is not a git checkout'
unset SETUP

clean_env_git_dir_row || failures=$((failures + 1))

if [ "$failures" -ne 0 ]; then
  echo "docs-lint_test: $failures failure(s)"
  exit 1
fi
echo "docs-lint_test: ok"
