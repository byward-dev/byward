#!/bin/sh
# Table test for changelog.sh against fixture repositories (no network).
# The fixtures hold Markdown backticks, which single quotes keep literal on purpose.
# shellcheck disable=SC2016
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/changelog.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
repo=$tmp/repo
url=https://github.com/byward-dev/byward
head='# Changelog

## [Unreleased]'
tail="
## [0.10.0] - 2027-01-01

### Fixed

- **Old** ([#1]($url/pull/1)).

[Unreleased]: $url/compare/v0.10.0...HEAD
[0.10.0]: $url/releases/tag/v0.10.0"

fail() { echo "FAIL: $1"; failures=$((failures + 1)); }

# fresh: a repository with an empty Unreleased section and no changelog file.
fresh() {
  rm -rf "$repo"
  mkdir -p "$repo/changelog.d"
  echo '# Changelog files' >"$repo/changelog.d/README.md"
  printf '%s\n%s\n' "$head" "$tail" >"$repo/CHANGELOG.md"
  git -C "$repo" init -q
}
# add FILE TEXT: one changelog file.
add() { printf '%s\n' "$2" >"$repo/changelog.d/$1"; }
# commit SUBJECT: commits all, as a squash merge would.
commit() { git -C "$repo" add -A; git -C "$repo" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm "$1"; }
# run NAME WANT_EXIT WANT_OUTPUT ARGS...: the script's exit status, and its output by grep -E when WANT_OUTPUT is not empty.
run() {
  name=$1 want_code=$2 want=$3
  shift 3
  set +e
  out=$(CHANGELOG_ROOT="$repo" sh "$script" "$@" 2>&1)
  code=$?
  set -e
  if [ "$code" -ne "$want_code" ]; then fail "$name: exit $code, want $want_code: $out"; return; fi
  if [ -n "$want" ] && ! printf '%s\n' "$out" | grep -qE -e "$want"; then fail "$name: output has no /$want/: $out"; fi
}
# one NAME WANT_EXIT WANT_OUTPUT FILE TEXT: check, with that one file.
one() { fresh; add "$4" "$5"; run "$1" "$2" "$3" check; }

entry="- **A fix** ([#12]($url/issues/12))."

fresh
run "no changelog file" 0 "" check
one "an entry that links its issue" 0 "" 12.fixed.md "$entry"
one "an entry that links its pull request and issue" 0 "" 12.security.md "- **A \`fix\`, and more** ([#13]($url/pull/13), [#12]($url/issues/12)): why.
  More, with \`code](x)\` and [a page](/docs/a.md#b) and [a site](https://example.com).

  - a list"
one "a suffix" 0 "" 12-more-2.added.md "$entry"
one "two entries, one of them for the number" 0 "" 12.changed.md "- **Other** ([#9]($url/issues/9)).
$entry"
one "a breaking entry that links its steps" 0 "" 12.breaking.md "$entry See
  [upgrading](/docs/how-to/upgrade.md#steps)."
one "a link's like in a fenced block" 0 "" 12.fixed.md "$entry

  \`\`\`go
  atomic.Pointer[T](x)
  \`\`\`"

for name in 12.fixed.md.bak 12-fixedxmd 12xfixed.md fixed.md 12.md 12.bugfix.md 012.fixed.md 12_a.fixed.md 12.Fixed.md 12.fixed.txt 12-.fixed.md .12.fixed.md; do
  one "the name $name" 1 "changelog.d/$name: name it" "$name" "$entry"
done
fresh
mkdir "$repo/changelog.d/12.fixed.md"
run "a directory" 1 "12.fixed.md: not a file" check

one "a breaking entry without its steps" 1 "12.breaking.md:1: a breaking entry links" 12.breaking.md "$entry"
one "the second of two breaking entries without its steps" 1 "12.breaking.md:2: a breaking entry links" 12.breaking.md "$entry [Steps](/docs/how-to/upgrade.md#a).
$entry"
one "a breaking entry that links the guide's top" 1 "12.breaking.md:1: a breaking entry links" 12.breaking.md "$entry [Steps](/docs/how-to/upgrade.md)."
one "a breaking entry with an empty anchor" 1 "12.breaking.md:1: a breaking entry links" 12.breaking.md "$entry [Steps](/docs/how-to/upgrade.md#)."
one "an empty file" 1 "no entry$" 12.fixed.md ""
one "no link to the number" 1 "no entry links #12" 12.fixed.md "- **A fix** ([#13]($url/issues/13))."
one "no link at all" 1 "12.fixed.md:1: an entry starts" 12.fixed.md "- **A fix.** #12"
one "a title over two lines" 1 "12.fixed.md:1: an entry starts" 12.fixed.md "- **A
  fix** ([#12]($url/issues/12))."
one "a title that is not bold" 1 "12.fixed.md:1: an entry starts" 12.fixed.md "- A fix ([#12]($url/issues/12))."
one "a title that starts with a space" 1 "12.fixed.md:1: an entry starts" 12.fixed.md "- ** A fix** ([#12]($url/issues/12))."
one "links without a comma between" 1 "with .*, .* between two links" 12.fixed.md "- **A fix** ([#13]($url/pull/13); [#12]($url/issues/12))."
one "a link whose numbers differ" 1 "#12 links" 12.fixed.md "- **A fix** ([#12]($url/issues/21))."
one "a link to another repository" 1 "#12 links" 12.fixed.md "- **A fix** ([#12](https://github.com/x/y/issues/12))."
one "a heading" 1 "12.fixed.md:1: only entries" 12.fixed.md "### Fixed
$entry"
one "text that is not indented" 1 "12.fixed.md:2: only entries" 12.fixed.md "$entry
more"
one "text indented by one space" 1 "12.fixed.md:2: only entries" 12.fixed.md "$entry
 more"
one "a list item without a space" 1 "12.fixed.md:2: only entries" 12.fixed.md "$entry
-more"
one "text before the first entry" 1 "12.fixed.md:1: text before" 12.fixed.md "  more
$entry"
one "a repository link without the slash" 1 "link docs/a.md" 12.fixed.md "$entry See [a](docs/a.md)."
one "a repository link up from changelog.d" 1 "link ../docs/a.md" 12.fixed.md "$entry See [a](../docs/a.md)."
one "a link without a scheme" 1 "link //example.com" 12.fixed.md "$entry See [a](//example.com)."
one "a repository link after a fenced block" 1 "12.fixed.md:5: link docs/a.md" 12.fixed.md "$entry
  ~~~
  x
  ~~~
  [a](docs/a.md)"
one "an entry that is released already" 1 "12.fixed.md:1: this entry is in CHANGELOG.md already" 12.fixed.md "- **Old** ([#12]($url/issues/12))."
one "CRLF line endings" 1 "CRLF" 12.fixed.md "$(printf '%s\r' "$entry")"

fresh
printf '%s\n\n### Fixed\n\n%s\n%s\n' "$head" "$entry" "$tail" >"$repo/CHANGELOG.md"
run "an entry written into CHANGELOG.md" 1 "CHANGELOG.md:5: the Unreleased section stays empty" check
fresh
echo '# Changelog' >"$repo/CHANGELOG.md"
run "no Unreleased section" 2 "has no" check
fresh
rm -r "$repo/changelog.d"
run "no changelog.d" 2 "changelog.d is missing" check
fresh
run "no command" 2 "usage"
run "an unknown command" 2 "usage" build
run "release without a version" 2 "usage" release
run "release of a tag name" 2 "usage" release v0.11.0
run "release of a part of a version" 2 "usage" release 0.11
run "release of a candidate" 2 "usage" release 0.11.0-rc.1
run "release with a leading zero" 2 "usage" release 0.011.0
run "check with an argument" 2 "usage" check 0.11.0
run "release with an argument too many" 2 "usage" release 0.11.0 2027-04-01 x
run "release with a wrong date" 2 "usage" release 0.11.0 1-4-2027

# The release: sections in their order, files by number, the pull request from the commit, root-relative links.
fresh
add 100.fixed.md "- **Hundred** ([#100]($url/issues/100))."
add 20.fixed.md "- **Twenty** ([#21]($url/pull/21), [#20]($url/issues/20)). See [a](/docs/a.md) and [b](/docs/b.md).

  A second paragraph, with \`[x](/docs/a.md)\` and [\`c\`](/docs/c.md).

  \`\`\`
  [y](/docs/b.md)
  \`\`\`
"
commit 'fix: two things (#20) (#101)'
add 20-b.fixed.md "- **Twenty, b** ([#20]($url/issues/20))."
add 7-fixed.security.md "
- **Seven** ([#7]($url/issues/7))."
add 8.changed.md "- **Eight** ([#8]($url/issues/8))."
add 9.added.md "- **Nine** ([#9]($url/issues/9))."
add 300.breaking.md "- **Three hundred** ([#300]($url/issues/300)). See
  [upgrading](/docs/how-to/upgrade.md#x).
- **Another** ([#301]($url/pull/301)): [steps](/docs/how-to/upgrade.md#y)."
commit 'feat!: the rest (#102)'
run "a release" 0 "wrote 0.11.0 to CHANGELOG.md from 7 file" release 0.11.0 2027-04-01
want="# Changelog

## [Unreleased]

## [0.11.0] - 2027-04-01

### Breaking

- **Three hundred** ([#102]($url/pull/102), [#300]($url/issues/300)). See
  [upgrading](docs/how-to/upgrade.md#x).
- **Another** ([#301]($url/pull/301)): [steps](docs/how-to/upgrade.md#y).

### Added

- **Nine** ([#102]($url/pull/102), [#9]($url/issues/9)).

### Changed

- **Eight** ([#102]($url/pull/102), [#8]($url/issues/8)).

### Fixed

- **Twenty, b** ([#102]($url/pull/102), [#20]($url/issues/20)).
- **Twenty** ([#21]($url/pull/21), [#20]($url/issues/20)). See [a](docs/a.md) and [b](docs/b.md).

  A second paragraph, with \`[x](/docs/a.md)\` and [\`c\`](docs/c.md).

  \`\`\`
  [y](/docs/b.md)
  \`\`\`
- **Hundred** ([#101]($url/pull/101), [#100]($url/issues/100)).

### Security

- **Seven** ([#102]($url/pull/102), [#7]($url/issues/7)).

## [0.10.0] - 2027-01-01

### Fixed

- **Old** ([#1]($url/pull/1)).

[Unreleased]: $url/compare/v0.11.0...HEAD
[0.11.0]: $url/releases/tag/v0.11.0
[0.10.0]: $url/releases/tag/v0.10.0"
[ "$(cat "$repo/CHANGELOG.md")" = "$want" ] || { fail "a release writes another CHANGELOG.md:"; printf '%s\n' "$want" | diff - "$repo/CHANGELOG.md" || true; }
[ "$(ls "$repo/changelog.d")" = README.md ] || fail "a release leaves files: $(ls "$repo/changelog.d")"
run "after a release" 0 "" check
run "a release with nothing to release" 1 "no entry to release" release 0.12.0

# pulled NAME WANT: a release of the committed repository writes the line WANT.
pulled() {
  run "$1" 0 "wrote 0.11.0" release 0.11.0
  grep -qxF -e "$2" "$repo/CHANGELOG.md" || fail "$1: no line $2 in: $(grep '^- ' "$repo/CHANGELOG.md")"
}
fresh
add 12.fixed.md "$entry Broken by [#9]($url/pull/9)."
commit 'fix: a fix (#12) (#13)'
pulled "a pull request in the text is not the entry's" "- **A fix** ([#13]($url/pull/13), [#12]($url/issues/12)). Broken by [#9]($url/pull/9)."
fresh
add 13.fixed.md "- **A fix** ([#12]($url/issues/12), [#13]($url/issues/13))."
commit 'fix: a fix (#13)'
pulled "a pull request linked as an issue" "- **A fix** ([#12]($url/issues/12), [#13]($url/pull/13))."
fresh
add 12.fixed.md "- **A fx** ([#12]($url/issues/12))."
commit 'fix: a fix (#13)'
add 12.fixed.md "$entry"
commit 'docs: a typo (#50)'
pulled "a file another pull request edits" "- **A fix** ([#13]($url/pull/13), [#12]($url/issues/12))."
fresh
add 12.fixed.md "- **Before** ([#12]($url/issues/12))."
commit 'fix: before (#13)'
rm "$repo/changelog.d/12.fixed.md"
commit 'docs: a release (#14)'
add 12.fixed.md "$entry"
commit 'fix: again (#15)'
pulled "a name used again after a release" "- **A fix** ([#15]($url/pull/15), [#12]($url/issues/12))."

# A release that fails changes nothing.
# unchanged NAME WANT_OUTPUT VERSION: release fails with exit 1, and the repository stays as it was.
unchanged() {
  cp "$repo/CHANGELOG.md" "$tmp/before"
  cp "$repo/changelog.d/12.fixed.md" "$tmp/file"
  run "$1" 1 "$2" release "$3"
  cmp -s "$tmp/before" "$repo/CHANGELOG.md" || fail "$1: CHANGELOG.md changed"
  cmp -s "$tmp/file" "$repo/changelog.d/12.fixed.md" || fail "$1: the changelog file changed or is gone"
}
fresh
add 12.fixed.md "$entry"
commit 'fix: pushed without a pull request'
unchanged "an entry whose pull request is not known" "12.fixed.md has an entry without a pull request" 0.11.0
add 12.fixed.md "- **Linked** ([#13]($url/pull/13), [#12]($url/issues/12)).
$entry"
commit 'fix: still without a pull request'
unchanged "a second entry whose pull request is not known" "12.fixed.md has an entry without a pull request" 0.11.0
fresh
add 12.security.md "$entry"
commit 'fix: a fix (#13)'
mv "$repo/changelog.d/12.security.md" "$repo/changelog.d/12.fixed.md"
commit 'docs: the right section (#50)'
unchanged "a renamed file" "12.fixed.md has an entry without a pull request" 0.11.0
fresh
add 12.fixed.md "$entry"
commit 'fix: a fix (#13) in two steps'
unchanged "a number that does not end the subject" "12.fixed.md has an entry without a pull request" 0.11.0
echo x >"$repo/x"
commit 'fix: another (#50)'
git clone -q --depth 1 "file://$repo" "$tmp/shallow"
rm -rf "$repo"
mv "$tmp/shallow" "$repo"
unchanged "a shallow clone" "only a part of it" 0.11.0
unchanged "a version that has a section" "already has a section" 0.10.0
add 13.fixed.md "wrong"
unchanged "a file with a wrong form" "13.fixed.md:1: only entries" 0.11.0
fresh
add 12.fixed.md "$entry"
grep -v '^.Unreleased.: ' "$repo/CHANGELOG.md" >"$tmp/no-link"
cp "$tmp/no-link" "$repo/CHANGELOG.md"
run "a CHANGELOG.md without the Unreleased link" 2 "no .Unreleased. link" release 0.11.0

if [ "$failures" -ne 0 ]; then
  echo "changelog_test: $failures failed"
  exit 1
fi
echo "changelog_test: ok"
