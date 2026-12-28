#!/bin/sh
# Table test for the snapshot version in .goreleaser.yaml: it must be SemVer 2.0.0 whatever the
# commit's short hash is, since the Helm chart step refuses anything else. A hash of digits only that
# starts with 0, such as 0616512, is no valid prerelease identifier by itself (item 9, #1257).
set -eu
# A developer's CDPATH makes cd print the directory, which $(cd ... && pwd) would capture.
unset CDPATH
config="$(cd "$(dirname "$0")/.." && pwd)/.goreleaser.yaml"
failures=0
fail() { echo "FAIL $*"; failures=$((failures + 1)); }

# semver VERSION: whether it is SemVer 2.0.0 without build metadata. A prerelease identifier is a
# number without a leading zero, or holds at least one letter or hyphen.
semver() {
  num='(0|[1-9][0-9]*)'
  id='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
  printf '%s\n' "$1" | grep -Eqx "$num\.$num\.$num(-$id(\.$id)*)?"
}

# render TEMPLATE HASH: the version goreleaser makes of the template after v0.9.1.
render() { printf '%s\n' "$1" | sed -e 's/{{ incpatch \.Version }}/0.9.2/' -e "s/{{ \.ShortCommit }}/$2/"; }

template=$(sed -n 's/^  version_template: "\(.*\)"$/\1/p' "$config")
[ -n "$template" ] || { echo "FAIL $config has no snapshot version_template this test can read"; exit 1; }

for hash in 0616512 1616512 0000000 cd900ee 061651e; do
  version=$(render "$template" "$hash")
  case $version in
    *"{{"*) fail "$template: this test cannot render it, got $version" ;;
    *"$hash"*) semver "$version" || fail "hash $hash: the snapshot version $version is not SemVer" ;;
    *) fail "hash $hash: the snapshot version $version does not name the commit" ;;
  esac
done

# The check itself tells the version that broke CI from its neighbours.
old='{{ incpatch .Version }}-snapshot.{{ .ShortCommit }}'
if semver "$(render "$old" 0616512)"; then fail "0.9.2-snapshot.0616512 passed as SemVer"; fi
semver "$(render "$old" 1616512)" || fail "0.9.2-snapshot.1616512 was refused as SemVer"

[ "$failures" -eq 0 ] || exit 1
echo "snapshot-version: all cases pass"
