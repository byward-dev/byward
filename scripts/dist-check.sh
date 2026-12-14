#!/bin/sh
# Checks dist/ from `mise run release:snapshot`: every archive, its contents, SBOMs and checksums (ADR-0019),
# and which Go Cryptographic Module each binary was built with: the FIPS 140-3 variant's pinned module
# (ADR-0019, amendment of 2026-12-13), and none in the standard build.
set -eu
fail() { echo "dist check: FAIL: $*" >&2; exit 1; }
# The module the FIPS variant pins (.goreleaser.yaml, build byward-fips). go version -m prints the
# setting with the snapshot's hash suffix, such as v1.26.0-cd900eea.
fips_module=v1.26.0
cd dist
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# check_archive checks one archive's contents and SBOM, and prints the GOFIPS140 setting of its binary
# ("" when unset).
check_archive() {
  archive=$1
  [ -f "$archive" ] || fail "no archive $archive"
  contents=$(tar -tzf "$archive")
  for f in byward LICENSE README.md third_party/go.dev/LICENSE; do
    printf '%s\n' "$contents" | grep -qx "$f" || fail "$archive lacks $f"
  done
  [ -s "$archive.sbom.json" ] || fail "$archive has no SBOM ($archive.sbom.json)"
  rm -f "$tmp/byward"
  tar -xzf "$archive" -C "$tmp" byward
  info=$(go version -m "$tmp/byward") || fail "go version -m cannot read the binary in $archive"
  printf '%s\n' "$info" | sed -n 's/^[[:space:]]*build[[:space:]]*GOFIPS140=//p'
}

for target in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
  set -- byward_*_"$target".tar.gz
  setting=$(check_archive "$1")
  [ -z "$setting" ] || fail "$1 is built with GOFIPS140=$setting; the standard build sets none"
done
for target in linux_amd64 linux_arm64; do
  set -- byward-fips_*_"$target".tar.gz
  setting=$(check_archive "$1")
  case $setting in
    "$fips_module" | "$fips_module"-*) ;;
    *) fail "$1 is built with GOFIPS140='$setting', want $fips_module" ;;
  esac
done
set -- byward-fips_*_darwin_*.tar.gz
[ ! -e "$1" ] || fail "$1: the FIPS variant is built for Linux only"

[ -s checksums.txt ] || fail "checksums.txt missing or empty"
shasum -a 256 -c checksums.txt >/dev/null || fail "checksums.txt does not match the files in dist/"
echo "dist check: ok"
