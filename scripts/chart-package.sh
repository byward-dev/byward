#!/bin/sh
# Packages the Helm chart (charts/byward) for one byward release: the chart's version and appVersion
# become the release's version, and the image is pinned to the digest the release pushed, so the
# chart installs exactly that image. Prints the package's path. Used by release.yml and by
# scripts/chart-lint.sh, which checks the package.
# Usage: sh scripts/chart-package.sh <version, e.g. 0.9.0> <image digest, sha256:...> <output directory>
set -eu
fail() { echo "chart-package: $*" >&2; exit 1; }
version=${1:-}
digest=${2:-}
out=${3:-}
[ -n "$version" ] && [ -n "$digest" ] && [ -n "$out" ] \
  || fail "usage: chart-package.sh <version> <image digest> <output directory>"
# A SemVer version without a leading v, as Helm requires and as goreleaser's .Version gives it.
printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' \
  || fail "version '$version' is not x.y.z or x.y.z-pre (no leading v)"
printf '%s\n' "$digest" | grep -Eqx 'sha256:[0-9a-f]{64}' || fail "digest '$digest' is not sha256:<64 hex>"
[ -f charts/byward/Chart.yaml ] || fail "charts/byward not found; run from the repository root"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R charts/byward "$tmp/byward"

# replace FILE OLD NEW: OLD must be a whole line of FILE, exactly once, so a reworded line fails here
# instead of shipping the chart's development values.
replace() {
  n=$(grep -cxF -- "$2" "$1" || true)
  [ "$n" = 1 ] || fail "$1 has the line '$2' $n times, want 1"
  awk -v old="$2" -v new="$3" '$0 == old { print new; next } { print }' "$1" > "$1.new"
  mv "$1.new" "$1"
}
replace "$tmp/byward/Chart.yaml" "version: 0.0.0-dev" "version: $version"
replace "$tmp/byward/Chart.yaml" "appVersion: 0.0.0-dev" "appVersion: $version"
replace "$tmp/byward/values.yaml" '  digest: ""' "  digest: \"$digest\""

mkdir -p "$out"
helm package "$tmp/byward" --destination "$out" >/dev/null
pkg="$out/byward-$version.tgz"
[ -f "$pkg" ] || fail "helm package wrote no $pkg"
printf '%s\n' "$pkg"
