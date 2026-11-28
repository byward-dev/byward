#!/bin/sh
# Vet security-insights.yml against the OpenSSF Security Insights schema it names (#723).
#
# The schema is fetched, not vendored: the spec repository puts its specifications under the
# Community Specification License 1.0 and its code under MIT, and the CSL-1.0 wins "in case of any
# conflict or confusion" (https://github.com/ossf/security-insights/blob/v2.2.0/LICENSE).
#
# Source: spec/schema.cue of ossf/security-insights at tag v2.2.0, commit
# 701ac2a02ef17fc8b316f5df685428773c51372a. It is fetched once into build/ (gitignored) and checked
# against the sha256 below on every run, so a changed or truncated download fails.
#
# A new spec version: update commit and sha256 together (curl -fsSL "$url" | shasum -a 256), and
# header.schema-version in security-insights.yml.
set -eu
commit=701ac2a02ef17fc8b316f5df685428773c51372a
sha256=4e4b61470b5484fc8969f2a8a77ffbe0712a7c8a870c2079188f246c14cd58b1
url="https://raw.githubusercontent.com/ossf/security-insights/$commit/spec/schema.cue"
cache="build/security-insights/schema-$commit.cue"

# sum FILE: the file's sha256, with whichever tool the host has.
sum() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

if [ ! -f "$cache" ] || [ "$(sum "$cache")" != "$sha256" ]; then
  mkdir -p "$(dirname "$cache")"
  part="$cache.part"
  if ! curl -fsSL --retry 2 -o "$part" "$url"; then
    rm -f "$part"
    echo "security-insights-lint: could not fetch the schema from $url (offline?); it is fetched once, then cached in $cache" >&2
    exit 2
  fi
  got=$(sum "$part")
  if [ "$got" != "$sha256" ]; then
    rm -f "$part"
    echo "security-insights-lint: the schema at $url has sha256 $got, want $sha256" >&2
    exit 2
  fi
  mv "$part" "$cache"
fi

cue vet -d '#SecurityInsights' "$cache" security-insights.yml
