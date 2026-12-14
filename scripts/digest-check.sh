#!/bin/sh
# Succeeds when its argument is one well-formed OCI digest, sha256:<64 lowercase hex>, and nothing
# else (not even a second line). The one check of a digest: scripts/image-digest.sh (an image's, from
# dist/artifacts.json), scripts/chart-package.sh (the image digest a chart pins) and release.yml (the
# chart's, from helm push).
# Usage: sh scripts/digest-check.sh <digest>
set -eu
[ "$#" = 1 ] || { echo "usage: digest-check.sh <digest>" >&2; exit 2; }
printf '%s\n' "$1" | grep -Eqx 'sha256:[0-9a-f]{64}' && [ "$(printf '%s\n' "$1" | wc -l | tr -d ' ')" = 1 ]
