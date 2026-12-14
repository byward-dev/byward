#!/bin/sh
# The Helm chart (charts/byward, #946) without a cluster: helm lint, the shapes docs/how-to/helm.md
# installs render, every refusal the chart promises refuses with its reason, and a release package
# (scripts/chart-package.sh) pins the image by digest. Part of `mise run check` (lint:chart); the
# install itself is scripts/helm-kind.sh.
set -eu
fail() { echo "chart lint: FAIL: $*" >&2; exit 1; }
[ -f charts/byward/Chart.yaml ] || fail "charts/byward not found; run from the repository root"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The smallest install: one replica on SQLite, Entra.
cat > "$tmp/base.yaml" <<'EOF'
publicURL: https://mcp.example.com/mcp
upstreamURL: http://upstream:3001/mcp
idp: {provider: entra, entra: {tenant: t, clientID: c}, clientSecret: {secretName: byward-idp}}
keys: {sealingSecretName: byward-sealing-keys, assertionSecretName: byward-assertion-keys}
EOF

helm lint --strict charts/byward -f "$tmp/base.yaml" >"$tmp/lint.log" 2>&1 || { cat "$tmp/lint.log" >&2; fail "helm lint"; }

# render NAME ARGS...: helm template must succeed; the manifest is in $tmp/NAME.yaml.
render() {
  name=$1
  shift
  helm template byward charts/byward -f "$tmp/base.yaml" "$@" >"$tmp/$name.yaml" 2>"$tmp/$name.err" \
    || { cat "$tmp/$name.err" >&2; fail "$name: helm template refused a valid install"; }
}
# has NAME TEXT / lacks NAME TEXT: the rendered manifest holds, or does not hold, TEXT as a line part.
has() { grep -qF -- "$2" "$tmp/$1.yaml" || fail "$1: the manifest lacks: $2"; }
lacks() { if grep -qF -- "$2" "$tmp/$1.yaml"; then fail "$1: the manifest holds: $2"; fi; }

render sqlite
has sqlite "strategy: {type: Recreate}"
has sqlite "kind: PersistentVolumeClaim"
has sqlite "{name: BYWARD_STORE_COUNTER_FILE, value: /var/lib/byward/store-writes}"
has sqlite '{name: BYWARD_ENTRA_CLIENT_SECRET_FILE, value: "/run/secrets/byward/idp/client-secret"}'
has sqlite "readOnlyRootFilesystem: true"
has sqlite "kind: NetworkPolicy"
lacks sqlite "targetPort: internal"      # the Service never serves the internal listener
lacks sqlite "- ports: [{port: internal}]" # nor does the default NetworkPolicy open it
lacks sqlite "BYWARD_STORE_POSTGRES_DSN_FILE"

render postgres --set replicas=3 --set store.postgres.dsnSecretName=byward-postgres \
  --set idp.provider=oidc --set idp.oidc.issuer=https://idp.example.com --set idp.oidc.clientID=c \
  --set idp.clientSecret.secretName= --set idp.clientKey.secretName=byward-idp-key
has postgres "replicas: 3"
has postgres '{name: BYWARD_STORE_POSTGRES_DSN_FILE, value: "/run/secrets/byward/postgres/dsn"}'
has postgres '{name: BYWARD_OIDC_CLIENT_KEY_FILE, value: "/run/secrets/byward/idp/client-key.pem"}'
lacks postgres "kind: PersistentVolumeClaim"
lacks postgres "Recreate"
lacks postgres "BYWARD_STORE_COUNTER_FILE"
lacks postgres "fsGroup"

render extras --set tls.secretName=byward-tls --set resourcesFile.configMapName=byward-resources \
  --set upstreamURL= --set caBundle.configMapName=byward-ca \
  --set 'secretFiles[0].name=graph' --set 'secretFiles[0].secretName=graph' --set 'secretFiles[0].key=token' \
  --set 'secretFiles[0].setting=BYWARD_OBO_CLIENT_SECRET_FILE' \
  --set 'networkPolicy.internalFrom[0].podSelector.matchLabels.app=prometheus'
has extras "{name: BYWARD_TLS_KEY_FILE, value: /run/secrets/byward/tls/tls.key}"
has extras '{name: BYWARD_RESOURCES_FILE, value: "/etc/byward/resources/resources.json"}'
has extras '{name: SSL_CERT_DIR, value: "/etc/byward/ca:/etc/ssl/certs"}'
has extras '{name: BYWARD_OBO_CLIENT_SECRET_FILE, value: "/run/secrets/byward/files/graph/token"}'
has extras "- ports: [{port: internal}]"
lacks extras "BYWARD_UPSTREAM_URL"

# refuses REASON TEXT ARGS...: helm template must fail, and its error must hold TEXT.
refuses() {
  reason=$1
  text=$2
  shift 2
  if helm template byward charts/byward -f "$tmp/base.yaml" "$@" >/dev/null 2>"$tmp/refusal.err"; then
    fail "the chart accepted $reason"
  fi
  grep -qF -- "$text" "$tmp/refusal.err" || { cat "$tmp/refusal.err" >&2; fail "$reason was refused, but not with '$text'"; }
}
refuses "an inline client secret" "invalid propertyName 'BYWARD_ENTRA_CLIENT_SECRET'" --set env.BYWARD_ENTRA_CLIENT_SECRET=x
refuses "an inline connection string" "invalid propertyName 'BYWARD_STORE_POSTGRES_DSN'" --set env.BYWARD_STORE_POSTGRES_DSN=x
refuses "a stdio upstream" "invalid propertyName 'BYWARD_UPSTREAM_COMMAND'" --set env.BYWARD_UPSTREAM_COMMAND=/bin/server
refuses "a stdio environment file" "/secretFiles/0/setting" --set 'secretFiles[0].name=e' --set 'secretFiles[0].secretName=e' \
  --set 'secretFiles[0].key=e' --set 'secretFiles[0].setting=BYWARD_UPSTREAM_ENV_FILE'
refuses "a setting the chart sets, given again in env" "invalid propertyName 'BYWARD_LISTEN'" --set env.BYWARD_LISTEN=0.0.0.0:1
refuses "two replicas on SQLite" "/store/postgres/dsnSecretName" --set replicas=2
refuses "an http public URL" "/publicURL" --set publicURL=http://mcp.example.com/mcp
refuses "no sealing keys" "/keys/sealingSecretName" --set keys.sealingSecretName=
refuses "two IdP credentials" "give one of clientSecret, clientCertificate and clientKey" --set idp.clientCertificate.secretName=x
refuses "an OIDC key with Entra" "idp.clientKey is an OIDC IdP's" --set idp.clientSecret.secretName= --set idp.clientKey.secretName=x
refuses "an unknown value" "additional properties 'replicaCount'" --set replicaCount=2

# The release's package: its version, and the image by the digest given.
digest=sha256:$(printf '%064d' 7)
pkg=$(sh scripts/chart-package.sh 1.2.3-rc.1 "$digest" "$tmp/pkg")
helm template byward "$pkg" -f "$tmp/base.yaml" >"$tmp/package.yaml"
grep -qF "image: \"ghcr.io/byward-dev/byward@$digest\"" "$tmp/package.yaml" || fail "the package does not pin the image by its digest"
grep -qF 'helm.sh/chart: byward-1.2.3-rc.1' "$tmp/package.yaml" || fail "the package's chart version is not the release's"
grep -qF 'app.kubernetes.io/version: "1.2.3-rc.1"' "$tmp/package.yaml" || fail "the package's appVersion is not the release's"
if sh scripts/chart-package.sh v1.2.3 "$digest" "$tmp/pkg" >/dev/null 2>&1; then fail "chart-package accepted a version with a leading v"; fi
if sh scripts/chart-package.sh 1.2.3 sha256:abc "$tmp/pkg" >/dev/null 2>&1; then fail "chart-package accepted a malformed digest"; fi

echo "chart lint: ok"
