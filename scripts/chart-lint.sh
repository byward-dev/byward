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
has sqlite "helm.sh/resource-policy: keep" # an uninstall keeps the store
# Each port name stands for its listener's number: the Service and the policy go by name.
has sqlite "{name: listener, containerPort: 8080}"
has sqlite "{name: internal, containerPort: 9090}"
has sqlite '{name: BYWARD_LISTEN, value: "0.0.0.0:8080"}'
has sqlite '{name: BYWARD_INTERNAL_LISTEN, value: ":9090"}'
lacks sqlite "BYWARD_STORE_POSTGRES_DSN_FILE"
# section NAME TEMPLATE KEY ARGS...: the lines of one rendered template from "  KEY:" to its end,
# comments and blank lines dropped, for an exact comparison: a port added in any spelling changes it.
section() {
  name=$1
  template=$2
  key=$3
  shift 3
  render "$name" --show-only "templates/$template" "$@"
  sed -n "/^  $key:/,\$p" "$tmp/$name.yaml" | grep -v -e '^ *#' -e '^ *$' > "$tmp/$name.section" \
    || fail "$name: templates/$template has no $key"
}
# The Service serves byward's listener only, never the internal one.
section service service.yaml ports
printf '  ports:\n    - {name: listener, port: 8080, targetPort: listener, appProtocol: http}\n' | diff - "$tmp/service.section" >&2 \
  || fail "the Service's ports are not byward's listener alone (above: want, then got)"
section service-tls service.yaml ports --set tls.secretName=byward-tls
grep -qF 'appProtocol: https}' "$tmp/service-tls.section" || fail "with tls.secretName the Service's appProtocol is not https"
# The default NetworkPolicy admits byward's listener only; listenerFrom narrows it, internalFrom opens
# the internal listener to the peers it names and no one else.
section policy networkpolicy.yaml ingress
printf '  ingress:\n    - ports: [{port: listener}]\n' | diff - "$tmp/policy.section" >&2 \
  || fail "the default NetworkPolicy admits more than byward's listener (above: want, then got)"
section policy-peers networkpolicy.yaml ingress --set 'networkPolicy.listenerFrom[0].podSelector.matchLabels.app=ingress' \
  --set 'networkPolicy.internalFrom[0].podSelector.matchLabels.app=prometheus'
cat > "$tmp/policy-peers.want" <<'WANT'
  ingress:
    - ports: [{port: listener}]
      from:
        - podSelector:
            matchLabels:
              app: ingress
    - ports: [{port: internal}]
      from:
        - podSelector:
            matchLabels:
              app: prometheus
WANT
diff "$tmp/policy-peers.want" "$tmp/policy-peers.section" >&2 \
  || fail "the NetworkPolicy does not admit exactly the peers listenerFrom and internalFrom name (above: want, then got)"

# The notes `helm install` prints ask for trustedProxies while it is empty, and only then (#1303). helm
# template leaves NOTES.txt out, so this is render with another command: a client-side dry run of the
# install prints it, without a cluster.
notes() {
  name=$1
  shift
  helm install byward charts/byward --dry-run=client -f "$tmp/base.yaml" "$@" >"$tmp/$name.yaml" 2>"$tmp/$name.err" \
    || { cat "$tmp/$name.err" >&2; fail "$name: helm install --dry-run=client refused a valid install"; }
  has "$name" "exec deploy/byward -c byward -- byward doctor"
}
notes notes-untrusted
has notes-untrusted "trustedProxies is not set."
notes notes-trusted --set trustedProxies=10.0.0.0/8
lacks notes-trusted "trustedProxies is not set."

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

# The hardening docs/how-to/helm.md promises, on SQLite and on PostgreSQL alike. A field under another
# parent would be dropped by the API server, so each is pinned under its parent: the pod spec's two
# lines at its depth (6 spaces), and the pod's and the container's securityContext whole, as exact
# blocks.
# block NAME HEADER: the lines under the rendered line HEADER (exact, indentation included) that are
# indented deeper than it, comments and blank lines dropped; fails unless HEADER occurs exactly once in
# $tmp/NAME.yaml.
block() {
  awk -v header="$2" '
    { sub(/ +#.*$/, "") }
    /^ *$/ { next } # YAML reads a mapping on past a blank or comment line, and so does the block
    inside { match($0, /^ */); if (RLENGTH <= depth) inside = 0; else print }
    $0 == header { seen++; inside = 1; match($0, /^ */); depth = RLENGTH }
    END { if (seen != 1) exit 1 }' "$tmp/$1.yaml"
}
cat > "$tmp/container-security.want" <<'WANT'
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
WANT
cat > "$tmp/sqlite-pod-security.want" <<'WANT'
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
WANT
# PostgreSQL: no data volume, so no fsGroup.
grep -v fsGroup "$tmp/sqlite-pod-security.want" > "$tmp/postgres-pod-security.want"
for name in sqlite postgres; do
  for line in "automountServiceAccountToken: false" "enableServiceLinks: false"; do
    n=$(awk -v want="$line" '{ sub(/ +#.*$/, ""); match($0, /^ */) } RLENGTH == 6 && substr($0, 7) == want { n++ }
      END { print n + 0 }' "$tmp/$name.yaml")
    [ "$n" = 1 ] || fail "$name: the pod spec holds '$line' $n times, want 1"
  done
  block "$name" "      securityContext:" > "$tmp/$name-pod-security.got" || fail "$name: the pod spec has no securityContext, or several"
  diff "$tmp/$name-pod-security.want" "$tmp/$name-pod-security.got" >&2 \
    || fail "$name: the pod's securityContext is not the chart's (above: want, then got)"
  block "$name" "          securityContext:" > "$tmp/$name-container-security.got" || fail "$name: the container has no securityContext, or several"
  diff "$tmp/container-security.want" "$tmp/$name-container-security.got" >&2 \
    || fail "$name: the container's securityContext is not the chart's (above: want, then got)"
done

render extras --set tls.secretName=byward-tls --set resourcesFile.configMapName=byward-resources \
  --set upstreamURL= --set caBundle.configMapName=byward-ca \
  --set 'secretFiles[0].name=graph' --set 'secretFiles[0].secretName=graph' --set 'secretFiles[0].key=token' \
  --set 'secretFiles[0].setting=BYWARD_OBO_CLIENT_SECRET_FILE' \
  --set 'networkPolicy.internalFrom[0].podSelector.matchLabels.app=prometheus'
has extras "{name: BYWARD_TLS_KEY_FILE, value: /run/secrets/byward/tls/tls.key}"
has extras '{name: BYWARD_RESOURCES_FILE, value: "/etc/byward/resources/resources.json"}'
has extras '{name: SSL_CERT_DIR, value: "/etc/byward/ca:/etc/ssl/certs"}'
has extras '{name: BYWARD_OBO_CLIENT_SECRET_FILE, value: "/run/secrets/byward/files/graph/token"}'
lacks extras "BYWARD_UPSTREAM_URL"
# Each file's mount and volume put it where its setting points.
has extras "{name: tls, mountPath: /run/secrets/byward/tls, readOnly: true}"
has extras "{name: resources, mountPath: /etc/byward/resources, readOnly: true}"
has extras '{name: resources, configMap: {name: "byward-resources"}}'
has extras "{name: ca, mountPath: /etc/byward/ca, readOnly: true}"
has extras "{name: file-graph, mountPath: /run/secrets/byward/files/graph, readOnly: true}"
has extras '{name: file-graph, secret: {secretName: "graph", items: [{key: "token", path: "token"}]}}'
has sqlite "{name: idp, mountPath: /run/secrets/byward/idp, readOnly: true}"
has sqlite '{name: idp, secret: {secretName: "byward-idp", items: [{key: "client-secret", path: "client-secret"}]}}'
has sqlite "{name: data, mountPath: /var/lib/byward}"
has sqlite "{name: sealing-keys, mountPath: /run/secrets/byward/keys, readOnly: true}"
has sqlite "{name: assertion-keys, mountPath: /run/secrets/byward/assertion-keys, readOnly: true}"
has postgres "{name: postgres, mountPath: /run/secrets/byward/postgres, readOnly: true}"

# Each IdP credential: the setting, and the file it names.
render entracert --set idp.clientSecret.secretName= --set idp.clientCertificate.secretName=byward-idp-cert
has entracert '{name: BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE, value: "/run/secrets/byward/idp/client-certificate.pem"}'
has entracert '{name: idp, secret: {secretName: "byward-idp-cert", items: [{key: "client-certificate.pem", path: "client-certificate.pem"}]}}'
render oidcsecret --set idp.provider=keycloak --set idp.oidc.issuer=https://idp.example.com/realms/r --set idp.oidc.clientID=c
has oidcsecret '{name: BYWARD_OIDC_CLIENT_SECRET_FILE, value: "/run/secrets/byward/idp/client-secret"}'
has oidcsecret '{name: BYWARD_OIDC_ISSUER, value: "https://idp.example.com/realms/r"}'
lacks oidcsecret "BYWARD_ENTRA_"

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
refuses "an Entra certificate with OIDC" "idp.clientCertificate is Entra's" --set idp.provider=oidc --set idp.oidc.issuer=https://idp.example.com \
  --set idp.clientSecret.secretName= --set idp.clientCertificate.secretName=x
# secretFiles may not set a variable the chart sets, nor a secret's own variable (the path would be
# read as the secret).
refuses "a secret file over a variable the chart sets" "/secretFiles/0/setting" --set 'secretFiles[0].name=k' \
  --set 'secretFiles[0].secretName=k' --set 'secretFiles[0].key=k' --set 'secretFiles[0].setting=BYWARD_TLS_KEY_FILE'
refuses "a secret file's path as the secret" "/secretFiles/0/setting" --set 'secretFiles[0].name=c' \
  --set 'secretFiles[0].secretName=c' --set 'secretFiles[0].key=c' --set 'secretFiles[0].setting=BYWARD_UPSTREAM_CREDENTIAL'
refuses "an unknown value" "additional properties 'replicaCount'" --set replicaCount=2

# The release's package: its version, and the image by the digest given.
digest=sha256:$(printf '%064d' 7)
pkg=$(sh scripts/chart-package.sh 1.2.3-rc.1 "$digest" "$tmp/pkg")
helm template byward "$pkg" -f "$tmp/base.yaml" >"$tmp/package.yaml"
grep -qF "image: \"ghcr.io/byward-dev/byward@$digest\"" "$tmp/package.yaml" || fail "the package does not pin the image by its digest"
grep -qF 'helm.sh/chart: byward-1.2.3-rc.1' "$tmp/package.yaml" || fail "the package's chart version is not the release's"
grep -qF 'app.kubernetes.io/version: "1.2.3-rc.1"' "$tmp/package.yaml" || fail "the package's appVersion is not the release's"
# The one digest check (scripts/digest-check.sh): one sha256:<64 lowercase hex>, nothing around it.
sh scripts/digest-check.sh "$digest" || fail "digest-check refused $digest"
hex=sha256:$(printf '0123456789abcdef%.0s' 1 2 3 4)
sh scripts/digest-check.sh "$hex" || fail "digest-check refused $hex"
for bad in "SHA256:$(printf '%064d' 7)" "sha256:$(printf '%063d' 7)" "sha256:$(printf '%065d' 7)" \
  "sha256:$(printf '%063dA' 7)" "sha256:$(printf '%063dg' 7)" "sha512:${digest#sha256:}" "x$digest" "$digest x" "$digest
$digest" ""; do
  if sh scripts/digest-check.sh "$bad" 2>/dev/null; then fail "digest-check accepted '$bad'"; fi
done
if sh scripts/digest-check.sh "$digest" "$digest" 2>/dev/null; then fail "digest-check accepted two arguments"; fi
if sh scripts/chart-package.sh v1.2.3 "$digest" "$tmp/pkg" >/dev/null 2>&1; then fail "chart-package accepted a version with a leading v"; fi
if sh scripts/chart-package.sh 1.2.3 sha256:abc "$tmp/pkg" >/dev/null 2>&1; then fail "chart-package accepted a malformed digest"; fi

echo "chart lint: ok"
