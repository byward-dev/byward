#!/bin/sh
# Installs the Helm chart (charts/byward, #946) on a throwaway kind cluster and runs `byward doctor` in
# it, as docs/how-to/helm.md does: one replica on SQLite, then two on PostgreSQL. Dex is the OIDC IdP
# and PostgreSQL serves verify-full TLS, both from a CA made here that byward trusts through the
# chart's caBundle; byward serves TLS itself, so doctor reaches the public URL over https.
# The image is built from the repository's Dockerfile, as goreleaser builds it, around a native binary.
# Needs Docker. `mise run test:helm`; CI's helm job.
set -eu

fail() { echo "helm kind: FAIL: $*" >&2; exit 1; }
for f in charts/byward/Chart.yaml Dockerfile go.mod; do
  [ -f "$f" ] || fail "$f not found; run from the repository root"
done

# kind's node image for its own release (kind v0.33.0 release notes), pinned by digest.
node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
dex_image=ghcr.io/dexidp/dex:v2.46.1@sha256:65b72ca0f4b0bf6d4ada84ec21da8851782563404ac7b8f926923d27ceced9ab
# The same pin as internal/testutil/pgtest (the newest major).
pg_image=postgres:18.4@sha256:a02db8cac496f15b094798a38254f14d6e00741f709360e5e00bb6668ea31636

ns=byward-test
cluster="byward-helm-$$"
image="byward-helm-test:$$"
tmp=$(mktemp -d)
export KUBECONFIG="$tmp/kubeconfig"
cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && kubectl get ns "$ns" >/dev/null 2>&1; then
    echo "helm kind: the namespace as it stood:" >&2
    kubectl -n "$ns" get pods,svc,pvc -o wide >&2 || true
    for pod in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
      echo "--- $pod" >&2
      kubectl -n "$ns" logs --all-containers --tail=40 "$pod" >&2 || true
    done
    kubectl -n "$ns" get events --sort-by=.lastTimestamp >&2 || true
  fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  docker image rm -f "$image" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The image: the Dockerfile wants <platform>/byward, LICENSE and build/licenses in its context.
arch=$(docker version --format '{{.Server.Arch}}')
ctx="$tmp/image"
mkdir -p "$ctx/linux/$arch" "$ctx/build/licenses"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$ctx/linux/$arch/byward" ./cmd/byward
cp LICENSE "$ctx/"
echo "licence texts are collected by the release only" > "$ctx/build/licenses/README"
docker build --quiet --platform "linux/$arch" -f Dockerfile -t "$image" "$ctx" >/dev/null

kind create cluster --name "$cluster" --image "$node_image" --wait 180s >"$tmp/kind.log" 2>&1 \
  || { cat "$tmp/kind.log" >&2; fail "kind could not create the cluster"; }
kind load docker-image --name "$cluster" "$image" >"$tmp/kind.log" 2>&1 \
  || { cat "$tmp/kind.log" >&2; fail "kind could not load $image"; }
kubectl create namespace "$ns" >/dev/null

# One CA and one server certificate for every TLS endpoint here: Dex, PostgreSQL and both releases.
svc() { printf 'DNS:%s.%s.svc' "$1" "$ns"; }
san="$(svc dex),$(svc postgres),$(svc byward),$(svc byward-pg)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=byward-helm-test-ca \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=byward-helm-test \
  -keyout "$tmp/tls.key" -out "$tmp/tls.csr" 2>/dev/null
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" > "$tmp/ext"
openssl x509 -req -in "$tmp/tls.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 \
  -extfile "$tmp/ext" -out "$tmp/tls.crt" 2>/dev/null
kubectl -n "$ns" create secret tls test-tls --cert="$tmp/tls.crt" --key="$tmp/tls.key" >/dev/null
kubectl -n "$ns" create configmap test-ca --from-file=ca.pem="$tmp/ca.pem" >/dev/null

# The keys, as the quickstart creates them (docs/how-to/quickstart-entra.md, step 2).
mkdir -p "$tmp/keys" "$tmp/assertion-keys"
openssl rand -base64 32 > "$tmp/keys/2026-01-01"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/assertion-keys/2026-01-01" 2>/dev/null
kubectl -n "$ns" create secret generic byward-sealing-keys --from-file="$tmp/keys/" >/dev/null
kubectl -n "$ns" create secret generic byward-assertion-keys --from-file="$tmp/assertion-keys/" >/dev/null

# Dex, the OIDC IdP: one static client per release.
client_secret=$(openssl rand -hex 24)
printf '%s' "$client_secret" > "$tmp/client-secret"
kubectl -n "$ns" create secret generic byward-idp --from-file=client-secret="$tmp/client-secret" >/dev/null
issuer="https://dex.$ns.svc:5556/dex"
cat > "$tmp/dex.yaml" <<EOF
issuer: $issuer
storage: {type: memory}
web: {https: 0.0.0.0:5556, tlsCert: /tls/tls.crt, tlsKey: /tls/tls.key}
enablePasswordDB: true
staticClients:
  - {id: byward, name: byward, secret: $client_secret, redirectURIs: ["https://byward.$ns.svc/callback/oidc", "https://byward-pg.$ns.svc/callback/oidc"]}
EOF
kubectl -n "$ns" create secret generic dex-config --from-file=config.yaml="$tmp/dex.yaml" >/dev/null

pg_password=$(openssl rand -hex 24)
printf 'postgres://byward:%s@postgres.%s.svc:5432/byward?sslmode=verify-full' "$pg_password" "$ns" > "$tmp/dsn"
kubectl -n "$ns" create secret generic byward-postgres --from-file=dsn="$tmp/dsn" >/dev/null
# The upstream credential, as docs/how-to/helm.md gives it (secretFiles, with its own assertion header).
kubectl -n "$ns" create secret generic byward-upstream --from-literal=token="$(openssl rand -hex 24)" >/dev/null
kubectl -n "$ns" create secret generic postgres-password --from-literal=password="$pg_password" >/dev/null

kubectl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: dex}
spec:
  selector: {matchLabels: {app: dex}}
  template:
    metadata: {labels: {app: dex}}
    spec:
      containers:
        - name: dex
          image: $dex_image
          args: [dex, serve, /etc/dex/config.yaml]
          ports: [{containerPort: 5556}]
          readinessProbe: {tcpSocket: {port: 5556}}
          volumeMounts:
            - {name: config, mountPath: /etc/dex}
            - {name: tls, mountPath: /tls}
      volumes:
        - {name: config, secret: {secretName: dex-config}}
        - {name: tls, secret: {secretName: test-tls}}
---
apiVersion: v1
kind: Service
metadata: {name: dex}
spec:
  selector: {app: dex}
  ports: [{port: 5556}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres}
spec:
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      securityContext: {fsGroup: 999} # the key's group, so the postgres user reads it at 0640
      containers:
        - name: postgres
          image: $pg_image
          args: [-c, ssl=on, -c, ssl_cert_file=/tls/tls.crt, -c, ssl_key_file=/tls/tls.key]
          env:
            - {name: POSTGRES_USER, value: byward}
            - {name: POSTGRES_DB, value: byward}
            - {name: POSTGRES_PASSWORD, valueFrom: {secretKeyRef: {name: postgres-password, key: password}}}
          ports: [{containerPort: 5432}]
          readinessProbe: {exec: {command: [pg_isready, -U, byward, -d, byward, -h, 127.0.0.1]}}
          volumeMounts: [{name: tls, mountPath: /tls}]
      volumes:
        - {name: tls, secret: {secretName: test-tls, defaultMode: 0440}}
---
apiVersion: v1
kind: Service
metadata: {name: postgres}
spec:
  selector: {app: postgres}
  ports: [{port: 5432}]
EOF
kubectl -n "$ns" rollout status deploy/dex deploy/postgres --timeout=180s >/dev/null \
  || fail "Dex or PostgreSQL did not become ready"

# The values both releases share: an OIDC IdP, TLS at byward, the test CA, and the image built above.
cat > "$tmp/values.yaml" <<EOF
image: {repository: byward-helm-test, tag: "$$", pullPolicy: Never}
upstreamURL: http://upstream.$ns.svc:3001/mcp
idp:
  provider: oidc
  oidc: {issuer: "$issuer", clientID: byward}
  clientSecret: {secretName: byward-idp}
keys: {sealingSecretName: byward-sealing-keys, assertionSecretName: byward-assertion-keys}
tls: {secretName: test-tls}
caBundle: {configMapName: test-ca}
service: {port: 443}
env: {BYWARD_GATE_ALLOW_EMPTY: "true"}
EOF

# doctor RELEASE: runs byward doctor in one of the release's pods, where the proxy runs, with its
# environment; it must pass every check (exit 0). A Service helm has just created refuses connections
# until kube-proxy has programmed it (about a second after --wait returns), and doctor reaches the
# proxy through it: so up to 10 tries, 2 s apart. A real failure fails every try.
doctor() {
  out="$tmp/doctor-$1.json"
  try=1
  until kubectl -n "$ns" exec "deploy/$1" -c byward -- byward doctor --json > "$out"; do
    if [ "$try" -ge 10 ]; then
      cat "$out" >&2
      fail "byward doctor failed in release $1, $try times"
    fi
    try=$((try + 1))
    sleep 2
  done
  jq -r '.checks[] | "\(.status)  \(.class)  \(.name): \(.message)"' "$out"
  # A pass must come from checks that ran: the proxy's metadata and the IdP's credential.
  for check in "proxy:protected resource metadata (path-inserted)" "idp:client credential"; do
    jq -e --arg c "${check%%:*}" --arg n "${check#*:}" \
      '[.checks[] | select(.class == $c and .name == $n and .status == "pass")] | length == 1' "$out" >/dev/null \
      || fail "doctor in release $1 did not pass '${check#*:}'"
  done
}

# 1. One replica on SQLite, with the upstream credential as helm.md gives it.
cat > "$tmp/credential.yaml" <<'EOF'
secretFiles:
  - {name: upstream-credential, secretName: byward-upstream, key: token, setting: BYWARD_UPSTREAM_CREDENTIAL_FILE}
env: {BYWARD_GATE_ALLOW_EMPTY: "true", BYWARD_ASSERTION_HEADER: X-Byward-Identity}
EOF
helm install byward charts/byward -n "$ns" -f "$tmp/values.yaml" -f "$tmp/credential.yaml" \
  --set publicURL="https://byward.$ns.svc/mcp" --wait --timeout 180s >/dev/null \
  || fail "helm install of one replica on SQLite did not become ready"
doctor byward
echo "helm kind: ok (one replica on SQLite)"

# 2. Two replicas on PostgreSQL.
helm install byward-pg charts/byward -n "$ns" -f "$tmp/values.yaml" \
  --set publicURL="https://byward-pg.$ns.svc/mcp" --set replicas=2 \
  --set store.postgres.dsnSecretName=byward-postgres --wait --timeout 180s >/dev/null \
  || fail "helm install of two replicas on PostgreSQL did not become ready"
ready=$(kubectl -n "$ns" get deploy byward-pg -o jsonpath='{.status.readyReplicas}')
[ "$ready" = 2 ] || fail "release byward-pg has $ready ready replicas, want 2"
doctor byward-pg
echo "helm kind: ok (two replicas on PostgreSQL)"
