#!/bin/sh
# OpenID Foundation relying-party conformance runs (#268), on demand: byward as an OpenID Connect
# client against the Foundation's conformance suite, run locally in Docker. Not certification: see
# docs/security/oidf-rp-conformance.md for what the runs show and why some modules cannot finish.
# The suite's nginx certificate names only "localhost", so a throwaway CA issues one for the suite's
# hostname. The certificates and the results stay in build/oidf-rp, which git ignores; the CA's key is
# deleted as soon as it has signed.
# Results: build/oidf-rp/results (a table, a record per module and the suite's log export per plan).
# Do not publish the exports as they are: they hold the run's throwaway private keys and tokens.
set -eu

# Pins. Suite release-v5.3.6 is commit 20a8e959e9502c3a48a04c895b06f17afcf9c02e (2026-12-22). The
# plans were read at master 60e2c1d8184646b961dbf74a12f292234676558c, one commit later, whose
# relying-party tests are the same.
suite_image=registry.gitlab.com/openid/conformance-suite:release-v5.3.6@sha256:d138e9c6001468a676446ae817573203f824788b85cda968b7a998428f887510
nginx_image=registry.gitlab.com/openid/conformance-suite/nginx:release-v5.3.6@sha256:71628b8fe29dabad0cb27ca73ba0a20689d9d0ffd56bf02b050fbff802e9cbe1
mongo_image=mongo:6.0.13@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070
suite_host=localhost.emobix.co.uk

fail() { echo "oidf-rp: FAIL: $*" >&2; exit 1; }
[ -f go.mod ] || fail "run from the repository root"
# The Go image is the assertion lane's, which that lane checks against mise.toml.
go_image=$(sed -n 's/^go_image=\(golang:.*@sha256:[0-9a-f]*\)$/\1/p' scripts/assertion/run.sh)
[ -n "$go_image" ] || fail "no pinned Go image in scripts/assertion/run.sh"

work=build/oidf-rp
rm -rf "$work/tls" "$work/results" # home, the Go caches, is kept
mkdir -p "$work/tls" "$work/results" "$work/home"
work_abs=$(cd "$work" && pwd)
repo=$(pwd)
net=byward-oidf-rp-$$
name=byward-oidf-rp-$$

cleanup() {
  docker logs "$name-server" > "$work/server.log" 2>&1 || true
  rm -f "$work/tls/ca.key"
  # -v: MongoDB's volumes hold the run's keys and tokens.
  docker rm -fv "$name-driver" "$name-nginx" "$name-server" "$name-mongo" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  # The unpacked modules would fail `mise run fmt:check`, which reads every .go file in the worktree.
  # Their downloads, in gomod/cache, are kept for the next run.
  find "$work/home/gomod" -mindepth 1 -maxdepth 1 ! -name cache -exec rm -rf {} + 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The throwaway CA and the suite's certificate, for this run only.
cat > "$work/tls/leaf.cnf" <<EOF
subjectAltName = DNS:$suite_host
extendedKeyUsage = serverAuth
basicConstraints = critical, CA:FALSE
EOF
{
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=byward oidf-rp throwaway CA" \
    -keyout "$work/tls/ca.key" -out "$work/tls/ca.crt"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$suite_host" -keyout "$work/tls/suite.key" -out "$work/tls/suite.csr"
  openssl x509 -req -in "$work/tls/suite.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -CAcreateserial \
    -days 2 -extfile "$work/tls/leaf.cnf" -out "$work/tls/suite.crt"
} > "$work/tls/openssl.log" 2>&1 || { cat "$work/tls/openssl.log" >&2; fail "creating the throwaway CA"; }
rm -f "$work/tls/ca.key" # only the certificate is needed from here on

# 2. The suite: its server, MongoDB and nginx, as its docker-compose-prebuilt.yml runs them, with our
# certificate. Dev mode signs a dummy user in to the suite's API; no port is published to the host.
docker network create "$net" >/dev/null
docker run -d --name "$name-mongo" --network "$net" --network-alias mongodb "$mongo_image" >/dev/null
docker run -d --name "$name-server" --network "$net" --network-alias server \
  -e BASE_URL="https://$suite_host:8443" -e BASE_MTLS_URL="https://$suite_host:8444" \
  -e MONGODB_HOST=mongodb -e SPRING_PROFILES_ACTIVE=dev \
  -e OIDC_GOOGLE_CLIENTID=unused -e OIDC_GOOGLE_SECRET=unused -e OIDC_GITLAB_CLIENTID=unused -e OIDC_GITLAB_SECRET=unused \
  "$suite_image" >/dev/null
docker run -d --name "$name-nginx" --network "$net" --network-alias "$suite_host" \
  -v "$work_abs/tls/suite.crt:/etc/ssl/certs/nginx-selfsigned.crt:ro" \
  -v "$work_abs/tls/suite.key:/etc/ssl/private/nginx-selfsigned.key:ro" "$nginx_image" >/dev/null

# 3. The driver: a Go test that runs byward's own code against the suite, one fresh byward per
# module. It is built first, since SSL_CERT_FILE, which makes byward trust the throwaway CA
# (docs/how-to/private-ca.md), would hide the public roots the module downloads need.
in_go() { # docker options up to --, then the command
  opts=
  while [ "$1" != -- ]; do opts="$opts $1"; shift; done
  shift
  # shellcheck disable=SC2086 # opts is a list of words without spaces
  docker run --rm --name "$name-driver" --network "$net" --user "$(id -u):$(id -g)" \
    -e HOME=/work/home -e GOCACHE=/work/home/gocache -e GOMODCACHE=/work/home/gomod -e GOTOOLCHAIN=local -e GOFLAGS=-modcacherw \
    -e GOMAXPROCS=4 -v "$repo:/src:ro" -v "$work_abs:/work" -w /src/internal/server $opts "$go_image" "$@"
}
in_go -- go test -tags integration -buildvcs=false -c -o /work/driver.test . > "$work/build.log" 2>&1 \
  || { tail -40 "$work/build.log" >&2; fail "building the driver"; }
# The package's tests query no name server but read /etc/hosts (TestTheTestsQueryNoNameServer).
suite_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-nginx")
[ -n "$suite_ip" ] || fail "nginx has no address on $net"
in_go --add-host "$suite_host:$suite_ip" -e SSL_CERT_FILE=/work/tls/ca.crt -e BYWARD_OIDF_RP=1 -e "OIDF_SUITE=https://$suite_host:8443" -e OIDF_RESULTS=/work/results \
  -- /work/driver.test -test.count=1 -test.timeout 60m -test.v -test.run '^TestIntegrationOIDFRelyingParty$' > "$work/driver.log" 2>&1 \
  || { tail -40 "$work/driver.log" >&2; fail "the driver failed; its log is $work/driver.log"; }
# The committed table is what docs/security/oidf-rp-conformance.md explains: a difference is a change
# in byward or, after a new pin, in the suite. Copy the new table over it once it is explained there.
diff -u docs/security/oidf-rp-results.tsv "$work/results/results.tsv" || fail "the results differ from docs/security/oidf-rp-results.tsv"
echo "oidf-rp: the results match docs/security/oidf-rp-results.tsv; the suite's logs are in $work/results"
