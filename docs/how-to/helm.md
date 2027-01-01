# Install byward with Helm

Install byward on Kubernetes with its Helm chart. The chart sets up what
[deploy byward](deploy.md#example-kubernetes) describes:
- the image, pinned by digest;
- settings from values, and secrets only from Secrets mounted as files;
- the sealing and assertion keys;
- the store: SQLite on a PersistentVolumeClaim for one replica, or PostgreSQL for several;
- probes, resources, a non-root container with a read-only root filesystem, and a NetworkPolicy.

> Needs byward v0.9.0 or later: the chart is published from that release on.

The chart is an OCI artifact in the GitHub Container Registry, beside the image:
`oci://ghcr.io/byward-dev/charts/byward`. Its version is byward's version, and each release pins
the chart to the digest of the image it published. Its values, with a comment on each, are in
[values.yaml](../../charts/byward/values.yaml).

## What the chart refuses

The chart's schema (`values.schema.json`) refuses these values. `helm install` and `helm template`
then stop before anything reaches the cluster.

| Values | Why |
|---|---|
| A secret's own variable in `env`, such as `BYWARD_ENTRA_CLIENT_SECRET` or `BYWARD_STORE_POSTGRES_DSN` | Secrets reach byward only as files from Secrets: a value in the pod spec is readable by anyone who can read the Deployment ([give secrets as files](deploy.md#8-give-secrets-as-files)) |
| `replicas` above 1 without `store.postgres` | SQLite serves one replica ([choose one replica or several](deploy.md#1-choose-one-replica-or-several)) |
| A stdio setting in `env`, or `BYWARD_UPSTREAM_ENV_FILE` in `secretFiles` | The chart runs HTTP upstreams only (below) |
| A variable the chart sets from its own values, such as `BYWARD_LISTEN` or `BYWARD_KEYS_DIR`, in `env` | It would be set twice; set the value instead |
| A `publicURL` that is not `https` | byward refuses it ([decide where TLS ends](deploy.md#4-decide-where-tls-ends)) |
| No sealing or assertion keys Secret, an unknown value, or more than one IdP credential | |

Everything else byward refuses at startup, the pod refuses too: run
`byward check --offline` with your settings first ([check the deployment](deploy.md#9-check-the-deployment)).

**stdio upstreams.** The chart does not run a stdio upstream. Isolating its processes needs kernel
features (Landlock) a pod may not have, and a stdio upstream's image is your own, built on
byward's. Run a stdio upstream from your own manifests, as the
[stdio how-to](stdio-upstream.md) and [deploy byward](deploy.md#a-stdio-upstream-that-leaves-processes-behind)
describe. A resources file is not read by the chart, so the chart cannot refuse a stdio resource in
it: give such a file HTTP resources only.

## 1. Create the Secrets

The chart mounts Secrets you create; it creates none. In the namespace you install into, create the
keys as for the first run ([create the keys](quickstart-entra.md#2-create-the-keys)), then:

```sh
kubectl -n mcp create secret generic byward-sealing-keys --from-file=keys/
kubectl -n mcp create secret generic byward-assertion-keys --from-file=assertion-keys/
kubectl -n mcp create secret generic byward-idp --from-file=client-secret=entra-client-secret
```

Every replica mounts the same key Secrets. Rotate a key by adding its file to the Secret
([sealing keys](sealing-keys.md#rotating)), then restart the pods: `kubectl -n mcp rollout restart deployment/byward`.

## 2. One replica on SQLite

Write the values, `byward-values.yaml`:

```yaml
publicURL: https://mcp.example.com/mcp
upstreamURL: http://upstream.mcp.svc:3001/mcp
idp:
  provider: entra
  entra: {tenant: "<tenant GUID>", clientID: "<application (client) ID>"}
  clientSecret: {secretName: byward-idp, key: client-secret}
keys:
  sealingSecretName: byward-sealing-keys
  assertionSecretName: byward-assertion-keys
trustedProxies: 10.0.0.0/8   # your ingress's pod CIDR
```

Install it:

```sh
helm install byward oci://ghcr.io/byward-dev/charts/byward --version 0.10.0 \
  -n mcp -f byward-values.yaml --wait
```

The chart creates a 1 Gi PersistentVolumeClaim for the data directory (`store.sqlite`), and an
uninstall keeps it: it holds the store. Before you install again on it, wait for the old pod to
be gone (`kubectl -n mcp get pods`), so that two processes never open the store at once. It runs one replica with the `Recreate` strategy, so an
upgrade stops the old pod before the new one opens the volume. The keys come from read-only Secret
volumes, so the restore counter moves onto the data volume, outside `state/`
(`BYWARD_STORE_COUNTER_FILE`): back up `state/` by copying it
([backups](state.md#backups)).

For another IdP, set `idp.provider` to `oidc` or a preset (`google`, `okta`, `auth0`, `keycloak`),
`idp.oidc.issuer` and `idp.oidc.clientID`. For an Entra client certificate, give
`idp.clientCertificate` instead of `idp.clientSecret`; for an OIDC client key, `idp.clientKey`.

## 3. Several replicas on PostgreSQL

Create the database and a role, and write the connection string with `sslmode=verify-full`
([run several replicas on PostgreSQL](postgres.md)), then put it in a Secret:

```sh
kubectl -n mcp create secret generic byward-postgres --from-file=dsn=byward-postgres-dsn
```

Add to the values:

```yaml
replicas: 3
store:
  postgres: {dsnSecretName: byward-postgres, dsnKey: dsn}
```

The chart then creates no PersistentVolumeClaim and uses the rolling update strategy. If the
database's certificate comes from a private CA, give the CA as a ConfigMap (`caBundle`, below); the
connection string then needs no `sslrootcert`. After restoring the database, run
`kubectl -n mcp exec deployment/byward -- byward store new-epoch --yes`. To go back to an older version,
stop every replica before the restore
([roll back the chart](upgrade.md#roll-back-the-helm-chart-on-postgresql)).

## 4. Ingress, TLS and the network policy

- **Ingress.** Point your ingress at the `byward` Service, port `service.port` (8080). Its
  `appProtocol` is `https` when byward serves TLS (`tls.secretName`), `http` otherwise. Set
  `trustedProxies` to the addresses it connects from ([trust the reverse proxy's addresses](deploy.md#5-trust-the-reverse-proxys-addresses)).
  Without it all users share one rate limit; from v0.10 the notes `helm install` prints say so.
- **TLS at byward.** For TLS from the ingress to byward, or to serve clients directly, set
  `tls.secretName` to a `kubernetes.io/tls` Secret, such as the one cert-manager writes
  ([serve TLS at the proxy](tls.md#kubernetes-with-cert-manager)).
- **A private CA.** For an IdP, upstream or database behind a private CA, put its PEM certificates in
  a ConfigMap and set `caBundle.configMapName`. The chart adds it beside the image's public roots
  (`SSL_CERT_DIR`, [trust a private CA](private-ca.md)).
- **The internal listener** (`/livez`, `/readyz`, `/metrics` and the assertion keys' JWKS) is on
  port 9090, never part of the Service. The NetworkPolicy lets no pod reach it unless you list it in
  `networkPolicy.internalFrom`: your Prometheus, and an upstream that fetches the JWKS there rather
  than at the public URL. The kubelet's probes come from the node.
- **The network policy** admits every source to byward's listener; list your ingress controller in
  `networkPolicy.listenerFrom` to narrow it. It leaves outbound traffic open: byward reaches the IdP,
  the upstream and the database wherever they are.

## 5. Other settings and secrets

Every other setting goes in `env`, by its variable ([settings reference](../reference/settings.md)):

```yaml
env:
  BYWARD_GATE_ROLES: byward.user
  BYWARD_LOG_FORMAT: json
```

Another secret, such as the upstream credential, goes in `secretFiles`: one key of a Secret,
mounted at `/run/secrets/byward/files/<name>/<key>`, and with `setting`, that `*_FILE` setting
points at it:

```yaml
secretFiles:
  - {name: upstream-credential, secretName: byward-upstream, key: token, setting: BYWARD_UPSTREAM_CREDENTIAL_FILE}
env:
  # The credential goes in Authorization, so the identity assertion needs a header of its own
  # (docs/how-to/upstream-credential.md).
  BYWARD_ASSERTION_HEADER: X-Byward-Identity
```

Several protected resources ([serve several MCP servers](several-resources.md)): put the resources
file in a ConfigMap and set `resourcesFile.configMapName`, leave `upstreamURL` empty and give
`publicURL` as the origin only. Name the secret files the resources file refers to by their absolute
`secretFiles` paths.

## 6. Check the installation

Run `byward doctor` in a pod, where the proxy runs and with its environment
([doctor](../reference/commands.md#byward-doctor)):

```sh
kubectl -n mcp exec deployment/byward -- byward doctor
```

It reaches the proxy at the public URL, as an MCP client does, and checks the IdP app. CI installs
the chart on a throwaway kind cluster, one replica on SQLite and two on PostgreSQL, and requires
doctor to pass in each (`mise run test:helm`).

## 7. Verify the chart

Each release signs the chart and attests its provenance, as it does the image. The commands are in
[verifying a release](../reference/packaging.md#verifying-a-release). The chart pins the image by
digest, so a verified chart installs only the image that release published and signed.

## Upgrade

`helm upgrade byward oci://ghcr.io/byward-dev/charts/byward --version <new> -n mcp -f byward-values.yaml`.
Read [upgrade byward](upgrade.md) for the release first.
