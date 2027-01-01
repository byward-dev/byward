# Deploy byward on Azure Container Apps

Run byward as one container app and its HTTP upstream as another, in the same Container Apps
environment: the byward app takes the public traffic, and the upstream app has internal ingress
only. This page covers what is particular to Container Apps: ingress, encryption inside the
environment, the address of the upstream, probes and secret files. The general choices are in
[deploy byward](deploy.md), and the settings in [run byward](run-byward.md).

Each statement about Container Apps comes from Microsoft Learn, linked where it is used. The ones
Microsoft Learn does not settle are marked **Unverified**, and are listed again at the end. Nobody has
deployed byward on Container Apps for this page, so check those points in your environment.

## 1. Choose the store

Use [PostgreSQL](postgres.md), such as Azure Database for PostgreSQL, and give the byward app the
same keys in every replica (step 6).

The embedded SQLite store needs one replica and a persistent volume. On Container Apps that volume
is an Azure Files share, and Microsoft Learn says nothing about file locking on it
([storage mounts](https://learn.microsoft.com/azure/container-apps/storage-mounts)). Whether the
store works there is **unverified**. The scale defaults are 0 to 10 replicas
([scaling](https://learn.microsoft.com/azure/container-apps/scale-app)), so SQLite would need
`minReplicas` and `maxReplicas` set to 1. Even then, at an update "the existing active revision isn't
deactivated until the new revision is ready"
([revisions](https://learn.microsoft.com/azure/container-apps/revisions#zero-downtime-deployment)):
the new revision opens the same SQLite file while the old one still runs.

## 2. Turn on peer-to-peer encryption

The Container Apps edge proxy terminates the client's TLS (TLS 1.2 or 1.3) and passes the request
on to the app's target port
([ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview)). Every MCP request
it passes to byward carries a bearer token, the sign-in flow carries authorization codes, and every
request byward relays to the upstream carries the identity assertion. Peer-to-peer encryption is off by default. With it on, "traffic to and from
the ingress proxy within the environment is TLS encrypted with a private certificate", and so are
calls from one app to another
([environment ingress](https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration)):

```sh
az containerapp env update --name <env> --resource-group <rg> --enable-peer-to-peer-encryption
```

In an ARM template, set `properties.peerTrafficConfiguration.encryption.enabled` on the
environment. Microsoft notes it may add latency and lower the maximum throughput under high load.

With it on, byward needs no certificate of its own: leave `BYWARD_TLS_CERT_FILE` unset
([serve TLS at the proxy](tls.md#azure-container-apps)). Whether the edge can instead reach an https
target port is **unverified**.

Peer-to-peer encryption authenticates the apps to each other, but "the Container Apps runtime
doesn't support authorization for access control between applications using the built-in
peer-to-peer encryption". Any app in the environment
can call the upstream, so the upstream must verify byward's identity assertion (step 5).

## 3. The byward app

| What | Value |
|---|---|
| Ingress | external, `targetPort: 8080`, `allowInsecure: false` (the default), `transport: auto` (the default) |
| `BYWARD_LISTEN` | `0.0.0.0:8080` |
| `BYWARD_PUBLIC_URL` | `https://<custom domain or the app's FQDN>/mcp` |
| `BYWARD_INTERNAL_LISTEN` | leave the default, `127.0.0.1:9090` (step 7) |
| Termination grace period | 30 s or more, the Container Apps default ([application lifecycle](https://learn.microsoft.com/azure/container-apps/application-lifecycle-management); [give it time to stop](deploy.md#10-give-it-time-to-stop)) |

With `allowInsecure: false`, the edge redirects http on port 80 to https on 443
([ingress how-to](https://learn.microsoft.com/azure/container-apps/ingress-how-to)), so clients
only reach byward over https.

The edge must send byward the host clients used, or byward answers `421` (unless that host is in
`BYWARD_ALLOWED_HOSTS`): run `byward doctor`, whose
"Host header" check shows it ([doctor](../reference/commands.md#byward-doctor)). That the edge keeps
the client's `Host` is **unverified**.

The edge decides the client's TLS key exchange. Whether it offers the hybrid post-quantum
X25519MLKEM768, as byward's own listener does, is **unverified**
([cryptography](../security-posture.md#cryptography)).

### Long requests

The edge's request timeout is 240 seconds
([ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview)). An upstream that
takes longer than that to answer a tool call fails at the edge, before byward's
`BYWARD_UPSTREAM_HEADER_TIMEOUT` (default 5 minutes) applies. Whether the 240 seconds also end a
streamed (SSE) response that is still sending is **unverified**.

## 4. Trust the edge's address

byward reads the client address from `X-Forwarded-For` only when the TCP peer is in
`BYWARD_TRUSTED_PROXIES` ([client address](../reference/rate-limits.md#client-address)). The edge
appends to that header, and "only the rightmost IP is provided by Azure Container Apps"
([ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview)). That matches
byward's rule: once the edge is trusted, byward takes the rightmost entry that is not a trusted
proxy.

Microsoft Learn does not say from which addresses the edge connects to an app. To find them,
start without `BYWARD_TRUSTED_PROXIES`: the audit records' `remote_ip` is then the TCP peer, the
edge ([audit records](../reference/observability.md)). Set the narrowest CIDR that covers what you
see.

- **Custom VNet.** The infrastructure subnet "hosts infrastructure components and user app
  containers" ([custom virtual networks](https://learn.microsoft.com/azure/container-apps/custom-virtual-networks)).
  If the edge's addresses fall in it, listing the whole subnet also trusts every other app in the
  environment: such an app could choose the address byward records and rate-limits.
- **No custom VNet.** Which range the edge uses is **unverified**.

Until it is set, every user shares the edge's rate-limit budget, and audit records show the edge's
address. From v0.10 byward logs a warning, once per start, and `byward doctor` warns too.

## 5. The upstream app

Give the upstream **internal** ingress: its FQDN is "directly reachable only from within the same
Container Apps environment"
([ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview)). Add no
environment-level HTTP route to it, since a route makes it reachable from outside.

### Its address in `BYWARD_UPSTREAM_URL`

With peer-to-peer encryption on, call it by its app name:

```sh
BYWARD_UPSTREAM_URL=http://<upstream-app>/mcp
```

Microsoft recommends the short name `http://<APP_NAME>` for calls between apps in one environment
([connect apps](https://learn.microsoft.com/azure/container-apps/connect-apps)), and peer-to-peer
encryption encrypts such calls. The URL says `http`, but the platform encrypts the hop.

The same page, about traffic between apps, also says to "set `allowInsecure` to `false` (the
default) to enforce HTTPS redirects", which suggests an `http://<app>` call gets a redirect. Whether
it does is **unverified**. byward does not follow an upstream's redirect: the MCP client gets a
`502`, and byward logs "upstream redirected the request" with where it pointed
([protect the upstream hop](harden-a-deployment.md#protect-the-upstream-hop)). So set
`allowInsecure: true` on the upstream app from the start. It has internal ingress only, and
peer-to-peer encryption covers the hop.

byward warns at startup and in `byward doctor` when an `http` upstream resolves to a public
address. The short name should resolve to an address inside the environment, so no warning is
expected. That is **unverified**: run `byward doctor` in the byward app. No "upstream hop" warning
means the name resolved to an address that is not public.

### Without peer-to-peer encryption

Use the internal FQDN over https:

```sh
BYWARD_UPSTREAM_URL=https://<upstream-app>.internal.<environment-id>.<region>.azurecontainerapps.io/mcp
```

The call goes to the edge first
([environment ingress](https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration)),
and the hop from byward to the edge is TLS. Microsoft Learn does not say what protects the hop from
the edge to the upstream without peer-to-peer encryption, which is off by default: treat it as plain
http, carrying the assertion in clear. Prefer peer-to-peer encryption.

byward must trust the certificate the edge presents for that name. Which CA signs it is
**unverified**. `byward doctor` does not connect to the upstream: a certificate it refuses shows as
a `502` on the first MCP request and byward's "upstream error" log. Then see
[trust a private CA](private-ca.md).

### The assertion's audience

The assertion's `aud` is `BYWARD_UPSTREAM_URL` exactly as you set it, `http://<upstream-app>/mcp` in
the first case. Set the upstream verifier's audience to the same string
([verifying](../reference/identity-assertion.md#verifying)), and change both together if you switch
between the two forms.

For the keys, point the upstream at byward's public JWKS,
`https://<public host>/.well-known/jwks.json`, or give it a pinned file from `byward jwks` as a
secret ([point the upstream at the public keys](identity-assertion.md#2-point-the-upstream-at-the-public-keys)).
Not the internal listener's JWKS: it is plain http, and with the default `BYWARD_INTERNAL_LISTEN`
on loopback, out of the upstream's reach.

## 6. Keys and secrets as files

byward reads secrets only from files ([give secrets as files](deploy.md#8-give-secrets-as-files)).
Container Apps mounts secrets as files with a volume of `storageType: Secret`, and a `secrets` list
on the volume picks which secrets it holds and the file name of each
([manage secrets](https://learn.microsoft.com/azure/container-apps/manage-secrets)). The file name of
a sealing or assertion key is its key ID, so give each key its file name with `path`. Use one volume
for the sealing keys and another for the assertion keys:

```yaml
properties:
  template:
    containers:
      - name: byward
        image: ghcr.io/byward-dev/byward:v0.10.0
        env:
          - {name: BYWARD_KEYS_DIR, value: /mnt/sealing-keys}
          - {name: BYWARD_ASSERTION_KEYS_DIR, value: /mnt/assertion-keys}
        volumeMounts:
          - {volumeName: sealing-keys, mountPath: /mnt/sealing-keys}
          - {volumeName: assertion-keys, mountPath: /mnt/assertion-keys}
    volumes:
      - name: sealing-keys
        storageType: Secret
        secrets:
          - {secretRef: sealing-key-1, path: "2026-12-13"}
      - name: assertion-keys
        storageType: Secret
        secrets:
          - {secretRef: assertion-key-1, path: "2026-12-13"}
```

The fragment assumes the secrets `sealing-key-1` and `assertion-key-1` are defined under
`properties.configuration.secrets`. They can live in Azure Key Vault, referenced with a managed
identity that has the Key Vault Secrets User role. A changed secret reaches existing revisions only
when you deploy a new revision or restart one. A Key Vault reference without a version is fetched
again within 30 minutes, and Microsoft Learn does not say whether a secret volume then changes: name
the version in the reference, so you choose when a key changes
([rotate sealing keys](sealing-keys.md#rotating)).

byward refuses a key or secret file with any permission for its group or others, unless it is on a
read-only mount ([the key directory](sealing-keys.md#the-key-directory)). Microsoft Learn does not
say whether a secret volume is read-only, nor which mode its files get: whether byward accepts them
is **unverified**. If it does not, the startup error names the file.

## 7. Probes

Container Apps probes are TCP or HTTP(S), and each names a port
([health probes](https://learn.microsoft.com/azure/container-apps/health-probes)). When ingress is
on, the portal adds a TCP probe on the target port for each probe type the container does not
define.

- **TCP on 8080.** Keep the internal listener on loopback, and probe the public port. byward closes
  that listener as soon as it gets SIGTERM, so a TCP probe sees it stop.
- **HTTP on `/livez` and `/readyz`.** These are served only on the internal listener. Container Apps
  would have to reach it, so set `BYWARD_INTERNAL_LISTEN=0.0.0.0:9090` and probe port 9090. From
  where the probes connect, and whether another app in the environment could reach port 9090 and
  read `/metrics`, is **unverified**. `/metrics` carries no tokens, but keep it private
  ([keep the internal listener private](deploy.md#6-keep-the-internal-listener-private)).

## 8. Check it

1. `byward doctor` in the byward app, with the production settings: the public URL, the Host
   header and the IdP app, and a warning if the upstream is plain http at a public address.
2. Sign in from an MCP client through the public URL, and call a tool: the upstream must accept the
   assertion.
3. Read the audit records' `remote_ip` (step 4).

## What is unverified

Microsoft Learn does not settle these, and nobody has checked them in an environment yet:

| Point | How to check |
|---|---|
| Whether an `http://<app>` call to an app with `allowInsecure: false` is redirected | byward's log "upstream redirected the request", or a `502` at the client |
| Which CA signs the certificate of `<app>.internal.<environment-id>.<region>.azurecontainerapps.io` | a `502` and byward's "upstream error" log, or `openssl s_client -connect <host>:443 -showcerts` from a container in the environment |
| From which addresses the edge connects to an app, with and without a custom VNet | the audit records' `remote_ip` with `BYWARD_TRUSTED_PROXIES` unset |
| Whether the 240-second request timeout ends a streamed (SSE) response | a tool call that streams for more than 240 seconds |
| Whether the edge keeps the client's `Host` header | `byward doctor`'s "Host header" check |
| Whether the edge offers X25519MLKEM768 | a TLS client that reports the negotiated group, against the public URL |
| Whether the edge can reach an https target port | not needed with peer-to-peer encryption |
| Whether a secret volume is read-only, and its files' mode | byward's startup: a refused file is named |
| Where probes connect from, and whether other apps reach a port without ingress | a request to port 9090 from another app in the environment |
| File locking for the SQLite store on an Azure Files share | use PostgreSQL instead |
