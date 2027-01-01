# Deploy byward

Choose the shape of a production deployment and set it up: how many replicas, where TLS ends,
which ports are public, and how secrets reach the proxy. Start from a working first run
([run byward](run-byward.md)). Every setting is in the [settings reference](../reference/settings.md);
the checklist behind each choice is [harden a deployment](harden-a-deployment.md). On Azure Container
Apps, also follow [deploy on Azure Container Apps](azure-container-apps.md).

Items about a feature in no release yet say "(on `main`)". The examples use the image
`ghcr.io/byward-dev/byward:v0.10.0`.

## 1. Choose one replica or several

| | One replica on SQLite | Several replicas on PostgreSQL |
|---|---|---|
| Store | Embedded SQLite in the data directory, the default ([state](state.md)) | A shared PostgreSQL 15 or later database ([postgres](postgres.md)) |
| Upstream | HTTP or stdio | HTTP only: the proxy refuses to start with a stdio upstream and PostgreSQL |
| Disk | A persistent volume for the data directory | No volume for the store |
| Keys | In the data directory, or mounted | The same sealing and assertion keys mounted into every replica |
| Backup | The state directory ([state](state.md#backups)) | `pg_dump` or the database service's backups ([postgres](postgres.md#backup-and-restore)) |

The SQLite store lives inside the proxy process, on that replica's disk, so it serves one replica
([ADR-0007](../adr/0007-state-and-storage.md)). Use PostgreSQL when you need more than one.
How much CPU and memory a replica needs is in [size a replica](size-replicas.md).

## 2. One replica on SQLite

1. Give the data directory (`BYWARD_DATA_DIR`, default `/var/lib/byward`) a persistent volume that
   uid 65532 can write. By default it holds the sealing keys (`keys/`), the assertion keys
   (`assertion-keys/`), the restore counter (`store-writes` and `store-writes.next`) and the database (`state/`). The proxy
   must be able to write the data directory and the state directory, or it does not start.
2. Run exactly one replica. In Kubernetes, use the `Recreate` strategy, so an upgrade stops the old
   pod before the new one opens the same volume.
3. Back up `state/` only. Keep the restore counter (`store-writes` and `store-writes.next`) out of that backup, or a restored copy goes
   unnoticed ([restore detection](state.md#restore-detection)). If the keys come from a read-only
   mount, set `BYWARD_STORE_COUNTER_FILE` to a writable path outside `state/`: its default sits next
   to the keys directory ([layouts](state.md#layouts)).
4. Back up the keys, the static clients file and your settings separately and securely.
5. For a stdio upstream, give byward a writable temporary directory too, also with a read-only root
   filesystem: mount a volume at `/tmp`, or set `TMPDIR` ([limits](stdio-upstream.md#4-limits)).

## 3. Several replicas on PostgreSQL

Follow [run several replicas on PostgreSQL](postgres.md). In short:

1. Create the database and a role ([step 1](postgres.md#1-create-the-database-and-a-role)).
2. Write the connection string to a file and point `BYWARD_STORE_POSTGRES_DSN_FILE` at it, with
   `sslmode=verify-full` ([step 2](postgres.md#2-give-the-proxy-the-connection-string)). Do not set
   `BYWARD_STORE_DIR` or `BYWARD_STORE_COUNTER_FILE` beside it: the proxy refuses them.
3. Mount the same sealing keys (`BYWARD_KEYS_DIR`) and assertion keys (`BYWARD_ASSERTION_KEYS_DIR`)
   into every replica, from one Secret on Kubernetes. Keys never live in the store; a replica with
   other keys refuses the tokens the others sealed.
4. Start the replicas with the same settings ([step 3](postgres.md#3-start-the-replicas)).
   The rate-limit budgets are shared by every replica through the store
   ([several replicas](../reference/rate-limits.md#several-replicas)). Scrape every replica's `/metrics` and collect every replica's log.
5. After restoring the database, run `byward store new-epoch --yes`.

## 4. Decide where TLS ends

`BYWARD_PUBLIC_URL` is always the `https` URL users enter, including the MCP path, e.g.
`https://mcp.example.com/mcp`. A non-loopback `http` URL refuses to start.

- **At a reverse proxy, load balancer or ingress** (the usual shape). Set `BYWARD_LISTEN` to the
  address it reaches, e.g. `0.0.0.0:8080` in a container: the default `127.0.0.1:8080` is reachable
  only from the same host or pod. The hop from the ingress to byward carries bearer tokens: keep it
  on a private network, or encrypt it as below.
  The ingress then also decides the client's TLS key exchange: to keep it hybrid post-quantum, as
  byward's own listener is, use one that offers X25519MLKEM768
  ([cryptography](../security-posture.md#cryptography)).
- **At byward itself** (since v0.3.0). Set `BYWARD_TLS_CERT_FILE` and `BYWARD_TLS_KEY_FILE` to a
  certificate you supply; byward obtains none itself. Use it to encrypt the hop from the ingress, or
  to serve clients directly. Steps, renewal and cert-manager: [serve TLS at the proxy](tls.md).

## 5. Trust the reverse proxy's addresses

Set `BYWARD_TRUSTED_PROXIES` to the addresses or CIDRs your reverse proxy connects from, e.g.
`10.0.0.0/8`. byward then reads the client address from `X-Forwarded-For` ([client
address](../reference/rate-limits.md#client-address)). Without it, every request seems to come from
the reverse proxy: all users share one rate-limit budget, and audit records show the proxy's address
as `remote_ip`. From v0.10 byward logs a warning for it, once per start
([client address](../reference/rate-limits.md#client-address)), and `byward doctor` warns when TLS ends in
front of byward. First make sure that the proxy appends the client's address to `X-Forwarded-For`, or, if it is the
only proxy, replaces that header: if it passes the client's own header on, each client chooses its address. List only proxies you control, and a CDN's ranges if one is in front of them. A
CDN's ranges are shared: anyone who can send requests from them can choose their own address. A
link-local entry (`fe80::/10`) or one with a zone (`%eth0`) is refused: give the address the proxy
connects from on a routable network.

## 6. Keep the internal listener private

`/livez`, `/readyz` and `/metrics` are served only on the internal listener,
`BYWARD_INTERNAL_LISTEN` (default `127.0.0.1:9090`), without authentication
([health](../reference/observability.md#health), [metrics](../reference/observability.md#metrics)).

- Leave it on loopback, or in Kubernetes set `:9090` so the kubelet and Prometheus reach the pod IP.
- Never route it through the public ingress, and leave its port out of the Service that fronts the
  proxy. It must differ from `BYWARD_LISTEN`; the proxy refuses to start otherwise.
- Use `/livez` for liveness and `/readyz` for readiness. `/readyz` answers `503` when no sealing key
  signs, the store does not answer, or the proxy is shutting down. The IdP is never part of it.
- Set it empty to turn it off if you probe and scrape nothing.

More: [the internal listener](harden-a-deployment.md#the-internal-listener).

## 7. Run as non-root

The release image runs as uid/gid `65532`, with the state directory `/var/lib/byward` owned by
65532 ([image contract](../reference/packaging.md#image-contract-public-interface)). Keep that user:

- A volume or host directory for the data directory must be writable by uid 65532.
- In Kubernetes, set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, drop all capabilities
  and use the `RuntimeDefault` seccomp profile.
- When you build your own image with `COPY --from`, keep `USER 65532:65532`.

On Linux, byward makes itself non-dumpable at every start, so its stdio upstream processes cannot
read its environment or memory. It writes no core dump, and `docker exec <container> cat /proc/1/environ`
gets "Permission denied": use `byward --print-config` with the same settings, or the startup log
([harden a deployment](harden-a-deployment.md#run-as-non-root)).

## 8. Give secrets as files

Give secrets as files: the IdP client secret, certificate or key, the upstream
credential, the stdio upstream's environment file and the PostgreSQL connection string
each have a `*_FILE` setting. With Docker Compose use `secrets:`, with systemd `LoadCredential=`,
and on Kubernetes a Secret volume.

Where a platform offers secrets only as environment variables, a scalar secret may come from its own
variable instead: `BYWARD_ENTRA_CLIENT_SECRET`, `BYWARD_OIDC_CLIENT_SECRET`,
`BYWARD_OBO_CLIENT_SECRET`, `BYWARD_STORE_POSTGRES_DSN` and `BYWARD_UPSTREAM_CREDENTIAL` (a
Kubernetes `secretKeyRef`). In the resources file, `upstream-credential-env` names the variable that
holds a resource's credential. byward logs a `secret read from the environment` warning naming the
variable, never its value, unsets the variable once read, and starts no process that inherits its
environment; `doctor` suggests the file form (ADR-0036 §2). Unsetting removes the variable only from
byward's own environment: the value stays in the container's configuration (`docker inspect`), in
the orchestrator's API (a Kubernetes pod spec holds a literal `value:` itself; a `secretKeyRef`
holds only the Secret's name and key) and, on Linux, in `/proc/<pid>/environ` for root and, where an
init or script runs above byward, in that program's, which byward's own user can read. That is why the file form is preferred. A PEM key and the stdio upstream's
environment file are files only: given inline they refuse to start unless `--dev` is set. A secret
given both ways refuses even with `--dev`: byward would not know which you mean.
A variable set to nothing (`BYWARD_ENTRA_CLIENT_SECRET=`) is as if unset, so an env template that
lists both is fine. The value is read as a secret file is: a trailing line end is dropped, and a
value of only line ends or whitespace refuses to start.

A secret file, the TLS key and each sealing or assertion key must have no permission for its group
or others: mode `0600` or `0400`, owned by uid 65532. A file on a read-only mount passes this check
whatever its mode, as on a Kubernetes secret volume (`0644` by default) or a Docker mount with `:ro`.
On a writable volume the mode counts: a PersistentVolumeClaim in a pod whose `securityContext` sets
`fsGroup` makes files group-readable, and so does a sidecar that writes keys into an `emptyDir` at
`0644`. Put such keys on a secret volume, or mount them read-only. No sealing or assertion key file
may be world-writable,
and neither may its directory unless it is on a read-only mount
([sealing keys](sealing-keys.md#the-key-directory)).

`--dev` (`BYWARD_DEV`) turns the permission check off and accepts the file-only secrets inline; it does not relax
the world-writable rule for keys. Never run production with it, nor with `BYWARD_INSECURE_NO_AUTH`:
each logs a `development mode relaxation` warning at every start.

### What `--dev` relaxes

This is the whole list. Each relaxation applies only with `--dev`, for trying byward out
([try it on your machine](keycloak.md#try-it-on-your-machine)).

| With `--dev` | Without it | Startup log (`development mode relaxation`) |
|---|---|---|
| Secret files' permissions are not checked (a world-writable key file, or key directory not on a read-only mount, is still refused) | A secret file with any permission for its group or others is refused, unless on a read-only mount | `secret file permissions are not checked` |
| A PEM key or the stdio upstream's environment may be given inline, as `BYWARD_<NAME>` instead of (never beside) `BYWARD_<NAME>_FILE` or `--<name>-file` | Refused; the scalar secrets come from their own variables in any mode ([§ 8](#8-give-secrets-as-files)) | `inline secrets accepted: <the settings>` |
| An http public URL on a loopback host (`http://localhost:8080/mcp`) | The public URL must be https | `http public URL on loopback`; `BYWARD_INSECURE_NO_AUTH` allows it too |
| An http OIDC issuer on a loopback host, and http endpoints in its discovery document on loopback | The issuer and every endpoint must be https | `http IdP issuer on loopback (<issuer>): …` (v0.2.0 does not log it) |
| A PostgreSQL connection without `sslmode=verify-full` | `verify-full` is required | `the PostgreSQL store accepts a connection without verify-full TLS` |

## 9. Check the deployment

1. `byward check --offline` with the production settings validates them, the keys and the secret
   files as startup does, without network access
   ([check](../reference/commands.md#byward-check---offline)).
2. Once the proxy runs, `byward doctor` probes it through the public URL as MCP clients do, and
   checks the IdP app ([doctor](../reference/commands.md#byward-doctor)). A reverse proxy that
   changes `Host` shows up in its "Host header" check.
3. Verify the image signature and provenance before you deploy
   ([verifying a release](../reference/packaging.md#verifying-a-release)).

## 10. Give it time to stop

On SIGTERM or SIGINT byward stops at once:
1. readiness fails;
2. every open request is ended and answered;
3. the listeners close, while the stdio upstream processes are stopped (stdin closed, then SIGTERM,
   then SIGKILL, 5 s apart);
4. the store is closed.

The whole exit fits in 25 s (`ShutdownTimeout`; since v0.5.0): 23 s for the steps above, then 2 s to
flush traces. A stdio process still running at 23 s is killed with its process group. A second
SIGINT or SIGTERM ends byward at once, its stdio processes killed first. (v0.4.1 and earlier give
each step its own 25 s, one after another, and ignore a second signal; v0.4.1's measured exits took
at most about 10 s.)

When PostgreSQL has stopped answering without closing its connections, as in a network fault, closing the
store is slow. An idle replica usually exits after about 19 s and logs nothing about it. When the 23 s are over
first, byward logs `closing the store timed out` and exits; the exit code doesn't change. It logs the same when
an earlier step used up the 23 s. (From v0.11; before, the close had no limit, and an exit could take longer than 25 s.)

A runtime that kills the process before the 25 s are over can cut short:
- a sign-in callback still talking to the IdP (bounded at 20 s);
- a token refresh still talking to the IdP (bounded at 20 s; from v0.10);
- a token revocation still being written (5 s).

Give it 30 s:

| Runtime | Set | The runtime's default |
|---|---|---|
| Docker | `docker run --stop-timeout 30`, or `docker stop -t 30` | 10 s on Linux |
| Docker Compose | `stop_grace_period: 30s` on the service | 10 s |
| Kubernetes | `terminationGracePeriodSeconds: 35` with a `preStop` `sleep` of 5 s (below) | 30 s |
| Amazon ECS | `stopTimeout` of 30 or more in the container definition | 30 s; Fargate allows 2–120 s |
| Azure Container Apps | `terminationGracePeriodSeconds` of 30 or more | 30 s |
| Fly.io | `kill_timeout = 30` in `fly.toml` (at most 300; Fly.io calls it best-effort) | 5 s |
| systemd | `KillMode=mixed`, and `TimeoutStopSec` of 30 s or more | `control-group`; 90 s |
| Google Cloud Run | nothing to set: 10 s from SIGTERM, fixed | 10 s |

- **Kubernetes.** byward closes its listener as soon as it gets SIGTERM. A `preStop` hook runs before
  the signal and its time counts against `terminationGracePeriodSeconds`. So 5 s of sleep plus
  byward's 30 s makes 35 s. The image is distroless and has no `sleep` binary, so use the
  kubelet's own `sleep` handler (stable in Kubernetes 1.34, on by default since 1.30), not an `exec`
  hook:

  ```yaml
  lifecycle:
    preStop:
      sleep: {seconds: 5}
  ```

- **systemd.** Its default `KillMode=control-group` sends SIGTERM to every process in the unit at
  once, stdio upstreams included, before byward has closed their stdin. `KillMode=mixed` sends
  SIGTERM to byward only, and SIGKILL to what is left once byward exits or `TimeoutStopSec` runs
  out.
- **Fly.io** sends SIGINT by default (`kill_signal`). byward handles it as it handles SIGTERM.
- **Cloud Run** gives 10 s and has no setting for it. Requests are answered at once, but a callback
  or a revocation in flight, or a stdio upstream that ignores SIGTERM, can be cut off.
- **Amazon ECS** sends the image's `STOPSIGNAL`. byward's image sets none, so it is SIGTERM.

### A stdio upstream that leaves processes behind

When a stdio upstream starts a child and exits without waiting for it, the child is handed to
byward, and byward reaps it once it exits, so no zombie is left (#1183). This holds in a container,
where byward is PID 1 (the image's `ENTRYPOINT`), and on a Linux host. Up to v0.9, byward did not reap
such children: each stayed a zombie until the container stopped, unless an init was PID 1.

A child that keeps running in a session of its own is killed by byward's shutdown. When the shutdown
runs out of time, or a second stop signal cuts it short, byward tries for 100 ms and can miss one
([stdio upstream](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)). As PID 1,
byward takes any it missed with it when the container stops. An init is optional: it also works, forwards the
stop signal to byward, and is what a v0.9 deployment needs:

| Runtime | Set |
|---|---|
| Docker | `docker run --init` |
| Docker Compose | `init: true` on the service |
| Amazon ECS | `linuxParameters.initProcessEnabled: true` in the container definition |
| Kubernetes | No such setting: start byward under an init in your image's `ENTRYPOINT`. Docker's `--init` is [tini](https://github.com/krallin/tini). |

An HTTP upstream runs in its own container, so this does not apply to it.

## Example: Docker Compose

One replica on SQLite, behind a reverse proxy on the same host. Create the keys in `byward-data`
as for the first run ([create the keys](quickstart-entra.md#2-create-the-keys)), then hand the data
directory and the client secret to uid 65532:

```sh
sudo chown -R 65532:65532 byward-data
sudo chown 65532:65532 entra-client-secret && sudo chmod 0600 entra-client-secret
```

```yaml
services:
  byward:
    image: ghcr.io/byward-dev/byward:v0.10.0
    restart: unless-stopped
    stop_grace_period: 30s    # Compose's default is 10 s (section 10)
    ports:
      - "127.0.0.1:8080:8080"   # only the reverse proxy on this host reaches it
    environment:
      BYWARD_PUBLIC_URL: https://mcp.example.com/mcp
      BYWARD_UPSTREAM_URL: http://upstream:3001/mcp   # your MCP server
      BYWARD_ENTRA_TENANT: "<tenant GUID>"
      BYWARD_ENTRA_CLIENT_ID: "<application (client) ID>"
      BYWARD_ENTRA_CLIENT_SECRET_FILE: /run/secrets/entra-client-secret
      BYWARD_LISTEN: 0.0.0.0:8080
      BYWARD_TRUSTED_PROXIES: "<the address the reverse proxy connects from>"
    volumes:
      - ./byward-data:/var/lib/byward
    secrets:
      - entra-client-secret

secrets:
  entra-client-secret:
    file: ./entra-client-secret
```

- The internal listener keeps its default, `127.0.0.1:9090` inside the container. To scrape it
  from another container, set `BYWARD_INTERNAL_LISTEN: 0.0.0.0:9090` and publish no port for it.
- To find the address for `BYWARD_TRUSTED_PROXIES`, start without it, sign in once and read
  `remote_ip` in the `login` audit record. byward's warning about it names an address too (from v0.10), but any
  client that connects directly can cause that one.
- Give the reverse proxy a long idle (read) timeout for the MCP path. byward sends no keep-alives on a direct
  HTTP upstream's quiet stream, so a short timeout cuts it again and again. Some Go SDK clients close their
  session at the sixth cut ([which ones](connect-a-client.md#when-it-doesnt-work)).
- Back up `byward-data/state/`, not the whole directory: `store-writes` and `store-writes.next` must stay out of the backup.

## Example: Kubernetes

The Helm chart installs this for you, one replica on SQLite or several on PostgreSQL
([install byward with Helm](helm.md), since v0.9.0). A sketch of one replica on SQLite, with TLS ending at the ingress. Create the Secrets from the files
of the first run:

```sh
kubectl -n mcp create secret generic byward-sealing-keys --from-file=keys/
kubectl -n mcp create secret generic byward-assertion-keys --from-file=assertion-keys/
kubectl -n mcp create secret generic byward-idp --from-file=client-secret=entra-client-secret
```

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: byward-data, namespace: mcp}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 1Gi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: byward, namespace: mcp}
spec:
  replicas: 1                # SQLite: one replica
  strategy: {type: Recreate}
  selector: {matchLabels: {app: byward}}
  template:
    metadata: {labels: {app: byward}}
    spec:
      terminationGracePeriodSeconds: 35   # the preStop sleep, then byward's 30 s (section 10)
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532         # makes the volume writable by the proxy's user
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: byward
          image: ghcr.io/byward-dev/byward:v0.10.0
          env:
            - {name: BYWARD_PUBLIC_URL, value: "https://mcp.example.com/mcp"}
            - {name: BYWARD_UPSTREAM_URL, value: "http://upstream.mcp.svc:3001/mcp"}
            - {name: BYWARD_ENTRA_TENANT, value: "<tenant GUID>"}
            - {name: BYWARD_ENTRA_CLIENT_ID, value: "<application (client) ID>"}
            - {name: BYWARD_ENTRA_CLIENT_SECRET_FILE, value: /run/secrets/byward/idp/client-secret}
            - {name: BYWARD_KEYS_DIR, value: /run/secrets/byward/keys}
            - {name: BYWARD_ASSERTION_KEYS_DIR, value: /run/secrets/byward/assertion-keys}
            - {name: BYWARD_STORE_COUNTER_FILE, value: /var/lib/byward/store-writes}
            - {name: BYWARD_LISTEN, value: "0.0.0.0:8080"}
            - {name: BYWARD_INTERNAL_LISTEN, value: ":9090"}
            - {name: BYWARD_TRUSTED_PROXIES, value: "10.0.0.0/8"}   # your ingress's pod CIDR
          ports:
            - {name: http, containerPort: 8080}
            - {name: internal, containerPort: 9090}
          livenessProbe:
            httpGet: {path: /livez, port: internal}
          readinessProbe:
            httpGet: {path: /readyz, port: internal}
            timeoutSeconds: 3      # each readiness check may take up to 2 s
          lifecycle:
            preStop:
              sleep: {seconds: 5}  # routing stops before byward closes its listener
          securityContext:
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: data, mountPath: /var/lib/byward}
            - {name: sealing-keys, mountPath: /run/secrets/byward/keys, readOnly: true}
            - {name: assertion-keys, mountPath: /run/secrets/byward/assertion-keys, readOnly: true}
            - {name: idp, mountPath: /run/secrets/byward/idp, readOnly: true}
      volumes:
        - {name: data, persistentVolumeClaim: {claimName: byward-data}}
        - {name: sealing-keys, secret: {secretName: byward-sealing-keys}}
        - {name: assertion-keys, secret: {secretName: byward-assertion-keys}}
        - {name: idp, secret: {secretName: byward-idp}}
---
apiVersion: v1
kind: Service
metadata: {name: byward, namespace: mcp}
spec:
  selector: {app: byward}
  ports:
    - {name: http, port: 8080, targetPort: http}   # never the internal port
```

- The keys come from read-only Secret volumes, so `BYWARD_STORE_COUNTER_FILE` moves the restore
  counter onto the data volume, outside `state/`. Back up `state/` by copying it, not by
  snapshotting the whole volume, or give the counter its own small volume.
- Point your ingress at the `byward` Service, and restrict port 9090 with a NetworkPolicy to the
  kubelet and Prometheus.
- For several replicas on PostgreSQL: drop the PersistentVolumeClaim, the `data` volume
  and `BYWARD_STORE_COUNTER_FILE`; mount the connection string from a Secret and set
  `BYWARD_STORE_POSTGRES_DSN_FILE`; raise `replicas` and drop `strategy`. Every replica mounts the
  same key Secrets.
- For TLS from the ingress to byward, mount a cert-manager Secret and set the TLS
  settings ([Kubernetes with cert-manager](tls.md#kubernetes-with-cert-manager)).
