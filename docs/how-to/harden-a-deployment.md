# How to harden a deployment

A checklist for operators putting byward in front of an MCP server for real users. It
describes `main`; items about a feature in no release yet say "(on `main`)". The reasoning behind
each item is in the [security posture](../security-posture.md). Every setting is listed in the
[settings reference](../reference/settings.md).

## TLS and the reverse proxy

TLS usually ends at an ingress or a reverse proxy. byward can also terminate it with a certificate you
supply ([Serve TLS at the proxy](tls.md), [ADR-0019](../adr/0019-packaging.md) §9 as amended).

- [ ] Set `BYWARD_PUBLIC_URL` to the https URL users enter, including the MCP path, e.g.
      `https://mcp.example.com/mcp`. Leave off the trailing slash, and give an internationalized host
      in its `xn--` form. A non-loopback `http` URL refuses to start.
- [ ] With an `https` public URL, every answer carries `Strict-Transport-Security: max-age=31536000`
      (one year, no `includeSubDomains` or `preload`), so a browser on the sign-in and consent pages
      is never downgraded to http. It needs no setting. If the ingress adds its own, keep one: a
      browser uses only the first (RFC 6797 §8.1). For a year after, browsers turn every http request
      to that host into https, so serve it over https only.
- [ ] Protect the hop from the ingress to the proxy: it carries bearer tokens. Either keep it on a
      private network, or encrypt it with `BYWARD_TLS_CERT_FILE` and `BYWARD_TLS_KEY_FILE`
      ([Serve TLS at the proxy](tls.md)). Have the ingress verify the proxy's certificate (with a
      Gateway API `BackendTLSPolicy`, for example). An ingress that does not verify it gets encryption
      without authentication: anything that takes the proxy's address can impersonate it.
- [ ] Set `BYWARD_LISTEN` to the address the ingress reaches, e.g. `0.0.0.0:8080` in a
      container. The default `127.0.0.1:8080` is reachable only from the same host or pod.
- [ ] Set `BYWARD_TRUSTED_PROXIES` to the ingress's addresses or CIDRs, e.g. `10.0.0.0/8`.
      Without it, every request seems to come from the ingress. All users then share one rate-limit
      budget, and logs and audit records show the ingress address. Check that the ingress appends the
      client's address to `X-Forwarded-For`, or, if it is the only proxy, replaces that header: if it passes the client's own on,
      each client chooses its address. List only proxies you control, and
      a CDN's ranges if one is in front of them: a trusted CIDR that includes client networks lets
      those clients choose their own address. A CDN's ranges are shared, so anyone who can send
      requests from them can choose theirs too. How the address is read from `X-Forwarded-For`:
      [rate limits](../reference/rate-limits.md#client-address).
- [ ] For an IdP or upstream with a private CA, add only that CA with `SSL_CERT_FILE`. Don't
      mount over the image's `/etc/ssl/certs`, or set `SSL_CERT_DIR` without it beside
      `SSL_CERT_FILE`: either drops the public roots, and doctor's "trust store" line warns of the
      second. Every outbound TLS connection trusts the CA you add ([trust a private CA](private-ca.md)).

## Post-quantum key exchange

byward offers hybrid post-quantum key exchange (X25519MLKEM768 first) on every TLS connection it
accepts or makes, and needs no setting for it ([cryptography](../security-posture.md#cryptography)).
A connection is hybrid only if the other end also offers it, and on these hops the other end is
yours to configure:

| Hop | Who decides | Hybrid by default? |
|---|---|---|
| Client to the ingress | The ingress | Depends on the ingress: table below |
| Ingress to byward | The ingress, as a TLS client | Depends on the ingress: table below. With no TLS on this hop, there is no key exchange to protect |
| byward to PostgreSQL | PostgreSQL's `ssl_groups` | **No**: see below |
| byward to the IdP, the upstream, an OTLP collector | Their TLS servers | Usually yes for Go 1.24 or later and OpenSSL 3.5 or later. Not checked per IdP |

- [ ] **Check your ingress or load balancer.** What each offers, as documented or run (checked
      2026-12-13; vendors change defaults, so re-check yours). Hybrid key exchange needs TLS 1.3 on
      that hop: a TLS 1.2 client gets a classical group everywhere.

      | Ingress | Client hop | Hop to byward | Source |
      |---|---|---|---|
      | nginx, built with OpenSSL 3.5 or later | Hybrid by default | Hybrid by default (`proxy_pass https://`) | Run: nginx 1.31.11 image with OpenSSL 3.5.10, both hops agreed X25519MLKEM768. Use OpenSSL 3.5.6 or later in 3.5, 3.6.2 or later in 3.6: before those, a server whose group list uses the `DEFAULT` keyword can settle on a classical group when the client's initial keyshares hold only classical groups ([CVE-2026-2673](https://openssl-library.org/news/secadv/20260313.txt)) |
      | Envoy 1.40 or later | Hybrid by default | Hybrid by default: the same default groups apply to upstream TLS | [Envoy 1.40.0 changelog](https://github.com/envoyproxy/envoy/blob/v1.40.0/changelogs/1.40.0.yaml) (runtime flag `envoy.reloadable_features.pqc_default_ecdh_curves`). Envoy 1.39 and earlier: classical unless `ecdh_curves` names it |
      | AWS Application and Network Load Balancer | Hybrid with a post-quantum security policy, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`: the console's default. **Classical** with `ELBSecurityPolicy-2016-08`, the default from the AWS CLI, CloudFormation and the CDK | Follows the listener's policy: hybrid with a post-quantum one, classical otherwise; not separately configurable | AWS security policies for [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) and [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html) |
      | Azure Front Door | Hybrid by default (the `Standard` key exchange policy) | **Not covered**: a separate connection the policy doesn't configure; Microsoft documents no groups for it | [Azure: TLS key exchange policy](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
      | Google Cloud load balancers | Hybrid by default | **Not supported**: post-quantum key exchange is for frontend connections only | [Google Cloud: post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls) |
      | Azure Application Gateway | Unverified: Microsoft documents no key exchange groups | Unverified | |

      Where the hop to byward is classical, keep it on a private network, as for any hop the
      ingress ends.
- [ ] **PostgreSQL: add the hybrid group to `ssl_groups`.** PostgreSQL 18 defaults to
      `ssl_groups = 'X25519:prime256v1'`, so the store connection is classical X25519 even with
      OpenSSL 3.5 ([PostgreSQL: ssl_groups](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS)).
      On a server built with OpenSSL 3.5 or later, put the hybrid group first:

      ```
      ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
      ```

      It takes effect on reload (`SELECT pg_reload_conf()`) for new connections. Checked in a run
      on PostgreSQL 18.7 with OpenSSL 3.5.9: a Go client agreed X25519 before and X25519MLKEM768
      after. PostgreSQL 17 and earlier have only `ssl_ecdh_curve`, which takes one classical curve:
      17.12 refuses `X25519MLKEM768` at startup ("unrecognized curve name"), so their store
      connection stays classical. Managed services, per their documentation:

      | Service | `ssl_groups` | Source |
      |---|---|---|
      | Amazon RDS for PostgreSQL 18 | Settable in the parameter group, without a reboot. Its default, `prime256v1:X25519`, is classical; put `X25519MLKEM768` first | [RDS: SSL with PostgreSQL](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html) |
      | Azure Database for PostgreSQL | **Read-only**, `X25519:prime256v1`: the connection stays classical | [Azure: SSL server parameters](https://learn.microsoft.com/en-us/azure/postgresql/parameters/parameters-connections-authentication-ssl) |
      | Cloud SQL for PostgreSQL | Not among the supported flags, so not settable | [Cloud SQL: flags](https://docs.cloud.google.com/sql/docs/postgres/flags) |
- [ ] **An ML-DSA listener certificate works, for a private PKI.** Go 1.27 signs TLS 1.3 handshakes
      with ML-DSA, and byward loads an ML-DSA certificate in `BYWARD_TLS_CERT_FILE` (checked in a run:
      byward served ML-DSA-65 with X25519MLKEM768, and `byward check` and `byward doctor` read its
      expiry and names). Give the key in PKCS#8 seed-only form (OpenSSL:
      `-provparam ml-dsa.output_formats=seed-only`). Chrome has no immediate plan to add traditional
      X.509 certificates with post-quantum algorithms to its root store, and expects to support them
      for private PKIs only
      ([Chrome, 2026-02-27](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/));
      check your clients. byward serves one certificate pair, so it cannot offer ECDSA to old clients
      and ML-DSA to new ones. A signature cannot be forged after the fact, so this is less urgent
      than the key exchange.
- [ ] **CNSA 2.0.** byward's SecP384r1MLKEM1024 hybrid includes ML-KEM-1024. CNSA 2.0 asks for
      ML-KEM-1024 on its own, exclusively by 2033 for web browsers, servers and cloud services as its
      timeline is widely reported; this was not checked against NSA's own documents, which could not
      be fetched. Go 1.27 supports pure `MLKEM1024` through `CurvePreferences`, but byward has no
      setting for it (#190). Whether NSA accepts a hybrid group during the transition is also
      unverified here.

## Host and Origin allowlists

Both checks run before authentication ([ADR-0018](../adr/0018-hardening.md) §1–2).

- [ ] **Host:** the public URL's host is always accepted, and a default port (`:443` or `:80`)
      is ignored when comparing, unless another port comes before it, as a proxy may add `:80`. If the ingress sends a different
      `Host`, such as an internal service name, add it to `BYWARD_ALLOWED_HOSTS`, written as
      browsers write it: a name of letters, digits, `-`, `.` and `_`, and an IPv4 address in dotted
      decimal. `127.1`, `010.0.0.1` (which browsers read as `8.0.0.1`) and a name ending in a
      number such as `mcp.10` are refused, naming what a browser reads. A `Host` header matches in
      any spelling of the same address: `127.1` is `127.0.0.1`, and an IPv6 address is compared in
      its shortest form. A mismatch gets `421` and a `host_rejected` audit event. Prefer an ingress
      that passes the original `Host` through, and keep the list short.
- [ ] **Origin:** browser-based MCP clients send an `Origin`. Only the proxy's own origin and the
      entries in `BYWARD_ALLOWED_ORIGINS` (`scheme://host[:port]`, written as browsers write them)
      pass; anything else gets `403` and an `origin_rejected` event. An `Origin` header matches in
      any spelling a browser could produce of the same origin (case, an IP address's spelling, the
      scheme's default port), which lets no other browser through. Requests without `Origin`
      (desktop and CLI clients) pass. Add only the origins of web clients you use. Never add a
      wildcard; none is supported.
- [ ] **Duplicates:** two entries of either list that name the same host or origin once folded, or
      an entry that is the public URL's own, load with a warning naming their places in the list.
      Remove the extra one.

## Sealing keys and secret files

- [ ] Create the key directory as in [sealing keys](sealing-keys.md): mode `0700`, one file per key,
      `(umask 077; openssl rand -base64 32 > …)`, owned by the proxy's user (uid 65532 in the image).
      - The proxy always refuses a world-writable key file, and a world-writable directory unless
        it is on a read-only mount such as a Kubernetes secret volume.
      - It refuses a key file with any permission for its group or others, as it does any secret
        file, unless it is on a read-only mount. Use `0600` (or `0400`).
- [ ] Create the identity assertion's signing key as in [identity assertion](identity-assertion.md):
      a separate directory, `BYWARD_ASSERTION_KEYS_DIR`, mode `0700`, one PEM P-256 file per key,
      `0600` and owned by the proxy's user. As for sealing keys, a key file with any permission for
      its group or others is refused unless it is on a read-only mount. A world-writable key file
      is always refused, and so is a world-writable directory unless it is on a read-only mount.
- [ ] Leave `BYWARD_IDENTITY_HEADERS` off unless the upstream cannot verify a JWT. If you turn it
      on, make sure the upstream is reachable through the proxy alone, and run `byward doctor`
      ([plain identity headers](plain-identity-headers.md)).
- [ ] If the upstream needs the proxy's own credential, give it in `BYWARD_UPSTREAM_CREDENTIAL_FILE`,
      `0600` and owned by the proxy's user, never inline; it and the assertion use separate headers
      ([upstream credential](upstream-credential.md)).
- [ ] Configure the upstream's verifier with the audience `BYWARD_UPSTREAM_URL` exactly, and with
      the public https JWKS or a pinned `byward jwks` file. The internal listener's JWKS is plain
      http: only on the same host, or under a NetworkPolicy **and** mesh mTLS
      ([identity assertion](identity-assertion.md#2-point-the-upstream-at-the-public-keys)).
- [ ] Keep keys out of backups of the state directory, and out of images and repositories. The
      store never holds them ([ADR-0007](../adr/0007-state-and-storage.md) §5).
- [ ] Rotate by adding a file whose name sorts last (date names), restarting, and removing the old
      file 15 days after that restart (the refresh-token idle lifetime plus a day), so no user has to
      sign in again ([sealing keys](sealing-keys.md#rotating) explains the 15 days and the
      several-replica case).
- [ ] Know how to cut access off before you need to: one user, everyone, one app, an app-only caller,
      or everyone after a leaked sealing key ([revoke access](revoke-access.md)). The commands read
      the proxy's settings and work while it runs.
- [ ] Give secrets only as files:
      - the Entra credential: preferably a certificate, `BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE` (see
        below); or the client secret through `BYWARD_ENTRA_CLIENT_SECRET_FILE` (or
        `--entra-client-secret-file`); or no secret at all: where the platform hands the proxy a
        federated token (AKS workload identity, GitHub Actions), point
        `BYWARD_ENTRA_FEDERATED_TOKEN_FILE` at it and give the app a matching federated identity
        credential ([how](entra-federated-credential.md));
      - static client secrets through `client_secret_file` in the
        [static clients file](../reference/static-clients.md);
      - static client secrets must be at least 32 bytes;
      - with `OTEL_TRACES_EXPORTER=otlp`, the trace exporter's client key
        (`OTEL_EXPORTER_OTLP_CLIENT_KEY` or `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY`), if the
        collector requires a client certificate;
      - with the PostgreSQL store, the driver's client key, password file and service file,
        wherever the connection string, a `PG*` variable or the defaults under `HOME` name them
        ([PostgreSQL how-to](postgres.md#2-give-the-proxy-the-connection-string)).

      Prefer files to the environment: a scalar secret given by its variable logs `secret read
      from the environment` at every start; alert on it if your platform can mount files (ADR-0036
      §2). byward unsets the variable once read, but that removes it only from byward's own
      environment. The value stays in the container's configuration (`docker inspect` shows it),
      in the orchestrator's API (a Kubernetes pod spec holds a literal `value:` itself; a
      `secretKeyRef` holds only the Secret's name and key) and, on Linux, in `/proc/<pid>/environ`
      for root and, where an init or script runs above byward, in that program's, which byward's own user can read.
      A PEM key given inline refuses to start unless `--dev` is set. So does a secret file with any
      permission for its group or others (make it mode `0600` or `0400`, owned by the proxy's
      user), unless it is on a read-only mount such as a Kubernetes secret volume (default mode
      `0644`).
      - Docker Compose: use `secrets:` (Compose mounts those read-only) or a volume with `:ro`, e.g.
        `./entra-secret:/run/secrets/entra:ro`. A host file at `0600` owned by your user cannot be
        read by the image's uid 65532, and `chmod 644` without `:ro` is refused.
- [ ] Deliver the secret files from a secrets manager that writes them as files, such as the
      Kubernetes Secrets Store CSI driver, or Kubernetes Secrets with encryption at rest turned on.
      byward only reads the files: it creates, rotates and destroys none of them, so the manager
      decides who can read a secret, keeps its history and destroys it.
- [ ] Never run production with `BYWARD_DEV` or `BYWARD_INSECURE_NO_AUTH`. Each logs a
      `development mode relaxation` warning at every start; alert on that message.

## The Entra app registration

Background: [ADR-0012](../adr/0012-entra-specifics.md), [ADR-0015](../adr/0015-access-gate.md) and
[access gate](access-gate.md).

- [ ] **Single tenant.** `BYWARD_ENTRA_TENANT` must be a tenant GUID. Multi-tenant
      (`organizations`) cannot be configured through the settings.
- [ ] **Redirect URI** `https://<public host>/callback/entra`, built from the public URL's scheme and
      host.
- [ ] **Expose an API** with the scope `access_as_user` and `requestedAccessTokenVersion: 2`. The proxy
      asks for `openid profile email offline_access api://<client-id>/access_as_user`, and sign-in
      fails if the access token lacks that scope.
- [ ] **Assignment required = Yes** on the enterprise application: `appRoleAssignmentRequired` on the
      service principal, which Microsoft Graph documents as "whether users or other service principals
      need to be granted an app role assignment … before users can sign in". Unassigned users are then
      stopped by Entra (AADSTS50105).
- [ ] **App roles and the gate.** Define a role such as `MCP.User`, assign it, and set
      `BYWARD_GATE_ROLES=MCP.User`.
      - Global Administrators can sign in regardless of assignment; the role gate still applies to
        them.
      - "Default Access" assignments carry no `roles` claim.
      - Use `BYWARD_GATE_GROUPS` only with `groupMembershipClaims: ApplicationGroup`. A user in
        too many groups (groups overage) is denied.
      - An empty gate lets every user of the tenant in, guests included unless you restrict them, and
        logs a warning at every start.
- [ ] **Admin consent** for the app's permissions, so users do not see a second consent screen from
      Entra after ours (ADR-0012 §12).
- [ ] **Client secret expiry.**
      - Entra limits client secrets to two years.
      - Set `BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT` to the secret's end date: the proxy then warns at
        every start, and `byward doctor` from 30 days before
        ([commands](../reference/commands.md#byward-doctor)). Put the date in your monitoring too.
      - An expired or wrong secret makes sign-ins fail, and refreshes answer `503` instead of signing
        users out. Alert on any increase of
        `byward_idp_alerts_total{reason="credential_rejected"}`
        ([observability](../reference/observability.md#metrics)).
- [ ] **Use a certificate credential** instead of a client secret (ADR-0012 §5; Microsoft: "It's
      therefore recommended that your application uses a certificate rather than a secret"). The
      private key stays on the proxy's machine, and Entra gets only a short-lived signed assertion.
      `byward init entra --credential certificate` makes one; the
      [certificate how-to](entra-certificate.md) covers making, uploading and rotating it. byward
      reads the certificate's end date itself, warns from 30 days before, and refuses to start
      once it has expired.
- [ ] Gate changes take effect after a restart, at each user's next sign-in or refresh: at most one
      access-token lifetime (1 h) later. To cut someone off sooner, use `byward revoke-user` ([revoke access](revoke-access.md#one-user));
      to keep them out, remove their assignment in Entra, after which their next refresh fails too.

## An OIDC IdP

For Google, Okta, Keycloak, Auth0 or another OpenID Connect IdP ([OIDC how-to](oidc.md)).

- [ ] **A confidential client**, with the redirect URI `https://<public host>/callback/<idp>`
      (`<idp>` is the `BYWARD_IDP` value; the proxy logs the exact URI at startup).
- [ ] **The credential as a file:** `BYWARD_OIDC_CLIENT_SECRET_FILE`, or a key for `private_key_jwt`
      in `BYWARD_OIDC_CLIENT_KEY_FILE` with `BYWARD_OIDC_CLIENT_KEY_ID`. The secret-file rules above
      apply to both.
- [ ] **A gate.** With an empty gate anyone with an account at the IdP could sign in, so the proxy
      refuses to start unless `BYWARD_GATE_ALLOW_EMPTY=true`. Gate on roles, groups, a verified email
      domain or a Google Workspace domain ([access gate](access-gate.md)). For a company, don't rely on
      the email domain alone: with Google, use the Workspace domain ([why](google.md#3-who-may-sign-in)).
- [ ] **A stable subject.** Keep `BYWARD_OIDC_SUBJECT_CLAIM` at `sub`. A claim users can change
      (`email`, `preferred_username`, `upn`, `name`) logs a warning at every start: someone could take
      over another user's grants by changing it.
- [ ] **An ID token on refresh.** The gate is checked again at every refresh, so the IdP must return
      an ID token then; a refresh without one ends the grant ([OIDC how-to](oidc.md)).
- [ ] Run `byward doctor`: it checks discovery and the issuer, and (since v0.3.0) that the IdP accepts
      the client ID and the secret or key.

## The internal listener

`/metrics`, `/livez` and `/readyz` are served only on the internal listener
(`BYWARD_INTERNAL_LISTEN`, default `127.0.0.1:9090`). They have no authentication. The `Host`
check there accepts any IP address and `localhost`, which is what the kubelet and Prometheus send,
plus the names in `BYWARD_ALLOWED_HOSTS`; any other name gets `421`, which stops DNS rebinding. With a gateway
resource, `/doctor/hidden-names` and `/doctor/unserved-names` there also show names of tools, prompts and resources
to anyone who reaches the port, stdio upstream processes on the same host included.

- [ ] Keep it on loopback, or in Kubernetes on `:9090` with that port left out of the Service that
      fronts the proxy. Restrict it with a NetworkPolicy to the kubelet and Prometheus.
- [ ] Never route it through the public ingress. It must differ from `BYWARD_LISTEN`; the
      proxy refuses to start otherwise.
- [ ] Set it empty to turn it off if you scrape nothing.
- [ ] If Prometheus scrapes by a DNS name instead of the pod IP, add that name to
      `BYWARD_ALLOWED_HOSTS`.

## State, backups and restore

- [ ] **State lives in SQLite** by default, under the data directory: `state/byward.db` (with its
      `-wal` and `-shm` files), mode 0600 in a 0700 directory ([state](state.md)). Grants, refresh
      tokens and revocations survive a restart; the revocation list is reloaded from the store before
      the proxy serves.
- [ ] **One replica on SQLite.** For several, use the PostgreSQL store
      ([postgres](postgres.md)); a stdio upstream stays on one replica, and the proxy refuses to start
      with a stdio upstream and PostgreSQL. With PostgreSQL:
      - give the connection string as a file (`BYWARD_STORE_POSTGRES_DSN_FILE`, mode `0600`), with
        `sslmode=verify-full`;
      - give every replica the same sealing and assertion keys: they never live in the store;
      - after restoring the database, run `byward store new-epoch --yes`
        ([postgres](postgres.md#backup-and-restore)).
- [ ] **Back up the state directory** (see [state](state.md)), and separately and securely the key
      directory, the static clients file with its secret and JWKS files, and your settings.
- [ ] **Keep the restore counter outside the backup.** `store-writes` and `store-writes.next` sit next to the key
      directory, not inside `state/`, so the proxy can notice a restored older store and refuse the
      refresh tokens issued before it ([restore detection](state.md#restore-detection)).

## Logs and the audit stream

- [ ] Ship logs and audit records off the host (OWASP ASVS 16.4.3). The proxy writes JSON lines to
      **standard error** (`cmd/byward/main.go`). Audit records carry `log.type=audit` and
      `schema_version=1` ([observability](../reference/observability.md#audit-stream)). There is no
      file sink.
- [ ] Treat `user_key` (`tid:oid` for Entra) and `remote_ip` as personal data (GDPR Recital 26) and
      set retention accordingly. Email and name are never logged as such, unless an OIDC IdP's
      `BYWARD_OIDC_SUBJECT_CLAIM` makes one of them the user key. Every MCP request is recorded as
      `mcp_request_handled`, with its user; its `mcp_name` can name a person in a resource URI.
      `BYWARD_AUDIT_MCP_METHODS` narrows it to the methods you need, such as `tools/call`;
      with a direct HTTP upstream, a client can evade that list by its `Mcp-Method` header, so keep `all` there.
- [ ] No token, secret, authorization code or PKCE verifier is logged.
      - Attribute keys are allowlisted.
      - Bearer- and JWT-shaped values are redacted, and so is every kind of secret config refuses in a
        setting that is not secret (a GitHub or Slack token, byward's own tokens, a connection string with
        a password), in a stdio upstream's stderr lines too.
      - Request lines carry the path without the query string.
      - The startup log prints every effective setting with secrets as `<redacted>`.
- [ ] Alert on at least these:
      - `development mode relaxation` at startup;
      - `grant_revoked` with a reuse reason, which can mean token theft. Don't filter on the outcome: a
        [`failure`](../reference/observability.md#a-revocation-the-store-failed-to-save) is a reuse too, and the grant still works on other replicas;
      - spikes of `access_token_rejected`, `origin_rejected`, `host_rejected` or `rate_limited`;
      - IdP `unavailable` outcomes;
      - any increase of `byward_idp_alerts_total`: the IdP refuses the proxy's own credential, the
        proxy cannot build it, or the IdP breaks the protocol; no user can fix these (`reason` says
        which).

      Example rules are in the [observability reference](../reference/observability.md#metrics).
- [ ] Keep a log inventory for your deployment: where the log stream and the audit records are
      kept, who can read them, and for how long. byward keeps none itself. What it logs, its fields
      and formats are in the [observability reference](../reference/observability.md).
- [ ] Protect the log sink: only the people who respond to incidents may read it, and no one,
      byward's host included, may change or delete a record before its retention ends (an
      append-only or write-once store).
- [ ] Keep the host clock synchronized (NTP, or the platform's time service). Log and audit
      timestamps come from it, in UTC. Token checks allow only 30 s of skew
      (`internal/token/validator.go`, `internal/idp/idtoken.go`), and the upstream checks the
      60-second identity assertion against its own clock, so every replica, the IdP and the
      upstream must agree on the time. A replica whose clock is behind also accepts a just-rotated
      refresh token for that much longer than `BYWARD_REFRESH_GRACE`, unless that is `0s`.
- [ ] Tracing is off unless you set `OTEL_TRACES_EXPORTER`. When on, send it only to a collector you
      run.

## Rate limits

The OAuth endpoints, `/register` included, are rate-limited per client address, with IPv6 grouped
by /64. The budgets per endpoint: [rate limits](../reference/rate-limits.md#budgets).

- [ ] Set `BYWARD_TRUSTED_PROXIES` ([TLS and the reverse proxy](#tls-and-the-reverse-proxy)), or every user shares one budget. From v0.10
      byward logs a warning, once per start, when a forwarding header comes from an address that isn't listed.
- [ ] Raise budgets for offices or VPNs behind one address with `BYWARD_OAUTH_RATE_LIMITS`,
      e.g. `authorize=120,callback=120`. Each value is 1–10,000; there is no off switch.
- [ ] MCP traffic itself is not rate-limited (ADR-0001), only
      [capped in flight](../reference/rate-limits.md#mcp-in-flight-caps). Put request-rate limits for
      MCP traffic in your ingress if you need them.
- [ ] An upstream that sends no response headers within `BYWARD_UPSTREAM_HEADER_TIMEOUT` (default
      `5m`, 1 s to 1 h) frees its slot, and the client gets a JSON-RPC timeout error. Raise it if a
      tool answers with plain JSON after more than 5 minutes; a streamed (SSE) answer is not limited
      once its headers arrive. Keep your ingress's upstream timeout above it.

## Run as non-root

- [ ] Use the release image. It runs as uid/gid `65532` on `distroless/static-debian13:nonroot`,
      pinned by digest, with the binary at `/usr/local/bin/byward` and the state directory
      `/var/lib/byward` owned by 65532 ([packaging](../reference/packaging.md#image-contract-public-interface)).
      When you build your own image with `COPY --from`, keep `USER 65532:65532`.
- [ ] In Kubernetes, set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, drop all
      capabilities and use a `RuntimeDefault` seccomp profile.
      - Mount a writable volume at `/var/lib/byward` (the data directory).
      - `readOnlyRootFilesystem: true` is not tested yet: SQLite may need a writable temporary
        directory, so if you set it, also mount an `emptyDir` at `/tmp` and check startup.
- [ ] Know what byward's non-dumpable process costs you. On Linux, byward makes itself
      non-dumpable at every start, so no other process of its uid, its stdio upstream processes
      among them, can read its environment or memory (#786). The same holds for you:
      - byward writes no core dump;
      - `docker exec <container> cat /proc/1/environ` gets "Permission denied", and a debugger
        cannot attach as the same uid. `byward --print-config` with the same settings, or the
        startup log, shows the settings instead, with secrets hidden.
      - If the runtime's seccomp profile refuses `prctl`, byward does not start: it exits 1 with
        `byward: cannot make byward a child subreaper (prctl PR_SET_CHILD_SUBREAPER): …`, or, when it
        refuses only that option, `byward: cannot make byward non-dumpable (prctl PR_SET_DUMPABLE): …`. The default
        profiles of Docker and containerd (Kubernetes `RuntimeDefault`) allow it.
- [ ] Verify the image signature and provenance before deploying
      ([packaging](../reference/packaging.md#verifying-a-release)).
- [ ] Track releases: security fixes go into the latest minor only ([SECURITY.md](../../SECURITY.md)).

## Stopping

- [ ] Give byward 30 s to stop: the runtime's default is often shorter (10 s for Docker and
      Compose, 5 s for Fly.io). The setting for each runtime is in
      [deploy: give it time to stop](deploy.md#10-give-it-time-to-stop). Cut short, a sign-in or a
      token revocation in flight can be lost.
- [ ] Under systemd, set `KillMode=mixed`, so stdio upstreams are stopped by byward, not signalled
      all at once.
- [ ] Up to v0.9, with a stdio upstream that starts children it does not wait for, run an init as
      PID 1 (`docker run --init`, Compose `init: true`), or its exited children stay as zombies. From
      v0.10 byward reaps them itself ([deploy](deploy.md#a-stdio-upstream-that-leaves-processes-behind)).

## Isolate stdio upstream processes

Every stdio upstream process runs as byward's own uid, whichever user it serves. Separate processes
and `{session_dir}` keep sessions apart by default ([stdio how-to](stdio-upstream.md#3-isolate-state-between-sessions)),
but not against a server that is compromised or hostile. Unconfined, such a process can read
another's `{session_dir}` files and its environment, which needs only the same uid
(`/proc/<pid>/environ`), and byward's own files: the sealing and assertion keys, the store with
every user's sealed IdP refresh tokens, and the secret files. With the sealing keys and the store,
it can mint access tokens for any user of the deployment. byward's own environment, fds and memory
are closed to it on Linux, because byward makes itself non-dumpable ([Run as non-root](#run-as-non-root)).
On Linux with Landlock, byward confines each process so that none of the rest is reachable
([stdio how-to §7](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)).
Without Landlock, an upstream process's memory is protected only by the host's ptrace restriction. With On-Behalf-Of on, that memory
holds the user's downstream token, so byward warns at startup and in `doctor` when
`kernel.yama.ptrace_scope` is `0` or missing.

- [ ] Keep `BYWARD_STDIO_ISOLATION` at `auto`, or set `on` to refuse to start without Landlock.
      `doctor`'s `stdio isolation` check must pass: it fails where Landlock is unavailable, where
      `auto` had to allow a command's directory, or where one of byward's own files sits under
      `/etc`, `/opt` or `/usr`. Its warnings name the gaps of an old kernel (Landlock ABI below 9).
- [ ] On a host without Landlock, run a server you don't trust in a deployment of its own: an unconfined
      upstream process can read every secret file byward can. A secret given as an environment variable is closed to
      it in byward's own process, but an init program (`docker run --init`) or an entrypoint script that stays
      running keeps a copy it can read. If you give secrets as variables there, let nothing run above byward: start it
      without `--init` and with `exec` from a script.
- [ ] Keep byward's keys, secret files, store and `TMPDIR` out of `/etc`, `/opt` and `/usr`, which
      every isolated process can read. Mount secrets under a path such as `/run/secrets/byward/`.
- [ ] Leave `BYWARD_STDIO_ISOLATION_FILE_METADATA` at `refuse`. A server that needs `allow` can change the
      mode of byward's keys: mount the keys and secret files read-only, which stops that, or give the
      server a byward deployment of its own.
- [ ] Install each server in the image and run it directly. Under isolation, `npx` and `uvx` that
      install the server at start fail, as the seccomp filter refuses the file metadata changes an
      install makes ([stdio how-to §7](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)).
- [ ] Give each server that reads files elsewhere only the paths it needs, in
      `BYWARD_STDIO_ISOLATION_PATHS`, with `:rw` only where it must write: every user's process shares
      such a path.
- [ ] On a host without Landlock, set `kernel.yama.ptrace_scope` to `1` or higher:
      `cat /proc/sys/kernel/yama/ptrace_scope` must not print `0`, and a missing file means the
      kernel has no Yama at all. With `1`, a process can attach only to its own descendants, so
      one upstream process cannot read another's memory, nor byward's
      ([kernel Yama docs](https://docs.kernel.org/admin-guide/LSM/Yama.html)). With On-Behalf-Of on,
      byward warns at startup and in `doctor` when it is `0` or missing.
      - The setting is host-wide: a container cannot change it. In Kubernetes, set it on the node.
      - Ubuntu sets `1` (`/etc/sysctl.d/10-ptrace.conf`, from `procps`). Debian's kernels turn Yama
        off by default (`0`), so a Debian host needs
        `echo kernel.yama.ptrace_scope=1 > /etc/sysctl.d/10-ptrace.conf && sysctl --system`.
      - It does not cover the environment or the files: put nothing in an upstream's environment
        that another user's process must not see.
- [ ] Keep the runtime's default seccomp profile and drop all capabilities ([Run as non-root](#run-as-non-root)). Docker's
      default profile allows `pidfd_getfd`, which copies another process's file descriptors, only
      with `CAP_SYS_PTRACE`, and Docker does not grant that capability.
- [ ] On a host without Landlock, run an upstream server you do not trust in its own deployment: one
      byward per such server, in its own container or VM, and per tenant or user group where their
      data must stay apart even if the server is compromised. That deployment's keys and store are
      then its own, so a compromised server reaches no other deployment's users. Isolation does
      not confine the network: an upstream process can reach whatever byward's host can.

## Protect the upstream hop

Every request byward relays to an HTTP upstream carries the identity assertion, and, when they are
configured, the upstream credential and an On-Behalf-Of token for a downstream API. Over plain
`http` they travel in clear to anyone on the path.

- [ ] Reach the upstream over `https`, through a service mesh that encrypts the hop (mTLS), or over a
      private network that only byward and the upstream are on, with a NetworkPolicy (or firewall
      rule) that admits byward alone. byward warns at startup and in `byward doctor` when the
      upstream is `http` and its host resolves to a public address; a private address gets no
      warning, so the network rule is yours to check.
- [ ] Switching `BYWARD_UPSTREAM_URL` to `https` changes the assertion's `aud`, which is that URL
      exactly: change the upstream verifier's audience at the same time
      ([identity assertion](identity-assertion.md)).
- [ ] Set `BYWARD_UPSTREAM_URL` to the upstream's MCP endpoint itself. An upstream that answers
      with a redirect (`http` to `https`, a trailing slash) gets the MCP client a 502, and the log
      line "upstream redirected the request" names where it pointed.
- [ ] Mind the environment's HTTP proxy. The relay honours `HTTPS_PROXY` and `HTTP_PROXY` (for an
      `https` and an `http` upstream), so with one set the hop goes through that proxy, which sees
      the assertion and the credential of a plain-http upstream. List the upstream's host in
      `NO_PROXY` to reach it directly. `byward doctor` names the proxy the upstream's requests go
      through. An upstream at `localhost` or at a loopback IP address never uses one; any other
      name does unless `NO_PROXY` lists it, even one that resolves to a loopback address. A proxy
      setting Go cannot parse is ignored, and the hop then goes direct. A setting whose credentials
      hold an unescaped `/`, `?` or `#` makes Go dial part of the credentials as the proxy host.
      The relay's "upstream error" log, IdP sign-in, refresh, discovery and readiness failures,
      doctor's checks and failed trace exports then name the cause instead of quoting the address,
      and `byward doctor` warns about the setting.

## Strip the upstream's header-driven settings

byward removes a fixed set of request headers before relaying (`Authorization`, `DPoP`, `Forwarded`,
`Origin`, `X-Forwarded-*`, `Sec-Fetch-*`, the client-address and override headers of the next
paragraph, and the headers it sets itself), and its own sign-in and consent cookies from the
`Cookie` header, and forwards every other header the MCP client sends. Some MCP servers read a
target URL or a credential from a request header. Behind byward, a signed-in client could then point
the upstream elsewhere or swap its credentials.

Since v0.10 byward also removes the headers that claim a client address, another URL or host, or
another method: `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `CF-Connecting-IP`,
`CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Cluster-Client-IP`, `X-Forwarded`, `Forwarded-For`,
`X-Appengine-User-IP`, `CF-Pseudo-IPv4`, `Fly-Client-IP`, `DO-Connecting-IP`, `X-Original-URL`,
`X-Rewrite-URL`, `X-Original-Host`, `X-Host`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. A
client can forge each of them, and byward can't tell a forged value from one your ingress set.

**The upstream therefore sees no client address in these headers.** If your ingress sets `X-Real-IP`
or `CF-Connecting-IP`, its value no longer reaches the upstream, as `X-Forwarded-For` never did. An
upstream that logs or rate-limits by address sees byward's address for every user. For the client's
address use byward's own logs (`remote_ip` in the [audit
stream](../reference/observability.md#audit-stream) and the request log). byward reads it only from
`X-Forwarded-For`, and only with `BYWARD_TRUSTED_PROXIES` set: see [client
address](../reference/rate-limits.md#client-address), also for a CDN before the ingress. To tell
users apart at the upstream, use the [identity assertion](../reference/identity-assertion.md). The
list is fixed: a header not named here, such as `X-Azure-ClientIP`, still passes. List it in
`BYWARD_UPSTREAM_STRIP_HEADERS` if your upstream believes it.

- [ ] Read your upstream's documentation for settings it takes from request headers, and list
      those headers in `BYWARD_UPSTREAM_STRIP_HEADERS`, comma-separated. Names match in any case,
      with `_` read as `-`. Some upstreams that read such headers:

      | Upstream | Headers |
      |---|---|
      | OpenSearch MCP (with `OPENSEARCH_HEADER_AUTH=true`) | `opensearch-url`, `opensearch-cluster-name`, `aws-region`, `aws-access-key-id`, `aws-secret-access-key`, `aws-session-token`, `aws-service-name` |
      | Argo CD MCP | `x-argocd-base-url`, `x-argocd-api-token` |
      | Terraform MCP | `TFE_TOKEN`, `TFE_SKIP_TLS_VERIFY` |
      | Grafana MCP | `X-Grafana-URL`, `X-Grafana-Service-Account-Token`, `X-Grafana-API-Key`, `X-Grafana-Org-Id` |
      | mcp-atlassian | `X-Atlassian-Jira-Url`, `X-Atlassian-Confluence-Url`, `X-Atlassian-Jira-Personal-Token`, `X-Atlassian-Confluence-Personal-Token`, `X-Atlassian-Cloud-Id` |

      Check the version you run: these lists change between releases.
- [ ] List exact names. A pattern such as `X-Atlassian-*` is refused, so name each header of a
      family.
- [ ] Keep the headers MCP needs. `Accept`, `Content-Type`, `Content-Length`, `Transfer-Encoding`,
      `Host`, `Last-Event-ID`, `Mcp-Session-Id`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and
      every `Mcp-Param-*` header are refused: MCP 2026-07-28 requires a proxy to forward an
      `Mcp-Param-*` header it does not know. `traceparent` and `tracestate` are refused too: with
      tracing on, byward sets them from the inbound trace context, so listing them would remove
      nothing.
- [ ] A name byward strips anyway (its own headers, the hop-by-hop ones such as
      `Proxy-Authorization`) is accepted and changes nothing; the startup log, `check` and `doctor`
      say so.
- [ ] Prefer settings the upstream reads from its own configuration. A header the upstream takes
      from any caller is safe only while byward is the only way to reach the upstream.

