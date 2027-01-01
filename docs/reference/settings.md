# Settings reference

Generated from the settings registry (`internal/config`); do not edit by hand.
Run `BYWARD_UPDATE_REFERENCE=1 go test ./internal/config/` after changing a setting.

Precedence: flag > environment > default. A secret is read from its file, or, where its row says so, from
its own variable; exactly one of the two (ADR-0036 §2). Files are the documented default. A variable set to
nothing is the same as unset, unless its setting says what empty means. A setting marked *(path)*
holds a path, as does every secret's file: a file that cannot be used is named by its setting and
the cause, never by its path.

- [Endpoint](#endpoint)
- [IdP](#idp)
- [IdP: Microsoft Entra ID](#idp-microsoft-entra-id)
- [IdP: OpenID Connect](#idp-openid-connect)
- [Access gate](#access-gate)
- [Client registration](#client-registration)
- [App-only callers](#app-only-callers)
- [Upstream: HTTP](#upstream-http)
- [Upstream: stdio](#upstream-stdio)
- [Identity to the upstream](#identity-to-the-upstream)
- [Downstream tokens (On-Behalf-Of)](#downstream-tokens-on-behalf-of)
- [Sealing keys and store](#sealing-keys-and-store)
- [Operations](#operations)
- [Consent page](#consent-page)
- [Development and trying it out](#development-and-trying-it-out)
- [Resources file](#resources-file)

## Endpoint

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--public-url` | `BYWARD_PUBLIC_URL` | — | public URL of the MCP endpoint as users enter it, e.g. https://mcp.example.com/mcp, with its host as browsers write it, since they rewrite any other spelling: a host name in lower case (mcp.example.com, not MCP.Example.com); an internationalized host in its ASCII (xn--) form; an IP address as browsers write it (127.0.0.1, not 127.1; [2001:db8::1], not [2001:DB8:0::1]); no other host ending in a number (mcp.10), which browsers refuse; a host name of letters, digits, - . and _ only; no default port (https://mcp.example.com, not https://mcp.example.com:443), which browsers drop; and a path as a resource's: segments of letters, digits, - . _ and ~, with no %-escape, and not a path byward serves itself, such as /token |
| `--resources-file` | `BYWARD_RESOURCES_FILE` | — | several protected resources, each its own MCP endpoint and upstream: a JSON file of resources, an absolute path; with it, public-url is the origin only and every per-resource setting comes from the file, never a flag or variable (ADR-0035, docs/reference/settings.md#resources-file) *(path)* |
| `--listen` | `BYWARD_LISTEN` | 127.0.0.1:8080 | address to listen on, as host:port, a host name of letters, digits, - . and _ only; public addresses only when configured |
| `--tls-cert-file` | `BYWARD_TLS_CERT_FILE` | — | serve TLS on the listener: an absolute path to the PEM certificate, followed by any intermediates; with tls-key-file; needs an https public-url; a replaced file is served from the next connection on, with no restart (docs/how-to/tls.md) *(path)* |
| `--tls-key-file` | `BYWARD_TLS_KEY_FILE` | — | serve TLS on the listener: an absolute path to the certificate's unencrypted PEM private key, with no permission for its group or others, or on a read-only mount; with tls-cert-file (docs/how-to/tls.md) *(path)* |
| `--allowed-origins` | `BYWARD_ALLOWED_ORIGINS` | — | comma-separated Origin values allowed on the MCP endpoint (scheme://host[:port]), with their hosts as browsers write them: a host name of letters, digits, - . and _ only, an internationalized one in its ASCII (xn--) form; an IPv4 address in dotted decimal, and no other host ending in a number; a default port (:443 for https, :80 for http) is dropped, as browsers never send it; an Origin header matches in any spelling a browser produces of the same origin (case, an IP address's spelling, the default port); two entries for one origin are a warning |
| `--allowed-hosts` | `BYWARD_ALLOWED_HOSTS` | — | comma-separated extra Host values accepted besides the public URL's host, as browsers write them: a host name of letters, digits, - . and _ only, an internationalized one in its ASCII (xn--) form; an IPv4 address in dotted decimal (127.0.0.1, not 127.1, which is refused), and no other host ending in a number (mcp.10); a Host header matches in any spelling of the same address; two entries for one host are a warning |
| `--scope` | `BYWARD_SCOPE` | mcp | the scope advertised in protected resource metadata and 401 challenges |
| `--resource-name` | `BYWARD_RESOURCE_NAME` | — | human-readable resource name in protected resource metadata |
| `--resource-documentation` | `BYWARD_RESOURCE_DOCUMENTATION` | — | documentation URL in protected resource metadata |

## IdP

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--idp` | `BYWARD_IDP` | entra | the IdP users sign in with: entra, or oidc for any OpenID Connect IdP, or one of its presets google, okta, auth0, keycloak (ADR-0011, docs/how-to/oidc.md); the callback path is /callback/<idp> |

## IdP: Microsoft Entra ID

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--entra-tenant` | `BYWARD_ENTRA_TENANT` | — | Entra tenant ID (a GUID) of the IdP app |
| `--entra-client-id` | `BYWARD_ENTRA_CLIENT_ID` | — | application (client) ID of the IdP app registration, a GUID in lower case |
| `--entra-client-secret-file` | `BYWARD_ENTRA_CLIENT_SECRET_FILE` or `BYWARD_ENTRA_CLIENT_SECRET` | — | client secret of the IdP app |
| `--entra-client-certificate-file` | `BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE` | — | instead of a client secret: a PEM file with the IdP app's certificate and its unencrypted RSA private key (2048 bits or more); the certificate must be uploaded to the app registration; recommended for production (ADR-0012 §5, docs/how-to/entra-certificate.md) |
| `--entra-federated-token-file` | `BYWARD_ENTRA_FEDERATED_TOKEN_FILE` | — | instead of a client secret: an absolute path to a file holding a federated token (a JWT from another identity provider, such as GitHub Actions or AKS workload identity) that byward sends Entra as its client assertion, re-reading the file for every token request; the app registration needs a matching federated identity credential (ADR-0012 §5, docs/how-to/entra-federated-credential.md) *(path)* |
| `--entra-client-secret-expires-at` | `BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT` | — | when the client secret expires, as a date (2027-11-06) or an RFC 3339 time; the proxy warns at startup and doctor warns from 30 days before (ADR-0012 §10) |

## IdP: OpenID Connect

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--oidc-issuer` | `BYWARD_OIDC_ISSUER` | — | with an oidc IdP: the issuer URL, exactly as its discovery document states it (https); google defaults to https://accounts.google.com |
| `--oidc-client-id` | `BYWARD_OIDC_CLIENT_ID` | — | with an oidc IdP: the client ID of the proxy's app at the IdP |
| `--oidc-client-secret-file` | `BYWARD_OIDC_CLIENT_SECRET_FILE` or `BYWARD_OIDC_CLIENT_SECRET` | — | with an oidc IdP: the client secret, sent in the token request's body (client_secret_post), so the IdP app must allow that method; give this or BYWARD_OIDC_CLIENT_KEY_FILE |
| `--oidc-client-key-file` | `BYWARD_OIDC_CLIENT_KEY_FILE` | — | with an oidc IdP: a PEM private key (RSA of 2048 bits or more, or EC P-256) for private_key_jwt instead of a secret |
| `--oidc-client-key-alg` | `BYWARD_OIDC_CLIENT_KEY_ALG` | — | with an oidc IdP and BYWARD_OIDC_CLIENT_KEY_FILE: the client assertion's signing algorithm, PS256 or RS256 for an RSA key, ES256 for an EC P-256 key; default PS256 for RSA, ES256 for EC. Okta refuses PS256: use RS256 there (docs/how-to/oidc.md) |
| `--oidc-client-key-id` | `BYWARD_OIDC_CLIENT_KEY_ID` | — | with an oidc IdP: the key ID (kid) the IdP registered for BYWARD_OIDC_CLIENT_KEY_FILE |
| `--oidc-scopes` | `BYWARD_OIDC_SCOPES` | — | with an oidc IdP: comma-separated scopes to request besides openid and the preset's |
| `--oidc-audience` | `BYWARD_OIDC_AUDIENCE` | — | with an oidc IdP: sent as audience at the IdP's sign-in, so the sign-in access token is a JWT for that API; Auth0's token exchange needs it: the identifier of byward's own Auth0 API, whose Custom API client is BYWARD_OBO_CLIENT_ID (ADR-0033, docs/how-to/auth0.md) |
| `--oidc-subject-claim` | `BYWARD_OIDC_SUBJECT_CLAIM` | sub | with an oidc IdP: the claim that identifies a user; one users can change (email, preferred_username, upn, name) logs a warning, and a claim of the sign-in itself other than sub (iss, aud, exp…) or one that many users share (hd, tid, org_id, org_name, organization) is refused |
| `--oidc-roles-claim` | `BYWARD_OIDC_ROLES_CLAIM` | roles | with an oidc IdP: the ID token claim the access gate (BYWARD_GATE_ROLES) and the identity assertion read roles from, such as a namespaced https://example.com/roles; the default is roles for every preset (docs/how-to/oidc.md) |
| `--oidc-groups-claim` | `BYWARD_OIDC_GROUPS_CLAIM` | groups | with an oidc IdP: the ID token claim the access gate (BYWARD_GATE_GROUPS) and the identity assertion read groups from, such as a namespaced https://example.com/groups; the default is groups for every preset (docs/how-to/oidc.md) |
| `--oidc-name` | `BYWARD_OIDC_NAME` | — | with an oidc IdP: its name on the consent page; default: the preset's name, or the issuer's host |

## Access gate

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--gate-tenants` | `BYWARD_GATE_TENANTS` | — | access gate: comma-separated Entra tenant IDs allowed to sign in (docs/how-to/access-gate.md) |
| `--gate-roles` | `BYWARD_GATE_ROLES` | — | access gate: comma-separated app roles; users need at least one (docs/how-to/access-gate.md) |
| `--gate-groups` | `BYWARD_GATE_GROUPS` | — | access gate: comma-separated group IDs; users need one, and groups overage denies (docs/how-to/access-gate.md) |
| `--gate-email-domains` | `BYWARD_GATE_EMAIL_DOMAINS` | — | access gate: comma-separated domains of a verified email; oidc IdPs only, never Entra; for a company on Google Workspace use BYWARD_GATE_HOSTED_DOMAINS, since a personal Google Account can have an address at any domain (docs/how-to/access-gate.md) |
| `--gate-hosted-domains` | `BYWARD_GATE_HOSTED_DOMAINS` | — | access gate: comma-separated Google Workspace domains (hd claim); BYWARD_IDP=google only; with one domain it is also sent to Google as the hd hint (docs/how-to/access-gate.md) |
| `--gate-allow-empty` | `BYWARD_GATE_ALLOW_EMPTY` | false | allow an empty access gate for a Google or generic OIDC IdP (anyone with an account can sign in); no effect with Entra (docs/how-to/access-gate.md) |

## Client registration

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--static-clients-file` | `BYWARD_STATIC_CLIENTS_FILE` | — | JSON file of pre-registered MCP clients, an absolute path; default: clients.json in the data directory, optional while CIMD or DCR is on; a file you name must exist (docs/reference/static-clients.md) *(path)* |
| `--dcr` | `BYWARD_DCR` | true | accept Dynamic Client Registration at /register (Cursor, Gemini CLI) and advertise it; false turns it off (docs/how-to/dcr.md) |
| `--client-denylist` | `BYWARD_CLIENT_DENYLIST` | — | comma-separated CIMD client IDs (https URLs) and redirect host names refused for CIMD and DCR clients (docs/how-to/dcr.md) |
| `--cimd` | `BYWARD_CIMD` | true | accept MCP clients identified by a Client ID Metadata Document URL (Claude, VS Code) and advertise it; false turns it off (docs/how-to/cimd.md) |
| `--cimd-trusted-hosts` | `BYWARD_CIMD_TRUSTED_HOSTS` | — | comma-separated hosts whose client metadata documents you vouch for: their apps show as trusted by you on the consent page (docs/how-to/cimd.md) |
| `--cimd-allowed-hosts` | `BYWARD_CIMD_ALLOWED_HOSTS` | — | comma-separated hosts allowed to publish client metadata documents besides the trusted ones; empty allows any host (docs/how-to/cimd.md) |
| `--id-jag` | `BYWARD_ID_JAG` | false | redeem ID-JAGs at /token (Enterprise-Managed Authorization): a static or CIMD client that lists the jwt-bearer grant and authenticates with a secret or a signed assertion exchanges an ID-JAG from the IdP for an access token, with no sign-in page; OIDC IdPs only, refused with entra and with BYWARD_OIDC_SUBJECT_CLAIM other than sub (ADR-0034) |

## App-only callers

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--app-tokens` | `BYWARD_APP_TOKENS` | off | accept app-only tokens from headless callers at the MCP endpoint: off, or entra (BYWARD_IDP=entra only; ADR-0022, docs/how-to/app-tokens.md) |
| `--app-roles` | `BYWARD_APP_ROLES` | — | with BYWARD_APP_TOKENS=entra, required: comma-separated app roles on the proxy's app; an app-only caller needs at least one (docs/how-to/app-tokens.md) |
| `--app-client-ids` | `BYWARD_APP_CLIENT_IDS` | — | with BYWARD_APP_TOKENS=entra: comma-separated application (client) IDs allowed to call (azp); default: any caller with a role (docs/how-to/app-tokens.md) |

## Upstream: HTTP

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--upstream-url` | `BYWARD_UPSTREAM_URL` | — | URL of the HTTP upstream MCP server, its host name of letters, digits, - . and _ only, with no query or fragment: the upstream gets the client's query, never one in this URL; or set a stdio upstream with upstream-command |
| `--upstream-header-timeout` | `BYWARD_UPSTREAM_HEADER_TIMEOUT` | 5m | how long the HTTP upstream may take to send its response headers; a request that waits longer gets a JSON-RPC timeout error, and a streamed response is not limited once its headers arrive; 1s to 1h (ADR-0018 §7) |
| `--upstream-credential-file` | `BYWARD_UPSTREAM_CREDENTIAL_FILE` or `BYWARD_UPSTREAM_CREDENTIAL` | — | HTTP upstream: a header value the proxy sends with every upstream request, such as an API key the upstream needs from the proxy itself; never the user's or the client's token; read at start, never logged (ADR-0016 §7, docs/how-to/upstream-credential.md) |
| `--upstream-credential-header` | `BYWARD_UPSTREAM_CREDENTIAL_HEADER` | Authorization | the header that carries upstream-credential; inbound copies are always removed; it never shares a header with the identity assertion, so with Authorization here set assertion-header to another header (ADR-0016 §7) |
| `--upstream-strip-headers` | `BYWARD_UPSTREAM_STRIP_HEADERS` | — | HTTP upstream: comma-separated request headers removed before every upstream request, besides the built-in ones, compared in any case with _ read as -: the headers an upstream takes its settings or credentials from, such as x-argocd-base-url; exact names only, so list a family such as X-Atlassian-*-Url name by name; MCP's own headers are refused (docs/how-to/harden-a-deployment.md) |
| `--upstream-tls-client-cert-file` | `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE` | — | HTTP upstream: a PEM file with the client certificate the proxy presents to an upstream that requires one (mTLS), then any intermediates, then its unencrypted private key, with no permission for its group or others; needs an https upstream-url; a replaced file is presented from the next connection on, with no restart (docs/how-to/upstream-mtls.md) |
| `--upstream-tls-ca-file` | `BYWARD_UPSTREAM_TLS_CA_FILE` | — | HTTP upstream: an absolute path to a PEM bundle of the CA certificates the upstream's certificate must chain to, such as a private CA's; they replace the system roots for this upstream alone; needs an https upstream-url; read at start (docs/how-to/upstream-mtls.md) *(path)* |

## Upstream: stdio

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--upstream-command` | `BYWARD_UPSTREAM_COMMAND` | — | stdio upstream: the command as a JSON array, e.g. ["/usr/local/bin/server","--flag"], never run through a shell; or give it after -- on the command line (docs/how-to/stdio-upstream.md) |
| `--upstream-env-file` | `BYWARD_UPSTREAM_ENV_FILE` | — | stdio upstream: KEY=VALUE lines set in the environment of each upstream process, besides the inherited PATH, HOME, USER, LOGNAME, TMPDIR, TZ, LANG, LC_ALL, LC_CTYPE and LC_MESSAGES (ADR-0016 §6); values are never logged |
| `--stdio-max-processes` | `BYWARD_STDIO_MAX_PROCESSES` | 64 | stdio upstream: most upstream processes alive at once; when full, the least recently used idle one is stopped (ADR-0003 §5) |
| `--stdio-max-processes-per-user` | `BYWARD_STDIO_MAX_PROCESSES_PER_USER` | 8 | stdio upstream: most upstream processes one user has alive at once; when full, that user's least recently used idle one is stopped |
| `--stdio-max-processes-per-resource` | `BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE` | — | stdio upstream: most upstream processes of this protected resource alive at once, all its upstreams' together in a gateway resource, where it is the resource's key; at most stdio-max-processes; when full, the resource's least recently used idle one is stopped; unset, the resource is capped by stdio-max-processes alone (ADR-0035 §7, ADR-0036 §14) |
| `--stdio-stream-idle-timeout` | `BYWARD_STDIO_STREAM_IDLE_TIMEOUT` | 10m | stdio upstream: a process kept busy only by open streams (a legacy GET stream, a subscriptions/listen) that has had no traffic for this long can be stopped when a process cap is full; 0 keeps such processes however long they are quiet, otherwise at least 1m |
| `--stdio-request-timeout` | `BYWARD_STDIO_REQUEST_TIMEOUT` | 5m | stdio upstream: how long the upstream process may take to read a request and send the first message of its answer; a request that waits longer gets a JSON-RPC timeout error, as with upstream-header-timeout, and an answer already streaming is not limited; a process that has read only a part of the message by then is stopped; the wait for the answer to a subscription (subscriptions/listen) and the legacy GET stream are not timed; 1s to 1h (ADR-0018 §7) |
| `--stdio-isolation` | `BYWARD_STDIO_ISOLATION` | auto | stdio upstream: confine each upstream process with Landlock, so it reaches only its own session directory, the system's read-only paths and BYWARD_STDIO_ISOLATION_PATHS, never another user's process or byward's keys, store and secrets: auto isolates where the kernel has Landlock and warns on every start where it has not; on refuses to start without it; off does not isolate (ADR-0003, docs/how-to/stdio-upstream.md) |
| `--stdio-isolation-file-metadata` | `BYWARD_STDIO_ISOLATION_FILE_METADATA` | refuse | stdio upstream, with isolation: whether an upstream process may change the mode, owner, times and extended attributes of files: refuse answers every such change with "operation not permitted", in its own session directory too, which breaks git init and clone, python -m venv and npx or uvx that install at start; allow lets it, and then it can also make byward's key and secret files readable, or unreadable, to other users of the machine, though it cannot read them itself: a warning at every start (ADR-0003, docs/how-to/stdio-upstream.md) |
| `--stdio-isolation-paths` | `BYWARD_STDIO_ISOLATION_PATHS` | — | stdio upstream, with isolation: comma-separated absolute paths an upstream process may also read and execute, each with :rw to let it write there too, such as /ms-playwright,/dev/shm:rw; each must exist at startup, and none may hold or sit inside byward's keys, store, secret files or temporary directory |

## Identity to the upstream

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--assertion-keys-dir` | `BYWARD_ASSERTION_KEYS_DIR` | — | directory of the identity assertion's signing keys, an absolute path: PEM ECDSA P-256 files, each name the key ID; the key whose ID sorts last signs; needed with an HTTP upstream; default: assertion-keys in the data directory (docs/how-to/identity-assertion.md) *(path)* |
| `--assertion-header` | `BYWARD_ASSERTION_HEADER` | Authorization | request header that carries the identity assertion to the HTTP upstream, as Bearer <JWT>; inbound copies are always removed (ADR-0016 §2) |
| `--identity-headers` | `BYWARD_IDENTITY_HEADERS` | false | also send the HTTP upstream the user in plain headers (X-Byward-Subject, X-Byward-Client-Id, X-Byward-Principal-Type, and X-Byward-Roles, -Groups, -Email, -Email-Verified, -Name for the assertion's claims), percent-encoded; safe only when the upstream is reachable through this proxy alone (ADR-0016 §5, docs/how-to/plain-identity-headers.md) |
| `--assertion-claims` | `BYWARD_ASSERTION_CLAIMS` | roles | comma-separated optional claims in the identity assertion: roles, groups, email, name; or none (ADR-0016 §1, docs/reference/identity-assertion.md) |
| `--assertion-unverified-email` | `BYWARD_ASSERTION_UNVERIFIED_EMAIL` | false | with email in BYWARD_ASSERTION_CLAIMS: also assert an email the IdP has not verified (Entra never verifies one), marked email_verified false; never authorize on it (docs/how-to/identity-assertion.md) |

## Downstream tokens (On-Behalf-Of)

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--obo-scopes` | `BYWARD_OBO_SCOPES` | — | On-Behalf-Of: space-separated scopes of one downstream API; with entra, its scope URIs, e.g. https://graph.microsoft.com/User.Read, and setting them turns On-Behalf-Of on; with an oidc IdP, plain scope names for the token exchange BYWARD_OBO_AUDIENCE turns on (Keycloak: the client scope that adds the audience). The HTTP upstream then gets a downstream token in BYWARD_OBO_HEADER on every request, a stdio upstream on its token socket (BYWARD_DOWNSTREAM_TOKEN_SOCKET) (ADR-0017, ADR-0033, docs/how-to/downstream-apis.md) |
| `--obo-audience` | `BYWARD_OBO_AUDIENCE` | — | with an oidc IdP: the downstream API as the IdP names it (a Keycloak client ID, an Auth0 API identifier); setting it turns on the RFC 8693 token exchange by byward's sign-in client, or by BYWARD_OBO_CLIENT_ID, for a downstream token delivered as with On-Behalf-Of; refused with entra, google and okta (ADR-0033, docs/how-to/downstream-apis.md) |
| `--obo-client-id` | `BYWARD_OBO_CLIENT_ID` | — | with BYWARD_OBO_AUDIENCE: the client ID of the exchange client, when the token exchange is not made by the sign-in client; Auth0 requires it, a Custom API client; give BYWARD_OBO_CLIENT_SECRET_FILE or BYWARD_OBO_CLIENT_KEY_FILE with it; refused with entra (ADR-0033, docs/how-to/auth0.md) |
| `--obo-client-secret-file` | `BYWARD_OBO_CLIENT_SECRET_FILE` or `BYWARD_OBO_CLIENT_SECRET` | — | with BYWARD_OBO_CLIENT_ID: the exchange client's secret, sent in the token request's body (client_secret_post); give this or BYWARD_OBO_CLIENT_KEY_FILE; refused with entra |
| `--obo-client-key-file` | `BYWARD_OBO_CLIENT_KEY_FILE` | — | with BYWARD_OBO_CLIENT_ID, instead of BYWARD_OBO_CLIENT_SECRET_FILE: a PEM private key (RSA of 2048 bits or more, or EC P-256) for the exchange client's private_key_jwt; refused with entra |
| `--obo-client-key-alg` | `BYWARD_OBO_CLIENT_KEY_ALG` | — | with BYWARD_OBO_CLIENT_KEY_FILE: the exchange client's assertion signing algorithm, PS256 or RS256 for an RSA key, ES256 for an EC P-256 key; default PS256 for RSA, ES256 for EC |
| `--obo-client-key-id` | `BYWARD_OBO_CLIENT_KEY_ID` | — | with BYWARD_OBO_CLIENT_KEY_FILE: the key ID (kid) the IdP registered for it on the exchange client |
| `--obo-header` | `BYWARD_OBO_HEADER` | X-Byward-Downstream-Token | On-Behalf-Of: request header that carries the downstream API token to the HTTP upstream, as Bearer <token>, or the token alone with BYWARD_OBO_HEADER_VALUE=bare; inbound copies are always removed (ADR-0017 §3); not for a stdio upstream |
| `--obo-header-value` | `BYWARD_OBO_HEADER_VALUE` | bearer | On-Behalf-Of: the form of the downstream token in BYWARD_OBO_HEADER: bearer, Bearer <token>; or bare, the token alone, for an upstream that adds Bearer itself, such as argocd-mcp's x-argocd-api-token or mcp-grafana's X-Grafana-Service-Account-Token; the identity assertion keeps Bearer <JWT>; not for a stdio upstream (docs/how-to/downstream-apis.md) |

## Sealing keys and store

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--data-dir` | `BYWARD_DATA_DIR` | /var/lib/byward | data directory, an absolute path; the keys, clients and store settings default to paths in it (ADR-0007 §6, docs/how-to/state.md) *(path)* |
| `--keys-dir` | `BYWARD_KEYS_DIR` | — | directory of sealing keys, an absolute path; each file is one key, its name the key ID; default: keys in the data directory (docs/how-to/sealing-keys.md) *(path)* |
| `--store-dir` | `BYWARD_STORE_DIR` | — | state directory of the SQLite store, an absolute path, created with mode 0700; the directory to back up; default: state in the data directory (ADR-0007, docs/how-to/state.md) *(path)* |
| `--store-postgres-dsn-file` | `BYWARD_STORE_POSTGRES_DSN_FILE` or `BYWARD_STORE_POSTGRES_DSN` | — | the PostgreSQL store, for more than one replica of an HTTP upstream: a file holding the connection string (a URL or key=value pairs, pool settings such as pool_max_conns included); setting it selects PostgreSQL 15 or later instead of SQLite; sslmode=verify-full is required outside --dev; never logged (ADR-0007, docs/how-to/postgres.md) |
| `--oauth-rate-limit-store-timeout` | `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` | 200ms | with BYWARD_STORE_POSTGRES_DSN_FILE: how long a request waits for the shared rate-limit count, the wait for a pooled connection included, before this replica applies its own budget alone; 10ms to 2s; refused with the SQLite store (docs/reference/rate-limits.md#several-replicas) |
| `--store-counter-file` | `BYWARD_STORE_COUNTER_FILE` | — | restore-detection counter file, an absolute path outside the state directory and its backups; default: store-writes next to the keys directory (ADR-0007 §9) *(path)* |

## Operations

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--log-format` | `BYWARD_LOG_FORMAT` | json | log format: json or text |
| `--trusted-proxies` | `BYWARD_TRUSTED_PROXIES` | — | comma-separated CIDRs or addresses of reverse proxies whose X-Forwarded-For is trusted for the client address (ADR-0018 §6); empty trusts none; an entry with an IPv6 zone, or inside link-local fe80::/10, is refused: such an address names a host only together with an interface; 0.0.0.0/0 or ::/0, which trusts every client of its family to choose its own address, is a warning |
| `--oauth-rate-limits` | `BYWARD_OAUTH_RATE_LIMITS` | — | per-minute limits per client address on OAuth endpoints, e.g. authorize=60,token=120 (ADR-0018 §8); unset endpoints keep their defaults |
| `--audit-mcp-methods` | `BYWARD_AUDIT_MCP_METHODS` | all | which MCP requests the audit stream records as mcp_request_handled, one record each once it is answered, with who sent it, its method and the tool, prompt or resource it names, never its arguments: all; none; or comma-separated methods, such as tools/call,resources/read, compared exactly. A gateway resource and a stdio upstream go by the method in the body; a direct HTTP upstream by the client's Mcp-Method header, which a 2025-11-25 client doesn't send and any client can falsify, so a list can miss its requests: keep all where the audit must be complete (docs/reference/observability.md) |
| `--internal-listen` | `BYWARD_INTERNAL_LISTEN` | 127.0.0.1:9090 | address of the internal listener for /metrics, /livez and /readyz (ADR-0018 §10), as host:port, a host name of letters, digits, - . and _ only; empty turns it off |
| `--refresh-grace` | `BYWARD_REFRESH_GRACE` | 30s | how long a just-rotated refresh token is still accepted, for a client retrying a lost response; 0s to 60s (ADR-0006 §4) |
| `--access-token-lifetime` | `BYWARD_ACCESS_TOKEN_LIFETIME` | 1h | how long an access token lasts; 5m to 1h, in whole minutes; a token issued before a change keeps its own expiry, and a revocation refuses it until then; raising it shows the consent page again to users with a remembered consent for a client without refresh (ADR-0006 §3, §5) |
| `--refresh-token-lifetime` | `BYWARD_REFRESH_TOKEN_LIFETIME` | 720h | how long a grant, and so its refresh tokens, lasts at most; 1h to 2136h (89 days, so it ends inside a dynamically registered client's registration), in whole minutes; the consent page shows it, and raising it shows the page again to users with a remembered consent; an existing grant keeps the lifetime it was given (ADR-0006 §5) |
| `--refresh-token-idle-lifetime` | `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME` | 336h | how long a refresh token lasts unused; from the access-token lifetime to the refresh-token lifetime, in whole minutes; an existing refresh token keeps its expiry, and a new value applies from its next rotation (ADR-0006 §5) |

## Consent page

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--operator-name` | `BYWARD_OPERATOR_NAME` | — | who runs this proxy, shown on the consent page, e.g. Contoso IT |
| `--scope-description` | `BYWARD_SCOPE_DESCRIPTION` | — | what the scope lets an app do, in plain words for the consent page, e.g. Read and query your team's dashboards |

## Development and trying it out

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--insecure-no-auth` | `BYWARD_INSECURE_NO_AUTH` | false | no authentication at all, for trying the proxy out and for tests; loopback only (ADR-0027) |
| `--dev` | `BYWARD_DEV` | false | development mode: enables the relaxations it logs at startup |

## Resources file

Served for HTTP and stdio resources, On-Behalf-Of, the token exchange and gate rules per resource included; `doctor` checks each resource (ADR-0035).

`--resources-file` names a JSON file of several protected resources, each its own MCP endpoint and upstream. Beside it,
`--public-url` is the origin only, and every setting in the table below comes from the file, never a flag or variable.
A resource's key it leaves out takes the setting's default, never another resource's value. Lists are JSON arrays,
`""` and `null` are refused, and a secret comes from its `-file` key, a path relative to the file's directory or
absolute, or, where the table lists one, its `-env` key, the name of an environment variable holding it; exactly one
of the two, and never the secret itself (ADR-0036 §2). Errors name the file, the resource and the key, such as `--resources-file: resource graph: upstream-url`.
Its JSON Schema, generated from the registry, is [resources-file.schema.json](resources-file.schema.json).
The file may hold `//` and `/* */` comments, trailing commas and a top-level `"$schema"` string for an editor, which
byward does not read (ADR-0036 §9). A file that does not parse is refused by line and column, never with its text.

```json
{"resources": [
  {"name": "graph", "path": "/graph/mcp", "upstream-url": "http://graph:9000/mcp", "upstream-credential-file": "graph.key"},
  {"name": "tools", "path": "/tools", "upstream-command": ["/usr/local/bin/tools", "--stdio"]}
]}
```

A resource with `upstreams` is in gateway mode (ADR-0036): it keeps the keys marked *resource* below, and each
upstream, of 1 to 32, has its own `name` and the keys marked *upstream*; a key at the other level is refused.
An upstream is HTTP or stdio, and speaks MCP 2026-07-28 or 2025-11-25; `tools-view` takes only `merged`, the default.
`stdio-max-processes-per-resource` caps the processes of all the resource's stdio upstreams together, and a gateway's
stdio upstreams may not outnumber `--stdio-max-processes-per-user`, nor the resource's `stdio-max-processes-per-resource`, as a user holds a process for each (ADR-0036 §14).

Tool permissions (ADR-0036 §4, §24): the file's top-level `callers` names caller sets, each with `roles` and
`groups` (any one value of a kind matches; every kind a set gives must match), each value checked as the access
gate's: with Entra, group object IDs and app role values, so a group's display name is refused. A gateway upstream's `tools`, `prompts`
and `resources` are rule lists, `[{"callers": [...], "allow": [...]}]`, by the upstream's own names or `*`; a tools
rule may also allow the upstream's `toolsets`. Once an upstream has any rule, every tool, prompt and resource of it that
no rule allows the caller is hidden: missing from lists, and a call to it answers as an unknown name. The rules need
authentication. Access tokens carry the roles and groups the caller sets name, so a change at the IdP, an addition or a
removal, takes effect at the user's next refresh, within one access-token lifetime; `byward revoke-user` ends it within seconds.

App-only callers (ADR-0036 §7, with the `app-tokens` setting `entra`): a caller set of `app-roles`, narrowed by
`app-client-ids` if given, names app-only callers; `app-roles` is required. A gateway resource admits the sets its
`gate-app-callers` names, and its rules may name them too; every other resource answers an app-only token 403. An
upstream with On-Behalf-Of is hidden from app-only callers. The `app-roles` and `app-client-ids` settings are
refused beside the file.

```json
{"callers": {"admins": {"roles": ["Tools.Admin"]}, "staff": {"groups": ["00000000-0000-0000-0000-000000000001"]}},
 "resources": [
  {"name": "tools", "path": "/mcp", "upstreams": [
    {"name": "files", "upstream-url": "http://files:9000/mcp",
     "toolsets": {"read": ["list", "get"]},
     "tools": [{"callers": ["staff"], "toolsets": ["read"]}, {"callers": ["admins"], "allow": ["*"]}],
     "resources": [{"callers": ["admins", "staff"], "allow": ["*"]}]}
  ]}
]}
```

```json
{"resources": [
  {"name": "tools", "path": "/mcp", "upstreams": [
    {"name": "weather", "upstream-url": "http://weather:9000/mcp"},
    {"name": "files", "upstream-url": "http://files:9000/mcp", "assertion-claims": ["email"]}
  ]}
]}
```

| Key | Setting | Level | Default |
|---|---|---|---|
| `name` | — | both | required: a resource's 1 to 32 characters a to z, 0 to 9 and -, unique; an upstream's 1 to 64, single hyphens, none first or last, unique in its resource |
| `path` | — | resource | required: absolute, no trailing slash, unique, not under /.well-known, /authorize, /consent, /assets, /callback, /token, /revoke, /register, /metrics, /livez, /readyz, /doctor |
| `upstreams` | — | resource | a gateway resource's upstreams |
| `tools-view` | — | resource | `merged`, in a gateway resource |
| `gate-app-callers` | — | resource | none: a gateway resource's app-only caller sets, above |
| `merged-addons` | — | resource | none; `["groups"]` serves tool groups to a client that opts in (preview), in a gateway resource |
| `toolsets`, `tools`, `prompts`, `resources` | — | upstream | a gateway upstream's tool permissions, below |
| `upstream-url` | [`--upstream-url`](#upstream-http) | upstream | — |
| `upstream-header-timeout` | [`--upstream-header-timeout`](#upstream-http) | upstream | 5m |
| `upstream-credential-file` | [`--upstream-credential`](#upstream-http) | upstream | — |
| `upstream-credential-env` | [`--upstream-credential`](#upstream-http) | upstream | — |
| `upstream-credential-header` | [`--upstream-credential-header`](#upstream-http) | upstream | Authorization |
| `upstream-strip-headers` | [`--upstream-strip-headers`](#upstream-http) | upstream | — |
| `upstream-tls-client-cert-file` | [`--upstream-tls-client-cert`](#upstream-http) | upstream | — |
| `upstream-tls-ca-file` | [`--upstream-tls-ca-file`](#upstream-http) | upstream | — |
| `upstream-command` | [`--upstream-command`](#upstream-stdio) | upstream | — |
| `upstream-env-file` | [`--upstream-env`](#upstream-stdio) | upstream | — |
| `stdio-max-processes-per-resource` | [`--stdio-max-processes-per-resource`](#upstream-stdio) | resource | — |
| `stdio-stream-idle-timeout` | [`--stdio-stream-idle-timeout`](#upstream-stdio) | upstream | 10m |
| `stdio-request-timeout` | [`--stdio-request-timeout`](#upstream-stdio) | upstream | 5m |
| `stdio-isolation` | [`--stdio-isolation`](#upstream-stdio) | upstream | auto |
| `stdio-isolation-file-metadata` | [`--stdio-isolation-file-metadata`](#upstream-stdio) | upstream | refuse |
| `stdio-isolation-paths` | [`--stdio-isolation-paths`](#upstream-stdio) | upstream | — |
| `scope` | [`--scope`](#endpoint) | resource | mcp |
| `resource-name` | [`--resource-name`](#endpoint) | resource | — |
| `resource-documentation` | [`--resource-documentation`](#endpoint) | resource | — |
| `assertion-header` | [`--assertion-header`](#identity-to-the-upstream) | upstream | Authorization |
| `identity-headers` | [`--identity-headers`](#identity-to-the-upstream) | upstream | false |
| `obo-scopes` | [`--obo-scopes`](#downstream-tokens-on-behalf-of) | upstream | — |
| `obo-audience` | [`--obo-audience`](#downstream-tokens-on-behalf-of) | upstream | — |
| `obo-header` | [`--obo-header`](#downstream-tokens-on-behalf-of) | upstream | X-Byward-Downstream-Token |
| `obo-header-value` | [`--obo-header-value`](#downstream-tokens-on-behalf-of) | upstream | bearer |
| `assertion-claims` | [`--assertion-claims`](#identity-to-the-upstream) | upstream | roles |
| `assertion-unverified-email` | [`--assertion-unverified-email`](#identity-to-the-upstream) | upstream | false |
| `gate-tenants` | [`--gate-tenants`](#access-gate) | resource | — |
| `gate-roles` | [`--gate-roles`](#access-gate) | resource | — |
| `gate-groups` | [`--gate-groups`](#access-gate) | resource | — |
| `gate-email-domains` | [`--gate-email-domains`](#access-gate) | resource | — |
| `gate-hosted-domains` | [`--gate-hosted-domains`](#access-gate) | resource | — |
| `scope-description` | [`--scope-description`](#consent-page) | resource | — |

## Actions, commands and exit codes

Actions: `--version [--json]`, `--print-config`, `--help` ([proxy actions](commands.md#proxy-actions)).
Commands: [commands reference](commands.md).

Exit codes: 0 success, 1 runtime error, 2 configuration error; `doctor` adds 4, 8 and 12.

## Other environment variables

These are not settings, so `--print-config` does not show them.

| Variable | Read or set by | Meaning |
|---|---|---|
| `OTEL_*` | the proxy, through the OpenTelemetry SDK | traces, off unless `OTEL_TRACES_EXPORTER` is set ([observability](observability.md)) |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | the proxy, through Go | the CAs it trusts for outbound TLS: the IdP, the upstream, an MCP client's CIMD document and `jwks_uri`, and the PostgreSQL store when its DSN has no `sslrootcert` ([private CA](../how-to/private-ca.md)) |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | the proxy, through Go | the environment proxy: the relay to an HTTP upstream, IdP calls, doctor's self-probe and trace export go through it ([doctor](commands.md#checks) names it) |
| `BYWARD_SUBJECT`, `BYWARD_ISSUER`, `BYWARD_PRINCIPAL_TYPE` | set by the proxy for a stdio upstream process | who the process acts for ([stdio upstream](../how-to/stdio-upstream.md)) |
| `BYWARD_DOWNSTREAM_TOKEN_SOCKET` | set by the proxy for a stdio upstream process, read by `byward downstream-token` | the token socket the process asks for its user's downstream token |
