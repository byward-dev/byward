# Outbound connections reference

Every connection byward opens, what it is for and what guards it (ASVS 5.0.0 13.1.1). The
connections it accepts are in [HTTP endpoints](endpoints.md). byward has no telemetry and no update
check.

**Three shared clients** carry most of them:

- **The IdP client** (`internal/idp/fetch.go`): a 5 s timeout, no redirects, bodies of at most
  64 KiB, GETs sent with `Cache-Control: no-cache` and retried twice, only on a transient failure,
  token requests never retried. It uses the environment proxy (`HTTPS_PROXY`). The IdP is the operator's, so it is not behind the SSRF
  guard: a self-hosted IdP on a private address works.
- **The SSRF guard** (`internal/ssrfguard`), for every URL a client supplies: `https` on port 443
  only, public addresses only, checked when the connection is dialled (after DNS, so a rebinding
  name cannot slip through), no redirects, no environment proxy, TLS 1.2 or later, and 5 s each for
  the dial, the TLS handshake and the response headers.
- **The relay** (`internal/upstream/relay`), for the HTTP upstream (below).

Every TLS connection verifies the server against the system's trust store, or for PostgreSQL the
connection string's `sslrootcert` and for OTLP the SDK's certificate setting; add a private CA with
`SSL_CERT_FILE` or `SSL_CERT_DIR` ([private CA](../how-to/private-ca.md)). byward pins no
certificate.

| Destination | Configured by | When | Protocol | byward's credential | Guards |
|---|---|---|---|---|---|
| Entra discovery and JWKS | The fixed authority `https://login.microsoftonline.com` and `BYWARD_ENTRA_TENANT`; never an arbitrary URL | Discovery at first use, then cached; the JWKS again for an unknown key ID, and at its next use once it is an hour old, at most once a minute for both. If that fails, the keys byward has are used until a day after they were loaded | HTTPS | None | The IdP client; the discovery's issuer must be the tenant's (`internal/idp/entra/entra.go`) |
| Entra token endpoint | As above | Each sign-in (code exchange) and each refresh | HTTPS | One of a certificate (`private_key_jwt`), a federated token file (read again at each request) or a client secret ([certificate](../how-to/entra-certificate.md)) | The IdP client, never retried |
| Entra On-Behalf-Of, at the user's own tenant | `BYWARD_OBO_SCOPES`; the tenant from the user key, a GUID, on the fixed authority | Each MCP request that needs a downstream token, unless one is cached | HTTPS | As the token endpoint | The IdP client; 30 s per exchange (`internal/downstream`) |
| OIDC discovery and JWKS | `BYWARD_OIDC_ISSUER`; the JWKS at the `jwks_uri` its discovery document names | As for Entra; the JWKS also at its next use once the discovery document names another URL for it; the discovery document again before a load of the JWKS, and at its next use once it is an hour old, at most once a minute and with one try | HTTPS; `http` only with `--dev` and a loopback issuer | None | The IdP client; the discovery's `issuer` must match exactly; every endpoint `https`, without user information or a fragment (`internal/idp/oidc/oidc.go`) |
| OIDC token endpoint, and RFC 8693 token exchange there | The discovery document; the exchange with `BYWARD_OBO_AUDIENCE` | Each sign-in and refresh; the exchange as On-Behalf-Of | As discovery | A client secret or `private_key_jwt`; the exchange may use its own client (`BYWARD_OBO_CLIENT_ID`) | The IdP client, never retried; 30 s per exchange |
| The HTTP upstream | `BYWARD_UPSTREAM_URL` | Each MCP request | HTTP or HTTPS. Plain HTTP to a public address that carries secrets is warned about at startup and by `doctor` | The identity assertion; the operator's upstream credential and a downstream token when set; never the client's token | The relay: the environment proxy; 10 s to dial and for the TLS handshake; `BYWARD_UPSTREAM_HEADER_TIMEOUT` for the response headers; no overall limit, so streams can run; a redirect becomes 502 (`internal/upstream/relay/relay.go`) |
| A client's CIMD document | The client: its `client_id` URL, when `BYWARD_CIMD` is on | Whenever the client is looked up (`/authorize`, consent, the callback, `/token`, `/revoke`), unless cached (1 min to 24 h); a rate-limited `/authorize` uses only a held copy | HTTPS, port 443 | None | The SSRF guard; at most 5 KB within 5 s; 16 fetches in flight at most, 2 from one [site](#what-counts-as-a-site); a minute, 60 from one site for documents byward doesn't hold and, counted apart, 600 for those it holds, each of them at most every 10 s; `BYWARD_CIMD_ALLOWED_HOSTS` when set (`internal/registration/cimdregistry.go`, `fetchlimits.go`) |
| A client's `jwks_uri` | The client: its CIMD document or DCR registration | When it first authenticates with `private_key_jwt`; again for an unknown key ID, and at its next use once it is an hour old, at most once a minute for both. Clients that name the same URL, spelled the same, share its key set and that one request a minute, so a stranger who names it too can delay a client's new key by up to a minute. An hour is the longest: a CIMD client's keys are requested again once they are as old as its document may be cached, if that is less, and a DCR client's after a minute. So a key the client removes or replaces under the same key ID still verifies until then. When that request fails, a CIMD client's keys are used until they are a day old; a DCR client's are not used, and it gets 503, or 401 when the failure is definite, such as a 404 (so does a CIMD client after that day). While a limit holds the request back, the keys of both are used until they are an hour old, except a DCR client's after a request that failed, and the client then gets 503 (when the request before that one was sent and failed, a CIMD client's uses until the next is held back still pass). At most 1,000 key sets are kept; a full cache drops those of clients nobody signed in with first; one dropped is not requested again within a minute of its last request, and its clients get 503 until then | HTTPS, port 443 | None | The SSRF guard's connection; at most 64 KiB; no retry; 16 fetches in flight at most, 2 from one [site](#what-counts-as-a-site), and a minute, 60 from one site for key sets byward doesn't hold and, counted apart, 600 for those it holds, for DCR and CIMD clients together and apart from the documents' limits (`internal/registration/metadata.go`, `keysets.go`, `fetchlimits.go`) |
| PostgreSQL | `BYWARD_STORE_POSTGRES_DSN_FILE` | At startup; on store calls; the revocation sync every 5 s; the operator commands | TCP with TLS, `sslmode=verify-full` on every host; anything weaker only with `--dev` (`internal/store/postgres/dsn.go`) | The DSN's password, or what pgx reads (`.pgpass`) | Opening the store is bounded at 30 s and the first revocation sync at 10 s; each store call an OAuth endpoint makes at 5 s, after which it answers as on a store failure (#1109). Other store calls have no timeout of byward's own, so set `connect_timeout` in the DSN |
| The OTLP trace collector | `OTEL_EXPORTER_OTLP_ENDPOINT` and the other `OTEL_*` variables | Only when `OTEL_TRACES_EXPORTER` is set; batched in the background | `http/protobuf` or `grpc`, as the variables say; plain `http` is not refused | `OTEL_EXPORTER_OTLP_HEADERS` and the SDK's certificate settings | The OpenTelemetry SDK's own; a failed export is logged by its cause (`internal/tracing/exporterror.go`) |
| byward's own public URL, and the IdP | `BYWARD_PUBLIC_URL`; the IdP as above | `byward doctor` only | As configured | None for the self-probe; the real IdP credential for its credential check, which with an Entra secret or certificate asks for a Microsoft Graph token too, dropped unread; Graph itself is never called | The self-probe: 10 s per request (`internal/server/doctor.go`), redirects reported and never followed, 64 KiB (`internal/doctor/probe.go`). The IdP checks: the IdP client |
| DNS, for the upstream's host | `BYWARD_UPSTREAM_URL` | At startup, for the plain-HTTP warning; in `doctor`, for that and the identity-headers check | The system resolver | None | 2 s at startup, 10 s in `doctor` |

## What counts as a site

The fetches a client's URL brings (its CIMD document, its `jwks_uri`) are limited per site, in each
replica. A site is:

- a registrable domain: `a.example.com` and `b.example.com` are one site. A name under a shared suffix
  of the [Public Suffix List](https://publicsuffix.org/), such as `a.github.io` or `a.pages.dev`, is a
  site of its own, as its owner is someone else than its neighbour's;
- or an IP address, when the URL names one; for IPv6, its /64.

A minute's fetches may go at once; after that, they come back evenly, for 60 a minute one each second. A fetch past a limit is not sent. byward uses the document or keys it holds where it may; else the
client gets 503 with `Retry-After` at `/token` and `/revoke`, and "Try again in a minute" at `/authorize`.
A key set held back by a limit shows only there and as "client metadata unavailable" in the log, while
documents also count in `byward_cimd_fetches_total`.

**Not network connections:**

- A **stdio upstream** is a child process that speaks over pipes. What it connects to is its own.
- `byward downstream-token`, run by a stdio upstream process, reads its token from a Unix socket
  (`BYWARD_DOWNSTREAM_TOKEN_SOCKET`), mode `0600`, which answers only that process and its
  descendants ([ADR-0029](../adr/0029-stdio-downstream-token-socket.md)).
- `byward check --offline`, `byward jwks` and `byward init entra` open no connection; `init entra`
  prints Azure CLI commands and runs none.
