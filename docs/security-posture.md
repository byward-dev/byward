# Security posture

For security reviewers. What byward guarantees, what it does not, and where each claim is
enforced and tested. This page describes `main`; v0.8.0 is the latest release. Items marked
**planned** are not built yet. Terms follow [CONTEXT.md](../CONTEXT.md). To deploy it, see
[Harden a deployment](how-to/harden-a-deployment.md).

## What it is

An **auth-only** proxy in front of one **upstream** MCP server, or of several upstreams, HTTP or stdio,
from a resources file, each its own protected resource at its own path (ADR-0035). To MCP clients it acts as a
protected resource (RFC 9728) and as an OAuth 2.1 authorization server (the **broker**). It signs
users in at an **IdP** and then relays MCP traffic to the upstream
([ADR-0001](adr/0001-scope-auth-only-proxy-entra-first-class.md),
[ADR-0005](adr/0005-auth-modes-broker-only.md)). The IdP is Microsoft Entra ID (single-tenant) or any
OpenID Connect IdP ([OIDC how-to](how-to/oidc.md)), one per proxy.

**It guarantees:**

- Every MCP request carries a valid **proxy token** that the broker issued for this resource URL.
  Otherwise the request gets 401 and never reaches the upstream.
- Who may sign in at all is decided by the **access gate**. It runs at sign-in and at every
  refresh ([ADR-0015](adr/0015-access-gate.md)).
- The user approves each MCP client on a **consent** page before the IdP sign-in.
- No token the client sent is ever forwarded to the upstream.
- An HTTP upstream learns who the user is only from the **identity assertion**: a 60-second JWT
  that the proxy signs (ES256, or ML-DSA as a preview), with `aud` = that upstream, on every request. A client cannot supply
  one; every copy of its header is removed first ([ADR-0016](adr/0016-identity-propagation.md),
  [reference](reference/identity-assertion.md)). A stdio upstream gets the user in its process
  environment instead. Its roles and groups are as of the last sign-in or refresh: at most one
  hour old.
- Plain identity headers (`X-Byward-*`) are off by default. When an operator turns them on, they
  carry the same values as the assertion, and a client's copies are always removed, also while
  they are off. They are safe only when the upstream is reachable through the proxy alone; the
  proxy cannot enforce that, and `doctor` only hints at it
  ([plain identity headers](how-to/plain-identity-headers.md)).
- The proxy's own Entra credential is exactly one of a certificate (recommended, ADR-0012 §5: an
  RSA key of 2048 bits or more that never leaves the proxy, `PS256` with `x5t#S256`), a federated
  token file or a client secret, each from a file the secret-file check guards; a certificate's end
  date is checked at startup and by `doctor` ([certificate how-to](how-to/entra-certificate.md)).
- An HTTP upstream that needs the proxy's own credential, such as an API key, gets the operator's
  value from a secret file, in a header the assertion does not use. A client cannot supply it, byward
  never sends it to a client, and it is never logged ([upstream credential](how-to/upstream-credential.md)).
- With On-Behalf-Of on, an HTTP upstream also gets a token for one configured downstream API, such
  as Microsoft Graph, exchanged for the user's stored Entra token; with an OIDC IdP such as Keycloak,
  by an RFC 8693 token exchange of the user's stored access token, never `resource`, the ID token or
  the client's token, and an answer without a known lifetime is refused
  (ADR-0033). It travels in its own header,
  which a client can never supply, and is never stored or logged
  ([ADR-0017](adr/0017-delegation-obo.md), [how-to](how-to/downstream-apis.md)). A stdio process
  asks its own token socket for it instead: the socket answers only that process and its
  descendants, for the user it serves, and the token is never in its environment or any file. On a
  host whose ptrace restriction is off, another user's process could still read it from memory
  (see the stdio row under [Threat model](#threat-model)).

**It does not:**

- **Authorize tools or resources in direct mode.** A direct resource has no per-tool rules and no
  `tools/list` filtering: every user who passes the gate can call everything the upstream offers
  ([ADR-0015](adr/0015-access-gate.md) §6). In gateway mode, optional tool permissions allow or hide
  whole tools, prompts and resources per caller set ([ADR-0036](adr/0036-resource-modes.md) §4); they
  never look at a call's arguments.
- **Inspect content.** MCP bodies are relayed byte for byte and never parsed. Prompt injection and
  tool poisoning are out of scope.
- **Verify the assertion for the upstream.** The upstream must check the signature, `aud` and `exp`
  itself. An upstream reachable other than through the proxy, that skips this, trusts whoever
  calls it.
- **Rate-limit MCP traffic.** Only the OAuth endpoints are rate-limited. MCP requests are only
  [capped in flight](reference/rate-limits.md#mcp-in-flight-caps).
- **Choose where TLS ends.** At your ingress or reverse proxy, or at byward with your certificate
  (`BYWARD_TLS_CERT_FILE`, see the threat model below; [ADR-0019](adr/0019-packaging.md) §9 as
  amended). byward never obtains a certificate itself.

## Threat model

| Threat | Protection | Where |
|---|---|---|
| Unauthenticated caller reaches the upstream | Every request to the MCP route passes the token guard. Tokens are read from `Authorization: Bearer` only. Methods other than GET, POST and DELETE get 405, and other paths never reach the upstream. | `internal/resource/resource.go` (Guard), `internal/server/server.go` (Handler, mcpMethods) |
| Another user's token, or a forged or altered one | Sealed tokens are AES-256-GCM. The resource URL and the token type are bound as associated data, and the token carries `exp`. Every failure looks the same (`invalid_token`). | `internal/token/token.go`, `internal/token/validator.go` |
| A malicious MCP client or app, or a confused deputy | Each client sees a consent page before the IdP sign-in. Only static clients and trusted CIMD hosts are remembered, for 30 days per user, client, redirect URI and resource; domain CIMD hosts and DCR clients are asked every time (see **Remembered consent** under [Token model](#token-model)). Redirect URIs match exactly, except the port on loopback, and are checked again at `/token`. A redirect URI's host is ASCII (an internationalized name in its `xn--` form) and its port 1 to 65535, as in the URL settings, so the consent page names the one host every browser goes to (#707). PKCE S256 is required. A code is single-use and bound to its client. | `internal/broker/consent.go`, `internal/registration/redirect.go`, `internal/broker/token.go` |
| Token theft | Access tokens last 1 h. Refresh tokens rotate on every use, and reuse after the 30 s grace revokes the grant. A refresh token works only for the client it was issued to. Clients can revoke with `/revoke` (RFC 7009). | `internal/broker/refresh.go`, `internal/broker/revoke.go` |
| CSRF or clickjacking on consent | The answer needs exactly one `Origin` equal to the public origin; a missing or `null` Origin is refused. `Sec-Fetch-Site` must be `same-origin` when the browser sends it. A `__Host-` binding cookie and a sealed flow that expires after 10 min are required. Allow is refused within 1 s of showing the page. Every page sends CSP `frame-ancestors 'none'`, `X-Frame-Options: DENY` and `script-src 'none'`. | `internal/broker/consent.go`, `internal/broker/page.go` |
| A browser downgraded to http on the sign-in and consent pages (SSL stripping) | With an `https` public URL, every answer of the public listener carries `Strict-Transport-Security: max-age=31536000`, whether TLS ends at byward or at an ingress. It is decided from `BYWARD_PUBLIC_URL` alone, never from the request (`r.TLS`, `X-Forwarded-Proto`). There is no `includeSubDomains` or `preload`, since byward does not own the parent domain. An upstream's own `Strict-Transport-Security` is dropped, so the proxy's is the one browsers keep (RFC 6797 §8.1). None over an `http` public URL (`--dev`), and none on the internal listener. | `internal/server/hsts.go`, `internal/upstream/relay/relay.go` |
| A shared cache or the browser keeps an MCP answer | Every answer of the MCP endpoint carries `Cache-Control: no-store`: the upstream's answers and streams, for both upstream kinds, and every refusal byward writes there, from the Host check's 421 to the relay's 502 or 504. An HTTP upstream's own `Cache-Control`, `Expires`, `Pragma`, `CDN-Cache-Control` and `Surrogate-Control` are dropped, so no cache reads another directive (#811). | `internal/server/nostore.go`, `internal/upstream/relay/relay.go`, `internal/origin/origin.go` |
| Eavesdropping on the hop from the ingress to the proxy | That hop carries bearer tokens. Either keep it private, or have byward terminate TLS with the operator's certificate (`BYWARD_TLS_CERT_FILE`, `BYWARD_TLS_KEY_FILE`). TLS 1.2 or later. The key file passes the secret-file permission check. A replaced pair is served from the next handshake, never one that does not load, match or validate, and no certificate in the chain may be expired or not yet valid. Startup refuses a pair it cannot serve, and an `http` public URL with TLS on. It warns 30 days before the chain's first expiry and when the certificate covers none of the proxy's hosts; `doctor` reports the files on disk. The issuer, cookies and HSTS still come from `BYWARD_PUBLIC_URL` alone. No ACME. An ingress that does not verify the certificate gets encryption without authentication ([Serve TLS at the proxy](how-to/tls.md)). | `internal/servingcert`, `internal/server/wire_tls.go`, `internal/config/config_tls.go` |
| DNS rebinding and cross-site requests to the MCP endpoint | `Host` is checked against an allowlist on the public listener (421), and on the internal listener only IP addresses, `localhost` and listed names pass (421). `Origin` on the MCP endpoint is checked against an exact list (403). Both checks run before authentication. | `internal/origin/origin.go` |
| SSRF | Client-supplied URLs (CIMD documents, and the `jwks_uri` of CIMD and DCR clients) are fetched only through the SSRF guard: `https` on port 443, public addresses only, checked when the connection is dialled (after DNS resolution, so a rebinding name cannot slip through), no redirects, no environment proxy; a CIMD document of at most 5 KB within 5 s, a key set of at most 64 KiB, and 5 s each for the dial, the TLS handshake and the response headers ([outbound connections](reference/outbound-connections.md), [ADR-0008](adr/0008-client-registration.md) §4). Static clients have no `jwks_uri`. Entra endpoints are built from the fixed `https://login.microsoftonline.com` authority and the configured tenant. An OIDC IdP's endpoints come from the discovery document of the configured issuer, whose `issuer` must match exactly; the issuer and every endpoint must be `https` outside `--dev`. The IdP is the operator's, so it is reached directly, not through the SSRF guard: a self-hosted IdP on a private address works. The IdP fetcher follows no redirects, bounds bodies and times out after 5 s. Every outbound TLS connection, the guard's included, trusts Go's system roots, which take any CA the operator adds through `SSL_CERT_FILE` or `SSL_CERT_DIR` ([private CA](how-to/private-ca.md)). | `internal/ssrfguard`, `internal/server/wire.go`, `internal/idp/fetch.go`, `internal/idp/entra/entra.go` |
| Abuse of OAuth endpoints | Per-address token buckets apply on `/authorize`, `/consent`, `/callback/{idp}`, `/token`, `/revoke` and `/register`, with IPv6 grouped by /64. With the PostgreSQL store the budgets are shared by the replicas; a store slower than `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` leaves each replica its own full budget, never no limit, and its table is bounded by the replicas' own tables ([several replicas](reference/rate-limits.md#several-replicas)). Open registration has its own controls (**Dynamic client registration** under [Token model](#token-model)). Request bodies are bounded. Every `http.Server` timeout is set. | `internal/ratelimit`, `internal/store/postgres/ratelimit.go`, `internal/broker/register.go`, `internal/server/run.go` |
| Eavesdropping on the hop to an HTTP upstream | The proxy accepts an `http` upstream, so a deployment on a private network needs no certificate. Startup and `byward doctor` warn when the upstream is `http` at a public address (`check --offline` when it is given as one), and name the secrets that would travel in clear (the identity assertion, the upstream credential, an On-Behalf-Of token). A private address is not checked further: the operator keeps the hop private ([Harden a deployment](how-to/harden-a-deployment.md#protect-the-upstream-hop)). An upstream redirect is answered with 502, never passed to the MCP client, so a client is not sent to the upstream's own address. `doctor` names an environment HTTP proxy the hop goes through. | `internal/server/upstreamhop.go`, `internal/upstream/relay/relay.go` |
| Eavesdropping on, or impersonation of, the PostgreSQL store; a restored copy of it | With `BYWARD_STORE_POSTGRES_DSN_FILE`, the connection must be `sslmode=verify-full` for every host: the server's name and chain are checked, and plaintext, a Unix socket and the weaker modes are refused at startup, judged after pgx has read its `PG*` environment and files (only `--dev` relaxes this). The DSN is a secret file, never logged or quoted in an error. A database restored from an older copy is found while the replicas run, and a new store epoch refuses the refresh tokens it brought back ([ADR-0007](adr/0007-state-and-storage.md), #227 amendment). | `internal/store/postgres/dsn.go`, `internal/store/postgres/restore.go` |
| One user's stdio upstream process reads another user's data | Each legacy MCP session, or each user in the 2026-07-28 era, gets its own process, and `{session_dir}` gives each process its own directory (invariant 13). Every process runs as byward's own uid, so on a Linux host with Landlock byward confines each one (`BYWARD_STDIO_ISOLATION`, default `auto`): it reaches its own `{session_dir}`, the system's read-only paths and the operator's extra paths, never another process's files, `/proc/<pid>/environ`, file descriptors or memory ([ADR-0003](adr/0003-upstream-kinds.md), amendment 2026-12-04). Without Landlock, `auto` starts unconfined with a warning at every start and a `doctor` failure; there, any upstream process can read another's files and environment, and at `kernel.yama.ptrace_scope` 0 its memory. The network is not confined ([stdio how-to §7](how-to/stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)). | `internal/isolation`, `internal/upstream/stdio`, `internal/server/isolation.go` |
| A stdio upstream process reads byward's keys, store or secrets | Nothing of byward's reaches the process through its environment (invariant 1), but the process runs as byward's own uid. With Landlock isolation, byward's keys, store, secret files (each static client's `client_secret_file` and the trace exporter's client key among them, #846) and temporary directory are in no rule, and an extra path that overlaps one of them is refused at startup, by `check --offline` and by `doctor`. Under `auto`, one of them under a default path (`/etc`, `/opt`, `/usr`) stays readable and is reported at every start and by `doctor`; `on` refuses to start. Without isolation, the process can read every file byward can read, and with the sealing keys and the store a hostile upstream serving one user can mint access tokens for any user and decrypt every user's IdP refresh token. On Linux it cannot read byward's environment or memory, or see what byward's fds are, isolated or not: byward makes itself non-dumpable at every start (invariant 20, #786). On a host without Landlock, run an upstream server you do not trust in a byward deployment of its own ([Harden a deployment](how-to/harden-a-deployment.md#isolate-stdio-upstream-processes)). | `internal/isolation`, `internal/server/isolation.go`, `internal/isolation/dumpable_linux.go` |

**Out of scope:** a compromised upstream, which receives every MCP request and answer. Also out of
scope: a compromised host or container runtime, where the sealing keys, secret files and process
memory are readable. And a compromised IdP or IdP tenant admin.

## Security invariants

Every change must keep these invariants (AGENTS.md, CONTRIBUTING.md); this table is their only full
list. Status on `main`; rows marked **planned** are not built yet:

| # | Invariant | Enforced in | Tested by |
|---|---|---|---|
| 1 | No token passthrough to the upstream. | `internal/upstream/relay/relay.go` (`strip` removes `Authorization` and `DPoP`, the proof bound to the client's token; `access_token` dropped from the query). A stdio upstream gets only the JSON-RPC body on stdin, and an environment of an allowlist, the operator's env file and the user's key (`internal/upstream/stdio/command.go`); no child process inherits byward's environment, a secret read from it included: every `exec.Cmd` sets its own `Env` (ADR-0036 §2) | `TestRelayForwardsBodyVerbatimAndStripsProxyHeaders`, `TestValidTokenIsRelayedWithoutIt`, `TestEachStdioMCPSessionIsItsOwnUpstreamProcessBoundToItsUserWithNoTokenOrProxySetting`, `TestUpstreamGetsOnlyAllowlistOperatorEnvAndIdentity`, `TestAClientCannotSupplyTheAssertionHeader`, `TestWithoutAuthenticationTheUpstreamGetsOnlyTheOperatorCredential`, `TestWithPlainIdentityHeadersOffAClientsCopiesAreStillRemoved`, `TestNoChildProcessInheritsTheEnvironment` |
| 2 | Never log tokens, secrets, authorization codes or PKCE verifiers. | `internal/logging/logging.go` (attribute allowlist; redaction of a Bearer or Basic credential, a JWT, and every kind the catalogue of secrets refuses (`internal/logging/secretkind.go`): what config refuses, logs hide, #657); `internal/logging/url.go` (a URL, or an HTTP client error quoting one, shows only its scheme, host and path; a header or trailer line the transport refused is never quoted: `URLError`, and `BodyError` at every body read in `internal/ssrfguard`, `internal/idp`, `internal/doctor`, doctor's read of the hidden names (`internal/server/doctor_hidden.go`) and the relay's error log); a setting's value reaches a log, an error, `--print-config` or doctor only through its setting's shape (`internal/config/shape.go`, ADR-0031), and a value refused for its form is never printed, in part or whole: every refusal has one format, `BYWARD_X: want …; got …`, naming the setting as the operator gave it (`--x` for a flag), the entry's place, the value's length and a fixed reason (which may name an IP address as browsers write it, such as 127.0.0.1 for 127.1), never the standard library's error (`internal/config/refusal.go`, `refusedForm`), and one refused for its meaning is shown only by what the parser derived, such as an address as netip writes it, a number or duration as parsed, or a reserved header's name, never by the text as given or a host name, since a token is a valid host name (`refusedMeaning`); the setting's text is an `Opaque` (`internal/config/opaque.go`), which every fmt verb, slog handler and encoder shows only by its length, and which only its parser and its shape's display read, through an unexported method; a stray argument is shown by its length only; a client denylist entry client registration refuses at wiring is named the same way: registration returns only its place and a fixed reason (`internal/registration`, `EntryError`), which config formats (`Config.RefusedDenylistEntry`, called from `internal/server/wire_parts.go`); a static client's refused redirect URI is shown as `URL` shows it; a setting that is not secret but can hold one is never printed whole: a URL setting in the startup log, `--print-config`, the relaxation lines and doctor through its shape, as `MarkedURL` shows it (scheme, host and path, `;…`, `?…` or `#…` for what is left out), the stdio upstream's command by its program and argument count, and a file that cannot be read by its setting or field and cause, never its path (`internal/logging/file.go`, `FileError`, which also strips a rename's two paths): the sealing and assertion key directories, the static clients file, the secret files' mode check, the SQLite state directory and counter file, at startup, `check --offline` and `doctor` alike, name a key file by its quoted name (the key ID) and the rest by its setting or role, and an operator command names the store by its setting (`internal/token`, `internal/assertion`, `internal/secretfile`, `internal/store/sqlite`, `internal/registration`, `internal/servingcert`, `internal/idp/clientauth.go`, `internal/server/wire_parts.go`, `wire_assertion.go`, `wire_store.go`, #575); startup's listing of the configuration and of the paths in use still shows each path as configured; no value of the stdio upstream's operator env (`BYWARD_UPSTREAM_ENV_FILE`), a secret setting, reaches an error or a log: a command not found on a PATH it sets is reported by how many entries, and how many absolute ones, that PATH has, never by the entries, and one found there that fails to start by its name as configured, not its path (`internal/upstream/stdio/command.go`, `notFound` and `startError`; what the upstream itself writes to stderr is logged as written, but for a line holding a credential's shape or a kind of the catalogue, which is redacted whole, and a script's error lines can start with its own path); config refuses, before the startup log lists the settings, an OIDC issuer that is no absolute http(s) URL with a host, or that has a user name or password, a query or a fragment, and a CIMD client denylist entry with a user name or password, a query or a fragment, or an `@` but no URL, which `internal/registration` refuses too (`internal/config`, `internal/registration`); `internal/audit` (no credential fields); OpenTelemetry's own logger logs its message only, never the `OTEL_*` value it rejected, and an SDK setting OTel rejects is logged by name only (`internal/tracing`; one known gap below); a secret read from the environment is named by its variable only, and a resource's `-env` key is refused without its name (`internal/config/envsecret.go`, ADR-0036 §2) | `TestRedaction`, `TestEveryKindTheCatalogueRefusesIsRedacted`, `TestAHiddenResourcesShownURIHoldsNoCredential`, `TestAHiddenPromptOrResourceIsWarnedOfAndAuditedOnce`, `TestEveryPrintingSurfaceDecidesEveryKindAsPinned` (cmd/byward, every printing surface by kind, `testdata/walk.golden`), `TestMiddlewareLogsRequestWithoutQueryOrHeaders`, `TestALoggedURLKeepsOnlyItsSchemeHostAndPath`, `TestAClientErrorShowsItsURLAsLogsMay`, `TestARealTransportsRefusedHeaderLineIsNotQuoted`, `TestARealTransportsRefusedTrailerLineIsNotQuoted`, `TestARealServersRefusedRequestTrailerIsNotQuoted`, `TestARefusedLineAtAClientTimeoutIsNotQuoted`, `TestABodyErrorIsReplacedOnlyForARefusedLine`, the read sites' `TestGetErrorsNameTheURLWithoutItsSecrets` (ssrfguard), `TestARefusedTrailerIsNotQuoted` (idp), `TestAnAnswerTheClientRefusesIsReportedWithoutQuotingIt` (doctor), `TestDoctorNeverQuotesARefusedLineOfTheHiddenNamesAnswer` (doctor's hidden names) and `TestAClientsRefusedTrailerIsLoggedWithoutItsLine` (relay), a client registration's refused redirect URI as logs may show it: `TestInvalidDocumentsAreRefused` (CIMD), `TestAStoredRegistrationsLookupErrorShowsItsRefusedRedirectURIWithoutItsUserInformationOrQuery` and `TestAStoredRegistrationRefusedAtTheCallbackIsLoggedWithoutItsUserInformationOrQuery` (DCR), `TestARefusedSettingNeverShowsACredentialItHolds`, `TestARefusedDenylistEntryIsNamedByItsPlaceNeverShown`, `TestADenylistEntryRefusedAtWiringIsNamedByItsPlaceAndLength`, `TestABadDenylistEntryRefusesToStartNamingTheSetting`, `TestARefusedURLIsNeverShownButSaysWhy`, `TestAnOpaqueValueIsShownOnlyByItsLength`, `TestARefusalHasOneFormat`, `TestNoRefusalShowsTheValueGiven`, `TestAHeaderClashNeverShowsTheHeader`, `TestAFlagTheFlagPackageRefusesNeverShowsTheTextGiven`, `TestNoAuthRefusesANonLoopbackHostOrOriginWithoutItsName`, `TestOnlyParsersReadARawValue`, `TestAListenAddressIsHostColonANumericPortAndARefusedOneIsNeverShown`, `TestAURLWithAMistypedSchemeIsRefusedWithoutAnyOfItShown`, `TestValuesThatDoNotHoldTheSettingShowTheUpstreamURLAndIssuerAsHidden`, `TestTheUpstreamURLIsShownAsParsedThroughItsShapeOrAsHiddenForAStdioUpstream`, `TestTheIssuerIsShownThroughItsShapeOrAsThePresetsOwn`, `TestAURLOrHostRefusedForItsFormSaysWhereAndWhyNeverWhat`, `TestASettingWithACredentialStopsEveryCommandWithoutShowingIt`, `TestAStrayArgumentNeverShowsACredentialItHolds`, `TestARefusedStaticRedirectURINeverShowsItsCredential`, `TestConfigAndRegistrationBothRefuseADenylistEntryWithACredential`, `TestInitRefusesAURLWithAPasswordWithoutShowingIt`, a secret pasted into a setting that is not secret: `TestARefusedSettingNeverShowsASecretPastedIntoIt`, `TestAURLSettingIsShownWithoutItsQueryButUsedWhole`, `TestDoctorNamesAURLSettingWithoutTheParts`, `TestAStaticClientsUnreadableFileIsNamedWithoutItsPath`, `TestAMarkedURLShowsWhatItLeavesOut`, `TestAFileErrorLeavesOutThePath`, `TestAFileThatCannotBeUsedIsNamedByItsSettingNeverItsPath`, `TestAnUnreadableOrMismatchedPairIsRefusedNamingTheFileWithoutQuotingTheKey`, `TestAssertionFileIsReadOnEveryCall`, `TestAKeyFileNamedWithANewlineCannotForgeALine`, `TestAKeyChecksErrorIsShownWithoutThePath`, `TestAWriteProbeThatCannotBeRemovedFailsOpenWithoutItsPath`, `TestADatabaseFileThatCannotBeTightenedOrClosedIsNamedWithoutItsPath`, `TestADatabaseFileAnOperatorOpenCannotStatIsNamedWithoutItsPath`, `TestACounterFileThatCannotBeSyncedOrClosedIsNamedWithoutItsPath`, `TestNewNamesTheSettingAtFault`, `TestSecretFilesOthersCanReachAreRefusedUnlessReadOnly`, `TestEverySettingReadAsAURLHasAURLShape`, `TestTheSettingsOfEachShapeAreExactlyThese`, `TestCheckShapesRefusesASettingWithoutAShape`, `TestEachShapeShowsAnAcceptedValueByItsRule`, `TestAValueOfASettingWithoutAShapeIsHidden`, `TestNoCommandShowsAHiddenOrARefusedValue`, `TestAValueOfEachHidingShapeIsShownThroughItInPrintConfigAndTheStartupLog`, `TestEveryURLSettingIsShownWithoutTheParts`, `TestAURLWithAPasswordSplitAcrossItsHostIsHidden`, `TestAHeaderLinePastedIntoAHeaderSettingIsNeverShown`, `TestTheUpstreamCommandIsShownByItsProgramAndArgumentCount`, `TestAMissingCommandNamesTheImagePatternAndAPATHFromTheUpstreamEnvironmentOnlyByItsCounts`, `TestAProgramThatCannotStartIsShownByItsPathOnlyWhenThatPathIsNotFromTheUpstreamEnvironment`, `TestAStartFailureIsLoggedWithoutAPATHEntryFromTheUpstreamEnvironment`, `TestCheckOfflineFindsStdioUpstreamMistakes`, `TestARelaxationLineShowsAURLSettingWithoutItsParts`, `TestAMissingSecretFileIsNamedWithoutItsPath`, `TestAuditRecordsMatchTheGoldenSchema`, `TestAnOTELSettingTheExporterRejectsIsLoggedWithoutItsValue`, `TestAnSDKSettingOTELRejectsIsLoggedByNameWithoutItsValue`, `TestAResourcesEnvKeyIsRefusedWithoutShowingTheName`, `TestASecretFromTheEnvironmentIsNamedAndThenUnset` |
| 3 | Named IdP endpoints come from config, never overridable. | `internal/idp/entra/entra.go` (`endpoint`: the fixed authority `https://login.microsoftonline.com` plus the tenant GUID; discovery is read only to check the issuer); `internal/idp/oidc/oidc.go` (`discover`: the endpoints of the configured issuer's discovery document, whose `issuer` must match exactly, `https` outside `--dev`); the IdP is chosen only by `BYWARD_IDP` | `TestAuthCodeURLTargetsTenantAuthorizeWithAccessAsUserScope`, `TestIssuerMustMatchTokenTenantAndAllowlist`, `TestDiscoveryIssuerMustMatchExactly`, `TestDiscoveredEndpointsMustBeHTTPSUnlessALoopbackIssuerRunsInDevelopment`, `TestAnHTTPIssuerNeedsDevelopmentMode` |
| 4 | Client-supplied URLs are fetched only through the SSRF guard. | `internal/ssrfguard` (dial-time address check); `internal/server/wire.go` builds one guard and `wire_clients.go` gives it to the CIMD registry (documents and `jwks_uri`) and the DCR registry (`jwks_uri`) | `TestNonPublicAddressesAreRefused`, `TestRedirectsAreNotFollowed`, `TestTheGuardedHTTPClientRefusesPrivateAddresses`, `TestCIMDClientsAreResolvedThroughTheGuardOnlyWhenOn`, `TestARegisteredClientsKeysAreFetchedThroughTheGuard` |
| 5 | Per-client consent before the IdP redirect. An ID-JAG redemption has no redirect and no consent page: the IdP's admin policy, which names the client in the ID-JAG, stands in for it, and the client must authenticate as that client (ADR-0034 §10). | `internal/broker/authorize.go` → `showConsent`; the IdP redirect only after Allow, or for a remembered consent, which the callback checks again for the user who signed in before issuing a code (`internal/broker/remember.go`). With `BYWARD_ID_JAG`, opt-in: `internal/broker/idjag.go` (`redeemIDJAG`) redeems only an ID-JAG whose `client_id` is the client that authenticated, never a public client, and runs the access gate | `TestAuthorizeShowsTheConsentPageBeforeTheIdP`, `TestADifferentUserBehindAStaleHintGetsThePageAndNoCode`, `TestAnUnverifiedClientIsAskedEveryTime`, `TestAnIDJAGRedemptionIsRefusedWithItsCode` (rows "no credential", "another client's ID-JAG", "a user the gate refuses") |
| 6 | Audience validated; authorization responses carry `iss`. | Resource URL as associated data (`internal/token/token.go`); `iss` on success and error redirects (`internal/broker/authorize.go`) | `TestTokenForOneResourceNeverOpensForAnother`, `TestStaticClientSignsInWithEntraAndGetsAProxyToken` |
| 7 | Proxy tokens are sealed by us (AEAD; key ID from our key ring; resource URL and token type as associated data), carry `exp`, and are never IdP tokens; assertions to the upstream are JWTs with `aud` = that upstream and a `kid` in our JWKS (ADR-0016). | `internal/token/token.go`; a gateway resource's MCP session state is sealed the same way under a purpose of its own, and without authentication with a random key made at start that never leaves memory (`token.NewEphemeralKeyRing`); assertions: `internal/assertion` (the signing key's type alone gives `alg`, ES256 or ML-DSA, in `parseKey`; `aud` = the upstream; `kid` in our JWKS, with ML-DSA keys only in `/.well-known/jwks-ml-dsa.json`) | `TestTypesNeverCross`, `TestAnyTamperedByteIsRejected`, `TestAnEphemeralRingOpensOnlyWhatItSealed`, `TestTheUpstreamGetsAnAssertionItCanVerifyInsteadOfTheClientsToken`, `TestGoSDKBearerMiddlewareAcceptsTheAssertion`, `TestEachKeyTypeSignsWithItsAlgorithm`, `TestTheDefaultJWKSNeverHoldsAnAKPKeyWithAnyMixOfKeyFiles` |
| 8 | The IdP refresh token never leaves the **broker** and is encrypted at rest. | Sealed with the `idp-tokens` box (`internal/server/wire_parts.go`, `internal/broker/authorize.go`) | `TestUnusableStoredIdPTokensRevokeTheGrant` |
| 9 | Authorization codes are single-use and short-lived; `/token` re-checks `client_id`, `redirect_uri`, PKCE. | `internal/broker/token.go` (`redeemCode`); 60 s lifetime | `TestReusedCodeRevokesTheGrant`, `TestTokenEndpointRechecks`, `TestFailedBindingAfterConsumeRevokesTheGrant`, `TestExpiredCodeIsRejected`, `TestAMisuseDetectedOnARequestThatThenEndsRevokesItsGrantInTheStore` |
| 10 | Exact redirect matching; only the loopback port may vary. | `internal/registration/redirect.go` | `TestMatchRedirect`, `FuzzMatchRedirect` |
| 11 | Keys come from the operator; never derived from the IdP client secret; never ephemeral across replicas; rotation keeps verify-only keys. | `internal/token/keyring.go` (directory of key files; startup fails without one) | `TestMissingOrEmptyKeyDirectoryRefusesToStart`, `TestRotationKeepsOldTokensUntilTheirKeyIsRemoved` |
| 12 | Every relaxation is an explicit flag, logged at startup. | `internal/config/config.go` (`Relaxations`), `cmd/byward/main.go` (startup), `cmd/byward/operate.go` (`check --offline`); a secret read from the environment, which needs no flag, is logged at startup as `secret read from the environment` by its variable, listed by `check --offline` and `doctor` (ADR-0036 §2) | `TestDevModeLogsEachRelaxation`, `TestDevModeLogsAnHTTPIdPIssuerOnLoopback`, `TestNoAuthLogsThatAuthIsOffAndTheNextStep`, `TestCheckOfflinePrintsEachRelaxationFirst`, `TestOnlyKnownCodeReadsDevelopmentMode`, `TestTheIdPAdapterIsRelaxedOnlyByTheRecordedRelaxation`, `TestASecretFromTheEnvironmentIsNamedAndThenUnset` |
| 13 | Legacy MCP sessions are bound to the user (ADR-0004); an upstream process never serves more than one user (ADR-0003). | **Met for HTTP upstreams with authentication:** the upstream's `Mcp-Session-Id` is replaced by a sealed value bound to the user and the upstream; another user's, tampered or expired IDs get 404 and a `session_rejected` audit record (`internal/mcpsession`). It holds at the wire level too: the relay never lets the upstream switch protocols (a client's `Upgrade` is dropped; an upstream's 101 is answered 502, and an HTTP/2 upstream's interim 101 is dropped) and drops every upstream response trailer, so the upstream's `Mcp-Session-Id` never reaches the MCP client past the binding; an informational (1xx) response carries only `Link` and the sealed `Mcp-Session-Id`, and the proxy's own headers (CORS, `X-Request-Id`) still reach the final response after one (`internal/upstream/relay/relay.go`, #168, #176). Without authentication there is no user to bind to. **Met for a 2025-11-25 client of a gateway resource** (ADR-0036 §10, §17 P5-6): the gateway issues the client's `Mcp-Session-Id` itself, its resumable state (caller, resource, protocol version, client info and capabilities) sealed as raw JSON under the `gateway-session` purpose with an expiry (the refresh-token lifetime); another caller's, another resource's, a direct resource's, tampered or expired IDs get 404 and a `session_rejected` audit record before any upstream is reached (`internal/gateway/legacy.go`). Without authentication the state is still sealed, with a random key made at start and held in memory only: a session opens only at the replica that issued it, and not after a restart (`token.NewEphemeralKeyRing`). **Met for stdio upstreams in the legacy era:** one process per MCP session, keyed by a proxy-issued session ID that is sealed the same way, and the process manager refuses a key bound to another user (`internal/upstream/stdio`). **Met for stdio in the modern era:** one process per user (keyed by issuer and subject); requests of the user's several clients share it under proxy-assigned ids and progress tokens, so answers reach only their own stream, and ambiguous JSON is refused (`internal/upstream/stdio/modern.go`, `internal/mcpmessage/locate.go`) In a gateway resource (ADR-0036 §3), a 2025-11-25 HTTP upstream's sessions are byward's own, held in memory and never given to the client: one per principal type, user, resource and upstream, so a user's session never serves another user or an app with the same subject, nor another gateway resource (`internal/gateway/legacyup.go`, `upstreamState.session`, keyed by `callerOf`, one `upstreamState` per upstream of one `Gateway`); each gets a `DELETE` when idle, evicted or at shutdown (`Gateway.Close`). A 2025-11-25 client's sessions with its 2025-11-25 upstreams are opened at its `initialize` and sealed into its own session state, inside the AEAD, so the upstream's ID still never reaches the client: they are bound with it to the caller and the resource, and a state replayed by another caller or at another resource gets 404 before any upstream session is adopted. Any replica adopts them, numbering its requests under a random prefix drawn at each adoption, so no request ID repeats in a session, and none ends them with a `DELETE` (Known gaps) (`internal/gateway/legacy.go`, `openUpstreams`; `legacyup.go`, `adopt`, #969) | `TestALegacySessionIsBoundToTheUserWhoStartedIt`, `TestAnUpstreamSessionSentAsATrailerNeverReachesTheClient`, `TestRelayDropsUpstreamTrailers`, `TestAClientsUpgradeRequestNeverReachesTheUpstream`, `TestAnUpstreamThatSwitchesProtocolsGetsTheClientA502`, `TestAnUpstreamsInformationalResponsesCarryOnlyLinkAndTheSession`, `TestTheProxysOwnHeadersSurviveAnUpstreamsInformationalResponse`, `TestTheProxysOwnHeadersSurviveATimeoutAfterAnInformationalResponse`, `TestAnInterimSwitchingProtocolsIsNeverForwarded`, `TestAnUpstreamsEarlyHintsReachTheClientSealedAndClean`, `TestASessionThatIsNotTheCallersGets404AndNeverReachesTheUpstream`, `TestEachStdioMCPSessionIsItsOwnUpstreamProcessBoundToItsUserWithNoTokenOrProxySetting`, `TestKeyIsBoundToOneUser`, `TestASessionThisResourceDoesNotHoldGets404AndReachesNoUpstream`, `TestALegacyClientUsesAGatewayResourceThroughTheServer`, `TestALegacySessionIsSealedWithoutAuthentication`, `TestIntegrationALegacyGatewaySessionMovesBetweenReplicas`, `TestModernEraRequestsRunInTheUsersOwnUpstreamProcessWithNoToken`, `TestConcurrentClientsOfOneUserGetOnlyTheirOwnResponsesAndProgress`, `FuzzLocateAndReplace`, `TestUpstreamSessionsAreTheCallersAndTheResourcesOwn`, `TestCloseEndsEverySessionWithItsCallersIdentity`, `TestAGatewayResourcesLegacyUpstreamIsServedAndItsSessionEndedAtShutdown`, `TestALegacyClientsUpstreamSessionIsOpenedAtInitializeAndAdoptedByAnyReplica`, `TestAReplayedSessionAdoptsNoUpstreamSession`, `TestAnAdoptedSessionIsHeldPerCallerAndSessionID`, `TestIntegrationALegacyUpstreamSessionIsSealedAndAdoptedAcrossReplicas` |
| 14 | Size, time and count limits on registration, CIMD and the store. | Static clients file (1000 clients, 1 MiB); body limits; token length 16 KiB; consent answers kept in the store only for their flow's 10 minutes | `TestLoadStaticRejects`, `TestBodyOverLimitIs413AndAtLimitPasses`, `TestCollectDropsExpiredSpentRecords` |
| 15 | Errors never echo secrets or upstream internals. | Fixed error strings (`internal/broker/token.go`); upstream errors and redirects become 502 `upstream unavailable` (`relay.go`), a request the proxy's shutdown ends before the upstream answers a 503 `the proxy is shutting down`, and one whose client went away is sent nothing (it records 499), and an error through an environment proxy whose setting Go misread is reported by its cause, never quoting the address Go dialled from the credentials: the relay's logs, every IdP call and doctor's self-probe (`relay.go`, `internal/idp`, `internal/server/doctor.go`, all through `envproxy.Redact`) and trace export errors (`internal/tracing`), and an upstream that sends no headers in time a fixed JSON-RPC timeout error (`timeout.go`); panics give a bare 500 | `TestRelayHidesUpstreamErrors`, `TestAMisreadProxySettingNeverReachesTheUpstreamErrorLogAndAWellFormedProxysErrorStillDoes`, `TestABodyThatBreaksOffLogsOneWarningWithItsRequestsIDAndNeverQuotesAMisreadProxysAddress`, `TestATransportErrorThroughAMisreadProxySettingNeverQuotesItsAddress`, `TestTheIdPClientNeverQuotesAMisreadEnvironmentProxy`, `TestDoctorsSelfProbeNeverQuotesAMisreadEnvironmentProxyAndTheUpstreamLineWarnsOfIt`, `TestAFailedTraceExportNeverQuotesAMisreadEnvironmentProxy`, `TestAnUpstreamRedirectGetsTheClientA502AndTheLogWhereItPointed`, `TestARequestWaitingForTheUpstreamWhenTheProxyShutsDownIsAnswered503AndLogsNoUpstreamError`, `TestAClientThatGoesAwayBeforeTheUpstreamAnswersRecords499AndLogsNoUpstreamErrorWhateverTheProxySetting`, `TestStalledUpstreamIsAnsweredAndDropped`, `TestRecovererHidesPanicDetails`, `TestErrorPageEscapesInputAndIsLockedDown` |
| 16 | The reverse proxy uses `httputil.ReverseProxy.Rewrite`, never `Director`; identity, forwarding, authorization (with `DPoP`), downstream-token and operator-listed headers are stripped before ours are set, and an MCP client's request trailers never reach the upstream (ADR-0016, ADR-0018). | `internal/upstream/relay/relay.go` (`Authorization`, `DPoP`, `Forwarded`, `Origin`, `X-Forwarded-*`, `Sec-Fetch-*`, and the operator's `BYWARD_UPSTREAM_STRIP_HEADERS`, matching `_` as `-`; every request trailer). The operator's list may not name a header MCP needs (`internal/config/config_upstream.go`) | `TestRelayForwardsBodyVerbatimAndStripsProxyHeaders`, `TestAClientsRequestTrailersNeverReachTheUpstream`, `TestATrailerNamedLikeAProxySetHeaderNeverReachesTheUpstream`, `TestAnOperatorListedHeaderNeverReachesTheUpstreamInAnySpellingAndEveryOtherHeaderStillDoes`, `TestAListedHeaderNeverReachesTheUpstreamButTheProxysCredentialStillDoes`, `TestTheUpstreamStripListRefusesWhatCannotBeStripped` |
| 17 | The MCP endpoint checks `Origin` (403) and `Host` (421) before authentication; the default bind is `127.0.0.1` (ADR-0018). | `internal/origin/origin.go`, wired outermost in `internal/server/server.go`; default `127.0.0.1:8080` | `TestChecksRunBeforeAuthentication`, `TestHostOutsideAllowlistGets421`, `TestInternalListenerAcceptsAddressesAndListedNamesOnly`, `TestOriginOutsideAllowlistGets403`, `TestAnUnlistedOriginsPreflightIsRefusedWhateverMcpParamHeadersItRequests`, `TestAPreflightAllowsOnlyTheValidMcpParamHeadersItRequestsWithinTheCaps`, `TestABrowserPreflightIsAnsweredBeforeAuthenticationWithItsMcpParamHeaders`, `TestNewConfiguresHardenedLimitsAndLoopbackBind` |
| 18 | Every `http.Server` timeout and `MaxHeaderBytes` is set; builds use the latest Go patch release; `govulncheck` is green (ADR-0018). | `internal/server/run.go` (`hardened`); Go pinned in `mise.toml`, with a weekly `go-version.yml` check; `govulncheck` (pinned) runs for linux and darwin in `mise run check`, so in CI, and weekly | `TestNewConfiguresHardenedLimitsAndLoopbackBind`, `mise run vuln` |
| 19 | The proxy never sends its own IdP credential on a caller's behalf; app-only tokens are accepted only with a pinned issuer and audience, `idtyp=app` and a required app role (ADR-0022). | `/token` offers no `client_credentials` or token-exchange grant (`internal/broker/token.go`). It offers jwt-bearer only with `BYWARD_ID_JAG`, opt-in, and only for an ID-JAG: the header `typ` must be `oauth-id-jag+jwt`, so an ID token or a client assertion is never redeemed, and it is signed by the IdP's ID-JAG issuer for byward's issuer (`internal/idp/oidc/idjag.go`, `internal/broker/idjag.go`, ADR-0034); the proxy still sends no credential of its own. App-only tokens, opt-in (`BYWARD_APP_TOKENS=entra`), are chosen by format, never by fallback (`resource.Dispatch`), and checked with a pinned issuer, audience, `RS256`, `typ: JWT`, `idtyp=app`, no `scp` and a required app role on every request (`internal/idp/entra/app.go`, `internal/gate/app.go`, `internal/apptoken`) | `TestTokenEndpointRechecks`, `TestTheJWTBearerGrantIsServedOnlyWithIDJAGsOn`, `TestWithoutTheSettingNoIDJAGIsRedeemed`, `TestAnIDTokenAsTheAssertionIsRefused`, `TestAnIDJAGTheAdapterCannotVouchForIsRefused`, `TestAnAppTokenIsRefusedAtEveryOAuthEndpoint`, `TestTheValidatorIsChosenByFormatAndNeverFallsBack`, `FuzzTheValidatorIsChosenByFormatAndNeverFallsBack`, `TestAnAppOnlyTokenFailingAnyCheckIsRefused`, `TestAUsersEntraTokenIsRefusedAtTheMCPEndpoint`, `TestAnAppWithoutTheRoleIsForbiddenAndNeverReachesTheUpstream` |
| 20 | On Linux, no other process of byward's uid, its stdio upstream processes among them, can read byward's environment (`/proc/<pid>/environ`) or memory (`/proc/<pid>/mem`), or see what its fds are (`/proc/<pid>/fd/<n>`). | `internal/isolation/dumpable_linux.go` (`NonDumpable`: `prctl(PR_SET_DUMPABLE, 0)`), called first in `cmd/byward/main.go` (`run`) for every command, which exits 1 if it fails. The environ and fd reads need a ptrace READ check and the memory read an ATTACH check, and a non-dumpable process fails both for a caller without `CAP_SYS_PTRACE`. Its `/proc/<pid>` files then belong to root, so a non-root process cannot list its fds either, and a root one lists only their numbers. A child's `execve` sets its own flag again, so upstream processes are unaffected. Costs: no core dump, and the operator cannot read the environment or attach a debugger as the same uid either | `TestAStdioUpstreamCannotReadBywardsEnvironmentOrMemory`, `TestAChildCannotReadBywardOnceItIsNotDumpable` (with a control run that shows the reads are open otherwise, and byward's own `/proc` reads still working), `TestTheDescendantCheckReadsANonDumpableAskerFromANonDumpableProxy`, `TestBywardIsNotDumpableAfterAnyCommand`, `TestBywardRefusesToStartWhenItCannotBecomeNonDumpable`, `TestNonDumpableMakesOneCallAndReportsItsRefusal` |
| 21 | With several protected resources (ADR-0035), a proxy token for one resource is refused at every other, and so is an MCP session of one resource, even when both front one upstream. In gateway mode (ADR-0036 §3, §10), within a resource, a client session's legacy upstream sessions are sealed per upstream, so one upstream's session never reaches another. | Each resource's endpoint opens tokens with its own resource URL as associated data: one sealer per resource (`internal/server/wire.go`, `buildResource`; `internal/token`, as invariant 6); a sealed session ID names its resource (`internal/server/upstream.go`, `upstreamID`); a gateway resource's own session state names its resource, and is sealed under a purpose of its own, so no direct resource's session opens there (`internal/gateway/legacy.go`, `openSession`); each upstream session sealed into a 2025-11-25 client's session names its upstream and a hash of that upstream's URL, and is sent only to the upstream of that name whose URL matches: a mismatch falls back to a session of the replica's own, and the sealed ID is not sent (`internal/gateway/legacyup.go`, `upstreamState.send`, #969) | `TestATokenForOneResourceIsRefusedAtAnotherAndEachUpstreamGetsOnlyItsOwn`, `TestOneResourcesConsentDoesNotCoverAnother`, `TestTwoResourcesOnOneUpstreamRefuseEachOthersSessions`, `TestASessionThisResourceDoesNotHoldGets404AndReachesNoUpstream`, `TestASealedSessionIsSentOnlyToTheUpstreamItWasOpenedWith`, `TestASessionSealedForAnUpstreamsURLNeverReachesItAtAnotherURL` |
| 22 | Each upstream gets only its own resource's credential, identity assertion (its own `aud` and claims) and downstream token (On-Behalf-Of or token exchange for its own downstream API, in its own header). In a gateway resource (ADR-0036 §1, §11, §15) this holds per upstream, not per resource: each of its HTTP upstreams gets only its own credential, assertion (its own `aud`, and only the claims it opts in to) and downstream token, a 2025-11-25 upstream's session `DELETE` included, which carries the identity of the caller whose session it ends. | One relay per upstream from its own settings (`internal/server/wire.go`, `buildResource`; `wire_assertion.go`); a gateway resource's access tokens seal the claims any of its upstreams opts into (`resourceAsserted`); each upstream's minter and plain identity headers keep only the claims its own `assertion-claims` opts in to (`assertion.NewMinter`, `resource.Asserted.Pick`, #956), so the roles and groups a resource's access tokens also seal for its caller sets, which only its tool permissions read (`permission.Rules.Keep`, `broker` `claimsOf`), reach no upstream that did not opt into them; one downstream-token cache and middleware per upstream (`internal/server/wire_obo.go`, `wireOBO`) | `TestATokenForOneResourceIsRefusedAtAnotherAndEachUpstreamGetsOnlyItsOwn`, `TestEachUpstreamGetsOnlyItsOwnResourcesDownstreamToken`, `TestOnBehalfOfIsOneResourcesOwn` , `TestEachUpstreamsAssertionCarriesOnlyTheClaimsItOptedInto`, `TestAnAppReachesAnUpstreamWithoutRolesOptedInWithoutItsRoles`, `TestAGatewayResourceMergesItsUpstreamsToolsAndRoutesEachCallToItsOwn`, `TestEachGatewayUpstreamGetsOnlyItsOwnDownstreamToken`, `TestAGatewayResourceSealsEveryClaimAnyUpstreamOptsInto`, `TestAGatewayResourcesLegacyUpstreamIsServedAndItsSessionEndedAtShutdown`, `TestATokenCarriesTheRolesAndGroupsItsCallerSetsName`, `TestACallerSetsGroupDecidesThroughASignInWithoutBeingAsserted` |
| 23 | A refresh stays on its grant's resource (ADR-0035): a refresh or code naming another resource gets `invalid_target`, and a grant whose resource is no longer served gets `invalid_grant`. | The refresh mints for the grant's stored resource, with no fallback to another (`internal/broker/refresh.go`); a code is opened by its own resource's sealer (`internal/broker/token.go`) | `TestARefreshOrCodeStaysOnItsGrantsResource`, `TestARefreshOfAGrantForAResourceNoLongerServedIsRefused` |
| 24 | With several protected resources (ADR-0035) and stdio isolation in effect, a stdio process reaches only its own resource's secrets and downstream token. **Planned** for gateway mode (ADR-0036 §14): per upstream, not per resource; a stdio process reaches only its own upstream's secrets and token, those of other upstreams of the same resource excluded. | Each stdio resource has its own `stdio.Manager`, with its own environment file and its own `DownstreamToken` func, and the shared `stdio.Pool` keys every process by its `Manager` and key, so a process is never another resource's, even under the same key (`internal/server/server.go`, `buildMounts`; `internal/upstream/stdio/stdio.go`). The token socket answers only its own process and its descendants (`internal/tokensocket`, the peer row below). Landlock keeps every resource's secret files (`ownPaths`, from `Config.SecretFiles`, `internal/server/isolation.go`) and every other process's session directory out of reach. Without Landlock, processes share byward's uid (Known gaps) | `TestAStdioProcessReachesOnlyItsOwnResourcesSecretsAndDownstreamToken` (its Landlock half runs on Linux and is required on CI), `TestTwoUpstreamsOfOnePoolKeepTheirOwnProcessUnderTheSameKey` |
| 25 | With several protected resources (ADR-0035 §6), a resource's gate rules only narrow the access gate: a user must pass the proxy's gate and the resource's rules, at sign-in for that resource and at every refresh of its grant; a resource that gives none adds none. | The proxy's gate narrowed per resource (`internal/gate`, `NewResource` and `And`; `internal/server/wire_gate.go`, `resourceGates`); the broker checks the grant's resource's gate (`internal/broker/authorize.go`, `refresh.go`) | `TestAResourcesGateRulesNarrowTheProxysGateForThatResourceOnly`, `TestAResourceWithoutGateRulesKeepsTheProxysGate`, `TestAResourcesGateNarrowsTheProxysAndNeverWidensIt`, `TestEachOfAResourcesRuleListsNarrowsItsGate` |
| 26 | In a gateway resource (ADR-0036), a tool, prompt or resource the caller may not see is never listed and never reached: each list holds only items of upstreams that answered this caller's own list of that kind, under a valid prefixed name (a resource: its own URI absolute); a `tools/call`, `prompts/get` or `resources/read` resolves its name or URI only in that caller's catalogue of that kind, and any other, a hidden one or another kind's included, is unknown (`-32602`), the same answer as for one that never existed, so it reveals nothing. A tool permission (ADR-0036 §4, §11) refuses the same way, byte for byte: once an upstream has any rule, an item of any kind no rule allows for the caller's sets is neither listed nor reached, decided at every request from the caller's current token, from the upstream's whole cached list; a refused call is audited as refused (§15). | One visible catalogue per caller (principal type and subject), never shared (`internal/gateway/catalogue.go`, `catalogue`, `listKey`); exact lookup, never a split name (`lookup`); names outside the spec's rule hidden (`toolName`), and resources whose URI is not absolute (`Kind.shown`); one catalogue per kind (`listKey.kind`); tool permissions decided where the catalogue is built, never in the list cache (`Config.Permit`; `internal/permission`, `Decide`) | `TestAHiddenItemOfAnyKindIsNeitherListedNorReached`, `TestOneKindsNameNeverResolvesAnothers`, `TestOneCallersListNeverResolvesAnothersCall`, `TestADeadUpstreamIsLeftOutAuditedAndCountedAndItsCallsAnsweredByTheProxy`, `TestARefusedNameIsMissingFromListsAndAnsweredAsOneNoUpstreamServes`, `TestTwoCallersOfOneUpstreamEachSeeOnlyTheirOwnView`, `TestTheGatewaysCheckDecidesEachKindByItsOwnRules`, `TestDecideAllowsOnlyWhatARuleNamesForTheCallersSet`, `TestACallerSetsGroupDecidesThroughASignInWithoutBeingAsserted` |

## Secure defaults

- **Authentication is on.** Without an IdP configured (Entra or an `oidc` IdP) and a sealing key, the
  proxy refuses to start (exit 2). It never silently runs without auth; only the explicit
  `BYWARD_INSECURE_NO_AUTH` turns it off, on loopback.
- Both listeners bind to loopback: public on `127.0.0.1:8080`, internal (metrics and probes) on
  `127.0.0.1:9090`. The two must differ.
- The public URL must be `https`. `http` is allowed only for a loopback host, with `--dev` or
  `--insecure-no-auth`.
- Secrets are read from files (`*_FILE`, `--*-file`) by default. A scalar secret (the IdP's and the On-Behalf-Of client's secrets, the PostgreSQL connection string and the upstream credential) may instead come from its own variable, and a resource's from the variable its
  `-env` key names: exactly one source, named at startup, by `check --offline` and by `doctor` by its
  variable, never its value, and unset once read; no child process inherits byward's environment
  (ADR-0036 §2). Any other secret (a PEM key, `upstream-env`) given inline refuses to start
  unless `--dev` is set, and so does a secret file (a setting's `*_FILE`, the TLS key, a sealing
  or assertion key, a static client's `client_secret_file`, with `OTEL_TRACES_EXPORTER=otlp` the
  trace exporter's client key, or with the PostgreSQL store the driver's client key, password file
  or service file, #851) with any permission for its group or others, unless it is on a read-only
  mount.
  A secret given inline, not empty, beside its file refuses to start even with `--dev`, naming both settings,
  never the value (#590); so does a resource's `-env` key beside its `-file` key.
- The `Origin` allowlist on the MCP endpoint is empty: only the proxy's own origin and clients that
  send no `Origin` pass. No `X-Forwarded-For` is trusted until you set
  `BYWARD_TRUSTED_PROXIES`.
- Cookies are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Lax` whenever the public URL is https.
- Unknown `BYWARD_*` variables, positional arguments, and a gate list that is set but empty
  all refuse to start.
- The identity assertion carries an opted-in `email` only when the IdP verified it
  (`email_verified: true`), with `email_verified` beside it; Entra never verifies one, so by default
  no Entra email is asserted ([ADR-0016](adr/0016-identity-propagation.md), 2026-11-07 amendment).
- There is no telemetry or update check. Traces are off unless `OTEL_TRACES_EXPORTER` is set.
- The image runs as uid 65532 on distroless `static-debian13:nonroot`, pinned by digest
  ([ADR-0019](adr/0019-packaging.md)).

## Insecure modes

Each one is a named setting and is logged at **warning** level at every start: `--dev` and
`--insecure-no-auth` as `development mode relaxation` with a `relaxation` field (also printed by
`byward check --offline`, as `warn  relaxation: …`), the other two as their own warnings. The
startup log also lists every effective setting, with secrets shown as `<redacted>`.

| Mode | What it relaxes | Fences |
|---|---|---|
| `--dev` (`BYWARD_DEV`) | Accepts an `http` public URL on a loopback host; over http, cookies drop `__Host-` and `Secure`, and there is no Strict-Transport-Security. Accepts an `http` OIDC issuer on a loopback host, and the endpoints it lists over `http` on loopback, the IdP's sign-in page included. Accepts inline secrets from the environment. Skips the secret file permission check. Lets the PostgreSQL store connect without `verify-full` TLS. | `http` (the public URL, the IdP issuer and its endpoints) only on a loopback host; inline secrets, file permissions and PostgreSQL TLS are not fenced. Each relaxation is logged by name at every start and printed by `byward check --offline` |
| `--insecure-no-auth` (`BYWARD_INSECURE_NO_AUTH`) | No authentication at all: no token check, no metadata, no broker routes | Public URL must be loopback. Listen address must be loopback, or inside a container with its own network namespace (host networking is detected and refused). Allowed hosts and origins must be loopback. It refuses to start alongside any authentication setting. Host and Origin checks, header stripping and body limits stay on. Logs `AUTHENTICATION IS OFF` and the next step ([ADR-0027](adr/0027-insecure-no-auth.md)). With a stdio upstream, anyone who can reach the proxy starts processes, bounded only by `BYWARD_STDIO_MAX_PROCESSES`, all as one anonymous user; logged as a warning ([stdio how-to](how-to/stdio-upstream.md#without-authentication)). |
| `BYWARD_ASSERTION_UNVERIFIED_EMAIL` | With `email` in `BYWARD_ASSERTION_CLAIMS`, asserts an email the IdP has not verified (every Entra email), marked `email_verified: false` | Logged as a warning at every start; the upstream must never authorize on `email` |
| `BYWARD_GATE_ALLOW_EMPTY` | Allows an empty gate for an OIDC IdP, where anyone with an account could sign in. It has **no effect with Entra**. | Logged as a warning at every start |

An empty access gate with single-tenant Entra is allowed: every user of the tenant can sign in. It
is logged as a warning at every start.

## Ways to authenticate

Every way to reach byward with an identity, and what checks it (ASVS 6.1.3).

| Who | Where | Credential | Checked by | Controls |
|---|---|---|---|---|
| A user | `/authorize`, then the IdP, then `/callback/{idp}` | Whatever the IdP asks for: password, MFA, passkey | **The IdP.** byward then verifies the IdP's ID token: signature, issuer, audience, times and `nonce` (`internal/idp/idtoken.go`) | PKCE, the consent page, the [access gate](adr/0015-access-gate.md) at sign-in and at every refresh, and per-address [rate limits](reference/rate-limits.md) |
| An MCP client, for a user | The MCP endpoint | A byward access token (see [Token model](#token-model)) | byward: open, time, deny list, without a store read | Bound to this resource URL; the Origin check; never forwarded to the upstream |
| A headless caller, with `BYWARD_APP_TOKENS=entra` (Entra only, off by default) | The MCP endpoint | An Entra app-only token for its own app or managed identity | byward: RS256 by the tenant's keys, an allowed tenant, `aud` the proxy's client ID, `idtyp` `app` and no `scp`, so a user's token is never taken here (`internal/idp/entra/app.go`) | The app gate checks every request: the app needs one of `BYWARD_APP_ROLES`, and an allowed client ID and tenant when those are set, else 403 ([app tokens](how-to/app-tokens.md), [ADR-0022](adr/0022-machine-to-machine.md)) |
| An MCP client, for a user, with an ID-JAG (`BYWARD_ID_JAG`, an OIDC IdP, off by default) | `/token`, with the jwt-bearer grant | An ID-JAG the IdP issued it for byward, and the client's own credential below (never `none`) | byward: `typ`, the signature by the ID-JAG issuer's keys, `iss`, `aud`, times, `client_id` the authenticated client, the user key as at sign-in (`internal/idp/oidc/idjag.go`); each ID-JAG is redeemed once (`internal/broker/idjag.go`) | The IdP's admin policy, the [access gate](adr/0015-access-gate.md) at every redemption, the client denylist; one access token and no refresh token ([ID-JAGs](how-to/id-jag.md), [ADR-0034](adr/0034-enterprise-managed-authorization-id-jag.md)) |
| An MCP client, as itself | `/token` and `/revoke` | None, for a public client (PKCE protects the code); a `private_key_jwt` assertion, RS256, PS256 or ES256, each `jti` used once; or, for a [static client](reference/static-clients.md) only, a secret of at least 32 bytes, compared in constant time | byward (`internal/registration/clientauth.go`) | A DCR or CIMD client is never given a secret ([ADR-0008](adr/0008-client-registration.md)); per-address rate limits |
| A stdio upstream process | Its own token socket | The peer's process: the upstream process it was started as, or a descendant | byward, from the socket's peer credentials (`internal/tokensocket/tokensocket.go`) | Answers only for the user that process serves ([ADR-0029](adr/0029-stdio-downstream-token-socket.md)) |
| An operator | The `byward` commands on the host | Access to the host, the settings and the store | The host | No network endpoint ([commands](reference/commands.md)) |
| Anyone who reaches it | The internal listener: health, metrics, the JWKS, and the names a gateway resource hid (`/doctor/hidden-names`, shown as the log shows them) | None | Nobody | Bound to `127.0.0.1:9090` by default ([endpoints](reference/endpoints.md)) |
| Anyone who reaches it, with `--insecure-no-auth` | The MCP endpoint | None | Nobody | Loopback only, and logged at every start (see [Insecure modes](#insecure-modes)) |

**Guessing passwords is the IdP's to stop.** byward never sees a user's password, MFA code or
passkey: the user signs in at the IdP, so credential stuffing, password guessing and their lockout
are the IdP's, under its own lockout policy. byward has **no lockout** of its own,
so none can be triggered against a user. What byward checks itself at `/token` and `/revoke`, a
client's secret or assertion and the codes and refresh tokens it issued, is limited per client
address only, one budget across replicas with PostgreSQL (#902). Access tokens at the MCP endpoint
are not rate-limited: a sealed token cannot be guessed.

**Accepted: failed client authentication is not throttled per client (#939).** Only a static
client has a secret, of at least 32 bytes; DCR and CIMD clients authenticate with a signed
assertion or not at all. Neither can be guessed within the address budgets. A per-client limit
would refuse a client's right credential too, so anyone who knows a client ID, which is not
secret, could lock that client out: the malicious lockout ASVS 5.0.0 6.1.1 asks to avoid. An
unknown client ID and a failed authentication get the same answer at `/token` and `/revoke`
(401 `invalid_client`, "client authentication failed"), so their answer does not say whether a
client ID exists (`/authorize` still shows an error page for an unknown one, as RFC 6749
§4.1.2.1 requires). The audit stream records both as `token_rejected` with `reason`
`invalid_client`.

## Token model

| Artifact | Form | Lifetime | Notes |
|---|---|---|---|
| Access token (`byw_at_…`) | Sealed AES-256-GCM, random 96-bit nonce; claims: grant ID, subject, `iat`, `exp`, and the client ID and the asserted roles, groups, email (with whether it is verified) and name when there are any; key ID and format version in the header. The client holds it but cannot read it | 1 h by default, 5 min to 1 h (`BYWARD_ACCESS_TOKEN_LIFETIME`), capped at the grant's expiry; 30 s clock leeway. Revocations are kept for the longest, 1 h, whatever the setting (`store.RevocationRetention`), so a token minted before a restart that lowered it stays refused until its `exp` | Validated without a store read: open → time → deny list |
| Authorization code (`byw_ac_…`) | Sealed as above, plus a single-use row in the store | 60 s | Reuse, or redemption with the wrong client, redirect URI or verifier, revokes the grant |
| Refresh token (`byw_rt_…`) | 32 random bytes; only the SHA-256 hash is stored | 30 days absolute, 14 days idle by default: absolute 1 h to 89 days (`BYWARD_REFRESH_TOKEN_LIFETIME`; 89 days so that a grant ends inside its dynamically registered client's registration), idle from the access-token lifetime to the absolute one (`BYWARD_REFRESH_TOKEN_IDLE_LIFETIME`). A grant keeps the end it was given; a new idle lifetime applies from the next rotation | Issued to a client that registered the `refresh_token` grant, with or without `offline_access`: as recorded when the login started (the consent page's lifetime), and still at the callback and at `/token`. Rotated on every use. The previous token is accepted again within 30 s; any other reuse revokes the grant. Every refresh also refreshes the IdP tokens and re-runs the gate. |
| IdP tokens | Sealed with the same key ring, purpose `idp-tokens` as associated data | Up to the grant's expiry | Deleted with the grant. Never sent to the client. |
| Login and consent state | Sealed cookie and sealed form field | 10 min | `state` goes to the IdP only after Allow |

The access and refresh token lifetimes and the refresh grace are settings, within the bounds
ADR-0006 §5 sets ([settings](reference/settings.md)). The code and login lifetimes are constants
in `internal/broker/broker.go`.

**Revocation:**

- A revoked grant goes into an in-memory deny list. The list resyncs from the store every 5 s.
- A list more than 30 s stale **refuses every access token** (fail closed), and so does a list that
  has not synced yet (`internal/denylist/denylist.go`).
- `/revoke` revokes the whole grant, whichever of its tokens was sent. A store failure gets 503,
  never a false 200.
- A revocation finishes in the store even when its request ends, as its client going away or the
  proxy's shutdown. That covers one the broker detects outside a refresh token's rotation (a reused
  code, a refresh token reused past the grace, a wrong binding, a denied or refused client), and one
  a client asks for at `/revoke`, the client's lookup and authentication included (a DCR client's lookup and a `private_key_jwt` assertion's replay check are store calls). Its store calls run detached from the
  request, bounded at 5 s; three such calls in a row, the most one request makes, stay inside the shutdown grace. Two cases are left:
  see Known gaps. Before #693, a SQL store failed a revocation left on
  an ended request: the grant stayed live on every replica and its refresh tokens kept working,
  and only this replica's deny list stopped its access tokens.
- The operator commands `byward revoke-user <user key>` and `byward revoke-all --yes` delete the
  grants and record a cut-off in the store, beside a running proxy. Every proxy using the store
  refuses those users' tokens at its next sync (`internal/server/revoke.go`). A cut-off for every
  user is an explicit marker (`scope = 'all'`, checked by the database); a revocation naming
  nothing revokes nobody.
- No revocation request is sent to Entra; the IdP tokens are deleted and expire there.

**Dynamic client registration** ([DCR how-to](how-to/dcr.md), [ADR-0008](adr/0008-client-registration.md) §2–3, §8–10):

- `/register` is open to anyone who can reach the proxy, so a registration grants nothing by
  itself. Every sign-in by a DCR client shows the consent page and labels the app "Not verified",
  and the access gate still applies.
- Rate limit: per address (IPv6 per /64), with a burst ([budgets](reference/rate-limits.md#budgets)).
- Cap: 10,000 live registrations; beyond it, 503 with `Retry-After`.
- A registration never used to redeem a code is deleted after 24 h; a used one expires 90 days
  after its last use.
- No client secret is ever issued; redirect URIs follow ADR-0009, and failing ones are dropped.
- The operator's denylist (`BYWARD_CLIENT_DENYLIST`) refuses CIMD client IDs and redirect hosts at
  registration, `/authorize`, consent and `/token`; a Unicode redirect host matches its `xn--` form,
  where the browser goes. A denied app's next refresh or code redemption revokes its grant, and so
  does a denied CIMD client ID's own `/revoke` request.
  A denied CIMD client ID's access tokens are refused at once; those of an app denied by its
  redirect host run out within an hour (#338).
- Every outcome, refusals included (invalid, rate-limited, capped, store failure), is audited
  (`client_registered`, rate-limited per address, IPv6 per /64) and counted (`byward_dcr_registrations_total`).

**Sign-ins in flight** when a client changes: the client and its redirect URI are checked again at
consent and at `/token`, but not at the IdP callback, which relies on the sealed login cookie. If
the operator removes a redirect URI, denies a host the app returns to, or a DCR registration
expires after the user answered consent, that sign-in still completes for up to 10 min (the login
lifetime): the user is returned to the old redirect URI with a code. `/token` then refuses the
code, because it checks the client and redirect URI again; for an app the denylist now names, it
also revokes the grant the code stands for, with the denylist's reason. This is accepted behaviour,
not a gap: no token is issued. An app is denied as a whole once any of its registered redirect URIs
returns to a denied host: every sign-in stage refuses it, whichever of its redirect URIs it sends.

**Remembered consent** ([ADR-0010](adr/0010-consent-screen.md) §2–3):

- Only clients whose identity is assured are remembered: static clients and CIMD hosts on
  `BYWARD_CIMD_TRUSTED_HOSTS`. Trust is read at every sign-in, so removing a host from that list
  makes its users answer again. Domain CIMD hosts and DCR clients are asked every time (ASVS 5.0.0
  10.7.1).
- The registry is in the store, per IdP user, client, redirect URI and resource, for 30 days from
  the Allow (not extended by use). A later request whose scopes are all approved counts as
  remembered; for a client that registered the `refresh_token` grant the approved scopes must include
  `offline_access`, which an Allow records exactly when the page showed the grant's lifetime, "up to 30 days" by default (never under
  "up to 1 hour", even when requested), so a consent given under "up to 1 hour" asks again (#287).
  In a consent from before that rule, or rewritten by an older replica, `offline_access` does not
  count (#363).
  A consent also records the lifetime its page showed (the grant's, or one access token's) and
  covers a request only while that is at least what the page would show now: after an operator
  raises `BYWARD_REFRESH_TOKEN_LIFETIME` or `BYWARD_ACCESS_TOKEN_LIFETIME`, users are asked again;
  lowering one keeps their consents. A consent that recorded none (from before #727, or rewritten by
  an older replica) reads as 720 hours, the longest page before v0.5.0 (#727).
  `prompt=consent` forces the page.
- Before the sign-in the user is unknown, so a sealed `__Host-` cookie (purpose `consent-hint`)
  names the user the browser last signed in as. It only lets `/authorize` skip the page. The
  callback checks the registry again for the user who actually signed in; on a different user, or
  consent forgotten in between, it issues nothing, clears the cookie and shows the page.
- Every revocation forgets: `/revoke`, refresh-token reuse, and `byward revoke-user` and
  `revoke-all` remove the matching rows in the same transaction as the grants.
- **Silent sign-in (`prompt=none`, OIDC Core §3.1.2.1) never shows the page.** It proceeds only on
  a remembered consent for the user the hint names, and then asks the IdP with its own
  `prompt=none`. Anything else is an OAuth error at the validated redirect URI, with `state` and
  `iss`: `consent_required` for a client asked every time or with no consent covering the request;
  `login_required` without a hint, because nothing goes to the IdP before consent is established
  (ADR-0010 §1); the IdP's own `login_required`, `interaction_required`, `consent_required` or
  `account_selection_required` as it sent them; and `consent_required` when someone else signs in
  behind the hint (nothing issued, the hint cleared). Every refusal is audited (`consent_silent`).
  - The different answers for "no hint" and "a hint but no consent" are not an oracle: the
    request runs in the user's own browser with the user's own hint cookie (`SameSite=Lax`, so a
    cross-site frame never carries it), and the answer goes only to a redirect URI the client
    registered. Only the client learns it, or, for a loopback client, any local process (see the
    accepted local-process item below), and only that this browser's user has not approved it,
    which a page would have shown it too. A third-party site
    can start the request but cannot read where it ends. A client asked every time always gets
    `consent_required`, whatever is remembered. `/authorize`'s rate limit applies before any of
    this.
  - After the IdP, a silent sign-in never ends on a page either: an access-gate denial is
    `access_denied` naming no rule (still audited as `access_denied`), any other IdP failure is
    `server_error` or `temporarily_unavailable`, and a store failure while re-checking the consent
    is `temporarily_unavailable` and keeps the hint.
  - A silent IdP round trip without a hint (for browsers that lost the cookie) is not built; it
    would send the user to the IdP before consent is known. Later, if a real client needs it.
  - **A login is single use on the server too (#150).** The sealed login cookie holds the sign-in
    in progress; every callback that opens it records a hash of its IdP state in the store
    (`spent_logins`, kept for the login lifetime, 10 minutes) before calling the IdP, and refuses
    a second use with "This sign-in has expired." So a kept copy of the cookie cannot finish a
    sign-in twice, including after a rate-limited silent callback that answered
    `temporarily_unavailable`. If the store cannot record the login, the callback stops: a page,
    or `temporarily_unavailable` for a silent sign-in. Accepted: during such a store outage the
    login stays unrecorded, so a client that kept the HttpOnly `__Host-` cookie after being told to
    delete it could finish that sign-in once the store is back; it needs both the outage and that
    client.
  - **A consent page is answered once, at every replica (#903).** The first answer to a consent
    flow is recorded in the store (`consent_answers`, a hash of the flow's ID and the answer, kept
    for the flow's 10 minutes) before Allow goes on to the IdP. The same answer again repeats the
    response without a second audit record; a different one, at any replica, is refused with
    "You already answered this request." If the store cannot record the answer, the page says the
    proxy failed and the answer goes no further.
- **Accepted: a local process can reuse a remembered loopback client.** A loopback redirect URI is
  remembered whatever its port, because ADR-0009 §2 lets the port vary (Claude Code picks a new one
  every run). So, for a remembered loopback client, a process on the user's machine that opens
  `/authorize` with that client ID and its own loopback port gets a code without a consent page;
  PKCE does not help, because that process chooses the verifier. Without remembered consent the
  page would at least show "Claude Code wants…" to a user who did not start it. This is accepted:
  local malware is outside the threat model, and it could read the client's own token store anyway.
  With `prompt=none` such a process also learns, without any page, whether the user has a
  remembered consent for that client (a page used to show when they had not).
  Operators who want the page every time for such clients can leave their CIMD host off
  `BYWARD_CIMD_TRUSTED_HOSTS`; a static client is always remembered.

**Keys:**

- Keys come from `BYWARD_KEYS_DIR`. The file that sorts last seals; every file opens.
  A key file with any permission for its group or others is refused unless it is on a read-only
  mount, as for every secret file; `--dev` relaxes that. A world-writable key file is refused, and
  so is a world-writable directory unless it is on a read-only mount. The identity assertion's
  signing keys (`BYWARD_ASSERTION_KEYS_DIR`) follow the same rules; `--dev` relaxes the
  world-writable rule for neither.
- One key ring serves access tokens, codes, IdP tokens, login cookies, consent flows, the consent hint
  cookie and the upstream's MCP session IDs. Each of its keys derives one key per purpose, with NIST
  SP 800-108r1-upd1's KDF in feedback mode and HMAC-SHA256 (Go's `hkdf.Expand`, checked against
  NIST's ACVP vectors), and each artifact is sealed and opened with its purpose's key only:
  ADR-0006 §8's separate key per purpose. The purpose or token type is also bound as associated data
  ([upgrade](how-to/upgrade.md#sealing-keys-derived-per-purpose-every-user-signs-in-again-once)).
- Rotation is covered in [sealing keys](how-to/sealing-keys.md). Every key and secret, with its
  cryptoperiod, is in [keys and secrets](reference/keys.md).

### Sessions and re-authentication

Three sessions stand between a user and the upstream, and each ends on its own (ASVS 7.1.3):

| Session | Held by | Ends |
|---|---|---|
| The IdP session | The IdP | By the IdP's policy, a sign-out there or an administrator there. byward is not told: it supports no front-channel or back-channel logout |
| The **grant** | byward's store | At its absolute lifetime or after its idle lifetime; by a revocation (`/revoke`, `revoke-user`, `revoke-all`); when the IdP refuses a refresh as `invalid_grant`, or the gate refuses the user at a refresh (`refreshIdP` in `internal/broker/refresh.go`) |
| The MCP client's tokens | The client | The access token at its `exp`, one access-token lifetime at most; the refresh tokens with their grant |

**How they are coordinated.** byward authenticates no one itself: it asks the IdP at every sign-in,
and never prompts a user again on its own. Each refresh of a grant also refreshes its IdP tokens
(ADR-0006 §5–§6), so a session the IdP has ended reaches byward at the grant's next refresh, when
the IdP refuses: the grant is revoked and the client must sign the user in again. Until then the
access token the client holds stays valid, for one access-token lifetime at most (see Known gaps).
Re-authentication is therefore the IdP's policy: its session and refresh-token lifetimes, and any
sign-in frequency it enforces.

**Against NIST SP 800-63B-4** (July 2025; §2.1.3, §2.2.3 and §5.2), as ASVS 7.1.1 asks. The
recommended re-authentication timeouts are 30 days overall at AAL1; 24 hours overall and 1 hour of
inactivity at AAL2; 12 hours and 15 minutes at AAL3. A grant's defaults, 30 days absolute and
14 days idle, are within AAL1. They are longer than AAL2's on purpose: an MCP client often runs
unattended, and a grant that ends every day stops its work until the user signs in again. The IdP's
own policy still applies at every refresh. A deployment that needs AAL2's timeouts at byward sets
`BYWARD_REFRESH_TOKEN_LIFETIME=24h` and `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=1h`, with the access
token at its default of 1 h ([settings](reference/settings.md)).

**How many grants a user may hold** (ASVS 7.1.2). Any number: every sign-in, in every MCP client,
creates a new grant (`CreateGrant` in `internal/broker/authorize.go`), and nothing limits them per
user or per client, so nothing happens at a maximum. `byward revoke-user` ends all of one user's
grants at once ([revoke access](how-to/revoke-access.md)). A maximum, and what to do on reaching it,
is a design decision not yet taken.

## Data classification

What byward handles, in five protection levels, and what each level requires (ASVS 14.1.1,
14.1.2). The controls are the invariants above, tested as each says (ASVS 14.2.4).

| Level | Data | Where it is | Requirements |
|---|---|---|---|
| **Secret** | Keys and secrets ([keys and secrets](reference/keys.md)); tokens: access and refresh tokens, codes, IdP tokens, downstream tokens, PKCE verifiers, client assertions | Files; memory; the store, sealed (AES-256-GCM) or as SHA-256 digests only | Files only, with the file-mode rules; never logged, in any form (invariant 2, `TestEveryPrintingSurfaceDecidesEveryKindAsPinned`); a client's token never reaches the upstream, and the IdP's tokens never reach a client; kept no longer than the lifetimes in the [token model](#token-model) |
| **Personal** | The user key (`tid:oid` for Entra; for OIDC the value of `BYWARD_OIDC_SUBJECT_CLAIM`, `sub` by default); the email, name, roles and groups the IdP gives; the client's address; an MCP resource name that can name a person | Sealed inside tokens and the stored IdP tokens; the user key in the store with each grant and consent; the user key, client address and MCP method and name in the logs; the claims `BYWARD_ASSERTION_CLAIMS` names in the identity assertion | Email and name are never logged as such; with `BYWARD_OIDC_SUBJECT_CLAIM` set to `email`, `preferred_username`, `upn` or `name`, the logged user key is that value. The identity assertion is signed, not encrypted: its claims are readable by anyone on the hop to the upstream, so that hop needs TLS when it leaves the host ([protect the upstream hop](how-to/harden-a-deployment.md#protect-the-upstream-hop)), and only the claims the upstream needs should be asserted. A revoked grant is deleted; a remembered consent lasts to its own end, and a `revoke-user` record names the user. Log retention is the operator's, as personal data under GDPR ([observability](reference/observability.md#logs)) |
| **MCP content** | The bodies of MCP requests and answers, which may hold anything the upstream serves | In flight only | Never stored or logged. Relayed unchanged to an HTTP upstream, whose request body is read only to answer its 401 or 403 ([ADR-0025](adr/0025-upstream-refusal.md)); a stdio upstream's messages are parsed to route them ([ADR-0003](adr/0003-upstream-kinds.md) §4); TLS on the client's hop and, off the host, on the upstream's; every answer `Cache-Control: no-store` |
| **Internal** | Client registrations (name, redirect URIs, public keys), grant and consent records (apart from the tokens a grant holds, which are Secret), revocations, metrics | The store; the metrics endpoint on the internal listener | The store's integrity: a SQLite file in the data directory, or PostgreSQL with `verify-full` TLS; the restore check ([ADR-0007](adr/0007-state-and-storage.md)); the internal listener on loopback by default |
| **Public** | The metadata documents and the identity assertion's public keys | Served on the public routes | Integrity through TLS |

## Cryptography

What a quantum computer would change, by area (#777). Key exchange matters first: traffic
recorded today could be decrypted once one exists. A signature can be forged only from then on,
never after the fact. NIST [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (October 2026)
deprecates RSA, ECDSA and EdDSA signatures after 2030 and disallows them after 2035.

| Area | What byward uses | Post-quantum |
|---|---|---|
| TLS key exchange, on the TLS listener and every outbound connection | Go's `crypto/tls` defaults: byward sets no `CurvePreferences` (`internal/server/wire_tls.go`, `internal/ssrfguard`, the relay and the IdP client). The PostgreSQL driver (pgx) and the OTLP exporters set none either | **Hybrid.** Go offers and prefers X25519MLKEM768 ([Go 1.24](https://go.dev/doc/go1.24)) and SecP256r1MLKEM768 and SecP384r1MLKEM1024 ([Go 1.26](https://go.dev/doc/go1.26)), the groups of [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/), with ML-KEM from [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). A connection is hybrid when its peer supports one of them; otherwise it falls back to a classical group (X25519, P-256, P-384 or P-521). byward controls only its own side: a default PostgreSQL 18 offers only classical groups (`ssl_groups`), and PostgreSQL 17 and earlier cannot offer a hybrid one, so the store connection is classical until the server is configured; Azure Database for PostgreSQL doesn't let you configure it ([post-quantum key exchange](how-to/harden-a-deployment.md#post-quantum-key-exchange), run). `TestTheTLSListenerAgreesEachHybridPostQuantumKeyExchange` and `TestTheRelayTheIdPClientAndTheSSRFGuardAgreeEachHybridPostQuantumKeyExchange` pin each group on those four; no test pins the PostgreSQL and OTLP connections |
| `GODEBUG` | `tlsmlkem=0` turns off all three hybrid groups; `tlssecpmlkem=0` turns off the two `SecP` ones | `doctor`'s **TLS key exchange** check warns on either |
| Behind an ingress or load balancer | The ingress ends the client's TLS | **The ingress decides** the client's key exchange, and, as a TLS client, the hop to byward's listener when that hop is TLS. Some are classical by default or on the backend hop: an AWS load balancer created outside the console gets a classical policy, and Google Cloud load balancers offer hybrid on the frontend only; Azure Front Door's policy doesn't cover the origin hop ([per ingress](how-to/harden-a-deployment.md#post-quantum-key-exchange)) |
| The TLS listener's certificate | Whatever `BYWARD_TLS_CERT_FILE` holds; one pair | ECDSA or RSA usually. An ML-DSA certificate works on Go 1.27 (run), for a private PKI: Chrome has no immediate plan to add traditional post-quantum X.509 certificates to its root store |
| CNSA 2.0 | The hybrid groups above | SecP384r1MLKEM1024 includes ML-KEM-1024 inside a hybrid group. CNSA 2.0 asks for ML-KEM-1024 on its own by 2033 (as widely reported; NSA's documents not checked); Go 1.27 supports it through `CurvePreferences`, but byward has no setting for it (#190) |
| Sealed tokens, codes, stored IdP tokens, login cookies, consent flows | AES-256-GCM (`internal/token`) | **Kept.** IR 8547 lists AES-256 among its block ciphers, in post-quantum security category 5, its highest |
| Identity assertion to the upstream | ES256 (P-256, `internal/assertion`) by default; ML-DSA-44, -65 or -87 when an ML-DSA key signs (preview, #817) | **Classical by default; ML-DSA as an opt-in preview.** An operator who adds a seed-only ML-DSA key with a later name switches the assertion to ML-DSA ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), go-jose v4.1.9 on Go 1.27). Its keys (`AKP`) are served only at `/.well-known/jwks-ml-dsa.json`, never in `/.well-known/jwks.json`: an `AKP` key beside the EC key makes the whole set fail to parse in Grafana 13.3.2, mcp-trino 4.3.1, and go-jose before v4.1.9 or on Go before 1.27 (#789, run). It stays a preview while no upstream in the how-tos verifies ML-DSA in its current release (re-checked 2026-12-12: MCP Toolbox, FastMCP, mcp-clickhouse, Grafana, mcp-trino, Trino); Grafana is closest (grafana/grafana#139728). An ML-DSA-65 assertion grows the header from about 0.5 KB to about 4.9 KB |
| IdP tokens byward verifies; client assertions it accepts or sends | RS256 for Entra; RS256, PS256 and ES256 for an OIDC IdP and for `private_key_jwt` | **Classical**, as the IdPs sign: byward verifies what they issue. ML-DSA signatures for JOSE ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) are in go-jose v4.1.9, which byward uses, on Go 1.27. byward accepts none yet. On 2026-12-04 none of Entra, Okta, Google, Auth0 or Keycloak 26.8.2 issued ML-DSA tokens, published ML-DSA keys or accepted ML-DSA client assertions (their discovery documents and JWKS, run; Keycloak, read in the source). An IdP that adds an ML-DSA key does not break sign-in: byward's JWKS parser skips keys it cannot use (`idp.ParseJWKS`, read in the source) |

**FIPS 140-3.** The standard build claims no FIPS 140-3 validation. The FIPS 140-3 variant (the
`-fips` image and archives, [ADR-0019](adr/0019-packaging.md), amended 2026-12-13) uses the FIPS 140-3
validated Go Cryptographic Module v1.26.0 (CMVP certificate #5581) and runs in FIPS 140-3 mode: Go's
TLS then drops TLS 1.0 and 1.1, ChaCha20-Poly1305 and plain X25519, and the hybrid groups above stay.
`doctor`'s **FIPS 140-3 mode** check reports the mode and the module. The certificate covers Go's
module, not byward or the deployment ([run the FIPS 140-3 variant](how-to/fips.md)).

## Known gaps

| Gap | Effect | Tracking |
|---|---|---|
| ASVS 5.0.0 10.7.3, 10.4.9 and 7.5.2 (user review and revocation of granted access) | Not met for users: there is no user-facing page to review or revoke granted access. Operators revoke with `byward revoke-user` or `byward revoke-all` ([revoke access](how-to/revoke-access.md)). | ADR-0010 §11 |
| The OAuth rate limits fall back to each replica's own budget while PostgreSQL is slow or down | Past `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT`, N replicas allow up to N times the budget until the store answers again; the limits never switch off. Counted in `byward_rate_limit_degraded_total` and audited as `rate_limit_degraded` ([several replicas](reference/rate-limits.md#several-replicas)). | By design (#902) |
| The audit log's limit on unauthenticated events is per replica and tracks at most 10,000 keys | Per replica by design: sharing it would cost a store write per unauthenticated event, the traffic it limits, so across N replicas the total is N times the per-replica rate. A key is a source (an address, or an IPv6 /64), an event and an outcome. A sender holding a larger block, such as an IPv6 /48 (65,536 /64s), can fill the table within one window and keep it full while it sends from those keys about once a minute. Meanwhile records with a new key (a new source, or a known source's new event or outcome) share one overflow budget of 10 per minute, so they can crowd out each other. A full table is summarised, not silent: what the overflow budget drops, and the unreported counts of keys removed from the table, are reported as `suppressed=N` on its next record or, once the table has room again, on the next new key's first record; that record names its own source, event and outcome. | #904 (decided: per replica); `internal/audit/audit.go`, `internal/logging/limiter.go` |
| Refresh drops the IdP's new tokens when sealing them fails | Kept when the gate cannot decide or the store fails to rotate (#92); a sealing failure leaves nothing safe to store. Fails closed: an unneeded sign-in with IdPs that revoke rotated refresh tokens. Entra is not affected. | `internal/broker/refresh.go` |
| A span limit setting that is not a number is printed with its value | `go.opentelemetry.io/auto/sdk` v1.2.1 (`limit.go`), linked in through `go.opentelemetry.io/otel`, reads `OTEL_ATTRIBUTE_COUNT_LIMIT`, `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT` and the `OTEL_SPAN_*`, `OTEL_EVENT_*` and `OTEL_LINK_*` limits when the process starts, even with tracing off. It warns about a non-integer value, value included, through Go's default logger to stderr, before byward can install its own logger. These settings hold numbers; a credential lands there only if pasted into the wrong one. | Upstream: [open-telemetry/opentelemetry-go-instrumentation#3952](https://github.com/open-telemetry/opentelemetry-go-instrumentation/issues/3952); found in #274 |
| A client's `tracestate` is exported with each span unchanged | With tracing on, the `tracestate` header a client sends is carried into its server span and to the collector as sent, as W3C Trace Context intends, so a secret a client puts there reaches the trace backend. It is the client's own value, like the MCP body byward relays as bytes. byward's own fields (the span name and `http.request.method`) hold only a route and a known method or `_OTHER`. Tracing is off by default. | `TestEveryPrintingSurfaceDecidesEveryKindAsPinned` (`cmd/byward/testdata/walk.shown`), #828 |
| A consent remembered by v0.5.0 under a lowered lifetime covers up to 30 days after an upgrade | A consent records the lifetime its page showed since #727; one written by v0.5.0, or re-approved by a v0.5.0 replica during a rolling upgrade, recorded none and reads as 720 hours. If an operator lowered `BYWARD_REFRESH_TOKEN_LIFETIME` or `BYWARD_ACCESS_TOKEN_LIFETIME` on v0.5.0 and raises it after the upgrade, such a consent covers grants up to 30 days without the page, until its own 30 days from its Allow end, and only for clients whose consent is remembered (static clients and trusted CIMD hosts). `byward revoke-all` after the upgrade closes it at once. | #748 |
| A secret with no documented prefix, pasted into a setting that is not secret, is shown | Config refuses, before anything prints it, a value that would show a secret in any setting that is not secret: a token by a prefix its vendor documents (GitHub, Slack), one of byward's own access tokens, codes or refresh tokens (#828), a connection string with a password, or a JWT, named by the setting and the kind only (`internal/config/secretkind.go` reading the catalogue in `internal/logging/secretkind.go`, #495, #657). A secret with no documented prefix passes wherever its characters are allowed: an Entra client secret, about 40 letters, digits and `~._-`, is a valid app role value (`BYWARD_APP_ROLES`, `BYWARD_GATE_ROLES` with Entra), and any such value is a valid role or group name with another IdP, a claim name, a scope, a header name (`BYWARD_UPSTREAM_STRIP_HEADERS` and the header settings), a host in a host list, the OIDC client ID or key ID, or display wording (`BYWARD_OPERATOR_NAME`, `BYWARD_RESOURCE_NAME`, `BYWARD_SCOPE_DESCRIPTION`, `BYWARD_OIDC_NAME`). Such a value is accepted and appears in `--print-config` and the startup log. A list setting is read entry by entry, and a connection string whose password a comma splits across two entries is refused too, except when the part before the comma is all digits, which reads as a port: such a value, pasted into a list such as `BYWARD_GATE_ROLES`, is shown. | #495 |
| An opaque Bearer or Basic credential, pasted with its scheme into a setting that is not secret, is printed whole by `--print-config` | For `Bearer <opaque token>` or `Basic <base64>` in a setting that is not secret: **refused by config: no. Redacted in logs: yes**, since the redactor matches any Bearer or Basic value, in the startup log and every other line. **Shown by `--print-config`: yes, whole**, in a setting shown as given (`BYWARD_OPERATOR_NAME`), a path setting, the stdio upstream's program, and a client denylist entry, which it shows percent-escaped. Config does not refuse by the scheme. Over the repository's prose (every `*.md` and `settings.go`, 11,911 lines), the redact rule matches 42 lines, everyday wording among them ("Basic tier"). The scheme with a token68 of 16 or more characters matches 3, and with a digit in the token, 1, a real JWT example. A JWT behind the scheme is refused by its shape, and a vendor token by its prefix, so what is left is an opaque token. The walk pins every cell that shows it (`cmd/byward/testdata/walk.shown`). | #657 |
| An error message names a file with `%q`, which shows a default-ignorable character raw | Errors that name a file the operator gave or keeps (an assertion key file, for example) quote it with Go's `%q`, which escapes what `strconv.IsPrint` rejects but writes a default-ignorable character it accepts, such as U+034F, as itself. A value shown as given (`--print-config`, the startup log, `revoke-user`) and every log line escape it (#739). | #657 |
| Page wording and the resource name may hold a default-ignorable character | `BYWARD_OPERATOR_NAME`, `BYWARD_SCOPE_DESCRIPTION` and `BYWARD_OIDC_NAME` refuse control and format (Cf) characters, but accept the other default-ignorable code points, such as U+034F COMBINING GRAPHEME JOINER or U+3164 HANGUL FILLER, which show as nothing; `BYWARD_RESOURCE_NAME` checks neither. The operator sets them all. The operator name and the scope text reach the consent page as given, and the resource name is served as given as `resource_name` in the protected resource metadata; the consent page strips such characters from the IdP label, the upstream's name and a client's name. A URL refuses them since #743. | #658 |
| stdio upstream processes share byward's uid where Landlock is missing or low | Landlock isolation closes the reads between upstream processes and into byward's files (byward's environment, fds and memory are closed on Linux in any case: invariant 20, #786), except: on a host without Landlock, where `auto` runs unconfined (GKE before 1.37.1, RHEL 9.0 to 9.5, Cloud Run's first generation, likely AWS Fargate, Docker Desktop before 4.60); below Landlock ABI 3, `truncate(2)` of byward's files; below ABI 6, signals to byward and other processes, and abstract Unix sockets; below ABI 9, connecting to another process's token socket, which the descendant check still refuses; under `auto`, one of byward's own paths under a default path; and the network. Startup and `doctor` name each gap the running host leaves open. | #182 |
| A /revoke whose client's metadata or key fetch outlasts 5 s loses its revocation on an ended request | At /revoke, a CIMD client's lookup waits on its shared metadata fetch, and its authentication on its jwks_uri fetch, for at most the 5 s the detached lookup is given. A fetch that runs to its own 5 s timeout answers after that, so the lookup fails as unavailable (a stale cached copy it would then serve is never reached), and a client that has gone does not retry. Lengthening the wait would break the shutdown bound. Accepted, not fixed: a metadata host slow enough to hit its own timeout, on a request that also ended, is rare, and a longer lookup bound would crowd the 25 s shutdown grace. | Accepted (#693) |
| One revocation still runs on the request's context | A refresh token reused within the grace that is not the latest one is revoked by the store inside the rotation, which stays on the request's context so that a failed rotation keeps the old token valid. A request that ends there leaves the grant live in the store until the next presentation of its token past the grace, which the broker revokes detached. Accepted, not fixed: running the rotation detached would end the rule that a failed rotation keeps the old token valid for a retry, and the replayer gains nothing, since no answer reaches a request that ended and the next presentation past the grace revokes the grant. | Accepted (#693) |
| A legacy request whose MCP client left logs its late answer at WARN | The upstream is not told of the cancellation in the legacy era, so its answer arrives with no request waiting, and is logged "upstream response for no waiting request". It is noise, not a failure. | No issue (`internal/upstream/stdio/bridge.go`; #672 lifecycle matrix) |
| A 2025-11-25 upstream session opened for a 2025-11-25 client of a gateway resource lives until the upstream ends it | Such a session is opened at the client's `initialize` and sealed into its session ID, so any replica can adopt it (ADR-0036 §10). No replica sends it a `DELETE`, since another may be using it, and a client's `DELETE` gets `405`: a sealed session cannot be revoked (P5-5). The session stays open at the upstream until its own idle expiry, if it has one; each `initialize` opens a new one with every 2025-11-25 upstream. A session opened for a 2026-07-28 client is a replica's own, and still gets a `DELETE` when idle and at shutdown. | [#969](https://github.com/byward-dev/byward/issues/969) |
| MFA and re-authentication are the IdP's | byward neither requires nor checks MFA: it reads no `acr` or `amr` claim and sends no `acr_values`. It sends no `max_age` and never reads `auth_time`, so the IdP's single sign-on decides how long a user goes without signing in again (ASVS 5.0.0 6.3.3, 7.6.1). Require MFA and a sign-in frequency at the IdP, for example with Entra Conditional Access. | [ASVS self-assessment](security/asvs.md) |
| With several protected resources, revocation and token lifetimes are the proxy's | With a resources file, `revoke-user` ends a user's grants on every resource, and the access- and refresh-token lifetimes are the same for all. To take a user off one resource, remove their role or group for it at the IdP: the resource's gate refuses them at their next refresh, at most one access-token lifetime later ([several MCP servers](how-to/several-resources.md#3-decide-who-may-use-which-server)). | ADR-0035, Consequences: a lifetime per resource and `revoke-user --resource`, if an operator asks |
| A user disabled at the IdP keeps access for one access-token lifetime | byward hears of a disabled user only at the next refresh, when the IdP refuses it. Until then, the user's access tokens keep working: 1 hour at the default `BYWARD_ACCESS_TOKEN_LIFETIME`. No IdP signal reaches byward when a user is disabled: Entra offers third-party resources neither Continuous Access Evaluation nor back-channel logout, Keycloak's back-channel logout doesn't fire on disable, and Okta offers neither. The controls are a short `BYWARD_ACCESS_TOKEN_LIFETIME` (down to 5 minutes; each refresh asks the IdP again) and `byward revoke-user` called from the operator's own offboarding automation, which ends them at once ([revoke access](how-to/revoke-access.md)) (ASVS 5.0.0 7.4.2). Revisit when Entra transmits Shared Signals (SSF), Keycloak's SSF leaves experimental, Graph `user` notifications are shown to fire on disable within minutes, or a production deployment asks for sign-out propagation. | ADR-0006; #901 ([findings](https://github.com/byward-dev/byward/issues/901#issuecomment-7677265152)) |
| An empty access gate with Entra admits every user of the tenant | With Entra, a gate with no roles and no groups starts with a warning, and every user of the tenant can sign in, guests included unless Entra restricts them. An OIDC IdP refuses an empty gate unless `BYWARD_GATE_ALLOW_EMPTY` is set (ASVS 5.0.0 8.2.1). With a resources file, this applies to each resource that gives no gate rules of its own, by name; a resource with its own rules is not open to every user. Set `BYWARD_GATE_ROLES` or `BYWARD_GATE_GROUPS`, or turn on Entra's "Assignment required". | ADR-0015 §3 |
| ID-JAGs need a client with a credential | byward has no DPoP or mTLS binding, so it cannot redeem a sender-constrained ID-JAG, and refuses one with `cnf`. A public client (`none`) cannot redeem an ID-JAG, and neither can a DCR client, whose ID no IdP can name in advance. Only a static client with a secret or key, or a CIMD client with `private_key_jwt`, can (ADR-0034 §4). | ADR-0014 §5, [ID-JAGs](how-to/id-jag.md) |
| Refresh tokens are not sender-constrained | A refresh token is bound to its client ID, not to a key the client holds (there is no DPoP), and a just-rotated one is still accepted for `BYWARD_REFRESH_GRACE` (30 s by default). A stolen refresh token used within the grace is not detected as reuse (ASVS 5.0.0 10.4.5). `BYWARD_REFRESH_GRACE=0s` removes the grace, for clients that don't need it. | ADR-0006 §4 |
| RSA keys of 2048 bits are accepted | The smallest RSA key byward accepts or signs with is 2048 bits (`internal/idp/clientauth.go`), about 112-bit security, below ASVS 5.0.0 11.2.3's 128 bits. This covers the Entra certificate, the OIDC and token-exchange client keys, and client assertions. The how-tos make 2048-bit keys. Raising the minimum would refuse keys that work today. | [ASVS self-assessment](security/asvs.md) |
| Static backend credentials are accepted | The IdP client secret, the upstream credential and the PostgreSQL password are static secrets, read from files (ASVS 5.0.0 13.2.1). With Entra, a certificate or a federated credential avoids the client secret; with an OIDC IdP, `private_key_jwt` does. | [ASVS self-assessment](security/asvs.md) |
| Client-supplied URLs may name any public host | The SSRF guard keeps client metadata and `jwks_uri` fetches off private and loopback addresses, but allows any public `https` host. CIMD documents may come from any host while `BYWARD_CIMD_ALLOWED_HOSTS` is empty, the default; a registered client's `jwks_uri` has no host list (ASVS 5.0.0 13.2.4, 13.2.5). | [ASVS self-assessment](security/asvs.md) |
| The consent hint cookie outlives a revocation | The sealed consent hint cookie stays in the browser for up to 30 days, and byward sends no `Clear-Site-Data`. After a revocation, it matches no remembered consent, so it only lets `/authorize` look one up (ASVS 5.0.0 14.3.1). | [ASVS self-assessment](security/asvs.md) |

## Dependencies and supply chain

Direct modules (`go.mod`), checked against `go.mod` by `lint:docs`
([updating a dependency](maintainers/dependencies.md)):

| Module | Version | Purpose |
|---|---|---|
| `code.dny.dev/ssrf` | v0.3.0 | The SSRF guard's dial-time address check for client-supplied URLs (`internal/ssrfguard`) |
| `github.com/go-jose/go-jose/v4` | v4.1.9 | Verifying IdP ID tokens, client assertions and the JWKS. The only JOSE/OIDC library: no go-oidc, no x/oauth2 ([ADR-0026](adr/0026-idp-adapters-go-jose-only.md)). |
| `golang.org/x/net` | v0.64.0 | `idna`: shows punycode on the consent page |
| `modernc.org/sqlite` | v1.63.0 | The pure-Go SQLite store (the default store). |
| `github.com/jackc/pgx/v5` | v5.13.0 | The PostgreSQL store, for several replicas (`internal/store/postgres`) |
| `github.com/jackc/pgservicefile` | v0.0.0-20240606120523-5a60cdf6a761 | Reads the PostgreSQL service file the driver would read, to check the secret files it names are private (`internal/store/postgres`) |
| `golang.org/x/sys` | v0.50.0 | The peer credentials of a stdio process asking the token socket (`internal/tokensocket`); `prctl` to make byward non-dumpable (`internal/isolation`); the Landlock system calls that isolate each stdio process (`internal/isolation`) |
| `github.com/go-logr/logr` | v1.4.4 | Routes the tracing SDK's own errors into byward's log (`internal/tracing`) |
| `github.com/modelcontextprotocol/go-sdk` | v1.9.0 | Tests only: the real-client and assertion-contract tests |
| `golang.org/x/oauth2` | v0.37.0 | Tests only: the go-sdk client's refreshing token source in the real-client test, which go-sdk already requires. byward's own code does not import it ([ADR-0026](adr/0026-idp-adapters-go-jose-only.md)). |
| `github.com/google/jsonschema-go` | v0.4.3 | Tests only: validates files against the generated resources file schema (`internal/config`) |
| `github.com/prometheus/client_golang` | v1.25.0 | `/metrics` |
| `github.com/tailscale/hujson` | v0.0.0-20261208193648-91791f591629 | Blanks comments and trailing commas in the resources and static clients files before the strict readers; its error text is never shown, only the line and column (`internal/registration`, ADR-0036 §9) |
| `go.opentelemetry.io/otel`, `go.opentelemetry.io/otel/sdk`, `go.opentelemetry.io/otel/trace` | v1.47.0 | Traces, used only when `OTEL_TRACES_EXPORTER` is set |
| `go.opentelemetry.io/contrib/exporters/autoexport` | v0.72.0 | The span exporter `OTEL_TRACES_EXPORTER` names (`internal/tracing`) |

Proxy-token cryptography is the Go standard library only: `crypto/aes`, `crypto/cipher` GCM,
`crypto/sha256` and `crypto/rand`.

**Build and release** (`.goreleaser.yaml`, `.github/workflows/release.yml`):

- Releases are built only from a `v*` tag.
- Signing is cosign keyless: the image by digest, and a bundle for `checksums.txt`.
- Each archive gets a syft SBOM. The image gets a buildx SBOM and provenance (`mode=max`).
- GitHub build-provenance attestations (`actions/attest`) cover the archives and the image.
- Builds use `-trimpath -buildvcs=true` and the commit timestamp. CI checks reproducibility with a
  rebuild (`reproducible.yml`).
- Actions are pinned by SHA and linted with actionlint and zizmor.
- Licence check: Apache-2.0, BSD, MIT and ISC only.
- OpenSSF Scorecard (`scorecard.yml`). Dependabot for Go modules, Actions and the base-image
  digest, with a 14-day cooldown.
- golangci-lint includes `gosec`.

Verification commands are in [packaging](reference/packaging.md#verifying-a-release); releases
are on [GitHub](https://github.com/byward-dev/byward/releases).

The project's own practices (access control, the build and release pipeline, documentation and
vulnerability handling) are self-assessed against the OSPS Baseline, levels 1 and 2, in
[OSPS Baseline self-assessment](security/osps-baseline.md). The machine-readable summary is
[security-insights.yml](../security-insights.yml).

Three more self-assessments, made on 2026-12-04 at commit `3c2309c9`:

- [OWASP ASVS 5.0.0](security/asvs.md), levels 1 and 2, for the chapters byward implements. It has
  one row per requirement, and each new gap it found is a [Known gaps](#known-gaps) row.
- [OpenSSF Best Practices, silver](security/bestpractices-silver.md).
- [OpenSSF Scorecard](security/scorecard.md): the checks below 10, and whether each is fixable.

The [assurance case](security/assurance-case.md) argues why these claims hold: the secure design
principles applied, and each 2025 CWE Top 25 weakness with its countermeasure.

No one has audited byward ([#268](https://github.com/byward-dev/byward/issues/268)).

## Reporting a vulnerability

Report privately through GitHub's
[Report a vulnerability](https://github.com/byward-dev/byward/security/advisories/new). Never
open a public issue. The first response comes within 14 days. Details, scope and supported versions
are in [SECURITY.md](../SECURITY.md).
