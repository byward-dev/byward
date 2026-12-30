# Assurance case

Why byward's security claims hold, argued from what already exists: the
[security posture](../security-posture.md) (threat model, invariants, known gaps), the
[architecture](../architecture.md), the ADRs and the tests. This page links them and adds two
things they do not give: an argument that secure design principles were applied, and a map from
common weaknesses to their countermeasures. It answers the OpenSSF Best Practices silver criterion
`assurance_case` ([self-assessment](bestpractices-silver.md)).

**This is self-assessed: no one has audited byward** ([#268](https://github.com/byward-dev/byward/issues/268)).
Written on 2026-12-05 against `main`. Invariant numbers are those of the
[security invariants](../security-posture.md#security-invariants) table. Every test this page
names existed on that date; `mise run check` keeps checking only those the invariants table names
(`scripts/posture-tests-check.sh`).

## 1. Claim and scope

**The claim:** a request reaches the upstream MCP server only on behalf of a user the operator's IdP
signed in, whom the access gate admitted and who approved that MCP client; the upstream learns who
the user is only from byward, never from a token the client sent; and byward neither leaks the
secrets it holds nor can be made to fetch from a private address for a client.

What byward guarantees, and what it does not do (authorize tools, inspect content, rate-limit MCP
traffic), is listed under [What it is](../security-posture.md#what-it-is). Each threat and its
protection is in the [threat model](../security-posture.md#threat-model).

**Out of scope** (from the threat model): a compromised upstream, which receives every MCP request
and answer; a compromised host or container runtime, where the sealing keys, secret files and
process memory are readable; and a compromised IdP or IdP tenant admin. The operator is fully
trusted. Local malware on a user's machine is outside the threat model too
([Remembered consent](../security-posture.md#token-model), "Accepted: a local process can reuse a
remembered loopback client").

## 2. Trust boundaries

The boundaries, who is on the far side, what byward trusts there and which package enforces it are
in [Architecture § Trust boundaries](../architecture.md#trust-boundaries): the public listener, the
browser at the broker, client-supplied URLs, the IdP, the HTTP upstream, stdio upstream processes,
the store and the operator. The [data flows](../architecture.md#data-flows) show where requests
cross them.

## 3. Secure design principles

The principles OpenSSF lists for `know_secure_design`: the eight of
[Saltzer and Schroeder](https://web.mit.edu/Saltzer/www/publications/protection/), plus limited
attack surface and input validation with allowlists. Each row says how byward applies the
principle, where to see it, and where it falls short.

| Principle | How byward applies it | Where | Where it falls short |
|---|---|---|---|
| **Economy of mechanism** | byward does authentication only: no per-tool authorization, no content inspection, and an HTTP upstream's MCP bodies relayed as bytes. One JOSE library (go-jose), no OAuth or OIDC client library; proxy-token cryptography is the Go standard library. | [ADR-0001](../adr/0001-scope-auth-only-proxy-entra-first-class.md), [ADR-0005](../adr/0005-auth-modes-broker-only.md), [ADR-0026](../adr/0026-idp-adapters-go-jose-only.md), [Dependencies](../security-posture.md#dependencies-and-supply-chain) | A stdio upstream's messages are parsed to route them ([ADR-0003](../adr/0003-upstream-kinds.md) §4), and when an HTTP upstream answers 401 or 403, the request's JSON-RPC id and method are read from a copy of up to 64 KiB to answer it ([ADR-0025](../adr/0025-upstream-refusal.md), `internal/upstream/relay/refusal.go`) |
| **Fail-safe defaults** | No start without an IdP and a sealing key (exit 2); loopback binds; secrets from files by default, a scalar secret from the environment only as a logged choice; an empty `Origin` allowlist; no trusted `X-Forwarded-For`; unknown `BYWARD_*` variables refuse to start. A deny list more than 30 s stale refuses every access token. A stdio upstream is isolated with Landlock by default. | [Secure defaults](../security-posture.md#secure-defaults), [Revocation](../security-posture.md#token-model), invariants 11, 17; `TestUnknownEnvSuggestsSetting`; `internal/denylist` | With Entra, an empty access gate admits every user of the tenant, with a warning ([Known gaps](../security-posture.md#known-gaps)) |
| **Complete mediation** | Every MCP request other than a CORS preflight passes the token guard, after the Host and Origin checks; the gate runs at sign-in and at every refresh; `/token` checks the client, redirect URI and PKCE again; app-only tokens are checked on every request. | Invariants 9, 17, 19; `internal/resource` (Guard), `internal/origin`, `internal/gate`; `TestChecksRunBeforeAuthentication` | An access token is checked without a store read, so a user disabled at the IdP keeps access for one access-token lifetime ([Known gaps](../security-posture.md#known-gaps)) |
| **Open design** | The source, ADRs, threat model and this case are public (Apache-2.0). Security rests on keys the operator holds (sealing and assertion keys, secret files), never on a hidden mechanism; no key is derived from the IdP client secret. | Invariant 11; [keys and secrets](../reference/keys.md) | — |
| **Separation of privilege** | Reaching the upstream needs several independent conditions: an IdP sign-in, the access gate, the user's consent for that client, and a sealed token bound to this resource URL. An app-only token needs a pinned issuer and audience, `idtyp=app` and a required app role. The internal listener (metrics, probes) is separate from the public one. | Invariants 5, 6, 7, 19; [ADR-0015](../adr/0015-access-gate.md), [ADR-0022](../adr/0022-machine-to-machine.md) | MFA is the IdP's: byward neither requires nor checks it ([Known gaps](../security-posture.md#known-gaps)) |
| **Least privilege** | The image runs as uid 65532 on distroless, non-root. byward never sends its own IdP credential on a caller's behalf. An HTTP upstream gets an assertion for its own audience, never the client's token; a stdio process gets an allowlisted environment and, with Landlock, reaches only its own session directory, the system's read-only paths and the paths the operator allows. On Linux byward is non-dumpable, so its own upstream processes cannot read its memory or environment. | Invariants 1, 19, 20; [ADR-0019](../adr/0019-packaging.md), [ADR-0016](../adr/0016-identity-propagation.md); `internal/isolation`, `internal/upstream/stdio/command.go` | stdio processes share byward's uid; without Landlock they are unconfined, with a warning ([Known gaps](../security-posture.md#known-gaps)) |
| **Least common mechanism** | An upstream process never serves more than one user, and each gets its own session directory (always with isolation on, which is the default where Landlock exists); legacy MCP sessions are bound to their user; rate limits are per address; each sealed artifact binds its purpose as associated data. | Invariant 13; `internal/upstream/stdio`, `internal/mcpsession`, `internal/ratelimit` | One key ring seals every purpose; ADR-0006 §8 asks for a key per purpose ([Known gaps](../security-posture.md#known-gaps)) |
| **Psychological acceptability** | The secure setup is the default, so an operator does not have to opt in to it. Every relaxation is a named setting, logged at every start; refusals name the setting and why, never the text given. `byward check --offline` and `doctor` report mistakes before users meet them. The consent page names the client and labels an unverified one "Not verified". | Invariants 2, 12; [Insecure modes](../security-posture.md#insecure-modes); `internal/config/refusal.go`, `internal/broker/consentpage.go`; [commands](../reference/commands.md) | The consent page is English only |
| **Limited attack surface** | One upstream per proxy; MCP methods GET, POST and DELETE only (405 otherwise); no network endpoint for operator commands; the internal listener on loopback by default; no telemetry or update check; a static binary built with `CGO_ENABLED=0` on a distroless image; MCP bodies relayed as bytes. | `internal/server/server.go` (`mcpMethods`); [endpoints](../reference/endpoints.md); [ADR-0018](../adr/0018-hardening.md), [ADR-0019](../adr/0019-packaging.md) | `/register` is open to anyone who can reach the proxy, with its own controls (rate limit, cap, consent every time) |
| **Input validation with allowlists** | Redirect URIs match a registered list exactly; Host and Origin against allowlists; methods against a list; the stdio environment from an allowlist; CIMD and DCR metadata validated strictly; settings each parsed by their shape; bodies, tokens and registries bounded. | Invariants 1, 10, 14, 17; [ADR-0008](../adr/0008-client-registration.md), [ADR-0009](../adr/0009-redirect-uri-policy.md), [ADR-0031](../adr/0031-setting-shapes.md); `FuzzMatchRedirect` | `BYWARD_CLIENT_DENYLIST` is a denylist, an extra control on top of consent. Client-supplied URLs may name any public host ([Known gaps](../security-posture.md#known-gaps)) |

## 4. Common weaknesses

The [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html), the list
MITRE's [Top 25 page](https://cwe.mitre.org/top25/) linked as current on 2026-12-05, in its rank
order. For the authentication, session, token, OAuth, cryptography, configuration, data-protection
and logging chapters of OWASP ASVS 5.0.0, the requirement-by-requirement map is the
[ASVS self-assessment](asvs.md); this table does not repeat it.

| Rank | Weakness | Countermeasure, or why it does not apply |
|---|---|---|
| 1 | CWE-79 Cross-site scripting | byward's only HTML is the consent and error pages, rendered with `html/template` (`internal/broker/page.go`, `consentpage.go`), with CSP `script-src 'none'` and `frame-ancestors 'none'`. MCP answers are relayed, never rendered. `TestErrorPageEscapesInputAndIsLockedDown` |
| 2 | CWE-89 SQL injection | Store queries are fixed SQL with bound parameters (`internal/store/sqlite`, `internal/store/postgres`); no query is built from a request value |
| 3 | CWE-352 Cross-site request forgery | The consent answer needs one `Origin` equal to the public origin, `Sec-Fetch-Site: same-origin` when sent, a `__Host-` binding cookie and a sealed flow ([threat model](../security-posture.md#threat-model), CSRF row); `TestConsentBindsThePageToTheBrowserWithAHostOnlyCookie`, `TestTheConsentOriginCheckDecidesEveryHostFamilyAsPinned`. The MCP endpoint takes a bearer token, not a cookie, and checks `Origin` (invariant 17) |
| 4 | CWE-862 Missing authorization | Every MCP request needs a proxy token (or an app-only token with a required role; [What it is](../security-posture.md#what-it-is)), and the access gate decides who may sign in (invariant 19; [ADR-0015](../adr/0015-access-gate.md)). By design there is no per-tool authorization: [What it is](../security-posture.md#what-it-is), "It does not" |
| 5 | CWE-787 Out-of-bounds write | Not applicable in byward's code: Go is memory safe and bounds-checked, built with `CGO_ENABLED=0`. `unsafe` appears only in `internal/isolation/landlock_linux.go`, to pass two system-call structs. Dependencies are not covered by this argument: `modernc.org/sqlite` is SQLite translated from C to Go and uses `unsafe`; govulncheck and Dependabot watch them (invariant 18) |
| 6 | CWE-22 Path traversal | No path comes from a client: routes are fixed, a stdio session directory is made by `os.MkdirTemp` (`internal/upstream/stdio/stdio.go`), and every other file path is an operator setting |
| 7 | CWE-416 Use after free | Not applicable: garbage-collected Go (see rank 5) |
| 8 | CWE-125 Out-of-bounds read | Not applicable: bounds-checked Go (see rank 5) |
| 9 | CWE-78 OS command injection | No shell runs a request value. A stdio upstream is started from the operator's command as an argument vector, never through a shell (`internal/upstream/stdio/stdio.go`, `internal/isolation`); the user's identity reaches the command only as environment values, and the user's requests only on stdin. The script `byward init entra` prints quotes every URL for the shell, and its other values are validated or fixed (`internal/idp/entra/setup.go`); `TestSetupScriptNeverRunsShellCodeFromAURL` |
| 10 | CWE-94 Code injection | Not applicable: byward evaluates no code and loads no plugins. The `text/template` in `internal/idp/entra/setup.go` is a fixed template with quoted operator values (rank 9) |
| 11 | CWE-120 Classic buffer overflow | Not applicable (see rank 5) |
| 12 | CWE-434 Unrestricted file upload | Not applicable: byward accepts no files. Request bodies are bounded (invariant 14) |
| 13 | CWE-476 NULL pointer dereference | In Go a nil dereference panics; it cannot corrupt memory. A panic in an HTTP handler becomes a bare 500 (invariant 15, `recoverer` in `internal/server/server.go`, `TestRecovererHidesPanicDetails`). A panic in a goroutine a gateway resource starts ends only that goroutine's work (`contain` in `internal/gateway/contain.go`, `TestEveryGoroutineContainsAPanic`). The JWKS refetch, the CIMD fetch and the downstream token exchange recover from one too. One in any other goroutine would end the process |
| 14 | CWE-121 Stack-based buffer overflow | Not applicable (see rank 5) |
| 15 | CWE-502 Deserialization of untrusted data | Untrusted input is decoded as JSON (`encoding/json`), JOSE (go-jose) or form and query values, into fixed types; no `gob`, XML or YAML, and no type information read from input. Sealed tokens are opened (AEAD) before their payload is decoded (invariant 7) |
| 16 | CWE-122 Heap-based buffer overflow | Not applicable (see rank 5) |
| 17 | CWE-863 Incorrect authorization | Tokens are bound to this resource URL and their type (invariants 6, 7); codes to their client, redirect URI and verifier (invariant 9); refresh tokens to their client; the gate re-runs at every refresh. `TestTokenForOneResourceNeverOpensForAnother`, `TestTypesNeverCross`, `TestTokenEndpointRechecks` |
| 18 | CWE-20 Improper input validation | Allowlists and bounds (section 3, last row); fuzz targets, whose seed corpus runs in every check and which are fuzzed nightly ([CONTRIBUTING.md § Test policy](../../CONTRIBUTING.md#test-policy)); the `input_validation` row of the [silver self-assessment](bestpractices-silver.md) |
| 19 | CWE-284 Improper access control | The trust boundaries and what enforces each ([architecture](../architecture.md#trust-boundaries)); fail-safe defaults (section 3) |
| 20 | CWE-200 Exposure of sensitive information | Tokens and secrets are never logged, by an attribute allowlist and redaction (invariant 2, `TestEveryPrintingSurfaceDecidesEveryKindAsPinned`); errors never echo secrets or upstream internals (invariant 15); no client token reaches the upstream (invariant 1); MCP answers are `Cache-Control: no-store`. Open items are under [Known gaps](../security-posture.md#known-gaps) (`tracestate`, values pasted into settings that are not secret) |
| 21 | CWE-306 Missing authentication for critical function | Every MCP request and every token operation is authenticated ([Ways to authenticate](../security-posture.md#ways-to-authenticate)). The internal listener (health, metrics, JWKS) has no authentication by design and binds to loopback by default; operator commands have no network endpoint. `--insecure-no-auth` turns authentication off only on loopback, logged at every start ([ADR-0027](../adr/0027-insecure-no-auth.md)) |
| 22 | CWE-918 Server-side request forgery | Client-supplied URLs are fetched only through the SSRF guard: `https`, port 443, public addresses checked at dial time, no redirects (invariant 4, `internal/ssrfguard`, `TestNonPublicAddressesAreRefused`). IdP endpoints come from config (invariant 3) |
| 23 | CWE-77 Command injection | As rank 9 |
| 24 | CWE-639 Authorization bypass through a user-controlled key | Identifiers a client sends are sealed or bound: grant and user are inside the AEAD-sealed token; the upstream's `Mcp-Session-Id` is replaced by a sealed value bound to the user (invariant 13, `TestASessionThatIsNotTheCallersGets404AndNeverReachesTheUpstream`); a stdio process key is bound to one user (`TestKeyIsBoundToOneUser`); `/revoke` with another client's token is refused (`TestRevokeRefusesAnotherClientsToken`) |
| 25 | CWE-770 Allocation without limits or throttling | Per-address rate limits on the OAuth endpoints; MCP requests capped in flight; DCR capped at 10,000 registrations of at most 28 KiB (`TestRegistrationsAreCapped`, `TestTheLargestRegistrationIsWithinItsStatedSize`); body, token and static-client limits, consent answers kept only for their flow (invariant 14, `TestBodyOverLimitIs413AndAtLimitPasses`); every `http.Server` timeout set (invariant 18); `BYWARD_STDIO_MAX_PROCESSES`. MCP traffic is not rate-limited ([What it is](../security-posture.md#what-it-is)), and the audit limiter's table can be filled ([Known gaps](../security-posture.md#known-gaps)) |

## 5. Residual risk

What the argument above does not cover is listed, with its effect and tracking, in
[Known gaps](../security-posture.md#known-gaps): the accepted design limits (one key ring, MFA at
the IdP, refresh tokens not sender-constrained) and the open items. The
[ASVS self-assessment's gaps](asvs.md#gaps) and the
[OSPS Baseline self-assessment](osps-baseline.md) cover the requirements and project practices
behind them. A change that adds a gap adds a Known gaps row; a change that breaks an invariant is
not merged (AGENTS.md, Security rules).
