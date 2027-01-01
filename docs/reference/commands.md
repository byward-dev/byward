# Commands reference

`byward` with no command runs the proxy. The commands below read the same `BYWARD_*` environment
as the proxy ([settings](settings.md)), so run them with the proxy's configuration;
`downstream-token` is the exception: it reads only `BYWARD_DOWNSTREAM_TOKEN_SOCKET`. They take no
setting flags; give settings through the environment. A stdio upstream given on the command line goes
after `--`, as for the proxy (`byward check --offline -- /usr/local/bin/server --flag`); none of
these commands starts it. Without authentication (`BYWARD_INSECURE_NO_AUTH`) the broker's store is off, so
revoke-user, revoke-all and store new-epoch exit 2, and no identity assertion is sent, so jwks exits 2
too. jwks also exits 2 with a stdio upstream, which gets no identity assertion. `byward --help` lists
them.

| Command | What it does | Network | Exit codes |
|---|---|---|---|
| `byward check --offline [--json] [--explain] [--as …] [--diff <baseline> [--no-new-access]] [-- <command>]` | validates the configuration as the proxy does at startup, and prints the effective access ([below](#effective-access)) | none | 0, 1, 2 |
| `byward doctor [--json] [-- <command>]` | probes the running proxy as MCP clients do, and the IdP app | the public URL and the IdP | 0, 2, 4, 8, 12 |
| `byward init entra --tenant <id>` | prints the `az` commands for the Entra app registration and a minimal env file | none | 0, 2 |
| `byward init resources [--upstream <name>=<url>]...` | prints a starting resources file: one gateway resource, at `BYWARD_PUBLIC_URL`'s path or `/mcp` ([below](#byward-init-resources)) | none | 0, 2 |
| `byward revoke-user (--key=<user key> \| <user key>) [-- <command>]` | ends one user's access ([below](#byward-revoke-user)) | the store | 0, 1, 2 |
| `byward revoke-all --yes [-- <command>]` | ends every user's access ([below](#byward-revoke-all)) | the store | 0, 1, 2 |
| `byward store new-epoch --yes [-- <command>]` | after restoring the PostgreSQL store: starts a new store epoch, so refresh tokens from before it are refused ([below](#byward-store-new-epoch)) | the store | 0, 1, 2 |
| `byward jwks` | prints the identity assertion's public keys as a JWKS, for an upstream that loads them from a file ([below](#byward-jwks)) | `--ml-dsa` | 0, 2 |
| `byward downstream-token [--json]` | run by a stdio upstream process or one of its descendants: prints its user's On-Behalf-Of token from `BYWARD_DOWNSTREAM_TOKEN_SOCKET`, for a server that takes a credential command ([below](#byward-downstream-token)) | the token socket | 0, 1, 2 |

Decisions: [ADR-0020](../adr/0020-configuration.md) §7–8, [ADR-0021](../adr/0021-observability.md) §11,
[ADR-0013](../adr/0013-discovery-and-errors.md) §8, [ADR-0012](../adr/0012-entra-specifics.md) §10, §12.

## `byward check --offline`

Checks everything the proxy checks at startup that needs no network and writes nothing:

- the settings (unknown names, values, required settings);
- the sealing keys and the static clients file (optional while CIMD or DCR is on);
- the IdP settings (Entra or `oidc`) and the access gate, and the IdP credential file if there is one:
  the Entra client certificate (an RSA key of 2048 bits or more, its certificate; an expired
  certificate is a configuration error) or the `oidc` client key;
- the secret files' permissions, as at startup (relaxed with `--dev`);
- a stdio upstream's command (`BYWARD_UPSTREAM_COMMAND` or the command after `--`): it must be found
  and executable, as at startup; it is never started;
- the store: with SQLite, its paths (an existing state directory must be a directory, a missing one
  is created at startup, and the counter file's directory must exist, it is not created); with
  PostgreSQL, the DSN as startup parses it, including the `sslmode=verify-full` rule, without
  connecting. Nothing is created;
- with `BYWARD_TLS_CERT_FILE`, the TLS certificate and key: readable, a matching pair, and valid now;
- since v0.9.0, per HTTP upstream, `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE` (readable, a matching
  pair, valid now) and `BYWARD_UPSTREAM_TLS_CA_FILE` (readable, at least one PEM certificate);
- with `OTEL_TRACES_EXPORTER` set, the trace exporter as startup builds it from the `OTEL_*` settings:
  an unknown exporter or OTLP protocol, or, over `http/protobuf` (the default), an insecure endpoint
  (`http://` or `unix://`, or `OTEL_EXPORTER_OTLP_[TRACES_]INSECURE=true` with an endpoint that is
  neither `http://` nor `https://`) with a CA certificate or a client certificate and key, is a
  configuration error. Since v0.9.1 an `https://` endpoint wins over the insecure setting: the
  exporter keeps TLS and verifies the collector, with the CA certificate when one is set. An
  `http://` endpoint wins too, so with `OTEL_EXPORTER_OTLP_[TRACES_]INSECURE` set to anything but
  `true`, which asked for TLS, it is a configuration error over either protocol. It connects to
  nothing, and never prints a setting's value. A value the exporter ignores (a header it cannot
  parse, a missing CA file) is logged as a `tracing error` on standard error, in the proxy's log
  format, as at startup, and check still passes; the sampler and resource settings are read only at
  startup. Run check with the proxy's `OTEL_*` settings.

It prints each relaxation (`warn  relaxation: …`) and the warnings the proxy would log at startup (an
empty access gate, generic consent wording, a client secret or client certificate that expires within 30 days, a TLS certificate that
expires within 30 days or names neither the public URL's host nor an allowed host, a client key
algorithm the IdP refuses (Okta: PS256), and with PostgreSQL the reminder that every replica needs the
same keys), then `configuration OK`. With an oidc IdP, an `info  client credential:` line before it
names the credential: a client secret, or `private_key_jwt` with its signing algorithm and its key ID
if set. A problem is a
configuration error on standard error, exit code 2. `check` without `--offline` is refused, so that a
script written today keeps meaning the same thing.

### Effective access

Check also prints the effective access before `configuration OK`: who may reach each
tool, prompt and resource ([ADR-0036](../adr/0036-resource-modes.md) §4, §24). There is a line per resource, upstream,
kind and who gets the names (the caller set and its rule, users, apps or anyone):

```text
access resource g, upstream a at http://a:9000/mcp, tools: get (toolset read), list (toolset read) ← users in caller set staff (rule a.tools[0])
access resource g, upstream b at http://b:9000/mcp, tools: every one ← every user the gate admits (no rules here)
```

- **An upstream with rules** ([tool permissions](settings.md#resources-file)) gives each
  name only to the callers of the caller sets its rules name, after the gate: the users of a set of
  users, and the app-only callers of a set of apps, with a line for each set the gate names that they
  pass it by (`through the gate by caller set …`, when that is another set). The rule is named as the
  `permission_rule` audit field names it. A kind no rule of that upstream allows is not printed:
  nobody gets it.
- **An upstream without rules**, and a resource in direct mode, give every name of each kind to every
  user the gate admits. With app-only tokens (`BYWARD_APP_TOKENS`), they also give it to every app
  the app gate admits: beside a resources file, a line per caller set the resource's
  `gate-app-callers` names. An upstream that needs On-Behalf-Of gives app-only callers nothing
  ([app-only tokens](../how-to/app-tokens.md#beside-a-resources-file)). Without authentication,
  they give it to anyone.
- **`--explain`** adds, under each line, every condition a caller must meet, and where it comes from:
  the IdP (`idp`), the proxy's gate, the resource's own gate, the app gate, or the caller set.
- **`--json`** prints the access as a report on standard output, and nothing else. The warnings, the `--as`
  line and `configuration OK` go to standard error. The report has a `version` (1) and one entry per grant
  (`access`). It is the baseline `--diff` reads.
- **`--as roles=<a,b>` and `--as groups=<a,b>`** print only what a caller with those claims reaches.
  `--as` is a claim set, not a user: check contacts no IdP, and the decision reads only the roles
  and groups in the proxy token. A line before the access names the claims it read. The IdP and the gate's
  other lists (tenants, email and hosted domains) are taken as met. A value shaped like a secret is
  refused.
- **`--diff <baseline.json>`** compares the access with a report saved earlier from
  `check --offline --json`. It prints the grants added (`added`) and removed (`removed`), each with
  its conditions, and a count. A grant is new unless one baseline grant alone covers it: the same
  resource, upstream, target, what the upstream is sent and kind, the same name or every name, the same callers (users or apps) or
  anyone, and each list of the baseline grant met by every caller of the new one. A role or group
  added to a list, a list removed, a name, a caller set or an upstream given access count as new
  when they let in a caller, or reach a name, that the baseline did not. Another IdP, tenant, client,
  claim roles and groups are read from, subject claim (`BYWARD_OIDC_SUBJECT_CLAIM`), audience
  (`BYWARD_OIDC_AUDIENCE`) or sign-in scopes (`BYWARD_OIDC_SCOPES`), or ID-JAG redemption turned on
  or off, always counts as new. A rule
  that only repeats access the baseline gives does not. Two grants that only together cover a
  new one leave it new, so the check fails closed.

  The target is the server an upstream reaches, as `--print-config` shows it: a URL with its path
  parameters, query and fragment hidden, or a stdio command as its program and how many arguments. Each line names it
  (`upstream a at http://a:9000/mcp`). A name pointed at another server is new access; a change the
  display hides, such as in a URL's query or a stdio argument, is not seen. A baseline saved by a byward without targets makes every grant new,
  and the check says to re-save the baseline.

  What an upstream is sent about each caller is part of each grant too, and `--explain` and `--diff`
  print it on a `sends` line under the grant's line:

  ```text
           sends assertion claims="email,roles"; identity-headers; downstream-token audience="orders-api" scopes="orders.read" client="byward"
  ```

  It lists the identity assertion's claims (`BYWARD_ASSERTION_CLAIMS`), with `unverified-email` under
  `BYWARD_ASSERTION_UNVERIFIED_EMAIL` beside `email`, and `identity-headers` (`BYWARD_IDENTITY_HEADERS`), for an
  HTTP upstream. It also lists a downstream token's scopes (`BYWARD_OBO_SCOPES`); with the token
  exchange, its audience (`BYWARD_OBO_AUDIENCE`) and the client that asks for it
  (`BYWARD_OBO_CLIENT_ID`, or the sign-in client). Any change to it is new access, narrowing
  included: it is new disclosure to the upstream, or a downstream token that grants something else.
  Lists compare in any order. The sign-in scopes count as part of the IdP: a scope can decide which
  claims arrive, and it shapes the token byward exchanges. Whether it does is unverified per IdP, so
  any change fails closed.

  The other settings never change the access. Which clients may register (`BYWARD_DCR`,
  `BYWARD_CIMD` and its host lists, `BYWARD_CLIENT_DENYLIST`, `BYWARD_STATIC_CLIENTS_FILE`) is out of
  scope; every client still needs a user who passes the gate and consents. Credentials, header
  names, timeouts and consent wording don't change it either. A test lists every sign-in, gate,
  app gate, client registration, identity, downstream-token and development setting, every
  per-resource setting and every resources-file key, with its reason
  (`internal/config/accesswalk_test.go`). A new one, or a new group of settings, fails it until it
  is classified.
- **`--no-new-access`**, with `--diff`, exits 1 when anything is added, and names the count on
  standard error. Narrowing a list, a name or a caller set never fails it; another IdP, tenant,
  client, claim roles and groups are read from, a changed subject claim, an audience set, changed or
  unset, a sign-in scope added or removed, ID-JAG redemption turned on or off, or any change to what an
  upstream is sent, does. The added lines' `idp` condition names the
  setting, such as `oidc-subject-claim="email"` or `oidc-audience="https://api.example.com"`, or the
  removed lines' for an audience unset. Each field of the `idp` condition is labelled and quoted, so
  a claim name that holds spaces never reads as another field. Run it in CI against the report of
  the configuration you last approved:

  ```sh
  byward check --offline --json > approved-access.json   # once, after review
  byward check --offline --diff approved-access.json --no-new-access
  ```

`--diff` takes neither `--json` nor `--as`. A baseline of another report version, or one that does
not read as a report, is a configuration error (exit 2) that never quotes the file. `--print-config`
prints one line per resource that points here, so there is one printer of the access.

## `byward doctor`

Run it where the proxy runs, with the same environment, while the proxy is running. It reaches the
proxy at `BYWARD_PUBLIC_URL`, as an MCP client would, and the IdP: Entra at
`login.microsoftonline.com`, or an `oidc` IdP's discovery document, key set and token endpoint. It sends no
token to the proxy, and it calls no Microsoft Graph API.

A configuration error stops doctor before any check, with exit code 2. Otherwise it prints one line
per check, with the fix below each problem:

```text
pass  proxy  protected resource metadata (path-inserted): https://mcp.example.com/.well-known/oauth-protected-resource/mcp names resource https://mcp.example.com/mcp and issuer https://mcp.example.com
fail  idp    entra app and credential: Entra rejected the client secret (AADSTS7000215)
             fix: the file named by BYWARD_ENTRA_CLIENT_SECRET_FILE must hold the secret's value, not its ID; ...
```

### Checks

| Class | Check | Passes when |
|---|---|---|
| `proxy` | TLS certificate expiry | Since v0.3.0: with `BYWARD_TLS_CERT_FILE`: the chain's first certificate to expire is more than 30 days from expiry (a warning at 30 days or less; a failure when the files are not valid yet or cannot be served) |
| `proxy` | TLS certificate names | Since v0.3.0: with `BYWARD_TLS_CERT_FILE`: the certificate covers the public URL's host or a `BYWARD_ALLOWED_HOSTS` entry (otherwise a warning: fine when only an ingress connects and verifies another name) |
| `proxy` | upstream | passes once the configuration loads: names the HTTP upstream, and the environment's HTTP proxy its requests go through (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`; by scheme and host only), or the stdio command that was found. A warning when Go refuses `HTTP_PROXY` because `REQUEST_METHOD` is set (its CGI guard, which `NO_PROXY` does not lift), or when the proxy setting's credentials hold an unescaped character (such as `/`, `?` or `#`), which Go then reads partly as the host, or cannot read a host from at all. Since v0.9.0, also a warning when an `https://` proxy is in front of an upstream with `BYWARD_UPSTREAM_TLS_CA_FILE` or `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE`: Go speaks TLS to that proxy with the upstream's settings ([mTLS to the upstream](../how-to/upstream-mtls.md)). A proxy setting Go cannot parse is ignored without an error, so then no proxy is named. Since v0.11.0, fails when byward cannot create a stdio process's session directory in its temporary directory (`TMPDIR`, or `/tmp`), such as with a read-only root filesystem and no volume there: no process can start then, and every request to this upstream fails. Doctor creates one and removes it, so run it in the proxy's container. Doctor never reaches the upstream, and never starts a stdio process |
| `proxy` | upstream TLS client certificate | Since v0.9.0: with `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE`, per upstream: the file as the next connection reads it; the chain's first certificate to expire is more than 30 days from expiry (a warning at 30 days or less; a failure when a certificate is expired or not valid yet, with the time a running proxy starts presenting one not valid yet). A file that cannot be read, or whose key does not match, stops doctor with an error, as it stops startup. See [mTLS to the upstream](../how-to/upstream-mtls.md) |
| `proxy` | upstream TLS CA bundle | Since v0.9.0: with `BYWARD_UPSTREAM_TLS_CA_FILE`, per upstream: names the subject of each certificate in the bundle, the only roots that upstream is trusted through. A file that cannot be read, or holds no PEM certificate Go accepts, stops doctor with an error, as it stops startup. See [mTLS to the upstream](../how-to/upstream-mtls.md) |
| `proxy` | stdio isolation | with a stdio upstream: passes when each upstream process is confined with Landlock, naming the running ABI. Fails when `BYWARD_STDIO_ISOLATION=auto` starts without isolation because Landlock is unavailable (naming why), when the container refuses the seccomp filter, when `auto` had to allow the directory of the command or of an argument outside every rule, or when one of byward's own files sits under a path every confined process can read. A warning for `off`, and for each gap the ABI leaves open (below 3, 6 and 9). Under `on`, what fails here refuses to start instead. See the [stdio how-to](../how-to/stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward) |
| `proxy` | trust store | Since v0.3.0: where the roots byward trusts for the IdP, an https upstream and client metadata documents (CIMD) come from: `SSL_CERT_FILE` and `SSL_CERT_DIR` (and how many certificates each yields), or the system's default locations, and how many roots Go loaded. A warning when `SSL_CERT_FILE` cannot be read or holds no PEM certificate Go accepts (Go reads nothing from it, without an error, and the warning says what it trusts instead), or when it names a file other than a public bundle and `SSL_CERT_DIR` leaves out the public directories (`/etc/ssl/certs`, `/etc/pki/tls/certs`): Go then reads only those, so the public roots are dropped unless that file holds them. On macOS and Windows either setting replaces the system's verifier, which is a warning too, unless `GODEBUG=x509sslcertoverrideplatform=0` keeps that verifier: both settings are then ignored, a warning when either is set. Each `SSL_CERT_DIR` entry is read as Go reads it: a warning when an entry is not a directory Go can read or holds no PEM certificate Go accepts, or when no entry exists; an entry that does not exist beside others is reported as skipped. The warnings say what Go trusts instead: on macOS and Windows, an entry or file that fails other than by not existing makes Go fall back to the system's verifier when nothing else yields a certificate. See [trust a private CA](../how-to/private-ca.md) |
| `proxy` | TLS key exchange | the hybrid post-quantum key exchanges Go enables by default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are on for the TLS listener and every outbound connection. A warning when `GODEBUG` holds `tlsmlkem=0`, which turns off all three, or `tlssecpmlkem=0`, which turns off the last two, read as Go reads it (the last entry wins, only `0` turns one off). See [Cryptography](../security-posture.md#cryptography) |
| `proxy` | FIPS 140-3 mode | says whether FIPS 140-3 mode is on and which Go Cryptographic Module provides it, with its CMVP certificate. Passes for the standard build with the mode off, and for the `-fips` build with the mode on (module v1.26.0, certificate #5581). A warning when the `-fips` build runs with `GODEBUG=fips140=off`, when the mode is on with a module that has no CMVP certificate (the standard build run with `GODEBUG=fips140=on`), and under `GODEBUG=fips140=only`, which Go means for testing. Doctor reports its own process, so it matches the proxy when both run the same binary with the same `GODEBUG`. See [run the FIPS 140-3 variant](../how-to/fips.md) |
| `proxy` | upstream hop | shown only as a warning: the HTTP upstream is `http` and its host resolves to a public address, so the secrets each request carries (the identity assertion, the upstream credential, an On-Behalf-Of token) travel in clear. A host that does not resolve gets no warning. Also logged at startup, and by `check --offline` for an upstream given as an address |
| `proxy` | identity headers | with `BYWARD_IDENTITY_HEADERS` and an HTTP upstream: the upstream's host resolves only to loopback, private, link-local, shared (CGNAT) or unspecified addresses (a warning when it has a public address or does not resolve). A hint, not a guarantee: doctor sees addresses, not who can reach them |
| `proxy` | rate limits | With authentication: says where the per-address OAuth budgets are counted: in the proxy's memory on the SQLite store, or shared by every replica through the PostgreSQL store, where a store that does not answer within 200 ms leaves each replica its own budget (`byward_rate_limit_degraded_total`). Read from the settings; doctor does not connect to the store. See [rate limits](rate-limits.md#several-replicas). From v0.10 a warning when the public URL is `https`, byward serves no TLS and `BYWARD_TRUSTED_PROXIES` is unset: a reverse proxy is then in front, and all users share its [address](rate-limits.md#client-address). Otherwise it passes, and says so when the setting is unset |
| `proxy` | configuration | never fails; since v0.3.0: one warning per relaxation that `--dev` or `--insecure-no-auth` turned on (`relaxation: …`, as `check --offline` prints it); one per startup warning (an empty access gate, generic consent wording), and with the PostgreSQL store the reminder that every replica needs the same keys |
| `proxy` | protected resource metadata (path-inserted) | `/.well-known/oauth-protected-resource<path>` answers 200 with `resource` equal to the public URL and our issuer first in `authorization_servers` |
| `proxy` | protected resource metadata (root) | the same at `/.well-known/oauth-protected-resource` |
| `proxy` | authorization server metadata (RFC 8414) | `/.well-known/oauth-authorization-server` names our issuer, `authorization_response_iss_parameter_supported: true`, `S256`, and a `revocation_endpoint` |
| `proxy` | authorization server metadata (OpenID) | the same for `/.well-known/openid-configuration` |
| `proxy` | unauthenticated MCP request | a POST without a token gets 401 whose `resource_metadata` is one of the URLs above and resolves |
| `proxy` | Host header | no response was 421; a reverse proxy that changes `Host` shows up here |
| `proxy` | identity assertion keys (discovery) | with an HTTP upstream: the OpenID discovery document names byward's issuer and a `jwks_uri`, on the public URL's own address (from v0.11), that serves the key signing assertions, as a verifier using only discovery (MCP Toolbox) needs |
| `proxy` | hidden names | only with a gateway resource ([ADR-0036](../adr/0036-resource-modes.md) §6): a warning for each tool, prompt or resource the running proxy hid for its name or URI, with its resource and upstream, read from `GET /doctor/hidden-names` on the internal listener. Names are shown as the log shows them, quoted. Doctor never lists an upstream itself, so it sees only names some caller's list has held, on the replica it reaches, since that replica started; a pass says so. A skip when the internal listener is off, does not answer, or answers anything but this configuration's hidden names |
| `proxy` | unserved names | only where a gateway upstream's rule allows a name exactly, never `*` ([ADR-0036](../adr/0036-resource-modes.md) §24 point 6): a warning for each allowed tool, prompt or resource that no list of its upstream has held, with its resource and upstream, read from `GET /doctor/unserved-names` on the internal listener. Names are shown as the log shows them, quoted. Doctor never lists an upstream itself, so it knows only the lists callers made on the replica it reaches, since that replica started: an upstream and kind with no list seen yet is a skip, not a warning per name. One warning, and none per name, where the running proxy's allowed names for an upstream and kind differ from this configuration's. A skip when the internal listener is off, does not answer, or answers anything but this configuration's gateway upstreams |
| `proxy` | authentication | only with `BYWARD_INSECURE_NO_AUTH`: always a warning, since there is no discovery and no IdP to check |
| `idp` | discovery | with an `oidc` IdP or preset: the discovery document at `BYWARD_OIDC_ISSUER` names that issuer exactly |
| `idp` | signing keys | Since v0.10.0: with an `oidc` IdP or preset: the key set at the `jwks_uri` of the IdP's discovery document, read as sign-in reads it, has a signing key; a key byward cannot use is skipped, not a failure. A key set that cannot be fetched, is not a JWK Set, or has no signing key fails, and so, under `GODEBUG=fips140=only`, does one whose keys carry an `x5c` chain ([FIPS 140-3](../how-to/fips.md)); the message names the cause. A skip when discovery failed |
| `idp` | client credential | Since v0.3.0: with an `oidc` IdP or preset: a token request with a made-up authorization code is answered `invalid_grant` with a 4xx status, so the IdP accepted the client ID and the secret or key and refused only the code. `invalid_client`, `unauthorized_client`, or `access_denied` with 401 (Auth0) fail, with a fix naming the credential's setting; for a secret, the fix adds that the IdP app must allow `client_secret_post` (byward sends the secret in the request body), and the message notes a discovery document whose `token_endpoint_auth_methods_supported` leaves it out (#929); any other answer is a warning. The IdP's `error_description` is never shown (an IdP may echo the request into it). Needs no user. Keycloak, Okta, Auth0 and Google were measured to check the client before the code; for plain `oidc` a pass says that order is assumed. The message names the credential (a client secret, or the `private_key_jwt` algorithm and key ID); a refused key's fix also names its algorithm; at a preset that refuses that algorithm (Okta: PS256), the fix leads with the refusal and what to set instead, then the usual checks. Unless the probe passed or its fix already leads with the refusal, a key algorithm the preset refuses is added to its result, after the probe's own fix, with a fix naming `BYWARD_OIDC_CLIENT_KEY_ALG`; a skipped probe then becomes a warning |
| `idp` | ID-JAG issuer | Since v0.8.0: with `BYWARD_ID_JAG` on: the discovery document of the issuer whose ID-JAGs are redeemed names it exactly, and its key set has a signing key. That issuer is `BYWARD_OIDC_ISSUER`, or with `okta` the org authorization server, its origin; a passing message says which and does not print it. Discovery, keys or a key set that fail are a failure, whose message adds the fetch's error. A resource whose upstream gets the user's IdP token (`BYWARD_OBO_AUDIENCE`) refuses ID-JAGs, and gets its own warning ([ADR-0036](../adr/0036-resource-modes.md) §7); in a gateway resource, one for each such upstream, naming it |
| `idp` | entra tenant | the tenant's v2 discovery document exists and names its v2 issuer |
| `idp` | entra signing keys | the tenant's key set has a signing key |
| `idp` | entra app and credential | a client-credentials request for `api://<client-id>/.default` succeeds: Entra accepted the tenant, the client ID and the credential. A secret or a certificate is first tried for `https://graph.microsoft.com/.default`, which tests it with assignment required too: a token for that is then enough for a pass (below). Needs no app permission |
| `idp` | entra access token | the token for `api://<client-id>/.default` verifies, is version 2.0 (`requestedAccessTokenVersion: 2`) and has `aud` = the client ID |
| `idp` | entra idtyp claim | the token carries `idtyp=app` (otherwise a warning, or a failure while `BYWARD_APP_TOKENS=entra`: app-only callers need it, ADR-0022) |
| `idp` | entra redirect URI | always a skip: only Microsoft Graph can read it. The fix is the `az ad app show` command that checks it; a wrong redirect URI fails the first sign-in with AADSTS50011 |
| `idp` | entra app roles | always a skip, for the same reason; the fix lists the roles the app must define for every access gate, the proxy's and, with a resources file, each resource's own, and the app roles for app-only callers (`BYWARD_APP_ROLES`) |
| `idp` | client secret expiry | `BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT` is more than 30 days away (a warning at 30 days or less, a failure once passed, a skip when unset) |
| `idp` | client certificate expiry | with `BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE` instead of a secret: the certificate's own end date is more than 30 days away (a warning at 30 days or less, a failure once passed) |

With assignment required on the app (as `init entra` sets it, and
[hardening](../how-to/harden-a-deployment.md) recommends), Entra answers the client-credentials request
for the app's own resource with AADSTS501051 unless the app holds a role on itself, and it may answer so before it
checks a secret or a certificate, so even for a wrong one. Since v0.10.0 doctor therefore first requests a token for
Microsoft Graph with a secret or a certificate, which needs no assignment: a good one passes and a wrong one
fails ([#1116](https://github.com/byward-dev/byward/issues/1116)). Every run
makes this request, with assignment required or not, so the tenant's sign-in log may show the app asking for
Microsoft Graph. Doctor drops that token unread and calls no Graph API. If Entra's token endpoint
doesn't answer, doctor waits for the timeout of both requests, about 5 s each. Two cases stay a skip, with
the command that checks the credential by hand
(`az ad app credential list`, with `--cert` for a certificate, or `az ad app federated-credential list`):

- a federated credential, which doctor doesn't try for Graph;
- a secret or a certificate when the Graph request gets neither a token nor a code about the credential:
  a Conditional Access policy blocks it, for one, or it times out.

With assignment required and a credential that isn't refused, the access token is a skip, with the
`az ad app show` command that checks its version by hand. On AADSTS501051, v0.9 reported any credential
as a skip, and earlier releases as passed, even a wrong one ([#1105](https://github.com/byward-dev/byward/issues/1105)).

With `BYWARD_INSECURE_NO_AUTH` there is no discovery and no IdP: doctor runs the TLS certificate and
`configuration` checks (among them its relaxations, `AUTHENTICATION IS OFF` included), then
`upstream`, `trust store`, `TLS key exchange`, `FIPS 140-3 mode` and `upstream hop`, then reports `authentication` as a warning.

With a resources file (`BYWARD_RESOURCES_FILE`, [ADR-0035](../adr/0035-several-protected-resources.md)), doctor
checks each resource and fails if any of them fails. `upstream`, `upstream TLS client certificate`,
`upstream TLS CA bundle`, `stdio isolation`, `upstream hop` and `identity headers` run for each resource's
upstream, and `protected resource metadata (path-inserted)` and `unauthenticated MCP request` at each
resource's URL. Each such result names its resource: `(resource a)` after the check's name in the text,
`resource` in the JSON. In a gateway resource, which has one or more named upstreams
([ADR-0036](../adr/0036-resource-modes.md)), a result about one of them also names it, as the `ID-JAG issuer` warning does:
`(resource g, upstream mail)` in the text, `upstream` in the JSON. `protected resource metadata (root)` then passes
when the root answers 404, since no one resource owns it; a document there fails, as something in front of
the proxy serves it. `check --offline` checks each resource's upstream the same way.

### Statuses and exit codes

| Status | Meaning |
|---|---|
| `pass` | checked and right |
| `warn` | works, but look at it; does not change the exit code |
| `skip` | could not be checked; the message says why and the fix how to check by hand |
| `fail` | wrong; the fix names what to change |

| Exit code | Meaning |
|---|---|
| 0 | no check failed (warnings and skips allowed) |
| 2 | configuration error; no check ran |
| 4 | a `proxy` check failed |
| 8 | an `idp` check failed |
| 12 | both (4 OR 8) |

### `--json`

One JSON document on standard output, the checks in the order they ran. Fields are only ever added.

```json
{
  "checks": [
    {
      "class": "idp",
      "name": "entra app and credential",
      "status": "fail",
      "message": "Entra rejected the client secret (AADSTS7000215)",
      "fix": "the file named by BYWARD_ENTRA_CLIENT_SECRET_FILE must hold the secret's value, not its ID; ..."
    }
  ]
}
```

| Field | Type | Values |
|---|---|---|
| `class` | string | `proxy`, `idp` |
| `name` | string | a check name from the table above |
| `resource` | string, omitted when empty | with a resources file, the resource's `name` the result is about |
| `upstream` | string, omitted when empty | in a gateway resource, the `name` of the upstream the result is about; a direct resource's upstream has no name |
| `status` | string | `pass`, `warn`, `skip`, `fail` |
| `message` | string | what doctor found |
| `fix` | string, omitted when empty | what to change, or how to check by hand |

## `byward init entra`

```sh
byward init entra --tenant <tenant-id> [--public-url <url>] [--upstream-url <url>] [--secret-years 1|2] [--credential secret|certificate] > byward-entra.sh
```

Prints a shell script; byward runs none of it, calls no API and never sees the client secret.
`--public-url` and `--upstream-url` default to `BYWARD_PUBLIC_URL` and `BYWARD_UPSTREAM_URL`, and init
checks both as the proxy checks those settings: a URL the proxy would refuse exits 2 before any script
is printed, and a password in it is never shown. A URL whose text, as the script would print it, holds
a secret's kind (a GitHub or Slack token, a byward token, a connection string with a password, a
JWT) is refused the same way, the query of `--upstream-url` included, since the script prints that
URL whole. Review the script, then run it with the Azure CLI signed in to the tenant (`az login --tenant <tenant-id>`;
the script stops if `az` is signed in elsewhere). It follows
[the Entra quickstart](../how-to/quickstart-entra.md) step 1 and adds what app-only callers need
(ADR-0022 §6):

1. a single-tenant app registration with the redirect URI `https://<public host>/callback/entra`;
2. one Microsoft Graph request: the Application ID URI `api://<client-id>`, the `access_as_user`
   scope with `requestedAccessTokenVersion: 2`, the app roles `byward.user` (users and groups) and
   `byward.app` (applications), and the `idtyp` optional claim on access tokens;
3. the OpenID Connect permissions;
4. the service principal, with **assignment required**: only users, groups and applications you
   assign can sign in;
5. a client secret (the script's `az ad app credential reset --append` keeps existing credentials; at
   most two years), written straight to
   the `0600` file `entra-client-secret`; or, with `--credential certificate`, an RSA 2048 key and a
   self-signed certificate valid for `--secret-years` years, made locally with `openssl`, written together to the `0600` file
   `entra-client-certificate.pem`, with only the public certificate uploaded
   ([certificate how-to](../how-to/entra-certificate.md));
6. `byward.env` (`0600`): `BYWARD_PUBLIC_URL`, `BYWARD_UPSTREAM_URL`, `BYWARD_ENTRA_TENANT`,
   `BYWARD_ENTRA_CLIENT_ID`, `BYWARD_ENTRA_CLIENT_SECRET_FILE`, and
   `BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT` (the date `--secret-years` from today, so the expiry
   warning works from the first start); with a certificate, `BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE`
   instead of both (byward reads the certificate's own end date). Without an upstream URL, `BYWARD_UPSTREAM_URL` is left empty
   for you to fill in.

Each run creates a new app registration. Afterwards, assign users or groups to the enterprise
application with the `byward.user` role, create a [sealing key](../how-to/sealing-keys.md), start the
proxy and run `byward doctor`.

## `byward init resources`

```sh
byward init resources [--upstream <name>=<url>]... > resources.json
```

Prints a starting [resources file](settings.md#resources-file): one gateway-mode resource named `mcp`
([gateway mode](../how-to/gateway.md), ADR-0036 §9 and §16). It writes no file and runs nothing.

- **With `--upstream`,** the resource is at `"path": "/mcp"`, with one HTTP upstream per `--upstream`,
  in order.
- **Without `--upstream`,** it is the move from one server in direct mode to one gateway at the same
  URL ([upgrade guide](../how-to/upgrade.md#v09-gateway-mode-one-gateway-at-the-same-url)): the
  upstream is `BYWARD_UPSTREAM_URL`, named `main`, and the resource's `path` is `BYWARD_PUBLIC_URL`'s
  own path, exactly as written, so the URL stays. A public URL whose path no resource can have (`/`, a
  trailing `/`, a `%`-escape, a path byward serves itself) is refused with exit 2, naming the setting
  and why, since the URL could not stay. Without `BYWARD_UPSTREAM_URL` it prints its usage and exits 2; without
  `BYWARD_PUBLIC_URL` it names that setting and exits 2.
- **Each name and URL is checked as startup checks them:** a name of 1 to 64 characters `a`–`z`,
  `0`–`9` and single hyphens, not shaped like a secret, unique; an absolute http(s) URL with no user name or password. 1 to 32
  upstreams. The URL is printed whole, so one whose text holds a secret's kind is refused. A refusal
  exits 2 and names the value as given, or the count (`--upstream 2: url`, `--upstream 2: name`, or
  `BYWARD_UPSTREAM_URL`); it never shows a URL, and a name given twice is named.
- **It prints no secret, credential, scope or gate rule.** Comments name the keys to add, such as
  `upstream-credential-env`, `scope` and `gate-roles`.
- **`$schema`** names the [JSON Schema](resources-file.schema.json) at this byward's release tag, so
  an editor checks the file against what this version reads. A build that is not a release, such as
  one from source, names `main`'s, and a comment says so.

## `byward revoke-user`

Which command fits which situation: [revoke access](../how-to/revoke-access.md).

```sh
byward revoke-user (--key=<user key> | <user key>) [-- <command>]
```

Use `--key=<user key>` to pass a key that starts with `-` (it works for any key). `-h` or `--help` prints the usage line and exits 0.

Deletes every grant of one user and records a cut-off, so every proxy using the same store refuses
the user's refresh tokens at once and their access tokens at its next deny-list sync, within
seconds. The user key is the one the audit records show as `user_key`: with Entra, `tid:oid` (the
tenant and object IDs); with an `oidc` IdP, the value of its subject claim (`BYWARD_OIDC_SUBJECT_CLAIM`,
`sub` by default). It runs beside a running proxy. A key that is not a user key of the configured
IdP exits 2, and so do IdP settings it cannot build the IdP from (an Entra certificate or OIDC client
key file that holds no key), with the configuration error the proxy gives for them at startup. It
builds only what it needs to read the user key, so it still works with an expired Entra certificate
or, with an `oidc` IdP, an empty [access gate](../how-to/access-gate.md#empty-gate), which the proxy
and `check --offline` refuse at startup. A store that is there but cannot be opened or written exits 1. The
revocation is audited as `grant_revoked` with the reason `operator revoke-user`, by the command and by
each running proxy at its next deny-list sync ([where it is recorded](../how-to/revoke-access.md#where-an-operator-revocation-is-recorded)).

It acts only on the store a proxy already uses, and prints the user, that store (`BYWARD_STORE_DIR`,
never its path, or the PostgreSQL database, never the DSN) and how many grants it deleted. When there were
none, it also warns on standard error, and still exits 0: the revocation is stored, but a mistyped key
cuts nobody off. An app-only caller never has a grant, nor has a user whose sign-ins have all ended.
The warning is a plain line beside the JSON audit record on standard error. Where the settings point at no byward store (no
`byward.db` in `BYWARD_STORE_DIR`, or a database that does not exist or holds no byward schema), it
exits 2 naming the setting (and, for PostgreSQL, the database), having created and written nothing: a mistyped
setting is never taken for a done revocation. It never migrates: a store at another byward version's
schema exits 1 and is left unchanged. Run the command with the proxy's byward version, or, for an older
schema, start the upgraded proxy first.

## `byward revoke-all`

```sh
byward revoke-all --yes [-- <command>]
```

The same for every user at once, for incident response: everyone signs in again. `--yes` is required.
It finds the store, and names it, as `revoke-user` does: no byward store where the settings point
exits 2. Audited as `grant_revoked` with the reason `operator revoke-all`, by the command and by each running
proxy ([where it is recorded](../how-to/revoke-access.md#where-an-operator-revocation-is-recorded)).

## `byward store new-epoch`

```sh
byward store new-epoch --yes [-- <command>]
```

For the PostgreSQL store, after a `pg_restore` or a point-in-time recovery: starts a new store epoch,
so refresh tokens issued before it are refused and their users sign in again, and forgets every
remembered consent. Running replicas adopt the epoch at once. A database that holds no byward schema
exits 2, as for `revoke-user`; the command never creates or migrates the schema. It prints the new
epoch and the database, and is audited as `store_restored` with the reason `operator new-epoch`. With the SQLite store it exits 2: SQLite finds a
restore by itself at startup, and after one it can't find, run `byward revoke-all --yes`
([state](../how-to/state.md#restores-the-proxy-cannot-detect)). See
[PostgreSQL](../how-to/postgres.md#backup-and-restore).

## `byward jwks`

```sh
byward jwks > byward-jwks.json
byward jwks --ml-dsa > byward-jwks-ml-dsa.json
```

Prints the identity assertion's public keys as a JWKS, for an upstream that loads them from a file
instead of the JWKS URL. Run it again after every assertion key rotation
([identity assertion](../how-to/identity-assertion.md)). Only an HTTP upstream gets an identity
assertion: with a stdio upstream, jwks prints no keys, says why and exits 2.

Without a flag it prints the ES256 keys, as `/.well-known/jwks.json` serves them. With `--ml-dsa` it
prints the ML-DSA keys, as `/.well-known/jwks-ml-dsa.json` serves them (preview, #817); with no
ML-DSA key loaded, `--ml-dsa` exits 2.

## `byward downstream-token`

```sh
byward downstream-token [--json]
```

Run by a stdio upstream process or one of its descendants. It reads only
`BYWARD_DOWNSTREAM_TOKEN_SOCKET`, asks that socket for its user's On-Behalf-Of token and prints it;
`--json` prints the token with its `expires_at`. On an error answer it prints the error code alone on
standard error and exits 1 ([On-Behalf-Of §5](../how-to/downstream-apis.md#5-a-stdio-upstream)).

## Proxy actions

These are flags of the proxy itself (`byward` with no command), read with the same settings:

| Action | What it does | Exit codes |
|---|---|---|
| `byward --help` | prints the settings and the commands | 0 |
| `byward --version [--json]` | prints the version, the source revision and the Go version; with `--json`, an object with `version`, `revision`, `time`, `modified` (only when set) and `go_version` | 0 |
| `byward --print-config` | prints every setting as `NAME=value (source)`, the source being `flag`, `env`, `file` or `default`; secrets show as `<redacted>`, a URL setting by its scheme, host and path, with `?…` (or `;…`, `#…`) where a part that can hold an API key is left out, and the stdio upstream's command by its program and the number of arguments | 0, 2 |

