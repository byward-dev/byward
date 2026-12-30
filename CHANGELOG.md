# Changelog

What changed in each byward release, for the operators who run it. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), with a Breaking section added, and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) as the
[release guide](docs/maintainers/release.md#choose-the-version) applies it before 1.0.

- **Breaking** marks a change that can stop a working deployment from starting, or refuse something
  it accepted before. Every pull request titled with `!` is listed as Breaking. The
  [upgrade guide](docs/how-to/upgrade.md) gives the steps for each release with breaking changes.
- Each entry links its pull request, and its issue where there is one; v0.1.0's Added entries,
  the first release, link none. Each release's GitHub release notes give the full detail: what was
  verified, the known gaps and the upgrade steps.
- Release candidates are not listed; their changes appear under the final release.
- Changes since the last release are in [`changelog.d`](changelog.d/), one file each, until the release joins them here.

## [Unreleased]

## [0.10.0] - 2027-01-01

### Breaking

- **The store's schema migrates, and with PostgreSQL there is no rolling upgrade** ([#1202](https://github.com/byward-dev/byward/pull/1202), [#1179](https://github.com/byward-dev/byward/issues/1179)).
  On first start SQLite goes to schema v12 and PostgreSQL to v9, which add the column `grants.redeemed`.
  **With PostgreSQL, stop every v0.9 replica before the first v0.10 one starts:** a v0.9 replica that
  redeems a sign-in started at a v0.10 one does not mark it redeemed, so the user can be signed out of a
  session in use. Back up the store first: v0.9 refuses to start on the migrated schema, so a rollback
  needs the backup, restored once every v0.10 replica is stopped. See
  [upgrading](docs/how-to/upgrade.md#v010-schema-migration-with-postgresql-stop-every-v09-replica-first).
- **A CIMD client ID whose host is not ASCII is refused, and so is a client-denylist entry with one** ([#1188](https://github.com/byward-dev/byward/pull/1188), [#1172](https://github.com/byward-dev/byward/issues/1172)).
  A percent-encoded Unicode host, such as `https://g%C4%B0thub.com/client.json`, passed: its host
  was compared with `BYWARD_CIMD_TRUSTED_HOSTS` and `BYWARD_CIMD_ALLOWED_HOSTS` lowered, so `İ` matched
  `github.com`'s `i`, while the document was fetched from its IDNA form, `xn--github-qyd.com`. Such a
  client ID is now refused before any fetch, as a redirect URI's host is, along with a host holding a
  character no host name holds. A `BYWARD_CLIENT_DENYLIST` entry with such a host stops startup. See
  [upgrading](docs/how-to/upgrade.md#v010-a-client-denylist-entry-with-a-non-ascii-host-stops-startup).
- **A query or fragment in the upstream URL stops startup** ([#1187](https://github.com/byward-dev/byward/pull/1187), [#1170](https://github.com/byward-dev/byward/issues/1170)).
  The relay sends an upstream the client's query, never the query in `BYWARD_UPSTREAM_URL`
  or a resources file's `upstream-url`: such a query never reached the upstream, and a client could
  send its own value in its place. byward now refuses a query or fragment there, as it does in the
  public URL, and `byward check --offline` reports it. See
  [upgrading](docs/how-to/upgrade.md#v010-a-query-or-fragment-in-the-upstream-url-stops-startup).
- **An extra stdio isolation path inside a `:rw` one stops startup** ([#1190](https://github.com/byward-dev/byward/pull/1190), [#1165](https://github.com/byward-dev/byward/issues/1165)).
  With isolation in effect (`BYWARD_STDIO_ISOLATION` `auto` with Landlock, or `on`), an entry of
  `BYWARD_STDIO_ISOLATION_PATHS`, or a resource's `stdio-isolation-paths`, that is a `:rw` entry or
  inside one is refused, and `byward check --offline` reports it, naming both entries. The attack it
  prevents is under Security, "A symbolic link an isolated stdio process plants". See
  [upgrading](docs/how-to/upgrade.md#v010-an-extra-path-inside-a-rw-extra-path-stops-startup).
- **A stdio command or script inside a `:rw` isolation path stops startup** ([#1209](https://github.com/byward-dev/byward/pull/1209), [#1198](https://github.com/byward-dev/byward/issues/1198)).
  One upstream process could rewrite the file, and the next process, another user's, would run it.
  Wherever Landlock is available, byward refuses a command, or an argument that is executable or named
  as a script or module (such as `.js`, `.py` or `.sh`), inside any isolated upstream's `:rw` extra
  path, a relative path and the value of a `--flag=value` argument included. That holds for every
  upstream's command, one with isolation `off` included, and for another resource's `:rw` path.
  `byward check --offline` reports it. A data file there, such as a database, still works. See
  [upgrading](docs/how-to/upgrade.md#v010-a-stdio-command-or-script-inside-a-rw-isolation-path-stops-startup).
- **A public URL whose path no resource can have stops startup** ([#1195](https://github.com/byward-dev/byward/pull/1195), [#1174](https://github.com/byward-dev/byward/issues/1174)).
  `BYWARD_PUBLIC_URL`'s path is now checked as a resources file's `path` is: segments of letters,
  digits, `-`, `.`, `_` and `~`, with no `%`-escape, no empty, `.` or `..` segment, and not a path
  byward serves itself, such as `/token` or `/.well-known/…`. Some such paths never worked:
  `/token` made startup panic, `/{x}` answered 401 on every one-segment path, and `/a%2Fb` was served at
  another path than the one advertised. **Others worked and now stop startup too,** such as `/mcp;v=1`,
  `/mcp:1`, `/@team/mcp`, `/metrics`, `/doctor/x` and `/assets/mcp`: choose another path, such as `/mcp`,
  and give clients the new URL. `byward check --offline` reports it. See
  [upgrading](docs/how-to/upgrade.md#v010-a-public-url-whose-path-no-resource-can-have-stops-startup).
- **A subject claim that is a claim of the sign-in itself stops startup** ([#1212](https://github.com/byward-dev/byward/pull/1212), [#1106](https://github.com/byward-dev/byward/issues/1106)).
  `BYWARD_OIDC_SUBJECT_CLAIM` accepted `iss`, `aud`, `exp` and the other claims about the sign-in
  rather than the user. With `nonce`, `jti` or `at_hash` a user had a new identity at each sign-in;
  with `exp`, `iat`, `nbf`, `auth_time` or `amr` nobody could sign in; with `iss`, `aud` or `azp`
  every user of the IdP was one user, sharing grants, consent and stdio processes.
  It now refuses them, as the roles and groups claims do, except `sub`, its default. See
  [upgrading](docs/how-to/upgrade.md#v010-a-subject-claim-that-does-not-name-one-user-stops-startup).
- **A subject claim that many users share stops startup** ([#1267](https://github.com/byward-dev/byward/pull/1267), [#1256](https://github.com/byward-dev/byward/issues/1256)).
  `BYWARD_OIDC_SUBJECT_CLAIM` accepted `hd` (a Google Workspace domain), `tid` (an Entra tenant),
  `org_id` and `org_name` (an Auth0 Organization), and `organization` (a Keycloak one), which made
  every user of that domain, tenant or organization one user, sharing grants, consent and stdio
  processes. It now refuses them. The roles and groups claims still accept them, since they merge
  nobody there. See
  [upgrading](docs/how-to/upgrade.md#v010-a-subject-claim-that-does-not-name-one-user-stops-startup).
- **An isolated stdio process cannot change file metadata, so `npx -y` and `uvx` that install at start fail** ([#1219](https://github.com/byward-dev/byward/pull/1219), [#1183](https://github.com/byward-dev/byward/issues/1183)).
  Landlock handles no metadata rights, so a process could change the mode, owner and times of any
  file of byward's uid it could name, byward's keys and another user's `{session_dir}` among them.
  The isolation launcher now installs a seccomp filter that refuses every such change with `EPERM`,
  the process's own files included, and changes to extended attributes and the use of io_uring, which
  could make them unseen. A server installed at each start no longer starts under
  isolation: `npx -y` stops with `npm error code ECOMPROMISED` ("Lock compromised"), `uvx` with
  "Operation not permitted". Startup and `doctor` warn when an isolated command runs `npx` or
  `uvx`. A server that runs `git init`, `git clone` or `python -m venv`, or copies files with their
  modes or times, gets the same error, and a 32-bit or x32 program is killed. Where the container's seccomp
  profile refuses the `seccomp` system call, `BYWARD_STDIO_ISOLATION=on` now stops startup, and under
  `auto` no process can start, whatever the setting below is. The start line `stdio upstream processes are isolated with Landlock
  (ABI N)` goes on to name the filter, so a log search for the whole old line no longer matches. The way out, per upstream, is
  `BYWARD_STDIO_ISOLATION_FILE_METADATA=allow`, which turns off only the metadata part of the filter, with a
  warning at every start. See [upgrading](docs/how-to/upgrade.md#v010-an-isolated-stdio-process-cannot-change-file-metadata).
- **An isolated stdio process can no longer change another process's limits or priority, so a server that binds its threads to CPUs can fail to start** ([#1332](https://github.com/byward-dev/byward/pull/1332), [#1298](https://github.com/byward-dev/byward/issues/1298)).
  Isolation stopped signals, but a process could still change the resource limits, priority, scheduling, CPU
  affinity and I/O priority of byward and of other users' processes, which could slow or end them. The isolation
  launcher's seccomp filter now refuses that with `EPERM`, also where file metadata changes are allowed. A
  process may still change its own, as process 0. One that names its own PID, such as `renice -p $$`, or its
  threads is refused: with OpenMP and `OMP_PROC_BIND`, `OMP_PLACES` or `GOMP_CPU_AFFINITY` set, a server can
  exit with `libgomp: Thread creation failed`. The way out, per upstream, is to unset them, or to turn its
  isolation off. See [upgrading](docs/how-to/upgrade.md#v010-an-isolated-stdio-server-that-binds-its-threads-to-cpus-can-fail-to-start).
- **A control or formatting character in a name or an identifier stops startup** ([#1275](https://github.com/byward-dev/byward/pull/1275), [#1259](https://github.com/byward-dev/byward/issues/1259)).
  `BYWARD_RESOURCE_NAME` (and a resource's `resource-name`), `BYWARD_OIDC_CLIENT_ID`,
  `BYWARD_OIDC_CLIENT_KEY_ID`, `BYWARD_OIDC_AUDIENCE`, the subject, roles and groups claim settings,
  `BYWARD_OBO_AUDIENCE`, `BYWARD_OBO_CLIENT_ID` and `BYWARD_OBO_CLIENT_KEY_ID` accepted one, such as an
  invisible character pasted with the value. It only showed later, as the IdP's `invalid_client` or a
  claim that was never found. `BYWARD_GATE_ROLES`, `BYWARD_GATE_GROUPS`
  and the `roles` and `groups` of a resources file's `callers` accepted one that is not ASCII.
  Each now refuses it, as `BYWARD_OIDC_NAME` did, and `byward check --offline` reports it. Letters of any
  script are still accepted, and so are the zero-width joiners some words need. See
  [upgrading](docs/how-to/upgrade.md#v010-an-invisible-character-in-a-name-or-an-empty-query-in-a-url-stops-startup).
- **A bare `?` or `#` at the end of the public URL or an upstream URL stops startup** ([#1275](https://github.com/byward-dev/byward/pull/1275), [#1259](https://github.com/byward-dev/byward/issues/1259)).
  The public URL already refused a query or a fragment, and the upstream URL now does (#1170, above), but
  neither check saw an empty one: with
  `BYWARD_PUBLIC_URL=https://mcp.example.com/mcp?` the protected resource metadata named the resource
  with the `?`. See
  [upgrading](docs/how-to/upgrade.md#v010-an-invisible-character-in-a-name-or-an-empty-query-in-a-url-stops-startup).
- **A PostgreSQL database that takes 2 s or more to answer a ping stops startup and fails store calls, and every background store call is bounded** ([#1186](https://github.com/byward-dev/byward/pull/1186), [#1180](https://github.com/byward-dev/byward/issues/1180)).
  A PostgreSQL connection that goes silent, as after a failover, stopped the revocation list's sync,
  and with it every access token, for good. The pool's `pool_ping_timeout` is now 2 seconds unless the
  connection string sets one, so silent connections are given up quickly, and each background store
  call ends at 5 seconds (the collection at 1 minute, starting a new epoch after a restore at 30 seconds).
  A running byward on a database that slow ran slowly before. Now its store calls fail while the database is that
  slow, and byward fails at startup. A longer `pool_ping_timeout`, or `-1s` for none, lifts only the ping's limit: the
  revocation list's sync still has its 5 seconds, and once the list is 30 seconds old byward refuses every token. So
  speed up the database or its network path. `0` means the 2 seconds too. A store whose revocation
  reads take 5 to 10 seconds, which once kept the list fresh, now starts and then refuses every token
  the same way. `byward check --offline` connects to no database, so it can't report either. See
  [upgrading](docs/how-to/upgrade.md#v010-the-postgresql-pool-pings-within-2-s).
- **A gateway upstream that answers byward's version probe with 401 or 403 is unavailable** ([#1220](https://github.com/byward-dev/byward/pull/1220), [#1205](https://github.com/byward-dev/byward/issues/1205)).
  Gateway mode asks each upstream with `server/discover` which MCP version it
  speaks. byward took a 401 or 403 for a 2025-11-25 server's answer, and sent the probe with the
  query of the client whose request came first. It now takes a 401 or 403 for no answer, and sends no
  query. So an upstream is unavailable when something before it refuses a method it doesn't know, or
  when it takes its key from the client's query. Let `server/discover` through, or have it answered 400, 404
  or 405, and have the upstream take its key in a header. `byward check --offline` can't report it. See
  [upgrading](docs/how-to/upgrade.md#v010-a-gateway-upstream-that-answers-the-version-probe-with-401-or-403-is-unavailable).
- **An HTTP upstream no longer gets the client's `X-Real-IP` and similar headers** ([#1265](https://github.com/byward-dev/byward/pull/1265), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  byward removed `Forwarded` and `X-Forwarded-*` but passed on twenty-one other headers that claim a
  client address, another URL or host, or another method, so a client could mislead an upstream that
  believes one. They are removed now, in any case and with `_` for `-`: `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Cluster-Client-IP`, `X-Forwarded`, `Forwarded-For`, `X-Appengine-User-IP`, `CF-Pseudo-IPv4`, `Fly-Client-IP`, `DO-Connecting-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host`, `X-Host`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`.
  **Behind an ingress that sets `X-Real-IP` or `CF-Connecting-IP`, the upstream now sees no client
  address from it:** use byward's own logs (the address comes from `X-Forwarded-For`, with
  `BYWARD_TRUSTED_PROXIES` listing every proxy in front of byward) or the identity assertion instead. See
  [upgrading](docs/how-to/upgrade.md#v010-the-upstream-no-longer-gets-x-real-ip-and-similar-headers).
- **A script that answers the consent page must tick its box, or post `confirm=yes`** ([#1189](https://github.com/byward-dev/byward/pull/1189), [#1178](https://github.com/byward-dev/byward/issues/1178)).
  Without it Allow shows the page again and the sign-in never finishes. MCP clients are not affected. Why is
  under Security, "Allow on the consent page needs its confirmation box ticked". See
  [upgrading](docs/how-to/upgrade.md#v010-allow-needs-the-consent-pages-confirmation-box).
- **A seccomp profile that allows `prctl` only for listed options must list `PR_SET_CHILD_SUBREAPER`** ([#1219](https://github.com/byward-dev/byward/pull/1219), [#1183](https://github.com/byward-dev/byward/issues/1183)).
  On Linux byward makes itself a child subreaper before anything else, with an HTTP upstream too, and
  exits when that is refused. A profile that refuses `prctl` altogether already stopped v0.9. See
  [upgrading](docs/how-to/upgrade.md#v010-a-seccomp-profile-must-let-byward-become-a-child-subreaper).

### Added

- **`BYWARD_STDIO_ISOLATION_FILE_METADATA`** ([#1219](https://github.com/byward-dev/byward/pull/1219), [#1183](https://github.com/byward-dev/byward/issues/1183)), and
  `stdio-isolation-file-metadata` in a resources file: `refuse`, the default, or `allow`, for a stdio
  server that must change file metadata while it runs. `allow` with isolation `off` stops startup. See
  "An isolated stdio process cannot change file metadata" under Breaking.
- **`upstream_omitted` and `byward_gateway_upstream_omitted_total` have the reason `busy`** ([#1211](https://github.com/byward-dev/byward/pull/1211), [#1053](https://github.com/byward-dev/byward/issues/1053)):
  a gateway resource's upstream left out of a list because byward's own cap refused it, its 64
  requests in flight or a full stdio process cap, before the upstream saw it. Both were
  `unavailable`, which still means the upstream's own failure, so an operator can now tell a cap to
  raise from an upstream that is down. The reason of these changes from `unavailable` to `busy`: check
  queries and alerts on `unavailable`, which no longer count them.
- **A gateway resource hears a 2026-07-28 upstream's list changes** ([#1206](https://github.com/byward-dev/byward/pull/1206), [#1122](https://github.com/byward-dev/byward/issues/1122)).
  While a caller has a client stream open at a replica, that replica holds one `subscriptions/listen`
  to each 2026-07-28 HTTP upstream that serves the caller, and a `list_changed` the upstream sends on
  it reaches the caller's streams on every replica, as a 2025-11-25 upstream's does. Before, a client
  saw such a change only once its cached list expired. Each listen counts against the upstream's
  stream cap and ends with the caller's last stream there. It opens with the
  token of one of those streams that byward still acts for, and keeps it until that token ends; while
  there is none, no listen is open.
  An upstream's request for input (`input_required`) already reached the client, and its retry the
  upstream with its own `requestState`; the [gateway how-to](docs/how-to/gateway.md) now says both.
- **A replica warns when its store relay's LISTEN connection receives no notifications** ([#1155](https://github.com/byward-dev/byward/pull/1155), [#1121](https://github.com/byward-dev/byward/issues/1121)).
  Behind a pooler in transaction mode, such as PgBouncer's, LISTEN succeeds and no notification
  arrives, so parked gateway calls are handed over by the 250 ms poll alone. Each time the replica
  starts listening, it sends itself a notification through its pool and, when none arrives within 5
  seconds, logs a WARN line, once per replica, with `"reason":"listen_no_notifications"` that
  points to [the PostgreSQL how-to](docs/how-to/postgres.md#parked-gateway-calls).
- **`byward doctor` loads an `oidc` IdP's key set** ([#1163](https://github.com/byward-dev/byward/pull/1163), [#1149](https://github.com/byward-dev/byward/issues/1149)):
  a new `signing keys` check reads the key set at the `jwks_uri` of the IdP's discovery document as
  sign-in does, and fails, naming the cause, when it cannot be fetched, is not a JWK Set, has no
  signing key, or, under `GODEBUG=fips140=only`, holds a key with an `x5c` chain, so a key set
  sign-in cannot read no longer passes doctor.

### Changed

- **Gateway mode is no longer a preview** ([#1360](https://github.com/byward-dev/byward/pull/1360), [#1177](https://github.com/byward-dev/byward/issues/1177)).
  From this release, a change to a gateway resource's keys in the resources file (`upstreams`, `tools`
  and the rest) that can stop a working deployment is listed as Breaking, as for any other setting.
  Tool groups (`"merged-addons": ["groups"]`) stay a preview: they follow a draft MCP extension. See the
  [gateway how-to](docs/how-to/gateway.md).

- **A gateway call whose `requestState` resumes nothing is audited as a failure** ([#1222](https://github.com/byward-dev/byward/pull/1222), [#1184](https://github.com/byward-dev/byward/issues/1184)).
  Its `mcp_request_handled` record had `outcome` `success`; one answered at another replica than the
  one holding its call also named the upstream it never reached. It now has `outcome` `failure`,
  a `reason` made of `request_state_` and the client's `data.reason`: `request_state_unreadable` (tampered with, sealed by another key, or another gateway
  resource's), `request_state_other_caller`, `request_state_other_tool` or `request_state_expired`,
  and no upstream. An alert on `mcp_request_handled` failures now also counts these refusals. The
  client's answer, a `-32602` over HTTP 200, is unchanged. An existing field changes value: check
  alerts and success-rate queries on `mcp_request_handled`.
- **A gateway call to an unavailable upstream is audited as a failure** ([#1268](https://github.com/byward-dev/byward/pull/1268), [#1252](https://github.com/byward-dev/byward/issues/1252)).
  Its `mcp_request_handled` record had `outcome` `success` and no `reason`, like a call that worked.
  It now has `outcome` `failure` and `reason` `upstream_unavailable`, or `busy` when byward's own cap
  refused it, and still names the upstream and the tool, prompt or resource. An alert on
  `mcp_request_handled` failures now also counts these calls. The client's answer, over HTTP 200, is
  unchanged but for one rare case: a call that waited for its client's answer, whose result another
  replica passed back through the store and which cannot be opened, is answered that its upstream is
  temporarily unavailable, not `-32602` expired. An existing field changes value: check
  alerts and success-rate queries on `mcp_request_handled`.
- **A request the upstream refuses, times out on or exits on is audited as a failure** ([#1268](https://github.com/byward-dev/byward/pull/1268), [#1261](https://github.com/byward-dev/byward/issues/1261)).
  byward answers such a request itself, mostly over HTTP 200, and its `mcp_request_handled` record had
  `outcome` `success`, in direct and gateway mode. It now has `outcome` `failure` and `reason`
  `upstream_refused` (the upstream's 401 or 403), `upstream_timeout`, `upstream_exited` (its stdio
  process exited), or `downstream_token_refused` when byward got no downstream token for it. An alert on
  `mcp_request_handled` failures may count more than before. The client's answer is unchanged but for one
  rare case: when the store fails as a client answers a waiting gateway call at the replica holding it,
  the client is told that the upstream is temporarily unavailable, not `-32602` expired. It may send the
  same answer again, which works unless the store had taken the first one before it failed. An existing
  field changes value: check alerts and success-rate queries on `mcp_request_handled`.

### Fixed

- **A client whose answer went through another replica is no longer told to call the tool again while the call may still run** ([#1371](https://github.com/byward-dev/byward/pull/1371), [#1370](https://github.com/byward-dev/byward/issues/1370)).
  With several replicas, a user's answer can go through one replica to a call held at another. When the replica
  that passed it on stops, or no result comes in time, the client got "call the tool again without
  requestState", and a client that did so could run the tool twice. The hint is now "the call may have run, or
  may still be running: check before calling the tool again". The code (`-32602`) and the reason (`expired`)
  are unchanged. An answer the other replica never took still gets the old hint, as its call can't run.
  **Not changed:** the call isn't cancelled when the replica that passed the answer on stops; the
  same `requestState` sent again still gets the old hint; and when the replica holding the call stops, the client
  is still told that the upstream is unavailable and to try again later.
- **A bug that panics while a gateway resource works in the background no longer ends the whole process** ([#1286](https://github.com/byward-dev/byward/pull/1286), [#1221](https://github.com/byward-dev/byward/issues/1221)).
  A gateway resource lists its upstreams, reads their answers, listens for their changes and retries them on
  goroutines of their own, where a panic ended byward: every user's sessions and calls, and its stdio
  processes. Such a panic now ends only that work and is logged without the request: a list leaves the
  upstream out with reason `error` or `unavailable`, and a call is answered as its upstream unavailable. No way for a
  client or an upstream to cause one is known.
- **A client that disconnects during a refresh no longer costs its user a new sign-in** ([#1274](https://github.com/byward-dev/byward/pull/1274), [#1242](https://github.com/byward-dev/byward/issues/1242)).
  If the client went away, or byward shut down, while the IdP was answering a refresh, byward dropped the
  answer. With an IdP whose refresh tokens are single use (an option at Okta, Auth0 and Keycloak), the next
  refresh then failed and the user had to sign in again. byward now finishes the refresh, within 20
  seconds, and keeps the IdP's new token. The refresh token the client holds is not replaced, so it can retry with
  it later. With several replicas, a retry that reaches another replica before the first has finished
  still needs the IdP to allow some reuse. A shutdown waits for such a refresh, inside the same 25
  seconds as before. See [which IdPs this concerns](docs/how-to/oidc.md#3-presets).
- **An outage of the IdP's signing keys during a refresh no longer costs a new sign-in** ([#1281](https://github.com/byward-dev/byward/pull/1281), [#1247](https://github.com/byward-dev/byward/issues/1247)).
  If byward could not fetch the IdP's keys, or they did not list the key of the new ID token (an IdP
  that has just started to sign with a new one), byward could not check it and dropped the whole answer. With an IdP whose refresh tokens
  are single use, the next refresh then ended the grant. byward now keeps the IdP's new refresh token,
  and only that: the access token it could not check is never stored or used. The refresh still answers
  503, or 500 for a key not listed, and works again within a minute of the key being available. With
  several replicas, a refresh that failed on one also no longer overwrites what another just stored.
- **Over HTTP/2, a shutdown waits for a request whose client has left** ([#1274](https://github.com/byward-dev/byward/pull/1274), [#1242](https://github.com/byward-dev/byward/issues/1242)).
  byward closed its store while such a request was still finishing. A `/revoke` could so lose its revocation,
  a token refresh the IdP's new token, and a sign-in callback logged a false "broker error" (no sign-in was
  lost). A request that hangs after its client left now holds the stop until its deadline, still within 25
  seconds.
- **One refused GET no longer ends a 2025-11-25 upstream session's list-change notifications** ([#1287](https://github.com/byward-dev/byward/pull/1287), [#1238](https://github.com/byward-dev/byward/issues/1238)).
  In gateway mode byward listens for list changes on a GET in each such session. When the upstream
  answered that GET once with 401 or 403 or not in time, or the caller's downstream token was refused,
  byward read its own 405 as an upstream that offers no such stream, and never listened in that session
  again: its clients saw a changed list only when their cached one expired. It now asks again, after 1 s
  and then up to 30 s apart while refused, so an upstream that refuses every such GET is counted and
  logged at each, while the session lasts.
- **A registered client's `jwks_uri` is no longer fetched on every authentication** ([#1230](https://github.com/byward-dev/byward/pull/1230), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  Each `/token` and `/revoke` request from a DCR client using `private_key_jwt` with a `jwks_uri`
  fetched that URL again, so the client could make byward fetch it on demand, up to the per-address
  OAuth budget. The key set is now kept for a minute per client (at most 1,000 of them), so a client
  causes at most one fetch a minute, and a key it adds, removes or replaces is seen within a minute. A
  failed fetch is remembered as long, so that client is refused for up to a minute after one.
- **A stdio answer stream quiet for 30 s after an event is no longer reset over HTTP/2** ([#1236](https://github.com/byward-dev/byward/pull/1236), [#1200](https://github.com/byward-dev/byward/issues/1200)).
  With TLS at byward, a stdio tool call that sent one event, such as a progress notification, and
  then worked silently for more than 30 s was reset with `INTERNAL_ERROR`, and its result was lost:
  each event's write deadline stayed set after the write. It is now lifted once each write returns.
  HTTP/1.1 was not affected.
- **A second call that asks its user no longer hangs while another call waits for an answer** ([#1273](https://github.com/byward-dev/byward/pull/1273), [#1271](https://github.com/byward-dev/byward/issues/1271)).
  With a 2025-11-25 stdio server, a question went to the user's oldest call in flight, so a call that waited
  for an answer took the question of every later one. The later call was answered "did not answer in time"
  after `BYWARD_STDIO_REQUEST_TIMEOUT` (5 minutes by default), and in a gateway resource the first call
  then asked the second one's question. A question now goes to the oldest call without an unanswered one.
  The server doesn't say whose question it is, so it can still show under another call of the same user
  ([Known gaps](docs/security-posture.md#known-gaps)); the answer reaches the right question.
- **A stdio upstream's keep-alive ping is answered when no client can answer it** ([#1284](https://github.com/byward-dev/byward/pull/1284), [#1272](https://github.com/byward-dev/byward/issues/1272)).
  A 2025-11-25 server that pings its client got no answer while a gateway call was parked for its user, and an
  error when nothing was open. A server with keepalive on could then exit, and the user's answer failed
  with `upstream process exited`. byward now answers such a ping itself; in direct mode a client with a
  stream open still answers. The pings byward answers are not traffic, so such a server now stops by
  byward's idle timeout, not at its first ping.
- **On Linux, a stdio process's descendant in a session of its own is killed at byward's shutdown** ([#1219](https://github.com/byward-dev/byward/pull/1219), [#1183](https://github.com/byward-dev/byward/issues/1183)).
  byward kills process groups, so a descendant that called `setsid` outlived the shutdown. On Linux
  byward is now a child subreaper: such a descendant becomes byward's child when its parent ends,
  is reaped when it exits, and is killed at shutdown, which logs `killed upstream descendants outside
  their process group`. It still outlives its own process's stop until then, and byward can miss one when the
  shutdown's deadline passes or a second stop signal ends it at once
  ([Known gaps](docs/security-posture.md#known-gaps)). byward spares a child it
  had before it started, such as an entrypoint script's helper; what is handed to it later, as to PID 1
  of a container, ends with it. Run byward in a container, as PID 1 or under its init, or under systemd with
  `KillMode=mixed`, so a descendant also ends with byward when a shutdown cannot wait for it
  ([stdio upstream](docs/how-to/stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward),
  [#1166](https://github.com/byward-dev/byward/issues/1166)).
- **One slow site no longer holds every CIMD fetch slot** ([#1197](https://github.com/byward-dev/byward/pull/1197), [#1173](https://github.com/byward-dev/byward/issues/1173)).
  An unauthenticated sender could hold all 16 client metadata fetches with distinct URLs on one
  slow host, so every CIMD client without a cached copy got 503, and was then locked out for a
  further 10 s, because a lookup answered "busy" counted as a fetch attempt. One site now holds at
  most 2 fetches: a registrable domain with its subdomains, or an IP address however it is spelt
  (an IPv4-mapped address as the IPv4 one, an IPv6 address by its /64). A busy answer records no
  attempt, and a rate-limited `/authorize` fetches no document: it uses only a copy already held.
  This narrows the attack and does not close it: 8 slow sites still fill the 16 slots
  ([Known gaps](docs/security-posture.md#known-gaps)); `BYWARD_CIMD_ALLOWED_HOSTS` closes it.
- **`byward doctor` tests an Entra secret or certificate when the app requires assignment** ([#1279](https://github.com/byward-dev/byward/pull/1279), [#1116](https://github.com/byward-dev/byward/issues/1116)).
  With assignment required, which hardening recommends, Entra may answer before it checks the credential,
  so v0.9 reported a good secret or certificate, and often a wrong one, as a skip. Doctor now first
  requests a token for Microsoft Graph, which needs no assignment: a good credential passes and a wrong
  one fails. The token is dropped unread and no Graph API is called. A federated credential can still be
  a skip there.
- **A parked gateway call resumes only at the gateway resource that parked it** ([#1185](https://github.com/byward-dev/byward/pull/1185), [#1167](https://github.com/byward-dev/byward/issues/1167)).
  With PostgreSQL and two or more gateway resources, a caller could resume a call parked at one
  resource through another with that resource's token, so the call went on at the first resource's
  upstream after its tool permissions had withdrawn it. The `requestState` and the store relay's
  rows now name the resource; another resource's state gets `-32602`, with `unreadable` as the
  answer's `data.reason`. A call parked by v0.9 before the upgrade gets the same answer, and its client
  calls again.
- **A header the proxy relies on, spelled with `_`, never reaches the upstream, nor an upstream's `Clear-Site-Data` the client** ([#1199](https://github.com/byward-dev/byward/pull/1199), [#1175](https://github.com/byward-dev/byward/issues/1175)).
  An upstream that folds `_` into `-`, such as Python's `wsgiref`, read `Mcp_Session_Id` as the
  session ID, which byward's session binding never checked; the relay now drops every `_` spelling
  of a header the proxy, the transport or MCP relies on. An upstream's `Clear-Site-Data` could clear
  byward's own cookies in a browser-based client; it is now dropped.
- **A slow refresh no longer delays other users' refreshes, or a revocation** ([#1246](https://github.com/byward-dev/byward/pull/1246), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  Refreshes took one of 64 locks and held it while the IdP answered, so a slow IdP made refreshes of
  unrelated grants queue behind each other, and a request kept waiting after its client had gone. Each
  grant now has a lock of its own. A refresh still waiting for it when its client goes away is
  recorded as 499, and one waiting when byward shuts down is answered 503, without asking the IdP. A
  reused refresh token, or a refresh by a denied or refused client, now revokes the grant at once
  instead of after a refresh of it in flight; that refresh then gets no usable token.
- **A slow IdP no longer shortens the refresh grace** ([#1246](https://github.com/byward-dev/byward/pull/1246), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  `BYWARD_REFRESH_GRACE` ran from the start of the refresh that rotated the token, not from the
  rotation. When the IdP took 10 seconds, a client that retried a lost answer 25 seconds after the
  rotation was past the default 30 seconds, and its grant was revoked. The grace now runs from the
  rotation. With `BYWARD_REFRESH_GRACE=0s`, two refreshes of one token at the same moment could also
  both succeed on one replica; the second is now a reuse, which revokes the grant.
- **With `BYWARD_REFRESH_GRACE=0s`, a rotated refresh token is refused even when clocks disagree** ([#1285](https://github.com/byward-dev/byward/pull/1285), [#1243](https://github.com/byward-dev/byward/issues/1243)).
  A reuse was judged only by comparing the time of the rotation with the clock of the replica that got
  the token again. When that clock read earlier, because the replicas' clocks differ or one was stepped
  back, the token was accepted once more. With no grace, any second use now revokes the grant, whatever
  the clocks say. With a grace above 0 nothing changes.
- **One caller no longer decides which MCP version the gateway speaks to an upstream for every caller** ([#1194](https://github.com/byward-dev/byward/pull/1194), [#1168](https://github.com/byward-dev/byward/issues/1168); [#1220](https://github.com/byward-dev/byward/pull/1220), [#1205](https://github.com/byward-dev/byward/issues/1205)).
  The probe forwarded the first caller's `_meta` and query, and took byward's own refusal of one user,
  such as a failed On-Behalf-Of exchange, for the upstream's answer. One caller could so have a
  2026-07-28 upstream taken for 2025-11-25 by every caller for ten minutes: one serving both versions
  was spoken to as 2025-11-25, and one serving only 2026-07-28 had its tools hidden. What this
  changes for an upstream that answers 401 or 403 is under Breaking. Now:
  - the probe sends the protocol version, byward's client info, no client capabilities and no query,
    and an answer byward gave in the upstream's place decides nothing;
  - one probe runs at a time, and requests that arrive meanwhile wait for it, where each used to probe;
  - a request whose 2025-11-25 `initialize` is answered as a 2026-07-28 server would (400, 404 or 405
    among others) is sent as 2026-07-28 instead, within that request, and the upstream is probed again,
    at most once per 30 seconds;
  - a session sealed for a 2025-11-25 client declares each `elicitation` mode its client declared as
    `{}`, not the client's own values, which a strict upstream could refuse.
- **A resource read from a 2025-11-25 upstream works in a strict 2026-07-28 client** ([#1369](https://github.com/byward-dev/byward/pull/1369), [#1368](https://github.com/byward-dev/byward/issues/1368)).
  A gateway resource passed on the upstream's `resources/read` result without the `ttlMs` and `cacheScope` that
  MCP 2026-07-28 requires. The TypeScript SDK's client (2.6.0) refused every such read, and a client may take a missing
  `cacheScope` for `public`. byward now sends `ttlMs: 0` and `cacheScope: "private"`, whatever the upstream sent under
  those names, which 2025-11-25 does not define.
- **A client that stops reading holds byward's own answers, a gateway resource's and an HTTP/2 connection only for a bounded time** ([#1191](https://github.com/byward-dev/byward/pull/1191), [#1236](https://github.com/byward-dev/byward/pull/1236), [#1171](https://github.com/byward-dev/byward/issues/1171), [#1239](https://github.com/byward-dev/byward/issues/1239)).
  Only streams had a write deadline. With TLS at byward, an HTTP/2 client that granted no flow-control
  window, or stopped reading its connection, held every handler answering it, consent pages and
  refusals included, and a gateway's tool answers past the cap of 64 in flight. Now, on both listeners:
  - **an answer byward writes itself** has 30 seconds from its request's start;
  - **a gateway resource's answer to a call it relayed** has 30 seconds for each MiB, so a slow client
    still gets a large one whole: on Linux, one that read 64 KiB a second did, and one that read 48 KiB a
    second did not;
  - **what is left of any answer** once its handler is done has 30 seconds;
  - **an HTTP/2 connection** that does not take a frame within 30 seconds is closed, after about 35 in
    all, its quiet streams included. One with nothing to send stays open.

  No deadline cuts a relayed stream or a slow call: a direct resource's answer from its upstream has
  none until its handler is done, and a stream keeps its own bound on each write. A client that reads a
  large answer very slowly can lose its connection: on Linux over loopback, with TLS, 16 KiB frames and
  a 6 MiB answer, one that read 16 KiB a second lost it after 32 seconds, and one that read 32 KiB a
  second got the whole answer. The time of each answer is bounded, not how many a client can hold at once.
  **Not closed:** a client that reads nothing of a large answer from a direct resource's upstream, but keeps
  its connection open, still holds one of the resource's 64 in-flight slots until it disconnects, and one
  user can hold all 64 ([Known gaps](docs/security-posture.md#known-gaps)).
- **byward's own tool errors have the `resultType` that MCP 2026-07-28 requires** ([#1377](https://github.com/byward-dev/byward/pull/1377), [#1359](https://github.com/byward-dev/byward/issues/1359)).
  When byward answers a tool call itself, because the upstream is down, refused it or did not answer in time, or because no
  downstream token could be had, the result lacked that field. The Python and TypeScript SDKs, as 2026-07-28 clients, raised an error of
  their own instead of showing byward's message. A 2025-11-25 client of a direct resource gets the field too, which that version allows; one of a
  gateway resource does not.
- **A gateway resource no longer reports an upstream's refusal as an outage** ([#1380](https://github.com/byward-dev/byward/pull/1380), [#1366](https://github.com/byward-dev/byward/issues/1366)).
  MCP 2026-07-28 sends some JSON-RPC errors with HTTP 400, such as `-32021` when a tool needs input the client
  can't give, and `-32601` with 404. The gateway answered each with "temporarily unavailable; try again later" and audited it as
  `upstream_unavailable`. A 2026-07-28 client now gets the upstream's error with its status, and a 2025-11-25
  client gets it with `200`, or a message that says what the tool needs. A 2026-07-28 upstream without prompts or
  resources that says so with 404, as MCP requires, is no longer left out of that list. `-32020` and `-32021` that
  came with 200, as from a stdio upstream, get their 400 too, and `-32022`, which refuses the version byward chose,
  counts as the upstream being unavailable.

### Security

- **The access log does a fixed amount of work for one request at most** ([#1341](https://github.com/byward-dev/byward/pull/1341), [#1306](https://github.com/byward-dev/byward/issues/1306)).
  The check that keeps secrets out of the logs read a request's whole path and `Mcp-Method`, before any
  authentication or rate limit, so one long request could cost byward over 10 ms of CPU. Such a value is now
  shown as `[REDACTED]`, unread, when it is longer than real ones are (a path over 1 KiB, a method over 128
  bytes) or holds more than 64 commas. The same goes for the host, origin and MCP names in the audit
  stream: see [the limits](docs/reference/observability.md#logs).
- **byward warns when a reverse proxy in front of it is not trusted** ([#1342](https://github.com/byward-dev/byward/pull/1342), [#1303](https://github.com/byward-dev/byward/issues/1303)).
  Behind a reverse proxy with `BYWARD_TRUSTED_PROXIES` unset, all users share the proxy's address, and so one rate
  limit: one sender can keep everyone from signing in. byward said nothing. It now logs one warning per start, at the
  first request with a forwarding header from an address that isn't trusted, and `byward doctor` and the Helm chart's
  notes mention the setting. A client that connects directly can cause the warning too. See
  [client address](docs/reference/rate-limits.md#client-address).
- **A revoked Entra app-only token stays refused until it expires** ([#1296](https://github.com/byward-dev/byward/pull/1296), [#1295](https://github.com/byward-dev/byward/issues/1295)).
  With `BYWARD_APP_TOKENS=entra`, byward forgot a `revoke-user` or `revoke-all` after 61 minutes, though an
  app-only token can live longer: it was then accepted again until it expired. byward now keeps the revocation for
  29 hours and 1 minute. It also refuses any app-only token 29 hours after its issue, even one that has not
  expired, as Microsoft states no maximum lifetime for them; the audit reason is `too_old`. Repeat
  recent revocations after the upgrade: see
  [upgrading](docs/how-to/upgrade.md#v010-repeat-recent-revocations-of-app-only-callers).
- **A signing key the IdP withdraws is refused within an hour, or within a day while the keys can't be loaded** ([#1336](https://github.com/byward-dev/byward/pull/1336), [#1300](https://github.com/byward-dev/byward/issues/1300)).
  byward loaded the IdP's signing keys again only when a token named a key it didn't know, so a withdrawn
  key stayed trusted until then or until a restart. This mattered for app-only tokens
  (`BYWARD_APP_TOKENS=entra`) and the ID-JAG grant. byward now loads the keys again every hour while in
  use. When that fails, it uses the ones it has until 24 hours after the last successful load, and logs a
  warning with that time. If an OIDC IdP moves its keys to another URL, restart byward
  ([upgrading](docs/how-to/upgrade.md#v010-restart-byward-when-an-oidc-idp-moves-its-signing-keys)). The keys at
  a client's `jwks_uri` follow the same rule, without the warning.
- **With Google, byward warns when only email domains limit who may sign in** ([#1328](https://github.com/byward-dev/byward/pull/1328), [#1297](https://github.com/byward-dev/byward/issues/1297)).
  The Google guide showed `BYWARD_GATE_EMAIL_DOMAINS` for a company, but a personal Google Account can have
  a verified address at the company's domain, a former employee's for example, and byward let it in. The
  guide now uses `BYWARD_GATE_HOSTED_DOMAINS`, which checks the `hd` claim, as Google's documentation says to.
  byward warns at startup, in `byward check` and in `byward doctor` when the list has a domain other than
  `gmail.com` and no hosted domains are set, with `BYWARD_IDP=oidc` and Google's issuer too; it still starts. See
  [upgrading](docs/how-to/upgrade.md#v010-google-use-hosted-domains-for-a-company).
- **A gateway resource refuses a message that gives a key it decides on twice, or in another case** ([#1330](https://github.com/byward-dev/byward/pull/1330), [#1299](https://github.com/byward-dev/byward/issues/1299)).
  JSON readers differ on which of two spellings counts. A user of a 2025-11-25 client could name an item their
  tool permissions deny beside one they allow, and an upstream that reads keys without case could run
  the denied one. A 2025-11-25 upstream could send the client a request byward read as a form
  elicitation and the client as sampling, roots or an elicitation mode it never declared. byward now
  refuses both, with the rule it already had for 2026-07-28 clients: the client gets HTTP 400 and
  `-32600`; the upstream gets `-32600`, audited and counted with the new reason `ambiguous`. A
  listed item whose name or URI is given so is left out of the list. For 2026-07-28 clients the rule now
  also covers a list's `cursor` and a resumed call's `requestState` and `inputResponses` in another case,
  and the form elicitation capability. Direct resources were not affected: byward has no tool permissions there,
  and filters none of an upstream's requests.
- **A direct resource's open streams end when their token is revoked** ([#1334](https://github.com/byward-dev/byward/pull/1334), [#1301](https://github.com/byward-dev/byward/issues/1301)).
  A `GET` stream or a `subscriptions/listen` was checked only as it was opened, so after `revoke-user`,
  `revoke-all` or a grant's revocation a client that kept it open went on receiving what the upstream
  sent, though its new requests were refused. byward now ends both within about 20 seconds, for HTTP and
  stdio upstreams and on every replica, also when the token has expired by then. A call already running
  finishes, unless it goes to an HTTP upstream and byward can't read its body as a call for certain, as with one
  over 64 KiB. A deny list too stale to trust, as in a store outage of more than 30 seconds, ends them too.
  A gateway resource did this already; its streams now end when byward starts to refuse the token, not
  30 seconds earlier. What stays open is under
  [known gaps](docs/security-posture.md#known-gaps), and what clients notice under
  [upgrading](docs/how-to/upgrade.md#v010-open-streams-end-when-their-token-is-revoked).
- **A direct resource's `GET` stream ends with its token** ([#1331](https://github.com/byward-dev/byward/issues/1331)).
  A 2025-11-25 client that never renewed its token kept receiving what the upstream sent until it was revoked. Its
  stream now ends when byward starts to refuse the token, as at a gateway resource, and it opens another with a
  new token. byward starts each such stream with an event ID, so Go SDK clients keep their session, at gateway
  resources too, where they lost it after about 6 hours. Some clients then start a new sign-in by themselves once
  their grant has ended: see
  [upgrading](docs/how-to/upgrade.md#v011-a-direct-resources-get-streams-end-with-their-token). A
  `subscriptions/listen`, and the streams of clients on earlier revisions, still end only on a revocation
  ([known gaps](docs/security-posture.md#known-gaps)).
- **On-Behalf-Of no longer uses an IdP access token the access gate has not let in** ([#1281](https://github.com/byward-dev/byward/pull/1281), [#1247](https://github.com/byward-dev/byward/issues/1247)).
  When the access gate could not decide during a refresh, byward stored the IdP's new access token all
  the same, and On-Behalf-Of or a token exchange could present it. byward now keeps only the IdP's new
  refresh token then, and the access token stays the last one the gate let in.
- **An HTTP upstream cannot configure reporting, browser policy or alternative routing for byward's origin** ([#1282](https://github.com/byward-dev/byward/pull/1282), [#1203](https://github.com/byward-dev/byward/issues/1203)).
  The relay drops an upstream's `NEL`, `Report-To`, `Reporting-Endpoints`, `Origin-Agent-Cluster`,
  `Permissions-Policy`, `Accept-CH`, `Critical-CH` and `Alt-Svc` response headers. See
  [upgrading](docs/how-to/upgrade.md#v010-the-upstream-no-longer-gets-x-real-ip-and-similar-headers).
- **An HTTP upstream cannot steer a reverse proxy, CDN or cache in front of byward** ([#1329](https://github.com/byward-dev/byward/pull/1329), [#1305](https://github.com/byward-dev/byward/issues/1305)).
  Such a proxy takes some response headers as byward's own instructions. byward dropped the common cache headers
  and passed on others, so a direct resource's upstream could have one user's answer stored, another URL or
  file of that proxy served in an answer's place, or the client's request sent on to another server. byward now drops `X-Accel-*`, `X-Sendfile`, `X-Sendfile2`,
  `X-LIGHTTPD-*`, `X-Reproxy-*`, `X-LiteSpeed-*`, every `*-Cache-Control` field, `Edge-Control`, `Cf-Edge-Cache`,
  cache tags such as `Surrogate-Key` and `Cache-Tag`, `Cache-Groups`, `Cache-Group-Invalidation`, `Netlify-Vary`,
  `Fly-Replay*`, `Grip-*`, `Endpoint-Load-Metrics*`, `Refresh`, the four `X-Envoy-*` headers Envoy obeys, and
  replaces the `Content-Type` of Fly's and GRIP's instructions with `application/octet-stream`. `X-Accel-Buffering` still passes, since streaming servers need it. The full list with its
  sources is in [ADR-0018](docs/adr/0018-hardening.md). See
  [upgrading](docs/how-to/upgrade.md#v010-the-upstream-no-longer-gets-x-real-ip-and-similar-headers).
- **byward's log no longer quotes an HTTP upstream's unexpected answers** ([#1333](https://github.com/byward-dev/byward/pull/1333), [#1304](https://github.com/byward-dev/byward/issues/1304)).
  An upstream gets the credential you set for it, and some log lines quoted what it answered, so an upstream that
  repeats its request could put that credential in the log. byward now logs:
  - a gateway upstream's error to a `subscriptions/listen` by its code; its content type, and a protocol version
    that is no date, are not named;
  - an answer Go can't read as HTTP by what is wrong with it: its status line, length, transfer encoding or
    trailer line, or the reason an HTTP/2 server closes the connection with, is not quoted;
  - a certificate it refuses by what is wrong with it, without the names in it;
  - what a server sends on an idle connection as `Go's standard library logged a warning`. It went to stderr,
    outside byward's log.

  The last three hold for an IdP too, and in `doctor`. An IdP's `error` value is shown only when it has the form
  of an OAuth code, and Entra's `trace_id` and `correlation_id` only as GUIDs. On a request to
  either, an environment proxy that refuses CONNECT is named by its HTTP status. If an upstream or IdP may have repeated a credential, look for it in your
  stored logs.
- **The stdio token socket no longer takes a reused process ID for one of the asker's ancestors** ([#1270](https://github.com/byward-dev/byward/pull/1270), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  With On-Behalf-Of, byward gives an upstream's token only to that upstream's process and its descendants.
  It pinned the process that asks, but not the processes between it and the upstream's: if one of those
  exited during the check and its ID went to a process of the upstream, another process of byward's
  user could have got the token. byward now reads the whole chain again and refuses if it changed. The
  window was very narrow: the ID had to be reused within the check.
- **The stdio token socket no longer takes a reused process ID for the upstream's own process** ([#1291](https://github.com/byward-dev/byward/pull/1291), [#1269](https://github.com/byward-dev/byward/issues/1269)).
  Between the end of an upstream's process and the close of its token socket just after, another process of
  byward's user that got the same process ID could have got that upstream's user's token. byward now
  refuses once that process is gone. The window was very narrow: the ID had to be reused as the
  socket closed. On macOS, which is for development only, an even narrower one remains.
- **Allow on the consent page needs its confirmation box ticked** ([#1189](https://github.com/byward-dev/byward/pull/1189), [#1178](https://github.com/byward-dev/byward/issues/1178)):
  the 1 s delay counted from the page's render, so a page that opened byward's consent page under
  its own could wait it out and have the second half of a double click land on Allow
  (double-clickjacking). Allow now also needs the box above the buttons ticked, checked by byward:
  an Allow without it shows the page again, audited as `authorization_refused` with reason
  `unconfirmed`. Deny needs no tick. Remembered consent shows no page and is unchanged. A script
  that answers the consent page ticks the box, or posts `confirm=yes` with `action=allow`
  ([upgrading](docs/how-to/upgrade.md#v010-allow-needs-the-consent-pages-confirmation-box)).
- **Sign-ins nobody redeems no longer sign a user out, and abandoned ones no longer fill the
  browser with cookies** ([#1202](https://github.com/byward-dev/byward/pull/1202), [#1179](https://github.com/byward-dev/byward/issues/1179)). A third-party
  page could start about 100 silent sign-ins in a user's browser within 10 minutes; their grants
  counted against the cap of 100 live sign-in grants per user, so the user's real sessions were
  evicted as `grant_cap`. Only redeemed grants count toward the 100 now, from their redemption, and
  unredeemed ones have a cap of 20 of their own: neither ends a grant of the other. Each sign-in a
  browser starts also expires its login cookies beyond the newest 4, so about 50 abandoned sign-ins
  no longer push its Cookie header past the limit and get every request answered 431. A sign-in ended by
  the cap of 20 is audited as `grant_cap` and counted in `byward_grants_evicted_total` too. The schema
  migration this needs is under Breaking.
- **`byward doctor --json` escapes control and invisible characters** ([#1262](https://github.com/byward-dev/byward/pull/1262), [#1255](https://github.com/byward-dev/byward/issues/1255)).
  A bidirectional mark, a C1 control or an invisible character in what the IdP, or whatever answered
  at the public URL, sent was printed raw, so a terminal could show the report reordered or with
  text hidden. Each is now a JSON `\uXXXX` escape, as in the JSON log: the document decodes to the
  same text. `jq` decodes the escapes too, with or without `-r`, and prints the raw text; `jq -a`
  keeps them escaped. The text report escapes them too, also new in this release (#1201, below).
- **A gateway resource's cached lists age out, and its once-only warnings are capped** ([#1208](https://github.com/byward-dev/byward/pull/1208), [#1169](https://github.com/byward-dev/byward/issues/1169)).
  A caller's cached list of an upstream, up to 1000 items and 4 MiB, was dropped only past 10,000
  lists, so the cache grew with distinct callers and never shrank: a list is now dropped an hour
  after it was last fetched. The names an upstream gives that are hidden, or too long for some
  clients, are warned about and audited once each for the first 1000 of each gateway resource on a
  replica, and one more; no further ones are, so an upstream that varies its names grows neither the
  sets nor the log. `doctor`'s count of hidden names past the 1000 it shows is now a floor. A failed
  list is kept until the cap, so its caller is still told when its upstream answers again.
- **A symbolic link an isolated stdio process plants no longer moves the next process's rule** ([#1190](https://github.com/byward-dev/byward/pull/1190), [#1165](https://github.com/byward-dev/byward/issues/1165)).
  byward resolved the extra isolation paths once, at startup, but the launcher opened each one again
  for every process and followed symbolic links. With a read-only extra path inside a `:rw` one, a
  hostile upstream process could replace the inner path with a link, and the next process, another
  user's, was allowed the link's target: byward's keys, its store or other users' session
  directories. Besides refusing that configuration, the launcher now opens every extra path, and
  every directory `auto` adds for the command and its absolute-path arguments, with `openat2` and
  `RESOLVE_NO_SYMLINKS`: a link in any component fails that process's start, naming the path. This
  holds across upstreams too, where one upstream's `:rw` path holds a directory another's command names.
- **`byward doctor` no longer prints a remote's text raw** ([#1201](https://github.com/byward-dev/byward/pull/1201), [#1176](https://github.com/byward-dev/byward/issues/1176)).
  Its text report escapes each character a terminal would not show as itself, such as a bidi
  override, a C1 control, an escape sequence, an invisible letter or a byte that is not UTF-8, so
  neither the IdP nor whatever answers at the public URL can reorder or hide part of the report.
  A 401 that names another `resource_metadata` URL is shown without its query, fragment or path
  parameters, marked as left out.
- **Unused client registrations no longer keep new clients out, and one registration has a maximum size** ([#1335](https://github.com/byward-dev/byward/pull/1335), [#1302](https://github.com/byward-dev/byward/issues/1302)).
  `/register` is open to anyone who can reach byward. Once 10,000 registrations were stored, new clients got 503
  even when most had never been used. The oldest registration never used now makes room for a new one; one
  marked used is never dropped, and 503 is left for a table in which all are. A new registration's
  `jwks_uri` is limited to 512 characters and its `jwks` to 16 KiB and 10 keys; a larger one is refused with 400.
  One registration stores at most 28 KiB, down from about 390 KB. Registrations made before the upgrade keep
  working. See [DCR](docs/how-to/dcr.md#limits-and-lifetime).

## [0.9.1] - 2026-12-26

### Breaking

- **An `http://` OTLP endpoint whose insecure setting asks for TLS stops startup** ([#1146](https://github.com/byward-dev/byward/pull/1146), [#1143](https://github.com/byward-dev/byward/issues/1143)).
  With the OpenTelemetry trace exporters v1.48.0, an `http://` scheme in `OTEL_EXPORTER_OTLP_ENDPOINT`
  or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` also wins over `OTEL_EXPORTER_OTLP_[TRACES_]INSECURE`, so
  with that set to anything but `true` the exporter would send spans, and headers such as a collector
  API key, in plaintext where v0.9.0 used TLS. byward refuses the pair instead, over `http/protobuf`
  and `grpc`, and `byward check --offline` reports it. See
  [upgrading](docs/how-to/upgrade.md#v091-an-http-otlp-endpoint-that-asks-for-tls-stops-startup).

### Fixed

- **Under `GODEBUG=fips140=only`, `byward doctor` reports a key set with an `x5c` chain instead of
  crashing** ([#1123](https://github.com/byward-dev/byward/issues/1123)): go-jose takes the chain's
  SHA-1 thumbprint, which that mode refuses with a panic. The `entra signing keys` and `ID-JAG issuer`
  checks now fail and name the cause, a static client's or a client metadata document's inline key
  set with such a chain is refused with that cause instead of a panic, and sign-in's "JWKS
  unavailable" names the chain.
- **A hung PostgreSQL store no longer holds the OAuth endpoints for minutes** ([#1147](https://github.com/byward-dev/byward/pull/1147), [#1109](https://github.com/byward-dev/byward/issues/1109)):
  each store call an OAuth endpoint makes (`/token`, `/revoke`, `/authorize`, `/consent`, the callback,
  `/register`) now ends after 5 s, and the request is answered as on any store failure, `503
  temporarily_unavailable` with `Retry-After` for a refresh or a revocation, and logged as before.
  Before, a store that stopped answering without closing its connections (a stalled failover, a
  network partition) held such a request until its client or load balancer gave up.

### Security

- **An `https://` OTLP endpoint keeps TLS when it is also set insecure** ([#1146](https://github.com/byward-dev/byward/pull/1146), [#1143](https://github.com/byward-dev/byward/issues/1143)):
  with the OpenTelemetry trace exporters v1.48.0 (autoexport v0.73.0), an `https://` scheme in
  `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` wins over
  `OTEL_EXPORTER_OTLP_[TRACES_]INSECURE=true` ([opentelemetry-go#9273](https://github.com/open-telemetry/opentelemetry-go/pull/9273)).
  Before, that pair sent spans in plaintext to the `https://` endpoint, and stopped startup beside a CA
  certificate; now the exporter verifies the collector over TLS, with the CA certificate when one is
  set. A collector that answers plaintext at an `https://` URL now fails each export, logged as a
  `tracing error`: give it an `http://` endpoint.

## [0.9.0] - 2026-12-24

### Breaking

- **The client ID of a static client with a secret may not hold `+`, `%` or `:`** ([#1007](https://github.com/byward-dev/byward/pull/1007), [#1005](https://github.com/byward-dev/byward/issues/1005)).
  Some clients, the MCP TypeScript SDK among them, send HTTP Basic without form-encoding it, so byward
  would read such an ID as another one, or refuse it as not form-encoded. A static clients file with one
  stops startup, and `byward check --offline` reports it; a client without a secret is not affected. See
  [upgrading](docs/how-to/upgrade.md#v09-static-client-ids-without---or--for-a-client-with-a-secret).
- **A resource's path may not be under `/doctor`**, which the internal listener now serves
  ([#1026](https://github.com/byward-dev/byward/pull/1026), [#1004](https://github.com/byward-dev/byward/issues/1004)).
  A resources file with such a path stops startup, and `byward check --offline` reports it. See
  [upgrading](docs/how-to/upgrade.md#v09-no-resource-path-under-doctor).

### Added

- **A FIPS 140-3 variant of each release:** the `ghcr.io/byward-dev/byward:vX.Y.Z-fips` image and
  `byward-fips_<version>_linux_<arch>.tar.gz` archives, built with `GOFIPS140=v1.26.0`. They use the
  FIPS 140-3 validated Go Cryptographic Module (CMVP certificate #5581) and run in FIPS 140-3 mode,
  which drops TLS 1.0 and 1.1, ChaCha20-Poly1305 and plain X25519. `byward doctor` has a new
  **FIPS 140-3 mode** check. The standard build is unchanged. See
  [run the FIPS 140-3 variant](docs/how-to/fips.md) ([#988](https://github.com/byward-dev/byward/pull/988), [#190](https://github.com/byward-dev/byward/issues/190)).
- **A Helm chart** ([#946](https://github.com/byward-dev/byward/issues/946)): `oci://ghcr.io/byward-dev/charts/byward`,
  published, signed and attested with each release, its image pinned by digest. One replica on SQLite or
  several on PostgreSQL, secrets only from Secrets mounted as files; HTTP upstreams only. See
  [install byward with Helm](docs/how-to/helm.md).
- **Gateway mode (preview):** a resource in `BYWARD_RESOURCES_FILE` can name several upstreams and
  serve them as one MCP server behind one endpoint ([ADR-0036](docs/adr/0036-resource-modes.md)).
  - Its `tools/list` merges the upstreams' tools under prefixed names, and each `tools/call` goes to its
    own upstream with that upstream's own credential, for MCP 2026-07-28 upstreams
    ([#1000](https://github.com/byward-dev/byward/pull/1000), [#963](https://github.com/byward-dev/byward/issues/963)).
  - Prompts and resources are merged as well as tools: a prompt as `<upstream>_<name>`, a resource as
    `<upstream>+<uri>`, and each `prompts/get` and `resources/read` reaches only its own upstream. A
    prompt name outside the tool-name rule, or a resource URI that is not absolute, is hidden, with a
    WARN and a `prompt_hidden` or `resource_hidden` audit record
    ([#1009](https://github.com/byward-dev/byward/pull/1009), [#964](https://github.com/byward-dev/byward/issues/964)).
    A resource URI inside a result, in a `resources/read`'s contents or a tool's or prompt's resource
    link or embedded resource, is prefixed too when the caller's resources list holds it, so the
    client can read it back; a link to an unlisted resource keeps the upstream's URI
    ([#1011](https://github.com/byward-dev/byward/issues/1011)).
  - An upstream left out of a list, because it failed, timed out or was busy, is listed again in the
    background: after 1 s, then twice as long each time, up to 30 s, until it answers, nobody has
    asked for it for a minute, or the caller it lists for is expired or revoked. Once it answers,
    calls reach it without waiting for the next list. A list keeps its own 10 s timeout, apart from a
    call's ([#1012](https://github.com/byward-dev/byward/pull/1012), [#965](https://github.com/byward-dev/byward/issues/965)).
  - MCP 2025-11-25 clients are served too, through an `Mcp-Session-Id` that seals the session's state
    for the caller and the resource, so any replica serves it. Without authentication the key is made
    at start and held in memory: such a session works only at the replica that issued it, and not
    after a restart ([#1008](https://github.com/byward-dev/byward/pull/1008), [#967](https://github.com/byward-dev/byward/issues/967)).
  - A gateway resource now serves a 2026-07-28 client the tools, prompts and resources of an HTTP
    upstream that speaks only MCP 2025-11-25, beside its 2026-07-28 upstreams. byward asks each
    upstream `server/discover` to tell the two apart, keeps the answer for 10 minutes, and holds a
    2025-11-25 session per caller and upstream (two once elicitation is served, below: one that
    declares it and one that does not), which it ends with a `DELETE` when it goes unused for
    10 minutes and at shutdown. It offers such an upstream no roots or sampling, and elicitation only
    when the client declares it (below); it answers an `elicitation/create` it neither parks nor
    passes on with `-32602`, and a `ping` with its empty result. A call the client gives up on is cancelled at the upstream with
    `notifications/cancelled` ([#968](https://github.com/byward-dev/byward/issues/968)).
  - `byward init resources` prints a starting resources file: one gateway resource, at `/mcp` for the
    upstreams given, or, for the server you serve today, at `BYWARD_PUBLIC_URL`'s own path so the URL
    stays; `$schema` names the schema at the release's own tag. The
    [gateway how-to](docs/how-to/gateway.md) covers what the preview serves, and the
    [upgrade guide](docs/how-to/upgrade.md#v09-gateway-mode-one-gateway-at-the-same-url) the move from one
    server in direct mode to one gateway at the same URL. `docs/examples/shapes/` has an example file
    per deployment shape, each loaded by a test ([#1030](https://github.com/byward-dev/byward/pull/1030), [#966](https://github.com/byward-dev/byward/issues/966)).
  - A 2025-11-25 client's sessions with its 2025-11-25 upstreams are opened at its `initialize`, all
    at once within the 10 s list timeout, and sealed into its `Mcp-Session-Id`, so any replica serves
    them without opening its own. An upstream that has not answered by then is left out, and served in
    a session of the replica's own. No replica sends such a session a `DELETE`: it lives until the
    upstream expires it. The startup warning above 16 upstreams now also names the 8 KB header limit
    such a session ID can pass ([#969](https://github.com/byward-dev/byward/issues/969)).
  - Tool permissions: `callers` in the resources file names caller sets of IdP roles and groups, and
    an upstream's `tools`, `prompts` and `resources` rules say which sets may see and use which of its
    items, with `toolsets` naming lists of tools. Once an upstream has any rule, every tool, prompt
    or resource of it no rule allows is hidden from the caller's lists and answered as unknown, audited as refused
    with `permission_rule`. The roles and groups the sets name are sealed into the resource's access
    tokens, but reach an upstream's assertion only if it opts in. The decision follows the caller's
    current token, so a change at the IdP applies at the next refresh; `byward revoke-user` applies
    it at once ([#973](https://github.com/byward-dev/byward/issues/973)).
  - The store keeps a gateway resource's list changes for 10 minutes, so one replica can tell the
    others: SQLite schema v11 and PostgreSQL schema v7 add the table `gateway_events`. Each replica
    publishes the list changes it hears or announces there, and every other replica reads them every
    2 s and tells its own clients (below); see
    [upgrading](docs/how-to/upgrade.md#v09-schema-migration)
    ([#970](https://github.com/byward-dev/byward/issues/970)). PostgreSQL schema v8 adds the UNLOGGED
    table `gateway_relay`, through which a parked call's answer reaches the replica holding the call
    (below, [#977](https://github.com/byward-dev/byward/issues/977)).
  - `byward check --offline` prints the effective access: who may reach each tool, prompt and
    resource, by resource, upstream and caller set. `--explain` adds every condition, `--as roles=…`
    and `--as groups=…` show what a claim set reaches, and `--json` writes a report that
    `--diff <baseline> --no-new-access` compares against, exiting 1 on any new access.
    `--print-config` points to it for each resource. See
    [commands](docs/reference/commands.md#effective-access) ([#974](https://github.com/byward-dev/byward/issues/974)).
    Changing an `oidc` IdP's subject claim or audience counts as new access too, so
    `--no-new-access` fails, and `--diff` names the setting. Each field of the `idp` condition is
    quoted, so a claim name that holds spaces cannot hide a change ([#1045](https://github.com/byward-dev/byward/issues/1045)).
    So does a change to the sign-in scopes, or to what an upstream is sent about each caller: the
    identity assertion's claims, the identity headers, or a downstream token's scopes, audience or
    client, which `--explain` and `--diff` print on a `sends` line. A test classifies the settings
    of every group that can change access, every per-resource setting and every resources-file key,
    as access or not, and fails on a new one until it is classified ([#1059](https://github.com/byward-dev/byward/issues/1059)).
  - A 2025-11-25 client hears `notifications/tools/list_changed`, and its prompts and resources
    counterparts, on its session's `GET` stream, which used to get `405`; its `initialize` answer now
    declares `listChanged`. A change reaches the caller's sessions on every replica, through the store,
    never another caller's. It is sent when a 2025-11-25 upstream sends one, which byward hears on a
    `GET` it holds in each upstream session, one replica at a time (the others' `GET`s, refused with
    `409`, are counted in the new `byward_gateway_listener_contended_total`), and when an upstream left
    out of a caller's list answers again. The clients' `GET` streams count against the resource's
    stream cap of 256, as a direct resource's do. A 2026-07-28 upstream's change reaches clients only
    when their list expires ([#970](https://github.com/byward-dev/byward/issues/970)).
  - App-only callers at a gateway resource: with `BYWARD_APP_TOKENS=entra`, a caller set of `app-roles`
    (required), narrowed by `app-client-ids`, names Entra app-only callers. A gateway resource admits
    the sets its `gate-app-callers` names, and its tool permissions may name them too. Every other
    resource answers an app-only token 403, since every app-only token has the same audience. An
    upstream that needs On-Behalf-Of is hidden from app-only callers, and `check --offline` names it;
    its effective access shows what each app caller set reaches.
    `BYWARD_APP_ROLES` and `BYWARD_APP_CLIENT_IDS` are refused beside a resources file, where
    app-only tokens were refused before ([#975](https://github.com/byward-dev/byward/issues/975)).
  - A 2025-11-25 upstream's tool may ask the user a question: when a 2026-07-28 client declares form
    elicitation, byward declares it to the upstream too, answers the client `input_required`
    with the upstream's question and a sealed `requestState`, and sends the client's answer back to
    the upstream, over as many rounds as it asks. The call waits up to 10 minutes for each answer,
    holding its in-flight slot, and is then cancelled at the upstream. A caller parks at most 16
    calls on one upstream; past that, and for a question in URL mode, the upstream gets `-32602`.
    Each request of an upstream's that byward refuses is logged in the `upstream_request_refused`
    audit event and counted in `byward_gateway_upstream_request_refused_total`. A `requestState` of
    another caller or tool, or one already used, gets `-32602` and reaches no upstream. Each answer is decided again by the tool permissions: one withdrawn while the call waited ends the call. On
    several replicas over PostgreSQL, an answer may reach any replica: it goes through the store to
    the replica holding the call, which sends back the outcome, so no session affinity is needed. An
    answer that replica does not take within 5 seconds is taken back, and the client is told to call
    again. LISTEN/NOTIFY makes the hand-over prompt; behind a pooler in transaction mode it falls back
    to polling every 250 ms ([PostgreSQL how-to](docs/how-to/postgres.md#parked-gateway-calls))
    ([#976](https://github.com/byward-dev/byward/issues/976), [#977](https://github.com/byward-dev/byward/issues/977)).
  - A gateway resource's upstreams may be stdio, beside HTTP ones, each with its own command,
    environment file, timeouts and isolation; a user's process of one upstream is never another
    user's, upstream's or resource's, and with Landlock it reaches no other upstream's secret files
    or session directory. `stdio-max-processes-per-resource` is the gateway resource's own key and caps
    all its stdio upstreams' processes together. Startup is refused when a gateway resource's stdio
    upstreams outnumber `BYWARD_STDIO_MAX_PROCESSES_PER_USER` or its `stdio-max-processes-per-resource`,
    as one user's list would always leave some out, and `byward check --offline` prints how many users
    `BYWARD_STDIO_MAX_PROCESSES` serves at once. A stdio upstream's `list_changed` reaches clients
    when their list expires: byward holds no `GET` in its sessions, which would keep its processes
    from eviction for `stdio-stream-idle-timeout`. See
    [several resources](docs/how-to/several-resources.md#stdio-upstreams-in-a-gateway-resource)
    ([#1044](https://github.com/byward-dev/byward/pull/1044), [#971](https://github.com/byward-dev/byward/issues/971)).
  - A 2026-07-28 client hears the same changes through `subscriptions/listen`, which used to get
    `-32601`; its `server/discover` answer now declares `listChanged`. The listen is acknowledged
    with the list kinds it asked for, never resource subscriptions, and ends with its completion
    result when the caller's token expires or is revoked, or at shutdown. Its listens count against
    the resource's stream cap with its sessions' `GET` streams
    ([#979](https://github.com/byward-dev/byward/issues/979)).
  - Tool groups, a preview that tracks an unmerged draft and may change when it does: with
    `merged-addons: ["groups"]`, a gateway resource declares the draft "Progressive Disclosure via
    Groups" extension (`io.modelcontextprotocol/groups`) and serves a 2026-07-28 client that opts in
    on its requests one group per upstream, through `groups/list` and `groups/get`; that client's
    tools then leave `tools/list` for their group. Every other client, 2025-11-25 ones included, gets
    the flat list. A group holds only the tools the caller may see, and is never a permission.
    The resource's `instructions` say how names are prefixed and name the upstreams the caller's tool
    permissions give anything of; an upstream's own instructions are never relayed. A tool whose
    prefixed name is over 64 characters, which some clients refuse, stays listed, with a WARN and a
    `tool_name_long` audit record ([#980](https://github.com/byward-dev/byward/issues/980)).
  - A 2025-11-25 upstream can ask a 2025-11-25 client for input during a call. In a sealed session,
    byward offers the upstream elicitation as the client declared it, passes its `elicitation/create`
    to the client on the call's event stream under an ID that names the upstream, and posts the
    client's answer, at any replica, into that session: `202` once the upstream takes it, `502` when
    it does not. In a session of the replica's own, or when the client declared no elicitation or
    not the request's mode, the upstream still gets `-32602`. A call waiting on such an answer counts toward the caller's 16
    waiting calls on the upstream, as a parked call does; past that, the upstream gets `-32602` and
    the call goes on ([#978](https://github.com/byward-dev/byward/issues/978)).
- **`byward doctor` reports the names a gateway resource hid:** a warning for each tool, prompt or
  resource the running proxy hid for its name or URI, with its resource and upstream, read from the new
  `GET /doctor/hidden-names` on the internal listener. Doctor never lists an upstream itself, so it
  sees only names some caller's list has held, on the replica it reaches, since that replica started.
  See [commands](docs/reference/commands.md#byward-doctor) ([#1026](https://github.com/byward-dev/byward/pull/1026), [#1004](https://github.com/byward-dev/byward/issues/1004)).
- **`byward doctor` reports allowed names no upstream list has held:** a warning for each tool, prompt
  or resource a gateway upstream's rule allows by its exact name that no list of that upstream has
  held on the running proxy, such as a typo or a tool the upstream dropped; such a rule grants nothing
  for it. Read from the new `GET /doctor/unserved-names` on the internal listener, which serves only
  the configuration's own names. Doctor knows only the lists callers made on the replica it reaches,
  since that replica started: an upstream with no list seen yet is a skip. Where the running proxy's
  rules differ from doctor's configuration, it says so instead. See
  [commands](docs/reference/commands.md#byward-doctor) ([#1042](https://github.com/byward-dev/byward/issues/1042)).
- **`byward doctor` names the upstream of a gateway resource's per-upstream rows:** an `upstream`
  field in `--json`, and `(resource g, upstream a)` in the text, so two upstreams of one resource
  are told apart on every check about them. A direct resource's rows are unchanged. See
  [commands](docs/reference/commands.md#byward-doctor) ([#1014](https://github.com/byward-dev/byward/pull/1014), [#1006](https://github.com/byward-dev/byward/issues/1006)).
- **mTLS to an HTTP upstream:** `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE` (`upstream-tls-client-cert-file`
  per upstream) is a PEM file with the client certificate byward presents to an upstream that requires
  one, read again when it changes, with no restart. `BYWARD_UPSTREAM_TLS_CA_FILE` (`upstream-tls-ca-file`)
  is a CA bundle that upstream is trusted through instead of the system roots. Both need an `https`
  upstream URL, and `byward doctor` reports the certificate's expiry and the bundle's subjects. See
  [mTLS to the upstream](docs/how-to/upstream-mtls.md) ([#995](https://github.com/byward-dev/byward/pull/995), [#189](https://github.com/byward-dev/byward/issues/189)).
- **A warning for two entries with one key in any setting that takes several**, such as
  `BYWARD_OAUTH_RATE_LIMITS=token=5,token=6`, where the last one silently won. `BYWARD_ALLOWED_HOSTS`,
  `BYWARD_ALLOWED_ORIGINS`, the CIMD host lists and the client denylist already warned; every other
  list now does too, at startup and in `byward check --offline`, named by place and never by value.
  A `BYWARD_TRUSTED_PROXIES` range of `0.0.0.0/0` or `::/0` is a warning too: it lets any client choose
  the address it is rate-limited by and the `remote_ip` that is logged
  ([#1108](https://github.com/byward-dev/byward/pull/1108), [#1104](https://github.com/byward-dev/byward/issues/1104)).

### Changed

- **An app-only caller's assertion follows `BYWARD_ASSERTION_CLAIMS`:** without `roles` in it, the
  identity assertion and the plain identity headers leave out an app-only caller's app roles, as
  they already did a user's. Before, they always carried them. With `roles` in the setting, the
  default, nothing changes. Each upstream's minter now keeps only the claims its own setting opts
  in to, which gateway mode needs ([#962](https://github.com/byward-dev/byward/pull/962), [#956](https://github.com/byward-dev/byward/issues/956)).
- **Each sealing purpose has a key of its own, and the upgrade signs every user out once:** each key
  in `BYWARD_KEYS_DIR` derives one AES-256 key per purpose: access tokens, codes, IdP tokens, login
  cookies, consent flows, the consent hint cookie, MCP session IDs, a gateway resource's 2025-11-25
  session state, a parked call's `requestState`, and what the store relay carries between replicas
  for a parked call. Each artifact is sealed and
  opened with its purpose's key only, never with the key itself (ADR-0006 §8). The derivation is NIST
  SP 800-108's KDF in feedback mode with HMAC-SHA256, which Go's `hkdf.Expand` computes inside its
  FIPS 140 module. Nothing to set and no new keys, but nothing an earlier release sealed opens:
  - every user signs in again once;
  - each grant's stored IdP tokens and MCP session IDs are dropped;
  - a rollback to v0.8 signs everyone out again.

  See the [upgrade guide](docs/how-to/upgrade.md#v09-sealing-keys-derived-per-purpose-every-user-signs-in-again-once)
  ([#987](https://github.com/byward-dev/byward/pull/987), [#985](https://github.com/byward-dev/byward/issues/985),
  [#938](https://github.com/byward-dev/byward/issues/938)).
- **A client assertion whose `aud` holds the token endpoint is recorded and warned about:** byward
  still accepts it at `/token` and `/revoke`, but RFC 10070 §4 refuses it, and a later release will
  once the conditions in [#1062](https://github.com/byward-dev/byward/issues/1062) are met. The
  `token_issued` audit event names the form of a `private_key_jwt` client's `aud` in
  `client_assertion_aud` (`issuer`, `token_endpoint` or `issuer_and_token_endpoint`), the counter
  `byward_client_assertion_aud_total{form}` counts every accepted assertion, and a WARN line names
  each client sending a form other than `issuer`, once per replica. Nothing that works today stops
  ([#1061](https://github.com/byward-dev/byward/issues/1061)).

### Fixed

- **A `revoke-user` or `revoke-all` that lands during a sign-in ends it with `access_denied`**
  ([#1119](https://github.com/byward-dev/byward/pull/1119), [#1117](https://github.com/byward-dev/byward/issues/1117)): a revocation that lands as byward
  creates the sign-in's grant and its code, at the end of its handling of the IdP's callback, now
  sends the client `access_denied` at its redirect URI, interactive or `prompt=none`, with a WARN
  log. Before, the user saw the proxy's error page (or the client got `server_error`), and an ERROR
  was logged. Either way, no code was issued and the revocation held.
- **`byward doctor` no longer passes a wrong Entra credential when the app requires assignment**
  ([#1112](https://github.com/byward-dev/byward/pull/1112), [#1105](https://github.com/byward-dev/byward/issues/1105)): Entra answers AADSTS501051
  before it checks a secret or a certificate, and at times to a federated token from an issuer the
  app does not trust, so
  `entra app and credential` is now a skip for every credential, with the command that checks it by
  hand (`az ad app credential list`, or `az ad app federated-credential list`).
- **One authorization code redeemed twice at once answers `invalid_grant` to both requests**
  ([#1114](https://github.com/byward-dev/byward/pull/1114), [#1110](https://github.com/byward-dev/byward/issues/1110)): the request that spent the code
  finds its grant revoked by the other's reuse, and is now answered `400 invalid_grant` with a WARN log.
  Before, it answered `500 server_error` and logged an ERROR. Either way, no token left and the grant
  stayed revoked.
- **Two distinct `resource` parameters are refused with `invalid_target` in either order** at
  `/authorize`, the code and refresh grants and ID-JAG redemption
  ([#1118](https://github.com/byward-dev/byward/pull/1118), [#1107](https://github.com/byward-dev/byward/issues/1107)). Before, only the first was read, so
  `resource=<ours>&resource=<other>` was accepted for ours alone and the reverse order refused (RFC 8707
  §2). The same value sent twice is still accepted. No MCP client known to us sends two.
- **A request a 2025-11-25 upstream sends on its session's `GET` stream is answered** behind a gateway
  resource ([#1095](https://github.com/byward-dev/byward/pull/1095), [#1089](https://github.com/byward-dev/byward/issues/1089)): a `ping` with its empty result,
  an `elicitation/create` with `-32602`, audited and counted with the reason `no_call`, and any other
  request with `-32601`. Before, byward passed it over, and the upstream waited for its own timeout.
- **A wrongly typed optional member of the IdP's discovery document no longer fails discovery and every
  sign-in** ([#1038](https://github.com/byward-dev/byward/pull/1038), [#1024](https://github.com/byward-dev/byward/issues/1024)): `grant_types_supported` or
  `token_endpoint_auth_methods_supported` that is not a list of strings lists nothing, and
  `authorization_response_iss_parameter_supported` other than the boolean `true` reads as not
  advertised, as RFC 9207 §3's default is.
- **Beside a resources file, the refusal of an upstream's setting given as a flag or variable names
  both places it can go:** a resource, or an upstream of a gateway resource
  ([#1033](https://github.com/byward-dev/byward/issues/1033)). A resource's own setting, such as
  `scope` or `stdio-max-processes-per-resource`, and a command after `--` still name a resource only.
- **Google with one hosted domain refuses another domain's user at the access gate:** a user from
  another Workspace, or with a consumer account, gets the gate's 403 page and an `access_denied` audit
  event with the reason `hosted_domain`, as with two domains. Before, the Google adapter refused first:
  a 502, an ERROR line and no `access_denied` event. Google still gets the domain as the `hd` hint
  ([#1022](https://github.com/byward-dev/byward/issues/1022)).
- **Entra refusing a user is no longer reported as the user declining:** an `access_denied` that
  Entra explains, such as AADSTS50105 (assignment required), 53003 (Conditional Access) or 50020
  (another tenant's user), gets its page from the
  [quickstart's table](docs/how-to/quickstart-entra.md#errors-at-sign-in). The log names the fix, the
  AADSTS code, and Entra's trace and correlation IDs, and the `login` audit event's reason names the
  code. Before, the MCP client was told "the user declined to sign in", and the log had no hint. A
  user who cancels still declines ([#1021](https://github.com/byward-dev/byward/issues/1021)).
- **A silent sign-in that Entra refuses is logged for the operator:** with `prompt=none`, an
  `access_denied` that Entra explains, such as AADSTS50105, 53003 or 50020, is logged with the fix,
  the AADSTS code and Entra's trace and correlation IDs, and audited as a failed `login` naming the
  code. Before, only a `consent_silent` event recorded it. The client still gets `access_denied`
  ([#1035](https://github.com/byward-dev/byward/issues/1035)).
- A static client whose secret contains `+` or `%` can authenticate with HTTP Basic from the MCP
  TypeScript SDK, which sends the secret without the form-encoding RFC 6749 §2.3.1 asks for. byward
  compares the Basic secret form-decoded and, failing that, as sent, both in constant time
  ([#1003](https://github.com/byward-dev/byward/pull/1003), [#1001](https://github.com/byward-dev/byward/issues/1001)).
- **A `private_key_jwt` client assertion may name the issuer as its `aud`:** `/token` and `/revoke`
  accept an assertion whose `aud` is byward's issuer alone, as RFC 10070 asks and the MCP TypeScript
  SDK's `createPrivateKeyJwtAuth` sends by default. Such a client was refused with `invalid_client`
  before. The token endpoint is still accepted, as before
  ([#997](https://github.com/byward-dev/byward/issues/997)).

### Security

- **A user holds at most 100 live sign-in grants** ([#1079](https://github.com/byward-dev/byward/pull/1079), [#1075](https://github.com/byward-dev/byward/issues/1075)): a sign-in past
  the cap ends that user's oldest sign-in grant, never the sign-in, so a user who scripts sign-ins can no
  longer grow the store without a bound. The evicted grant's tokens are refused like a revoked one's;
  the user's consent stays. Each eviction is a `grant_revoked` audit record with `reason`
  `grant_cap`, and counts in the new `byward_grants_evicted_total`. The client of an evicted grant
  signs in again.
- **An `iss` that differs from the issuer is refused even when discovery doesn't advertise it (RFC 9207)**
  ([#1038](https://github.com/byward-dev/byward/pull/1038), [#1024](https://github.com/byward-dev/byward/issues/1024)): an `iss` the IdP sends on the sign-in callback
  must equal the issuer in its discovery document. Before, byward ignored an `iss` the document did not
  promise. Entra sends none and is not affected.
- **byward's own cookies stay out of the relay** ([#1115](https://github.com/byward-dev/byward/pull/1115), [#1111](https://github.com/byward-dev/byward/issues/1111)): a
  browser calling the MCP endpoint sends byward's sign-in and consent cookies, which no longer reach an
  HTTP upstream; every other cookie, such as a load balancer's, still does. An upstream's `Set-Cookie` of
  one of byward's cookies is dropped, so an upstream can no longer set or clear one on byward's origin;
  its other `Set-Cookie` headers still pass.

## [0.8.0] - 2026-12-13

### Added

- **The identity assertion can be signed with ML-DSA, as a preview** ([#947](https://github.com/byward-dev/byward/pull/947), [#817](https://github.com/byward-dev/byward/issues/817)).
  There is no setting: when the newest key in `BYWARD_ASSERTION_KEYS_DIR` is a seed-only ML-DSA key,
  it signs with ML-DSA-44, -65 or -87. Its keys are served apart, at `/.well-known/jwks-ml-dsa.json`
  (`byward jwks --ml-dsa`); `/.well-known/jwks.json` stays EC only. Discovery's `jwks_uri` names the
  document that holds the signing key. ML-DSA-65 makes the header about 4.9 KB; ML-DSA-87 warns at
  start. See [ML-DSA keys](docs/how-to/identity-assertion.md#ml-dsa-keys-preview).
- **Discovery lists the identity assertion's algorithm** in `id_token_signing_alg_values_supported`,
  beside `jwks_uri`, so go-oidc verifies the assertion without `SupportedSigningAlgs`
  ([#947](https://github.com/byward-dev/byward/pull/947)).
- **Comments in config files:** the resources file and the static clients file take `//` and `/* */`
  comments and trailing commas, and the resources file a top-level `"$schema"` for an editor. A file
  that does not parse is refused by line and column, never with its text (ADR-0036 §9, [#907](https://github.com/byward-dev/byward/issues/907)).
- **Secrets from environment variables** ([#972](https://github.com/byward-dev/byward/issues/972), ADR-0036 §2).
  A scalar secret may come from its own variable instead of its file: `BYWARD_ENTRA_CLIENT_SECRET`,
  `BYWARD_OIDC_CLIENT_SECRET`, `BYWARD_OBO_CLIENT_SECRET`, `BYWARD_STORE_POSTGRES_DSN` and
  `BYWARD_UPSTREAM_CREDENTIAL`, without `--dev`. In the resources file, `upstream-credential-env`
  names the variable that holds a resource's credential. Exactly one source per secret. byward
  warns `secret read from the environment` at startup naming the variable, never the value, unsets
  it once read, and `doctor` suggests the file form. PEM keys and `upstream-env` stay files only.
- **A static client lists its grant types:** the static clients file's optional `grant_types` takes
  `authorization_code`, `refresh_token` and the jwt-bearer grant an ID-JAG is redeemed with. Left
  out, a client has the code and refresh grants as before. `redirect_uris` are needed only with
  `authorization_code`. A CIMD client keeps the jwt-bearer grant its document lists; a DCR client
  never gets it ([#920](https://github.com/byward-dev/byward/pull/920), [#804](https://github.com/byward-dev/byward/issues/804)).
- **ID-JAG redemption at `/token`, off by default:** with `BYWARD_ID_JAG=true` and an OIDC IdP whose
  user key is `sub`, a static or CIMD client that authenticates and lists the jwt-bearer grant can
  redeem an ID-JAG its IdP issued it for one access token, without a sign-in. Each redemption runs
  the access gate, is spent once, gets no refresh token, and is audited with `grant_origin: id-jag`.
  A resource whose upstream needs the user's IdP token refuses it. The setting is refused at startup
  with Entra or another subject claim ([#923](https://github.com/byward-dev/byward/pull/923), [#804](https://github.com/byward-dev/byward/issues/804)).
- **Doctor checks the ID-JAG issuer:** with `BYWARD_ID_JAG` on, `byward doctor` checks the issuer
  ID-JAGs are redeemed from, its discovery and its signing keys, and warns for each resource that
  refuses ID-JAGs because its upstream needs the user's IdP token ([#804](https://github.com/byward-dev/byward/issues/804)).

### Changed

- **The metadata lists the secret methods when a static client uses one:** when the static clients
  file has a client with `client_secret_basic` or `client_secret_post`, the token and revocation
  endpoints' `*_auth_methods_supported` add both after `none` and `private_key_jwt`. The MCP
  TypeScript SDK (in mcpc 0.8.0) picks its method from that list, and without them sent such a
  client's request with no secret. DCR still refuses a secret method ([#804](https://github.com/byward-dev/byward/issues/804)).
- **A static client's secret works either way:** a client registered with `client_secret_basic` or
  `client_secret_post` may send its secret by HTTP Basic or in the form body, one per request, as
  RFC 6749 §2.3.1 requires of Basic. A request that sends both is still refused ([#804](https://github.com/byward-dev/byward/issues/804)).
- **Doctor names the secret method when the IdP refuses byward's secret:** byward sends its own IdP
  client secret in the request body (`client_secret_post`), and an IdP app held to
  `client_secret_basic` refuses it as if it were wrong. A refused secret's fix now says the IdP app
  must allow `client_secret_post`, and the message notes a discovery document that lists methods
  without it. What byward sends is unchanged ([#929](https://github.com/byward-dev/byward/issues/929)).
- **A consent answer holds at every replica:** the first answer to a consent page is now kept in the
  store, SQLite or PostgreSQL, for the page's 10 minutes, so with several replicas a second, different
  answer at another replica is refused as it is at the first. Before, each replica kept its own
  table of at most 10,000 answers. The store's schema moves to SQLite v10 and PostgreSQL v5, migrated
  at startup ([#928](https://github.com/byward-dev/byward/pull/928), [#903](https://github.com/byward-dev/byward/issues/903)).
- **With PostgreSQL, the OAuth rate limits are one budget across replicas** ([#927](https://github.com/byward-dev/byward/pull/927), [#902](https://github.com/byward-dev/byward/issues/902)).
  `BYWARD_OAUTH_RATE_LIMITS` now counts for all replicas together, not for each one. If you divided
  the budgets by the number of replicas, set them back. When PostgreSQL does not answer within
  `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` (new, default 200 ms), each replica applies the budget
  alone, counted in `byward_rate_limit_degraded_total` and audited as `rate_limit_degraded`. The
  PostgreSQL schema moves to v6, after the consent answers' v5, migrated at startup. SQLite is unchanged
  ([several replicas](docs/reference/rate-limits.md#several-replicas)).
- **A full audit limiter table is summarised, not silent:** when the 10,000-key table for unauthenticated
  events is full, records with a new key share one overflow budget of 10 per minute instead of being
  dropped uncounted, and what it drops, with the unreported counts of keys removed from the table, is
  reported as `suppressed=N` on its next record or, once the table has room, the next new key's first. The table is swept at most once a minute. The limit stays
  per replica ([#904](https://github.com/byward-dev/byward/issues/904)).
- **An unknown client ID gets the same answer as a wrong credential:** at `/token` and `/revoke`, both
  are 401 `invalid_client` with the description "client authentication failed"; an unknown client ID
  was "unknown client" before, which told whether a client ID exists. The audit record is unchanged
  (`token_rejected`, `reason` `invalid_client`). Failed client authentication stays limited per
  address, by decision ([security posture](docs/security-posture.md#ways-to-authenticate), [#939](https://github.com/byward-dev/byward/issues/939)).

## [0.7.0] - 2026-12-12

### Breaking

- **stdio upstream processes are isolated with Landlock by default** ([#795](https://github.com/byward-dev/byward/pull/795), [#794](https://github.com/byward-dev/byward/pull/794), [#182](https://github.com/byward-dev/byward/issues/182)).
  `BYWARD_STDIO_ISOLATION` is `auto`: where the kernel has Landlock, each process reaches only its
  own session directory, the system's read-only paths and `BYWARD_STDIO_ISOLATION_PATHS`. A server
  that reads files elsewhere fails with "permission denied" until you list them. Where Landlock is
  isolating, an upstream env file that sets `HOME` or `TMPDIR` is refused at startup. See
  [upgrading to v0.7](docs/how-to/upgrade.md#v07-stdio-isolation-by-default).
- **A URL with an invisible character in its path, query or fragment is refused** ([#781](https://github.com/byward-dev/byward/pull/781), [#743](https://github.com/byward-dev/byward/issues/743)).
  This covers every URL setting and a static client's redirect URI, which stop startup, and a stored
  DCR registration, which no longer loads so its client registers again. A zero-width space was
  already refused; now U+034F, U+FE0F, U+3164 and the other default-ignorable characters are too.
- **With the PostgreSQL store, the driver's secret files must be private** ([#851](https://github.com/byward-dev/byward/issues/851)).
  The client key (`sslkey`), the password file (`passfile`, `~/.pgpass` by default) and the service
  file are checked wherever the connection string, a `PG*` variable or the defaults under `HOME`
  name them. One with any permission for its group or others stops startup, `check --offline` and
  `doctor`, unless `--dev` is set or it is on a read-only mount. See
  [upgrading to v0.7](docs/how-to/upgrade.md#v07-stdio-isolation-by-default).

- **With OTLP tracing, the exporter's client key must exist and be private** ([#852](https://github.com/byward-dev/byward/pull/852), [#846](https://github.com/byward-dev/byward/issues/846)).
  When `OTEL_TRACES_EXPORTER` is `otlp`, a client key named by `OTEL_EXPORTER_OTLP_CLIENT_KEY` or
  `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY` that is missing, or has any permission for its group or
  others, stops startup, `check --offline` and `doctor`, unless `--dev` is set or it is on a
  read-only mount. This applies with an HTTP upstream too. Where Landlock is isolating a stdio
  upstream, this key and each static client's `client_secret_file` count as byward's own secret
  files: a `BYWARD_STDIO_ISOLATION_PATHS` entry, a command or an absolute-path argument that holds
  or sits inside one is refused at startup, and under `BYWARD_STDIO_ISOLATION=on` so is one of them
  under a default path such as `/etc`. See
  [upgrading to v0.7](docs/how-to/upgrade.md#v07-stdio-isolation-by-default).

- **A static clients file with a key given twice in one object is refused** ([#882](https://github.com/byward-dev/byward/issues/882)).
  A key repeated at the top level, in a client's entry or inside its `jwks` used to be read as its
  last value, in silence; so was a field name repeated in another case, such as `Redirect_URIs`.
  It now stops startup, `check --offline` and `doctor`, naming the client and
  the field. Give each key once. See
  [upgrading to v0.7](docs/how-to/upgrade.md#v07-stdio-isolation-by-default).

### Added

- **Several MCP servers from one byward, each its own protected resource:** `BYWARD_RESOURCES_FILE`
  names a JSON file of resources, each at its own path with its own upstream, HTTP or stdio, its own
  scope, consent, upstream credential, identity assertion and On-Behalf-Of or token exchange, and
  optional gate rules that only narrow the proxy's gate. A token for one resource is refused at
  every other. stdio resources share one process pool, with a cap per resource,
  `stdio-max-processes-per-resource`. Audit records carry `resource`, metrics gain a `resource`
  label, and `doctor` and `check --offline` check each resource. Opt-in: without the file nothing
  changes. See [several MCP servers](docs/how-to/several-resources.md)
  ([#866](https://github.com/byward-dev/byward/pull/866), [#875](https://github.com/byward-dev/byward/pull/875),
  [#876](https://github.com/byward-dev/byward/pull/876), [#877](https://github.com/byward-dev/byward/pull/877),
  [#878](https://github.com/byward-dev/byward/pull/878), [#879](https://github.com/byward-dev/byward/pull/879),
  [ADR-0035](docs/adr/0035-several-protected-resources.md), [#865](https://github.com/byward-dev/byward/issues/865)).
- `BYWARD_STDIO_ISOLATION` (`auto`, `on`, `off`) and `BYWARD_STDIO_ISOLATION_PATHS`, with a
  `stdio isolation` check in `doctor` that names the Landlock ABI ([#795](https://github.com/byward-dev/byward/pull/795), [#182](https://github.com/byward-dev/byward/issues/182)).
- **An audit record for each MCP request that authentication admits:** `mcp_request_handled` names the user, the client, the
  `Mcp-Method` and `Mcp-Name`, the status and the duration, never a tool's arguments or result.
  `BYWARD_AUDIT_MCP_METHODS` (`all` by default, `none`, or a list of methods) chooses which ([#783](https://github.com/byward-dev/byward/pull/783),
  [#773](https://github.com/byward-dev/byward/issues/773)).
- **An audit record for a refused authorization request or consent answer:**
  `authorization_refused`, with the reason as a class, limited per source as other unauthenticated
  events are ([#831](https://github.com/byward-dev/byward/pull/831), [#812](https://github.com/byward-dev/byward/issues/812)).
- `BYWARD_OBO_HEADER_VALUE=bare` sends the downstream token without `Bearer `, for an upstream that
  adds the prefix itself, such as mcp-for-argocd and mcp-grafana ([#841](https://github.com/byward-dev/byward/pull/841), [#827](https://github.com/byward-dev/byward/issues/827)).
- `private_key_jwt` for the token-exchange client: `BYWARD_OBO_CLIENT_KEY_FILE`,
  `BYWARD_OBO_CLIENT_KEY_ID` and `BYWARD_OBO_CLIENT_KEY_ALG` ([#791](https://github.com/byward-dev/byward/pull/791), [#775](https://github.com/byward-dev/byward/issues/775)).
- A `TLS key exchange` check in `doctor`: it warns when `GODEBUG` turns off the hybrid
  post-quantum key exchange ([#787](https://github.com/byward-dev/byward/pull/787), [#777](https://github.com/byward-dev/byward/issues/777)).
- Each release carries its archives' SLSA provenance as the asset `byward_<version>.intoto.jsonl`
  ([#821](https://github.com/byward-dev/byward/pull/821), [#814](https://github.com/byward-dev/byward/issues/814)).
- **A Grafana dashboard over byward's metrics and audit stream,** `docs/examples/grafana/byward.json`, with
  variables for your Prometheus and Loki data sources, the job, the resource and the audit stream selector. A
  test checks every metric, label, event and field it queries against the observability reference. See
  [watch byward in Grafana](docs/how-to/grafana-dashboard.md) ([#891](https://github.com/byward-dev/byward/pull/891), [#868](https://github.com/byward-dev/byward/issues/868)).
- Guides: Argo CD MCP ([#829](https://github.com/byward-dev/byward/pull/829), [#210](https://github.com/byward-dev/byward/issues/210)), Slack ([#830](https://github.com/byward-dev/byward/pull/830), [#213](https://github.com/byward-dev/byward/issues/213)), OpenSearch ([#802](https://github.com/byward-dev/byward/pull/802), [#209](https://github.com/byward-dev/byward/issues/209)), MCP Toolbox for
  Databases ([#801](https://github.com/byward-dev/byward/pull/801), [#214](https://github.com/byward-dev/byward/issues/214)) and mcpproxy-go ([#805](https://github.com/byward-dev/byward/pull/805), [#184](https://github.com/byward-dev/byward/issues/184)) behind byward; mcp-grafana re-verified on
  2.5.0 with its per-user mode ([#792](https://github.com/byward-dev/byward/pull/792), [#790](https://github.com/byward-dev/byward/issues/790)).

### Changed

- **Each admitted MCP request writes a second log line,** its `mcp_request_handled` audit record. Set
  `BYWARD_AUDIT_MCP_METHODS=none` to turn it off ([#783](https://github.com/byward-dev/byward/pull/783)).
- The startup warning that a stdio upstream process could attach to byward with ptrace is given
  only where Landlock does not isolate the processes ([#795](https://github.com/byward-dev/byward/pull/795)).
- **A refresh token ends when `BYWARD_PUBLIC_URL` changes,** as its access tokens already did: a grant
  is refreshed only for the resource it was consented for, so its client signs in again
  ([#875](https://github.com/byward-dev/byward/pull/875), [#860](https://github.com/byward-dev/byward/issues/860)).
- **With a resources file, an empty access gate counts only at the resources that give no gate rules
  of their own,** each named. With a single-tenant Entra app, startup and `doctor` warn that every user
  of the tenant can sign in there. With any other IdP, byward refuses to start unless
  `BYWARD_GATE_ALLOW_EMPTY` is set, and warns when it is. A file whose every resource gives its own
  rules starts without the opt-in. The flat settings are unchanged
  ([#889](https://github.com/byward-dev/byward/pull/889), [#881](https://github.com/byward-dev/byward/issues/881)).

### Security

- **Built with Go 1.27.5 and golang.org/x/net v0.64.0** ([#899](https://github.com/byward-dev/byward/pull/899)) for GO-2026-7037, GO-2026-7038,
  GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052: excessive CPU, memory or allocations
  on crafted media types, multipart field names, JSON errors, IDNA hostnames and forwarded
  trailers, and an HTTP/2 connection through an HTTPS proxy pooled under the target's authority.
  govulncheck found each reachable from byward's code.
- **byward is non-dumpable on Linux** ([#798](https://github.com/byward-dev/byward/pull/798), [#786](https://github.com/byward-dev/byward/issues/786)). A stdio upstream process can no longer read
  byward's environment or memory through `/proc`. byward exits 1 at startup if the call is
  refused; the default seccomp profiles of Docker and containerd allow it.
- **Every answer of the MCP endpoint is `Cache-Control: no-store`,** and an HTTP upstream's own
  cache headers are dropped ([#820](https://github.com/byward-dev/byward/pull/820), [#811](https://github.com/byward-dev/byward/issues/811)).
- **byward's own access tokens, authorization codes and refresh tokens are redacted** wherever byward
  prints a client value, such as `origin_rejected`'s Origin. A trace span records an unknown HTTP
  method as `_OTHER` ([#833](https://github.com/byward-dev/byward/pull/833), [#828](https://github.com/byward-dev/byward/issues/828)).

## [0.6.0] - 2026-12-04

The SQLite store migrates from schema v8 to v9, and PostgreSQL from v3 to v4, on first start. Back
up the store first: an older byward refuses the newer schema.

### Added

- **Downstream tokens by RFC 8693 token exchange** for Keycloak and plain OIDC providers:
  `BYWARD_OBO_AUDIENCE` and `BYWARD_OBO_SCOPES` ([#753](https://github.com/byward-dev/byward/pull/753), [#746](https://github.com/byward-dev/byward/issues/746)).
- **Token exchange on Auth0** through an exchange client: `BYWARD_OBO_CLIENT_ID`,
  `BYWARD_OBO_CLIENT_SECRET_FILE` and `BYWARD_OIDC_AUDIENCE` ([#776](https://github.com/byward-dev/byward/pull/776), [#747](https://github.com/byward-dev/byward/issues/747)).
- Guides: mcp-clickhouse ([#767](https://github.com/byward-dev/byward/pull/767), [#202](https://github.com/byward-dev/byward/issues/202)) and mcp-trino ([#768](https://github.com/byward-dev/byward/pull/768), [#191](https://github.com/byward-dev/byward/issues/191)) behind byward.

### Changed

- **Entra refusing byward's own client credential during On-Behalf-Of now answers `failed`** with
  the `credential_rejected` alert, not `unavailable`. An alert on
  `byward_downstream_tokens_total{outcome="unavailable"}` no longer sees it ([#757](https://github.com/byward-dev/byward/pull/757), [#755](https://github.com/byward-dev/byward/issues/755)).

### Fixed

- On the legacy stdio bridge, a progress notification reaches the request whose `progressToken` it
  carries, not the oldest open request ([#756](https://github.com/byward-dev/byward/pull/756), [#754](https://github.com/byward-dev/byward/issues/754)).

### Security

- **A remembered consent records the lifetime its page showed** ([#748](https://github.com/byward-dev/byward/pull/748), [#727](https://github.com/byward-dev/byward/issues/727)). After an operator
  raises a token lifetime, the consent page is shown again.
- **A value with an invisible character that Go counts as printable is shown escaped** in
  `--print-config`, the startup log, `revoke-user` and both log formats ([#749](https://github.com/byward-dev/byward/pull/749), [#739](https://github.com/byward-dev/byward/issues/739)).

## [0.5.0] - 2026-12-02

### Breaking

- **A registered redirect URI follows the URL settings' host rule** ([#712](https://github.com/byward-dev/byward/pull/712), [#707](https://github.com/byward-dev/byward/issues/707)): no non-ASCII host,
  IPv6 zone, bad port, or white space or invisible character. A static client with such a URI stops
  startup; a stored DCR registration with one loads as an unknown client.
- **A stdio request times out after 5 minutes without an answer** ([#726](https://github.com/byward-dev/byward/pull/726), [#721](https://github.com/byward-dev/byward/issues/721)). Raise
  `BYWARD_STDIO_REQUEST_TIMEOUT`, up to `1h`, for a slower tool.

### Added

- `BYWARD_ACCESS_TOKEN_LIFETIME`, `BYWARD_REFRESH_TOKEN_LIFETIME` and
  `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME`, within ADR-0006's bounds ([#730](https://github.com/byward-dev/byward/pull/730), [#722](https://github.com/byward-dev/byward/issues/722)).
- `BYWARD_STDIO_REQUEST_TIMEOUT`, default `5m` ([#726](https://github.com/byward-dev/byward/pull/726), [#721](https://github.com/byward-dev/byward/issues/721)).
- Guides: serve users from several identity providers ([#708](https://github.com/byward-dev/byward/pull/708), [#705](https://github.com/byward-dev/byward/issues/705)), and how long to give byward to
  stop in each runtime ([#717](https://github.com/byward-dev/byward/pull/717), [#731](https://github.com/byward-dev/byward/pull/731)). A reference of every HTTP endpoint ([#737](https://github.com/byward-dev/byward/pull/737), [#733](https://github.com/byward-dev/byward/issues/733)).

### Changed

- **The whole exit fits one 25 s budget,** a second SIGINT or SIGTERM ends byward at once, and a
  signal during startup stops it ([#725](https://github.com/byward-dev/byward/pull/725), [#710](https://github.com/byward-dev/byward/issues/710)). Give byward 30 s to stop in your runtime.
- `revoke-user` refuses an argument that starts with `-` as a user key; give such a key as
  `--key=<user key>` ([#660](https://github.com/byward-dev/byward/pull/660), [#653](https://github.com/byward-dev/byward/issues/653)).

### Fixed

- A store call on a request that ended answers 499, or 503 at shutdown, and is not logged or audited
  as a store failure ([#709](https://github.com/byward-dev/byward/pull/709), [#693](https://github.com/byward-dev/byward/issues/693)).
- A secret file that byward cannot read, or that is a directory, says so and names the fix ([#720](https://github.com/byward-dev/byward/pull/720),
  [#719](https://github.com/byward-dev/byward/issues/719)).

### Security

- Logs, a stdio upstream's stderr, `revoke-user` and `init entra` hide every kind of secret that
  config refuses: GitHub and Slack tokens and connection strings with a password are now redacted
  ([#701](https://github.com/byward-dev/byward/pull/701), [#657](https://github.com/byward-dev/byward/issues/657), [#634](https://github.com/byward-dev/byward/issues/634), [#641](https://github.com/byward-dev/byward/issues/641), [#647](https://github.com/byward-dev/byward/issues/647)).
- `/callback/{idp}` answers only GET and HEAD ([#735](https://github.com/byward-dev/byward/pull/735), [#734](https://github.com/byward-dev/byward/issues/734)).
- `revoke-user` quotes a user key that holds a bidi or invisible formatting character ([#740](https://github.com/byward-dev/byward/pull/740), [#654](https://github.com/byward-dev/byward/issues/654)).

## [0.4.1] - 2026-11-28

### Fixed

- A request that ends because its client went away gets 499; one that byward's shutdown ended gets
  503 with `Connection: close`. Neither is logged, audited or counted as a failure ([#696](https://github.com/byward-dev/byward/pull/696), [#702](https://github.com/byward-dev/byward/pull/702),
  [#672](https://github.com/byward-dev/byward/issues/672), [#700](https://github.com/byward-dev/byward/issues/700)).
- A shutdown ends a stalled request-body upload with 503 at once, instead of holding it for the
  whole 25 s grace ([#699](https://github.com/byward-dev/byward/pull/699), [#697](https://github.com/byward-dev/byward/issues/697)).

### Security

- **A revocation reaches the SQLite or PostgreSQL store even when its request ends** ([#703](https://github.com/byward-dev/byward/pull/703), [#693](https://github.com/byward-dev/byward/issues/693)).
  Before, a reused code or refresh token, a denied client, or a `/revoke` whose client hung up could
  leave the grant usable.

## [0.4.0] - 2026-11-28

Every configuration refusal now has one format, such as `BYWARD_LISTEN: want …; got …`, and never prints the
value it refused. Run the new version's `byward check --offline` before upgrading.

### Breaking

- **Listen addresses:** the port must be a number ([#515](https://github.com/byward-dev/byward/pull/515)); brackets go only around an IPv6 address
  ([#636](https://github.com/byward-dev/byward/pull/636)); an IPv6 zone must be a name an interface can have ([#640](https://github.com/byward-dev/byward/pull/640)).
- **URL settings:** no white space, control or invisible character ([#592](https://github.com/byward-dev/byward/pull/592)); a port from 1 to 65535
  ([#605](https://github.com/byward-dev/byward/pull/605)); no port without a host ([#616](https://github.com/byward-dev/byward/pull/616)); no IPv6 zone ([#650](https://github.com/byward-dev/byward/pull/650), [#644](https://github.com/byward-dev/byward/issues/644)).
- **Host names** hold only ASCII letters, digits, `-`, `.` and `_` ([#615](https://github.com/byward-dev/byward/pull/615)), and no label starts or
  ends with a hyphen ([#632](https://github.com/byward-dev/byward/pull/632)).
- **`BYWARD_PUBLIC_URL` with its scheme's default port** (`:443`, `:80`) is refused ([#615](https://github.com/byward-dev/byward/pull/615)). Register
  the redirect URI without the port before you change it.
- **Host lists:** `BYWARD_ALLOWED_HOSTS` and `BYWARD_ALLOWED_ORIGINS` follow the rule a browser
  applies ([#639](https://github.com/byward-dev/byward/pull/639)); the CIMD lists name hosts, never addresses, and the client denylist follows the
  same rule ([#646](https://github.com/byward-dev/byward/pull/646)).
- **A secret-shaped value in a setting that is not secret is refused by its kind:** a GitHub or
  Slack token, a connection string with a password, or a JWT ([#628](https://github.com/byward-dev/byward/pull/628), [#495](https://github.com/byward-dev/byward/issues/495)).
- **`BYWARD_ENTRA_CLIENT_ID` with an upper-case letter is refused** ([#676](https://github.com/byward-dev/byward/pull/676)).
- **A secret given both inline and from its file is refused** ([#601](https://github.com/byward-dev/byward/pull/601), [#590](https://github.com/byward-dev/byward/issues/590)).
- **A setting for the upstream mode that is off is refused** when given as a flag set to nothing
  ([#604](https://github.com/byward-dev/byward/pull/604), [#596](https://github.com/byward-dev/byward/issues/596)), and `BYWARD_IDENTITY_HEADERS` beside a stdio upstream is refused for any value
  ([#627](https://github.com/byward-dev/byward/pull/627), [#606](https://github.com/byward-dev/byward/issues/606)).
- **A CIMD host list given as a flag set to nothing is refused while CIMD is off** ([#667](https://github.com/byward-dev/byward/pull/667)).
- **A URL with a port and no host is refused** wherever a client or an IdP supplies one: a CIMD
  client ID, a redirect URI, a discovered endpoint ([#626](https://github.com/byward-dev/byward/pull/626), [#625](https://github.com/byward-dev/byward/issues/625)).
- **An OIDC IdP's discovered endpoints follow the URL settings' rule** and have no fragment ([#674](https://github.com/byward-dev/byward/pull/674),
  [#651](https://github.com/byward-dev/byward/issues/651)).
- **With an OIDC IdP, sign-in refuses a subject that breaks OIDC Core,** and `revoke-user` takes
  only the keys sign-in can store ([#645](https://github.com/byward-dev/byward/pull/645), [#594](https://github.com/byward-dev/byward/issues/594)).
- **The internal listener refuses a Host header that names no host** ([#650](https://github.com/byward-dev/byward/pull/650), [#644](https://github.com/byward-dev/byward/issues/644)) **or an IPv6
  address with a zone** ([#671](https://github.com/byward-dev/byward/pull/671), [#652](https://github.com/byward-dev/byward/issues/652)).
- **Refusal wording changed:** every refusal goes through one format ([#574](https://github.com/byward-dev/byward/pull/574), [#512](https://github.com/byward-dev/byward/issues/512)) and names the
  part that is wrong with an example ([#592](https://github.com/byward-dev/byward/pull/592), [#513](https://github.com/byward-dev/byward/issues/513)); a setting given by flag is named by its flag
  ([#633](https://github.com/byward-dev/byward/pull/633), [#623](https://github.com/byward-dev/byward/issues/623)); a setting refused for the mode that is off gets that refusal alone ([#637](https://github.com/byward-dev/byward/pull/637), [#631](https://github.com/byward-dev/byward/issues/631)); a
  URL or host setting refused for its form is never shown ([#515](https://github.com/byward-dev/byward/pull/515), [#511](https://github.com/byward-dev/byward/issues/511)). Match alerts on the
  setting's name and the reason, not the value.

### Fixed

- A variable set to nothing is the same as unset for every setting ([#591](https://github.com/byward-dev/byward/pull/591)).
- On a stdio upstream, a request whose client went away or that a shutdown ended is no longer logged
  as an upstream failure or answered 502 ([#546](https://github.com/byward-dev/byward/pull/546), [#560](https://github.com/byward-dev/byward/pull/560), [#672](https://github.com/byward-dev/byward/issues/672), [#692](https://github.com/byward-dev/byward/pull/692)). A process that closed its stdin
  is stopped ([#566](https://github.com/byward-dev/byward/pull/566)), and a crash is logged as a crash ([#588](https://github.com/byward-dev/byward/pull/588)).
- On the HTTP relay, a client that goes away before the upstream answers is recorded as 499 ([#528](https://github.com/byward-dev/byward/pull/528)),
  and a stream cut off after its headers writes its request line and metric ([#565](https://github.com/byward-dev/byward/pull/565)).
- `byward jwks` with a stdio upstream prints no keys and says why ([#497](https://github.com/byward-dev/byward/pull/497), [#500](https://github.com/byward-dev/byward/pull/500)).

### Security

- **A value refused for its form is never printed,** and a secret pasted into the wrong setting
  stays hidden in every log and error ([#498](https://github.com/byward-dev/byward/pull/498), [#574](https://github.com/byward-dev/byward/pull/574), [#478](https://github.com/byward-dev/byward/issues/478), [#485](https://github.com/byward-dev/byward/issues/485); ADR-0031).
- `--print-config` quotes a value with a character that is not printable ([#518](https://github.com/byward-dev/byward/pull/518)); `byward init`
  shows no value it was given ([#593](https://github.com/byward-dev/byward/pull/593)); a file that cannot be used is named by its setting, never its
  path ([#586](https://github.com/byward-dev/byward/pull/586), [#612](https://github.com/byward-dev/byward/pull/612), [#622](https://github.com/byward-dev/byward/pull/622)).
- A Unicode format character in a JSON log line is written as a `\uXXXX` escape ([#690](https://github.com/byward-dev/byward/issues/690), [#691](https://github.com/byward-dev/byward/pull/691)).

## [0.3.3] - 2026-11-20

### Fixed

- A stdio MCP session no longer becomes unusable when its client disconnects just as byward finishes
  writing a request to the process ([#555](https://github.com/byward-dev/byward/pull/555), [#548](https://github.com/byward-dev/byward/pull/548), [#547](https://github.com/byward-dev/byward/issues/547)).

## [0.3.2] - 2026-11-20

### Fixed

- The HTTP relay keeps the request body flowing after the upstream starts its response, so a
  streamed response over HTTP/1.1 is relayed whole ([#537](https://github.com/byward-dev/byward/pull/537), [#536](https://github.com/byward-dev/byward/pull/536), [#527](https://github.com/byward-dev/byward/issues/527)).

## [0.3.1] - 2026-11-19

### Breaking

- **`BYWARD_PUBLIC_URL` with upper-case letters in its host is refused** ([#481](https://github.com/byward-dev/byward/pull/481), [#472](https://github.com/byward-dev/byward/issues/472)). Register the
  lower-case redirect URI with your IdP before you switch.

### Fixed

- Two refusal messages give the right reason ([#479](https://github.com/byward-dev/byward/pull/479), [#473](https://github.com/byward-dev/byward/issues/473), [#449](https://github.com/byward-dev/byward/issues/449)).
- An upstream body that breaks off mid-copy is logged with its request ID ([#490](https://github.com/byward-dev/byward/pull/490), [#387](https://github.com/byward-dev/byward/issues/387)).

### Security

- A `PATH` set in the stdio upstream's environment is no longer printed when the command is not found
  ([#488](https://github.com/byward-dev/byward/pull/488), [#483](https://github.com/byward-dev/byward/issues/483)).
- A refused URL with a mistyped scheme no longer shows its path parameters ([#477](https://github.com/byward-dev/byward/pull/477), [#470](https://github.com/byward-dev/byward/issues/470)).

## [0.3.0] - 2026-11-18

The SQLite store migrates from schema v6 to v8 on first start. Back it up first: an older byward
refuses the newer schema.

### Breaking

- **A sealing key file with any permission for its group or others is refused** on a writable disk
  ([#445](https://github.com/byward-dev/byward/pull/445)). `chmod 600` it, or mount it read-only.
- **A world-writable identity-assertion key file or directory is refused** ([#419](https://github.com/byward-dev/byward/pull/419)).
- **A `BYWARD_PUBLIC_URL` host a browser would rewrite is refused,** such as `127.1` or an IPv6
  address not in its shortest form, and hosts are compared as browsers write them ([#459](https://github.com/byward-dev/byward/pull/459), [#447](https://github.com/byward-dev/byward/issues/447)).
- **A `BYWARD_TRUSTED_PROXIES` entry with an IPv6 zone, or inside `fe80::/10`, is refused** ([#456](https://github.com/byward-dev/byward/pull/456)).
- **A setting for the upstream mode that is off is refused** ([#421](https://github.com/byward-dev/byward/pull/421)). Before, it was ignored.
- Also refused at startup: a relative path in any path setting, an RSA client key under 2048 bits,
  an upstream header setting that names an MCP header, a client denylist entry that can never match
  ([#424](https://github.com/byward-dev/byward/pull/424)), an allowed origin no browser can send ([#442](https://github.com/byward-dev/byward/pull/442)), and an empty DSN or IdP credential file
  ([#442](https://github.com/byward-dev/byward/pull/442)).

### Added

- **Several replicas on a PostgreSQL store,** with verify-full TLS and restore detection while
  running, and `byward store new-epoch --yes` after a restore ([#294](https://github.com/byward-dev/byward/pull/294), [#313](https://github.com/byward-dev/byward/pull/313), [#317](https://github.com/byward-dev/byward/pull/317), [#227](https://github.com/byward-dev/byward/issues/227)).
- **TLS on the public listener** ([#285](https://github.com/byward-dev/byward/pull/285), [#183](https://github.com/byward-dev/byward/issues/183)).
- **Refresh tokens for SDK clients** that register the `refresh_token` grant without asking for
  `offline_access` ([#362](https://github.com/byward-dev/byward/pull/362), [#287](https://github.com/byward-dev/byward/issues/287)).
- **The access gate reads roles and groups from claims you name** ([#302](https://github.com/byward-dev/byward/pull/302), [#286](https://github.com/byward-dev/byward/issues/286)).
- `BYWARD_OIDC_CLIENT_KEY_ALG` for RS256 `private_key_jwt` ([#321](https://github.com/byward-dev/byward/pull/321), [#306](https://github.com/byward-dev/byward/issues/306)).
- `byward downstream-token` for scripts a stdio upstream runs ([#283](https://github.com/byward-dev/byward/pull/283), [#181](https://github.com/byward-dev/byward/issues/181)).
- `doctor` checks an OIDC IdP's client credential ([#320](https://github.com/byward-dev/byward/pull/320), [#288](https://github.com/byward-dev/byward/issues/288)) and reports the trust store ([#331](https://github.com/byward-dev/byward/pull/331),
  [#308](https://github.com/byward-dev/byward/issues/308)).
- An operator revocation reaches every replica's audit stream ([#358](https://github.com/byward-dev/byward/pull/358));
  `byward_upstream_refusals_total` counts the HTTP upstream's 401 and 403 answers ([#351](https://github.com/byward-dev/byward/pull/351)).
- Guides: mcp-grafana behind byward ([#433](https://github.com/byward-dev/byward/pull/433), [#201](https://github.com/byward-dev/byward/issues/201)), and Okta, Google, Keycloak and Auth0 step by step.

### Fixed

- **The client denylist ends an app's grants at its next refresh** ([#338](https://github.com/byward-dev/byward/issues/338)) and matches every spelling
  of a denied host ([#424](https://github.com/byward-dev/byward/pull/424)).
- A SQLite write cancelled before its commit no longer makes the next start a false restore ([#438](https://github.com/byward-dev/byward/pull/438)).
- `revoke-user`, `revoke-all` and `store new-epoch` refuse a missing or unmigrated store ([#446](https://github.com/byward-dev/byward/pull/446)).

### Security

- **A secret pasted into a setting that is not secret is never printed** ([#468](https://github.com/byward-dev/byward/pull/468), [#458](https://github.com/byward-dev/byward/issues/458), [#461](https://github.com/byward-dev/byward/issues/461), [#466](https://github.com/byward-dev/byward/issues/466)),
  and a refused setting never shows a credential it holds ([#454](https://github.com/byward-dev/byward/pull/454)).
- An `OTEL_*` setting that OpenTelemetry rejects is logged by name, never by value ([#274](https://github.com/byward-dev/byward/issues/274)).

## [0.2.0] - 2026-11-14

### Added

- **Any OpenID Connect IdP,** with presets for Okta, Keycloak, Google and Auth0 ([#145](https://github.com/byward-dev/byward/pull/145), [#131](https://github.com/byward-dev/byward/issues/131)).
- **The identity assertion:** a signed ES256 JWT that tells the HTTP upstream who the user is ([#135](https://github.com/byward-dev/byward/pull/135)),
  with its keys at `jwks_uri` ([#229](https://github.com/byward-dev/byward/pull/229), [#207](https://github.com/byward-dev/byward/issues/207)); plain `X-Byward-*` identity headers for an upstream that
  cannot verify a JWT ([#156](https://github.com/byward-dev/byward/pull/156), [#139](https://github.com/byward-dev/byward/issues/139)).
- **Entra On-Behalf-Of tokens for downstream APIs** ([#149](https://github.com/byward-dev/byward/pull/149)), for HTTP upstreams in a header ([#205](https://github.com/byward-dev/byward/pull/205),
  [#195](https://github.com/byward-dev/byward/issues/195)) and for stdio upstreams over a token socket ([#236](https://github.com/byward-dev/byward/pull/236), [#141](https://github.com/byward-dev/byward/issues/141)).
- **Entra app-only tokens for headless callers** ([#161](https://github.com/byward-dev/byward/pull/161), [#64](https://github.com/byward-dev/byward/issues/64)).
- **More Entra credentials:** a certificate ([#174](https://github.com/byward-dev/byward/pull/174), [#166](https://github.com/byward-dev/byward/issues/166)) or a federated token file ([#159](https://github.com/byward-dev/byward/pull/159), [#67](https://github.com/byward-dev/byward/issues/67)). Set
  exactly one.
- **stdio upstreams on the 2026-07-28 MCP protocol:** one process per user ([#136](https://github.com/byward-dev/byward/pull/136)),
  `subscriptions/listen` ([#152](https://github.com/byward-dev/byward/pull/152)), keep-alive on long-lived streams ([#194](https://github.com/byward-dev/byward/pull/194)), and quiet streams give up
  their process when the cap is full ([#220](https://github.com/byward-dev/byward/pull/220), [#137](https://github.com/byward-dev/byward/issues/137)).
- The operator's own credential for the HTTP upstream ([#147](https://github.com/byward-dev/byward/pull/147), [#140](https://github.com/byward-dev/byward/issues/140)); a list of request headers
  stripped before the upstream ([#238](https://github.com/byward-dev/byward/pull/238), [#206](https://github.com/byward-dev/byward/issues/206)); a warning when an HTTP upstream gets tokens over plain
  http at a public address ([#237](https://github.com/byward-dev/byward/pull/237), [#185](https://github.com/byward-dev/byward/issues/185)).
- **IdP alerts** for errors only the operator can fix ([#224](https://github.com/byward-dev/byward/pull/224), [#204](https://github.com/byward-dev/byward/issues/204)).
- **Strict-Transport-Security** on every answer when the public URL is https ([#254](https://github.com/byward-dev/byward/pull/254), [#225](https://github.com/byward-dev/byward/issues/225)).

### Changed

- A request with a top-level `id` in another letter case is refused ([#203](https://github.com/byward-dev/byward/pull/203)).

### Fixed

- Logs never show part of a malformed proxy setting ([#256](https://github.com/byward-dev/byward/pull/256), [#240](https://github.com/byward-dev/byward/issues/240), [#259](https://github.com/byward-dev/byward/pull/259), [#252](https://github.com/byward-dev/byward/issues/252), [#270](https://github.com/byward-dev/byward/pull/270), [#258](https://github.com/byward-dev/byward/issues/258)).
- Redaction: a Bearer or Basic credential is redacted, not an auth method name ending in "basic"
  ([#255](https://github.com/byward-dev/byward/pull/255), [#242](https://github.com/byward-dev/byward/issues/242)).
- A typed-nil or panicking error never panics the logger ([#253](https://github.com/byward-dev/byward/pull/253), [#239](https://github.com/byward-dev/byward/issues/239)).

### Security

- An `OTEL_*` setting the exporter rejects is logged without its value ([#275](https://github.com/byward-dev/byward/pull/275), [#267](https://github.com/byward-dev/byward/issues/267)).

## [0.1.1] - 2026-11-12

### Security

- Rebuilt with Go 1.27.4 for GO-2026-6859: an oversized request body could crash byward ([#251](https://github.com/byward-dev/byward/pull/251),
  [#250](https://github.com/byward-dev/byward/pull/250)). No other change.

## [0.1.0] - 2026-11-08

The first release: sign-in for any MCP server, HTTP or stdio, with Microsoft Entra ID.

### Added

- OAuth 2.1 for MCP clients, with byward's own consent page and its own short-lived tokens; the MCP
  server never sees a client's or the IdP's token.
- Client registration by Client ID Metadata Documents, Dynamic Client Registration and static
  clients.
- HTTP and stdio upstreams; stdio sessions bound to the user who started them, with per-user and
  per-upstream process limits.
- Entra: single-tenant apps, v2 tokens, app roles and groups as an access gate, `byward doctor` and
  `byward init entra`.
- Rotating refresh tokens with reuse detection, `/revoke`, `byward revoke-user` and
  `byward revoke-all`.
- A SQLite store with restore detection, per-address rate limits on the OAuth endpoints, an audit
  stream, Prometheus metrics and hardening checks at startup.

### Fixed

- Log redaction matches a JWT by its shape, so a client ID that contains `eyj` is no longer redacted
  ([#241](https://github.com/byward-dev/byward/pull/241), [#230](https://github.com/byward-dev/byward/issues/230)).

[Unreleased]: https://github.com/byward-dev/byward/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/byward-dev/byward/releases/tag/v0.10.0
[0.9.1]: https://github.com/byward-dev/byward/releases/tag/v0.9.1
[0.9.0]: https://github.com/byward-dev/byward/releases/tag/v0.9.0
[0.8.0]: https://github.com/byward-dev/byward/releases/tag/v0.8.0
[0.7.0]: https://github.com/byward-dev/byward/releases/tag/v0.7.0
[0.6.0]: https://github.com/byward-dev/byward/releases/tag/v0.6.0
[0.5.0]: https://github.com/byward-dev/byward/releases/tag/v0.5.0
[0.4.1]: https://github.com/byward-dev/byward/releases/tag/v0.4.1
[0.4.0]: https://github.com/byward-dev/byward/releases/tag/v0.4.0
[0.3.3]: https://github.com/byward-dev/byward/releases/tag/v0.3.3
[0.3.2]: https://github.com/byward-dev/byward/releases/tag/v0.3.2
[0.3.1]: https://github.com/byward-dev/byward/releases/tag/v0.3.1
[0.3.0]: https://github.com/byward-dev/byward/releases/tag/v0.3.0
[0.2.0]: https://github.com/byward-dev/byward/releases/tag/v0.2.0
[0.1.1]: https://github.com/byward-dev/byward/releases/tag/v0.1.1
[0.1.0]: https://github.com/byward-dev/byward/releases/tag/v0.1.0
