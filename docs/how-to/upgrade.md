# Upgrade byward

How to move a deployment to a newer byward release, and back. The [CHANGELOG](../../CHANGELOG.md)
lists what changed in each release. This page gives the steps for the releases that need more than
a new image.

## Every upgrade

1. **Read the CHANGELOG** for every release between yours and the new one, and the section below for
   each one with breaking changes. Each release's GitHub release notes have the full detail.
2. **Back up the store** and keep the backup until you no longer need to roll back. A release that
   migrates the schema can't be rolled back without it.
   - SQLite: stop byward, then copy the state directory, without the restore counter
     ([state](state.md#backups)). A copy made while byward runs can miss writes or be inconsistent.
   - PostgreSQL: `pg_dump`, or your database service's backups
     ([PostgreSQL](postgres.md#backup-and-restore)).
   - The keys, the static clients file and your settings are backed up separately
     ([deploy](deploy.md)).
3. **Run the new version's `byward check --offline`** with your production settings, on the same
   kind of host. It applies every startup check that needs no network
   ([commands](../reference/commands.md#byward-check---offline)). The old version doesn't know the new
   rules, so its own `check` passes settings the new one refuses. Run it on the host, or a host with
   the same kernel, where byward runs: some checks, such as stdio isolation, depend on the kernel.

   ```sh
   docker run --rm --env-file byward.env -v … ghcr.io/byward-dev/byward:vX.Y.Z check --offline
   ```

4. **Replace the binary or the container image.** Migrations run at startup, forward only; on
   PostgreSQL, one replica at a time under a lock ([upgrades](postgres.md#upgrades)).
5. **Run the new version's `byward doctor`** once it is running, in the proxy's environment
   ([commands](../reference/commands.md#byward-doctor)). It checks the proxy as a client would, the
   IdP, and the host.

Changing `BYWARD_PUBLIC_URL` (or a resource's path) signs clients out at their next refresh; they
sign in again.

### Roll back

- **Without a schema migration** between the two versions, start the older image again.
- **With a migration**, the backup from step 2 has to be restored: an older byward refuses a schema that a
  newer one migrated. Keep this order:
  1. **Stop every replica of the newer version, and wait until all are gone.** One that is running, or
     restarts, after the restore migrates the database again, and the older version then fails at every start.
  2. Restore the backup. On PostgreSQL, restore into an empty database.
  3. Start the older version.
  4. On PostgreSQL, run `byward store new-epoch --yes` ([PostgreSQL](postgres.md#backup-and-restore)). On
     SQLite, byward detects the restore at its start. Going back from v0.11 or newer to v0.10 or older on SQLite,
     delete `store-writes.next` before step 3 ([why](#v011-finding-a-restore-of-the-store)).

  Users then sign in again and answer the consent page again, and revocations made since the backup
  are lost ([restore detection](state.md#restore-detection)). The commands for the Helm chart on PostgreSQL
  are [below](#roll-back-the-helm-chart-on-postgresql).
- **Remove the settings the older version doesn't know.** byward refuses an unknown `BYWARD_`
  variable at startup (`unknown setting BYWARD_…`). `helm rollback` brings back the older release's values.

### Roll back the Helm chart on PostgreSQL

`byward` and `mcp` are the release and the namespace; [the names to replace](#v010-schema-migration-with-postgresql-stop-every-v09-replica-first)
are those of the upgrade. First stop the newer version; the first command must list its pods:

```sh
kubectl -n mcp get pods -l app.kubernetes.io/instance=byward
kubectl -n mcp scale deployment/byward --replicas=0 &&
kubectl -n mcp wait --for=delete pod -l app.kubernetes.io/instance=byward --timeout=120s
```

Go on only once the wait has succeeded. Restore the backup into an empty database, find the older version's
revision with `helm history byward -n mcp`, then start it:

```sh
helm rollback byward <revision> -n mcp --wait &&
kubectl -n mcp exec deployment/byward -- byward store new-epoch --yes
```

## v0.11: stdio isolation refuses more paths around byward's own files

This applies with a stdio upstream on a Linux host with Landlock, and `BYWARD_STDIO_ISOLATION` `auto` or `on`.
v0.10 compared only the paths as configured. v0.11 follows symbolic links as byward does, and protects
the files byward trusts as well as its secrets. Run v0.11's `check --offline` on the host first: it names the
setting, the path and what it overlaps.

| Startup refuses | Do this |
|---|---|
| a `:rw` path over byward's own program, its TLS certificate, an upstream's CA file, or what `SSL_CERT_FILE` or `SSL_CERT_DIR` names | list the path without `:rw`, or move the data the process writes to a directory of its own |
| a `:rw` path that holds a symbolic link byward follows to one of its own files | move the link out of the path, or set byward's setting to where the link leads |
| a `:rw` path that holds a directory which one of byward's paths leaves again with `..` | write that setting without the `..` |
| an extra path where the link of a key or store file leads, or that is another name of one of byward's own files | remove the extra path, or move the file |
| an extra path reached through a link inside a `:rw` path | list the path the link leads to, outside the `:rw` path |
| with `on`: a key or store file whose link leads under `/etc`, `/opt` or `/usr` | move what the link leads to, for example under `/run/secrets/byward/` |

With `auto`, the last one is a warning at every start and a `doctor` failure. Kubernetes Secret and ConfigMap volumes,
whose files are links inside the volume, need no change. The rules are in the
[stdio how-to](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward).

## v0.11: a second mount of byward's own files stops startup

This applies with a stdio upstream on a Linux host with Landlock, and `BYWARD_STDIO_ISOLATION` `auto` or `on`.
byward now reads its mount table at startup, and applies the isolation rules to every place its keys,
store, secret files and temporary directory are mounted. A `:rw` path is also checked against the other mounts of the
files byward trusts. Run v0.11's `check --offline` in the container, with its volumes: it names the path you
listed and byward's own, and usually the mount. If the two paths look unrelated and no mount is named, one of your
mounts shows the same directory under both.

| Startup refuses | Do this |
|---|---|
| an extra path, or the command's directory, that overlaps a second mount of byward's own files or of a part of them, such as `/data` with the keys at `/keys` and at `/data/keys` | remove the second mount or the extra path, or move the command out |
| an extra path that shows a volume mounted inside one of byward's directories other than the temporary one, such as `/models` when the same volume is at `/var/lib/byward/models`, inside the store | mount that volume outside byward's directories; byward can't know that nothing of its own is in it |
| an extra path, or the command's directory, in a mount of a directory above byward's own, such as the host's `/srv` at `/data` with `/srv/keys` at `/keys` | mount and list only the directory the upstream needs, or move the command out |
| a `:rw` path that shows a file byward trusts through another mount: its program, a TLS or CA certificate, or a link byward follows. An example is `/data:rw` with the certificate's directory at `/tls` and at `/data/tls` | list the path without `:rw`, or remove the second mount |
| a `:rw` path that shows a directory above byward's own files through another mount, such as `/data:rw` with its directory `app` also mounted at `/app`, and the store on its own volume at `/app/conf/state` | mount byward's files outside that volume, or list the path without `:rw` |
| with `on`: byward's own files also visible under `/etc`, `/opt` or `/usr`, by a mount there or because the files at `/keys` are a mount of `/opt/byward/keys` | remove the mount, or move the files, as the message says |
| a command or a script argument that a `:rw` path holds through another mount, such as `/app/server.js` with its volume also listed `:rw` | put code on a volume, or a part of one, that no `:rw` path shows |
| an extra path that a `:rw` path holds through another mount, such as `/models/sub` with the volume at `/models` also at `/data`, listed `:rw` | remove one of them from the list |

With `auto`, own files visible under a default path are a warning at every start and a `doctor` failure. Two
separate directories of one volume, such as two Kubernetes `subPath` mounts, need no change.

A new warning, `byward cannot tell whether its own files are mounted a second time`, means that byward could not use
`/proc/self/mountinfo`, as in a chroot. It starts all the same. The rules are in the
[stdio how-to](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward).

## v0.11: an ID-JAG with a `tenant` claim is refused

Only with `BYWARD_ID_JAG` on. Check whether your IdP puts a `tenant` claim in its ID-JAGs: byward now refuses those
with `invalid_grant`, and logs `an ID-JAG was refused` with the reason (#1353). Sign-ins and access tokens already
issued keep working.

- If the issuer serves only your organization, remove the claim at the IdP.
- If it serves others too, use an issuer of your own, or turn `BYWARD_ID_JAG` off and let users sign in.

Also check that the issuer is yours alone when it sends no `tenant`: byward can't detect that
([ID-JAGs](id-jag.md#what-you-need)).

## v0.11: an app-only token over 16 KiB is refused

Only with `BYWARD_APP_TOKENS=entra`, and only for a caller with very many app roles on byward's app registration: about
90 of the longest value Entra allows, or several hundred short ones. Its requests get 401, and the log has
`app_token_rejected` with the reason `too_long` (#1344). Remove the roles the caller doesn't need: byward needs one of
`BYWARD_APP_ROLES`. There is no setting for the limit.

## v0.11: sign-in errors that only the browser reports

An error in the IdP's sign-in callback comes through the browser, which can forge it. byward now marks it as
unconfirmed (#1311). Nothing stops working, but look at these:

- **Dashboards that count failed sign-ins:** `byward_idp_request_duration_seconds` has a new outcome,
  `unconfirmed`, for these errors. Until now they counted as `rejected`, or `unavailable` for an outage. Add it
  where you count `rejected`.
- **Alerts on an IdP outage:** one that the IdP reports only through the browser (`temporarily_unavailable` or
  `server_error` in the callback) no longer counts as `unavailable`, so `BywardIdPUnavailable` doesn't fire on
  it. The outages byward meets itself still do: a code exchange or a refresh that the IdP doesn't answer or
  answers with a 5xx or 429, and signing keys that can't be fetched. To watch the others too, add a rule on
  `outcome="unconfirmed"`, and remember that a browser can cause it.
- **Saved log searches for Entra's errors:** `reason` no longer begins with `AADSTS<code>: ` for an error in the
  callback. Look at `idp_error_code` instead. Only AADSTS50105 still has its fix in `reason`; the fixes for the
  others are in the [quickstart's table](quickstart-entra.md).
- **Entra's unknown refusals:** when Entra's token endpoint refuses a sign-in with `access_denied` and a code that
  byward has no page for, the user now sees a failed sign-in, and the log has an `IdP sign-in failed` line.
  Until now byward reported that the user declined.

## v0.11: a direct resource's `GET` streams end with their token

Nothing to do, but users and clients can notice (#1331). A 2025-11-25 client's open `GET` stream now ends when byward
starts to refuse its token, 30 seconds after the expiry. The client opens another about a second later, with a
new token. Gateway resources did this before.

- **Some clients start a new sign-in by themselves once their grant has ended.** A grant ends 30 days after the
  sign-in, or after 14 unused days, by default. The client's reconnect then can't renew its token:

  | Client | What it does when its stream ends |
  |---|---|
  | TypeScript SDK (v1.32.3, v2.6.0) | starts two sign-ins, then stops listening until the application connects again |
  | Python SDK v1.30.0 | starts one sign-in |
  | Python SDK v2.4.1 | waits for the application's next call, which signs in |

  An application built on one of these can open a browser window although its user did nothing. Before, a direct
  resource's client asked at its next call. With a gateway resource, clients did this before too.
- **An HTTP upstream's notification sent between the two streams can be lost,** unless the upstream keeps events and the client
  asks for them with `Last-Event-ID`. The TypeScript SDK v1.32.3 drops that header when it renews its token.
- **Go SDK clients keep their session.** byward starts each of these streams with a new event ID, so the Go SDK
  no longer counts its end as a failure. That also ends the session loss at gateway resources after about 6 hours, and
  a client setting such as a higher `MaxRetries` is no longer needed for it.

## v0.11: a stdio server that stops reading, and a call it had a part of

For a stdio upstream only. No setting has to change.

- **A server that does not read byward's answers is stopped.** One that sends more than about 1024
  requests, pings included, without reading the answers is stopped with the reason `stdin_unread`. If you see
  it in the log, the server has to read its stdin while it sends
  ([what clients see](stdio-upstream.md#5-what-clients-see)).
- **`BYWARD_STDIO_REQUEST_TIMEOUT` now includes the wait for the server to read a request.** Raise it if a
  server that is busy for long before it reads now gets timeouts.
- **A 2025-11-25 client gets `502` instead of `404` for a message that was cut off** because the server exited or
  closed its stdin. The server may have acted on it, so check before sending it again. The session is over all the
  same: the client's next request gets `404`, and the client then starts a new session, as before.

## v0.11: large answers from stdio servers, and clients that don't read them

Only with a stdio upstream. Messages that wait for a client are now limited in bytes as well as in number (#1324). There is
nothing to set, and most deployments see no difference. Look at it if your tools return answers of many MiB:

- **Past 48 MiB for all stdio processes together, byward stops one:** the largest process of the user who holds the
  most. Two large answers at the same time can do that even when both clients read, and so can a single answer
  over 48 MiB while byward holds any other message. That user's client gets an error for the call or a stream that
  breaks off, and its next request starts a new process. The log has a WARN line with the `reason` `messages_full`.
- **Past 16 MiB waiting for the clients of one process,** its next notifications are dropped and its own requests get an
  error, with the `reason` `bytes_full`. An answer is never dropped.

Make such tools return less: pages, a narrower query, or a link to the data. More memory doesn't raise the limits.
But a replica with much less than 512 MiB needs more if its tools return tens of MiB, because such answers can still get
byward killed ([sizing](size-replicas.md)). The limits are in
[what clients see](stdio-upstream.md#5-what-clients-see).

## v0.11: answers that no longer say "try again later"

Nothing stops, and no setting has to change. A tool call that may have run is no longer answered with the advice to
call it again, since that could run the tool twice. The timeout answer also changes at a direct resource, over HTTP
and stdio; the others are a gateway resource's. Change a script, a prompt or a log search that matches the old text:

| Answer | Until v0.10 | From v0.11, when the call may have run |
|---|---|---|
| The upstream does not answer a `tools/call` in time | `The upstream MCP server did not answer in time; try again later, or ask your operator.` | `The upstream MCP server did not answer in time; the call may have run: check before calling again, or ask your operator.` |
| A gateway resource's upstream fails a `tools/call` | `The upstream X is temporarily unavailable; try again later.` | `The upstream X is temporarily unavailable; the call may have run: check before calling again.` |
| A spent `requestState` | `call the tool again without requestState` | `the call may have run, or may still be running: check before calling the tool again` |
| An expired or unreadable `requestState` | `call the tool again without requestState` | `if you already answered it, the call may have run: check first; otherwise call the tool again without requestState` |

The old text stays for a tool call that did not run, and for a prompt or resource whose upstream fails or does not
answer in time. The code `-32602`, `data.upstreamTimeout`, `data.reason` and the audit's `reason` are unchanged.

## v0.11: finding a restore of the store

No setting to change (#1318). byward now finds more restores of its store, and no longer takes a crash for one.

**SQLite:**

- **Everyone may have to sign in again once, if v0.10 was killed during a write.** Its counter file doesn't show whether
  that was a crash or a restore. Stop v0.10 normally before the upgrade.
- **There is a second counter file, `store-writes.next`,** beside `store-writes`. Keep both out of the store's
  [backup](state.md#backups).
- **If you go back to v0.10 and restore a backup for it, delete `store-writes.next`.** v0.10 doesn't update that file, so
  the next upgrade would take it for a restore, and everyone would sign in again.

**PostgreSQL:**

- **A failover that loses 5 seconds or more of writes can now count as a restore:** everyone signs in again. After one that
  loses less, byward may only warn, or not notice. Repeat the revocations of the last seconds
  ([failover](postgres.md#backup-and-restore)).
- **Keep the replicas' clocks synchronized.** One that is 7 days or more behind signs everyone out again and again.

## v0.11: alerts and log searches to check

Nothing stops, but look at these:

- **New warnings about the store,** by their `reason` (#1318): `store_write_interrupted`, `store_counter_unwritable`,
  `store_heartbeat_lost` and `store_heartbeat_expired`. What to do is in [state](state.md#restore-detection) for SQLite and in
  [PostgreSQL](postgres.md#backup-and-restore).
- **`session_rejected` and `upstream_request_refused`** have an app-only caller's `user_key` as `<tid>:<oid>`, as
  every other record does. It was `client:<tid>:<oid>`. Change a query or alert that matches the `client:` prefix.
  Records written before the upgrade keep the old form (#1338).
- **`client_evicted`** is a new audit event, and `byward_dcr_registrations_evicted_total` a new metric: an unused
  registration deleted at the cap of 10,000 to make room for a new one (#1343).
- **`app_token_rejected`** and `byward_app_tokens_total` have the new reason `too_long`: an app-only token over
  16 KiB (#1344).
- **Alerts and log searches for a failed trace export:** the text of these `tracing error` lines is new. It has the
  collector's scheme and host, and the cause, such as an HTTP status, a gRPC code or a timeout (#1321). What the
  collector itself answered is no longer in byward's log: look in the collector's.
- **Checks that run `byward doctor`:** it now fails when the OpenID discovery document at the public URL names a
  `jwks_uri` at another scheme, host or port (#1321). byward always names its own, so something else answers at that
  address.
- **With a list in `BYWARD_AUDIT_MCP_METHODS`, `mcp_request_handled`** now goes by the method in the request's body, at a
  gateway resource and a direct stdio upstream. A 2025-11-25 client's requests count there, and a header that falsely
  names a listed method adds no record (#1307).
- **A call refused before its body is read** has no record there under such a list, for example one that is too large or
  over the limit on requests at once. It never ran. With `all`, its record, and that of a `GET` or `DELETE`, has no
  `mcp_method` or `mcp_name` (#1307).
- **A redacted `user_key` or `client_id`** reads `[REDACTED] sha256:1a2b3c4d`, with a fingerprint of its own. A rule or
  search that matches exactly `[REDACTED]` must match its start instead (#1307).
- **`downstream_token_refused`** has the reason `unavailable`, no longer `failed`, when byward's own time limit cut the
  exchange short (#1307).
- **`tool_hidden`, `tool_name_long`, `prompt_hidden` and `resource_hidden`** stop after the first 1000 names of each
  upstream on each replica, and one more. In v0.10 the limit was for the whole gateway resource (#1307).
- **A client whose document host answers 403** no longer loses its grants at once. byward uses the document it holds for
  up to 24 hours after its last fetch; after that the grants stop refreshing, but aren't revoked. To withdraw a client,
  serve 404 or 410 at its document's URL (#1308).
- **`byward_cimd_fetches_total`** counts a 403 as `unavailable` instead of `refused`, and `rate_limited` also counts
  lookups past a site's limit (#1308).
- **A CIMD client whose `jwks_uri` can't be read,** a 404 included, keeps authenticating with the keys byward holds, for up to a day after they were
  last loaded, also when its document is fetched again in that time. In v0.10 that fetch dropped the keys, and the client
  was refused. So a key can be accepted for up to a day after its client took the key set down. To withdraw keys, serve
  a key set without them, `{"keys":[]}` for all: byward then refuses them within an hour (#1406).
- **With several replicas, while v0.10 and v0.11 run together,** a v0.10 replica that gets a call's outcome from a v0.11
  one gives its client the right answer, but records byward's own refusal as a success. No result is lost, and it ends
  when the last v0.10 replica stops (#1307).

## v0.10: what applies to you

Back up the store in any case: v0.10 migrates its schema.

| If you | Read |
|---|---|
| use PostgreSQL | [stop every v0.9 replica first](#v010-schema-migration-with-postgresql-stop-every-v09-replica-first), [the pool's ping](#v010-the-postgresql-pool-pings-within-2-s) |
| set `BYWARD_APP_TOKENS=entra` | [repeat recent revocations](#v010-repeat-recent-revocations-of-app-only-callers) |
| use an OIDC IdP or a preset | [when the IdP moves its keys](#v010-restart-byward-when-an-oidc-idp-moves-its-signing-keys) |
| have an HTTP upstream | [X-Real-IP and similar headers](#v010-the-upstream-no-longer-gets-x-real-ip-and-similar-headers), [a query in its URL](#v010-a-query-or-fragment-in-the-upstream-url-stops-startup) |
| have a stdio upstream | [file metadata](#v010-an-isolated-stdio-process-cannot-change-file-metadata) (`npx`, `uvx`), [threads bound to CPUs](#v010-an-isolated-stdio-server-that-binds-its-threads-to-cpus-can-fail-to-start), [nested](#v010-an-extra-path-inside-a-rw-extra-path-stops-startup) and [code](#v010-a-stdio-command-or-script-inside-a-rw-isolation-path-stops-startup) paths under `:rw` |
| use gateway mode | [the version probe](#v010-a-gateway-upstream-that-answers-the-version-probe-with-401-or-403-is-unavailable) |
| set `BYWARD_OIDC_SUBJECT_CLAIM` | [the refused claims](#v010-a-subject-claim-that-does-not-name-one-user-stops-startup) |
| have an unusual path in `BYWARD_PUBLIC_URL` | [the public URL's path](#v010-a-public-url-whose-path-no-resource-can-have-stops-startup) |
| pasted a client ID, claim, audience or resource name into a setting | [invisible characters](#v010-an-invisible-character-in-a-name-or-an-empty-query-in-a-url-stops-startup) |
| sign users in with Google and set `BYWARD_GATE_EMAIL_DOMAINS` | [hosted domains for a company](#v010-google-use-hosted-domains-for-a-company) |
| set `BYWARD_CLIENT_DENYLIST` | [non-ASCII hosts](#v010-a-client-denylist-entry-with-a-non-ascii-host-stops-startup) |
| have clients that register themselves with keys | [the size of a registration's keys](#v010-a-client-registering-with-large-keys-is-refused) |
| run byward under a seccomp profile of your own | [the child subreaper](#v010-a-seccomp-profile-must-let-byward-become-a-child-subreaper); with a stdio upstream, [the `seccomp` call](#v010-an-isolated-stdio-process-cannot-change-file-metadata) |
| script the consent page | [the confirmation box](#v010-allow-needs-the-consent-pages-confirmation-box) |
| have clients that hold streams open | [streams end on a revocation](#v010-open-streams-end-when-their-token-is-revoked) |
| alert on byward's records | [alerts and log searches](#v010-alerts-and-log-searches-to-check) |

## v0.10: schema migration; with PostgreSQL, stop every v0.9 replica first

**With PostgreSQL, stop every v0.9 replica before the first v0.10 replica starts: no rolling
upgrade to v0.10.** byward is down from the moment they stop until a v0.10 replica is ready, so have v0.10's
`check --offline` pass first (step 3). With the Helm chart on PostgreSQL, which rolls its replicas, scale the
release to zero and wait until its pods are gone, then upgrade:

```sh
kubectl -n mcp get pods -l app.kubernetes.io/instance=byward
kubectl -n mcp scale deployment/byward --replicas=0 &&
kubectl -n mcp wait --for=delete pod -l app.kubernetes.io/instance=byward --timeout=120s &&
helm upgrade byward oci://ghcr.io/byward-dev/charts/byward --version <new> -n mcp -f byward-values.yaml
```

**Replace the names with yours, and check that the first command lists your v0.9 pods.** With a label that
matches nothing, `kubectl wait` succeeds at once, and v0.10 starts while v0.9 still runs.

- **`mcp`** is the namespace.
- **`byward` after `instance=` and after `helm upgrade`** is the release's name (`helm list -n mcp`).
- **`deployment/byward`** is the Deployment. It has the release's name only if that contains `byward`; for any
  other release it is `<release>-byward`, such as `deployment/acme-byward`.

The upgrade starts as many replicas as your values give.

SQLite goes from schema v11 to v12, and PostgreSQL from v8 to v9, on first start: both add the column
`redeemed` to `grants`, so the cap on a user's grants counts sign-ins whose code was never redeemed
apart (#1179). Every grant from before counts as redeemed. Back up the store first (step 2): a
rollback to v0.9 needs that backup.

Why no rolling upgrade: a v0.10 replica stores a new sign-in as unredeemed, and a v0.9 replica that
then redeems its code extends the grant without marking it redeemed. The grant stays in the
unredeemed pool, so 20 sign-ins its user starts afterwards, which a third-party page can start
silently, end it: the user is signed out of a session in use.

## v0.10: the PostgreSQL pool pings within 2 s

With the PostgreSQL store, the pool now drops a connection that does not answer its ping within 2
seconds (`pool_ping_timeout`, unless the connection string sets one), so a failover's silent
connections no longer keep the revocation list stale (#1180). A database whose ping takes 2 seconds
or more now fails every store call: byward fails at startup, and a running byward's
requests fail for as long as the database is that slow, where a running v0.9 went on slowly.
**Speed up such a database, or its network path, before upgrading.** A setting does not make it usable:

- **`pool_ping_timeout` lifts only the ping's limit.** A longer duration, or a negative one such as `-1s` for none,
  leaves the 5 seconds each revocation list sync has (below). `0`, which meant none on v0.9, now means the 2 seconds.
- **Measured, with every answer of the database delayed** by 2.1 and by 2.7 seconds, as a slow network does, and
  `pool_ping_timeout=-1s`: a running v0.10 refused every access token about 30 seconds later, and a running v0.9.1
  accepted them throughout. With 2.5 seconds, neither version started.
- **Not measured:** a database where only the ping is slow.

`byward check --offline` connects to no database, so it can't report this.

The replica's background store calls are bounded too: each revocation list sync ends at 5 seconds,
and starting a new epoch after a restored database at 30.
A store whose revocation reads steadily take 5 to 10 seconds kept the list fresh on v0.9. It now starts, and
then refuses every access token once the list is 30 seconds old: speed up the database, or its network
path, before upgrading. One that takes longer than 10 seconds fails at startup, as on v0.9.

In the log, each sync that fails is a warning, `revocation list sync failed`, with the cause in `error`, such as
`context deadline exceeded`. When they go on for 30 seconds, clients get 401 for every access token until a sync
succeeds. A failed start names the DSN's setting or `loading the revocation list`, with the same cause.

## v0.10: the upstream no longer gets X-Real-IP and similar headers

byward now removes from every request to an HTTP upstream the headers that claim a client address,
another URL or host, or another method (#1176): `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Cluster-Client-IP`, `X-Forwarded`, `Forwarded-For`, `X-Appengine-User-IP`, `CF-Pseudo-IPv4`, `Fly-Client-IP`, `DO-Connecting-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host`, `X-Host`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. A client could forge each of them.
Nothing stops startup, and a gateway resource's upstreams never got them.

**If your ingress sets `X-Real-IP` or `CF-Connecting-IP`,** the upstream no longer sees the client's
address in it: one that logs or rate-limits by it now sees byward's address for every user. Use
byward's own logs for the address (`remote_ip`, which byward reads only from `X-Forwarded-For`, and
only with `BYWARD_TRUSTED_PROXIES` set: see [client
address](../reference/rate-limits.md#client-address), also for a CDN before the ingress), or the
[identity assertion](../reference/identity-assertion.md) to tell users apart. No setting brings the
headers back. If you listed one of them in `BYWARD_UPSTREAM_STRIP_HEADERS`, byward warns that the
entry changes nothing: remove it. One that you named as the assertion, credential or On-Behalf-Of
header still carries byward's value.

**In the other direction,** a browser client no longer gets an HTTP upstream's own `Permissions-Policy`,
`Alt-Svc`, `Accept-CH`, `Critical-CH`, `Origin-Agent-Cluster`, `NEL`, `Report-To` or `Reporting-Endpoints` header
(#1203), nor its `Clear-Site-Data` (#1175): each acts on byward's whole origin. No setting brings them back; if you need one there, set it at the
ingress in front of byward.

**A proxy, CDN or cache in front of byward** no longer gets the upstream's headers that steer it (#1305), such as
`X-Accel-Redirect`, `X-Sendfile`, `X-Accel-Expires`, `Surrogate-Key`, `Cache-Tag`, `Cloudflare-CDN-Cache-Control`,
`Fly-Replay` or `Grip-Hold`
([the full list](../adr/0018-hardening.md)). If your upstream let that proxy serve a file, cache an answer, send
the request on or hold the connection that way through byward, it must now send the answer itself: byward passes on only the body it sent, which may be empty. `X-Accel-Buffering` still passes.

## v0.10: an isolated stdio process cannot change file metadata

Under stdio isolation (`BYWARD_STDIO_ISOLATION` `auto` with Landlock, or `on`), a seccomp filter
refuses every change to a file's mode, owner, times and extended attributes with "operation not
permitted" (#1183). A server installed at each start fails, as its install changes metadata:

- `npx -y <package>` stops with `npm error code ECOMPROMISED` and `npm error Lock compromised`;
- `uvx <package>` stops with `Operation not permitted (os error 1)`.

Startup and `doctor` warn when an isolated command runs `npx` or `uvx`. Install the server in the
image and run it directly, as the [stdio guide](stdio-upstream.md#6-container-image) shows:
`npm install -g <package>@<version>`, `uv tool install <package>==<version>` (or `uv pip install`),
or `go build`, then set the command to the installed program. A server that changes the metadata of
its own files while it runs, or uses io_uring, gets the same error, in `{session_dir}` too. Measured on Linux 7.0:

| Fails | Works |
|---|---|
| `git init`, `git clone` ("chmod on …/config.lock failed") | `git config --file`; reading a repository |
| `python -m venv`; `shutil.copy`, `copy2`, `copytree`; `os.chmod`, `os.utime` | `shutil.copyfile`; `pathlib.Path.touch` |
| Node's `fs.copyFile`, `fs.cp`, `fs.utimes`, `fs.chmod` | `fs.writeFile` with a `mode`, `fs.rename`, `fs.mkdtemp` |
| `cp -p`, `cp -a`, `tar -x`, `touch`, `chmod` | `cp`, `mkdir`, `mv`, `sed -i`, writes |

Try your server with v0.10 before you upgrade. A 32-bit or x32 program is killed at its first system
call. If the container's seccomp profile refuses the `seccomp` system call,
`BYWARD_STDIO_ISOLATION=on` stops startup, and under `auto` byward starts but no upstream process
can: startup warns and `doctor` fails. An upstream with
`BYWARD_STDIO_ISOLATION_FILE_METADATA=allow` (below) needs a profile that allows the call too. Docker's
default profile does.

Build what the server needs, such as a venv or a clone, into the image. Where it must change file
metadata while it runs, set `BYWARD_STDIO_ISOLATION_FILE_METADATA=allow`, per resource or gateway upstream
in a resources file (with isolation `off` it stops startup, as there is nothing to allow). Its processes stay
isolated by Landlock and cannot change other processes, but can then change the mode and times of
byward's key and secret files and of other users' session directories
([what that means](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)).

## v0.10: an isolated stdio server that binds its threads to CPUs can fail to start

Under stdio isolation (`BYWARD_STDIO_ISOLATION` `auto` with Landlock, or `on`), the seccomp filter also
refuses changing another process's limits, priority, scheduling, CPU affinity or I/O priority, with
"operation not permitted" (#1298). It does so with `BYWARD_STDIO_ISOLATION_FILE_METADATA=allow` too. A server
may still change its own, as process 0, but one that names itself by a PID or thread ID is refused, as the
filter cannot tell whose it is:

- A server that binds its threads to CPUs, as OpenMP does with `OMP_PROC_BIND`, `OMP_PLACES` or
  `GOMP_CPU_AFFINITY` set, can exit with `libgomp: Thread creation failed`. Unset them for that upstream, or
  turn its isolation off.
- `renice -p $$` and `psutil.Process().nice(5)` fail; `nice`, `taskset` and `ulimit` work.

[More on what the filter refuses](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward).

## v0.10: an extra path inside a `:rw` extra path stops startup

With stdio isolation in effect (`auto` with Landlock, or `on`), an entry of `BYWARD_STDIO_ISOLATION_PATHS` (or a resource's
`stdio-isolation-paths`) that is a `:rw` entry or inside one stops startup, and
`byward check --offline` reports it, naming both entries (#1165). With `/srv/data:rw,/srv/data/models`,
one upstream process could replace `/srv/data/models` with a symbolic link and the next process,
another user's, would be allowed whatever the link points to. The `:rw` entry already allows reading
everything inside it: drop the inner entry, or move the read-only directory beside the writable one
and list both. A process whose extra path has since become a symbolic link now fails to start,
naming the path, instead of being allowed the link's target.

## v0.10: a stdio command or script inside a `:rw` isolation path stops startup

With Landlock available, a stdio command or script inside any isolated upstream's `:rw` extra path
stops startup, and `byward check --offline` reports it, naming the command's path, or
the argument by its position (the first after the program is argument 1, never its text, which can be a
token, #1255), why it is code and the setting that lists it read-write (#1198). With `/srv/shared:rw` and `node /srv/shared/tools/server.js`,
one upstream process could rewrite `server.js` and the next process, another user's, would run it.

- **What counts as code:** the command itself, and an argument that is executable or named as a script
  or module: `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.tsx`, `.jsx`, `.py`, `.pyc`, `.pyz`, `.sh`,
  `.bash`, `.zsh`, `.rb`, `.pl`, `.php`, `.jar`, `.wasm` or `.dll`, in any case.
- **How it may be written:** an absolute path, a path relative to byward's working directory, or a
  `--flag=` value.
- **Which upstreams:** every one, those with isolation `off` included, and against any isolated
  upstream's `:rw` path, another resource's or a gateway upstream's too.

Move the code to a path listed read-only, or to `/usr` or `/opt`, and keep `:rw` for data. A data file
there, such as a database the server writes, still works, and so does a directory argument, such as a
filesystem server's root.

## v0.10: a gateway upstream that answers the version probe with 401 or 403 is unavailable

Only for [gateway mode](gateway.md), served since v0.9. byward asks each upstream with
`server/discover` which MCP version it speaks. v0.9 took a 401 or 403 for a 2025-11-25 server's
answer, and sent the client's query with it. v0.10 takes a 401 or 403 for no answer, and sends no
query (#1205). An upstream that always answers so worked on v0.9 and is now left out of every list, and
its calls are answered as unavailable. `byward check --offline` can't report it, since it asks no upstream.

- **Something before the upstream refuses `server/discover`,** such as an API gateway or a firewall
  that allows only the methods it knows: let the method through, or have it answered 400, 404 or 405,
  which byward reads as a 2025-11-25 server.
- **The upstream takes its key from the client's query,** and answers 401 or 403 without it: have it
  take the key in a header, and configure that as its [upstream credential](upstream-credential.md).
  The key is then byward's, one for every user.

To find out before you switch, send the upstream byward's own probe, from where byward runs, with the
upstream's URL and the credential byward sends it (leave out that header if there is none):

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://upstream.example.com/mcp \
  -H 'Authorization: Bearer <the upstream credential>' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: server/discover' \
  -d '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"byward-gateway","version":"1"}}}}'
```

`200`, `400`, `404` or `405` is fine; `401` or `403` means the upstream is affected. That holds only for an
upstream that checks nothing else: one that checks byward's
[identity assertion](../reference/identity-assertion.md) or a user's On-Behalf-Of token answers this command
`401` because it carries neither, and byward's probe carries both. Try such an upstream with v0.10 itself.

## v0.10: a subject claim that does not name one user stops startup

`BYWARD_OIDC_SUBJECT_CLAIM` set to one of these stops startup, and `byward check --offline` reports it:

| Claim | What it did |
|---|---|
| `nonce`, `jti`, `at_hash` and others of the sign-in itself: `acr`, `sid`, `c_hash` (#1106) | with `nonce`, `jti` or `at_hash`, a user had a new identity, and lost their grants, at each sign-in |
| `exp`, `iat`, `nbf`, `auth_time`, `amr` (#1106) | not a string: nobody could sign in |
| `iss`, `aud`, `azp` (#1106) | every user of the IdP was one user (an `aud` sent as a list let nobody sign in) |
| `hd` (a Google Workspace domain), `tid` (an Entra tenant), `org_id` or `org_name` (an Auth0 Organization), `organization` (a Keycloak one) (#1256) | every user of that domain, tenant or organization was one user, sharing grants, consent and stdio processes |

Set it back to `sub`, the default, or to the claim your IdP identifies each user by, such as Entra's
`oid`. Users keyed by the old claim sign in again under the new one.

**Access tokens already issued** keep the old user key until they expire, within an hour. To end them
within seconds, run `byward revoke-user` with the old claim's value, such as the domain, once the
setting is changed ([revoke access](revoke-access.md#one-user)).

To admit only one organization's users:
- **Google Workspace:** `BYWARD_GATE_HOSTED_DOMAINS` with `BYWARD_IDP=google` ([access gate](access-gate.md)).
- **Entra:** the issuer of a single tenant already limits sign-in to that tenant, or use
  `BYWARD_IDP=entra`. `BYWARD_GATE_TENANTS` works only with `BYWARD_IDP=entra`.

## v0.10: a public URL whose path no resource can have stops startup

`BYWARD_PUBLIC_URL`'s path is now held to the rules of a resources file's `path` (#1174): segments of
letters, digits, `-`, `.`, `_` and `~`, with no `%`-escape, no empty, `.` or `..` segment, and not
equal to or under a path byward serves itself (`/.well-known`, `/authorize`, `/token`, `/metrics` and
the others the [resources file reference](../reference/settings.md#resources-file) lists). Some such
paths never worked: `/token` made startup panic, `/{x}` answered 401 on every one-segment path, and `/a%2Fb` was
served at `/a/b` while its metadata named `/a%2Fb`. A path such as `/mcp` needs no change.
**Others worked on v0.9 and are refused too:** one with another character, such as `/mcp;v=1`, `/mcp:1` or
`/@team/mcp`, and one byward keeps for itself, such as `/metrics`, `/doctor/x` or `/assets/mcp`. If startup now
refuses yours, choose a path of those characters, such as `/mcp`, and give clients the new URL: it is
the resource they hold. The issuer and the IdP's redirect URI are built from the origin alone, so
they stay.

## v0.10: a query or fragment in the upstream URL stops startup

An upstream URL with a query or a fragment, in `BYWARD_UPSTREAM_URL` or a resources file's
`upstream-url` (a gateway's upstreams too), stops startup, and `byward check --offline` reports it
(#1170). Earlier releases accepted it but never sent its query: the upstream got the client's query
instead. Remove the query and fragment from the URL. If the upstream needs a fixed parameter, such
as a read-only mode, set it in the upstream's own configuration, since any client can send a query
to it through byward.

## v0.10: an invisible character in a name, or an empty query in a URL, stops startup

A control or formatting character (a tab, a bell, a zero-width space, a text-direction mark) in a
client ID, a key ID, an audience, a claim name or a resource name stops startup, and
`byward check --offline` reports it, naming the setting and not showing the value (#1259). Such a
character usually came with a copied value; type the value again instead of pasting it. The settings
are `BYWARD_RESOURCE_NAME`, `BYWARD_OIDC_CLIENT_ID`, `BYWARD_OIDC_CLIENT_KEY_ID`, `BYWARD_OIDC_AUDIENCE`,
`BYWARD_OIDC_SUBJECT_CLAIM`, `BYWARD_OIDC_ROLES_CLAIM`, `BYWARD_OIDC_GROUPS_CLAIM`, `BYWARD_OBO_AUDIENCE`,
`BYWARD_OBO_CLIENT_ID`, `BYWARD_OBO_CLIENT_KEY_ID`, `BYWARD_GATE_ROLES` and `BYWARD_GATE_GROUPS`, and the same
keys where a resources file has them, the `roles` and `groups` of its `callers` included. The zero-width joiners (U+200C, U+200D) that some words need are
still accepted.

`BYWARD_PUBLIC_URL` and `BYWARD_UPSTREAM_URL`, or a resources file's `upstream-url`, that end in a bare
`?` or `#` stop startup too: remove it. If clients were set up with the public URL with its `?`, give
them the URL without it.

## v0.10: a client-denylist entry with a non-ASCII host stops startup

A `BYWARD_CLIENT_DENYLIST` entry that is a CIMD client ID whose host is not ASCII once
percent-decoded, such as `https://b%C3%BCcher.example/client.json`, stops startup, and
`byward check --offline` reports it (#1172). Write the host in its `xn--` form
(`https://xn--bcher-kva.example/client.json`), which denies the same client: byward now refuses
such a client ID before fetching it, so only the `xn--` form can still sign in.

So does a client ID entry whose host holds a character no host name has, such as
`https://*.example.com/client.json`: the denylist never read `*` as a wildcard, so the entry denied
only a client ID with that literal `*`, which byward now refuses anyway. Remove it, or list the hosts it was meant for as host entries (`app.example.com`), which
deny every app that returns to them.

## v0.10: a client registering with large keys is refused

`/register` answers 400 to a new client whose `jwks_uri` is longer than 512 characters, or whose `jwks` is larger
than 16 KiB or holds more than 10 keys. Existing registrations keep working (#1302).

## v0.10: Allow needs the consent page's confirmation box

Allow on the consent page needs the box "I want to allow … as me" ticked first (#1178). Users
tick it; MCP clients are not affected. A script that drives the consent page, a browser test of
your own say, ticks the box before Allow, or, if it posts the form itself, sends `confirm=yes` with
`action=allow`: without it byward shows the page again and the sign-in never finishes
([running byward](run-byward.md)).

## v0.10: a seccomp profile must let byward become a child subreaper

Only for a container seccomp profile of your own that allows `prctl` for listed options. On Linux byward
now calls `prctl(PR_SET_CHILD_SUBREAPER)` before anything else, for every command and with an HTTP upstream too
(#1183), and exits with `cannot make byward a child subreaper` when that is refused. Allow the option beside
`PR_SET_DUMPABLE`, which v0.9 already needed. `byward check --offline` exits the same way, so run it under
the same profile.

## v0.10: repeat recent revocations of app-only callers

Only with `BYWARD_APP_TOKENS=entra`. v0.9 kept a `revoke-user` or `revoke-all` for 61 minutes, though an app-only
token can live longer: such a token was accepted again until it expired (#1295). v0.10 keeps the revocation for
29 hours and 1 minute, and refuses an app-only token 29 hours after its issue.

v0.10 cannot bring back a revocation v0.9 has deleted. After the upgrade, run `byward revoke-user` again for each
app-only caller you cut off in the last 29 hours, or `byward revoke-all --yes` if you ran that. The repeat also
refuses tokens issued since the first run.

**If you roll back to v0.9,** a revocation lasts only 61 minutes again. For a caller that must stay out, set
`BYWARD_APP_TOKENS=off`, or list the other callers in `BYWARD_APP_CLIENT_IDS`, until its tokens have expired.

## v0.10: restart byward when an OIDC IdP moves its signing keys

Only with an OIDC IdP or a preset, not Entra. byward reads the IdP's discovery document once, so it learns of a new
`jwks_uri` only at a restart (#1337). When an IdP moves its keys and the old URL stops answering, v0.10
**refuses every token the IdP signs from 24 hours after the last successful key load,** until you restart byward:
nobody can sign in, a refresh fails when the IdP answers it with an ID token, and no ID-JAG is accepted. In v0.9,
tokens signed by a key byward had already loaded kept working. The change is the price of refusing a key the IdP
withdrew (#1300). From v0.11 byward follows the move by itself.

byward warns from the first failed load: watch the log for `reloading the IdP's signing keys failed`. Its `reason`
gives the time the keys stop being used.

## v0.10: Google: use hosted domains for a company

Nothing stops, but the Google guide's old example was wrong for a company. With `BYWARD_IDP=google`,
`BYWARD_GATE_EMAIL_DOMAINS=example.com` also admits a personal Google Account with a verified address at
`example.com`, such as a former employee's ([why](google.md#3-who-may-sign-in)). byward now warns of it at
every start (#1297). If your company uses Google Workspace:

1. Add `BYWARD_GATE_HOSTED_DOMAINS=example.com`, your Workspace domain, and keep the old setting: a user must
   then pass both. In a resources file, add `gate-hosted-domains` beside `gate-email-domains`. v0.9 has both
   settings too, so you can do this before the upgrade. If your list also holds `gmail.com`, don't add it there: give
   the company and the Gmail users [a resource each](google.md#3-who-may-sign-in).
2. Restart byward and sign in with one Workspace account. If it is refused with `reason` `hosted_domain`, the
   account's `hd` is another domain than the one you set.
3. Everyone else stays signed in if they pass the new gate. A user who doesn't is refused at their next refresh,
   and has to sign in again, where the gate refuses them too. The audit stream has `access_denied` with `reason`
   `hosted_domain`; one with a `grant_id` is a refresh, so that user had access before.

**Google's side is not tested with a Workspace account; byward's side is.** The gate reads `hd` again at every
refresh, and byward's tests cover a refreshed ID token with the same `hd`, another one and none. The open question is
whether Google puts `hd` in the ID token of a refresh:

- Google's documentation says that a token refresh can return an ID token, but doesn't mention `hd` there
  ([ID token payload](https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload)).
- In byward's run against Google with a Gmail account, the refreshed ID token carried `email` and `email_verified`,
  since the email-domain gate let that refresh through. That it carries `hd` too is inferred from this, not seen.

**Try it with one account first,** and keep it signed in for longer than an access token lives (1 hour by default).
If `hd` were missing, every Workspace user would have to sign in again at each refresh. The audit stream would show
a successful `login`, then `access_denied` with `reason` `hosted_domain` and the same `grant_id` at the first refresh.
If you see that for users who are in your Workspace:

1. Please [report it](https://github.com/byward-dev/byward/issues).
2. Until it is fixed, remove `BYWARD_GATE_HOSTED_DOMAINS` and keep, or set, `BYWARD_GATE_EMAIL_DOMAINS`. For a resource,
   do the same with its `gate-hosted-domains` and `gate-email-domains`: a company resource left with neither admits
   everyone the proxy's own gate does, Gmail users included. **The risk:** personal
   Google Accounts with an address at your domain are let in again, former employees' included. An app whose Audience
   is **Internal** ([step 1](google.md#1-the-oauth-client)) limits sign-in to your organisation at Google meanwhile.

`BYWARD_GATE_EMAIL_DOMAINS=gmail.com`, for Gmail users, needs no change.

If you later remove the old email list, `byward check --offline --diff … --no-new-access` fails, since it can't
know that the hosted domains admit fewer users: review the change, then save a new baseline
([commands](../reference/commands.md#effective-access)). Adding the hosted domains passes.

### From `BYWARD_IDP=oidc` with Google's issuer

The hosted domains need `BYWARD_IDP=google`. Keep the same Google client:

1. In the Google Cloud console, add the redirect URI `https://<public host>/callback/google` to the client,
   beside `/callback/oidc`. Without it, every new sign-in fails at Google.
2. Set `BYWARD_IDP=google`, add `BYWARD_GATE_HOSTED_DOMAINS` as above, and remove `BYWARD_OIDC_SCOPES` if you
   set it only for Google. `BYWARD_OIDC_ISSUER` may stay.
3. If your pipeline runs `byward check --offline --diff … --no-new-access`, it fails here, since another IdP counts
   as new access: review the change, then save a new baseline.
4. Restart byward, sign in once, then remove the old redirect URI.

**What stays:** user keys (Google's `sub`) and remembered consents. **What changes:**

- Users sign in again once, when their access token expires. Google gives a refresh token only for
  `access_type=offline`, which plain `oidc` doesn't send, so those grants could never refresh. After the switch
  they can.
- Users see Google's own consent screen at every sign-in ([why](google.md#4-what-users-see)), and byward's names the
  provider `Google` instead of `accounts.google.com`, unless `BYWARD_OIDC_NAME` is set.
- `idp` is `google` instead of `oidc` in the audit stream and on the metrics: change alerts and dashboards that
  select it.
- A sign-in under way during the restart has to be started again.

## v0.10: alerts and log searches to check

Nothing stops, but these records change, some in a field you may already alert on or compute a success rate
from ([observability](../reference/observability.md)):

- **`upstream_omitted` and `byward_gateway_upstream_omitted_total`** have the reason `busy` for an
  upstream byward's own cap refused, which was `unavailable` (#1053).
- **`mcp_request_handled`** is a failure, with a reason that starts with `request_state_`, for a
  gateway call whose `requestState` resumes nothing. It was a success (#1184).
- **`mcp_request_handled`** is a failure, in direct and gateway mode, for a request byward answers because
  the upstream did not. Its reason is `upstream_refused`, `upstream_timeout`, `upstream_exited`,
  `downstream_token_refused`, or for a gateway call `upstream_unavailable` or `busy`. It was a success,
  mostly over HTTP 200, so an alert on failures can fire more often (#1252, #1261).
- **`byward_upstream_refusals_total`,** its `upstream refused the request` log line and
  `downstream_token_refused` can repeat without a client's request. A gateway resource now asks a 2025-11-25
  upstream that refuses its `GET` again, up to 30 s apart, while the session lasts. The rule
  `BywardUpstreamRefusing` can fire for that ([upstream refusals](respond-to-alerts.md#upstream-refusals), #1238).
- **`authorization_refused`** has the new reason `unconfirmed`: Allow without the consent page's box ticked. The
  page is shown again, so a user who then ticks it still signs in (#1178).
- **`grant_revoked` with reason `grant_cap`,** and `byward_grants_evicted_total`, now also count sign-ins nobody
  redeemed, ended by their cap of 20 (#1179).
- **`client_registered` with reason `full`,** and `byward_dcr_registrations_total` with outcome `full`, now appear only when all
  10,000 registrations have been used. At the cap, a new registration replaces the oldest unused one, and nothing in v0.10
  records that (#1302). From v0.11, the event `client_evicted` and the metric `byward_dcr_registrations_evicted_total`
  do, and the example rule `BywardRegistrationsFull` alerts on it (#1343).
- **`tool_hidden`, `tool_name_long`, `prompt_hidden` and `resource_hidden`** stop after the first 1000
  names of a gateway resource on each replica, and one more (#1169). From v0.11, each of its
  upstreams has its own 1000 (#1307).
- **`app_token_rejected`** and `byward_app_tokens_total` have the new reason `too_old`: an app-only token issued
  29 hours ago or more that has not expired (#1295).
- **`stdio upstream processes are isolated with Landlock (ABI N)`**, the start line, goes on to name
  the seccomp filter and what it refuses (#1183, #1298).

## v0.10: open streams end when their token is revoked

Nothing to do, but clients can notice (#1301):

- **Direct resources:** an open `GET` stream or `subscriptions/listen` now ends within about 20 seconds of its
  token's revocation. The client's next request gets 401, and it signs in again if it may. Before, the
  stream went on until it closed.
- **A store outage of more than 30 seconds now ends direct resources' open streams too.** byward can then no
  longer tell who is revoked, and already refused every new request. A gateway resource did this before.
- **Gateway resources:** a client's stream now ends when byward starts to refuse its token, 30 seconds
  after the expiry, not at the expiry. A client then gets 401 and refreshes once, where some opened the
  stream again every second for those 30 seconds.

How fast each kind of access ends is in [revoke access](revoke-access.md#how-fast-a-revocation-takes-effect).

## v0.9.1: an http:// OTLP endpoint that asks for TLS stops startup

With tracing on (`OTEL_TRACES_EXPORTER=otlp`), an `http://` endpoint in `OTEL_EXPORTER_OTLP_ENDPOINT`
or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` together with `OTEL_EXPORTER_OTLP_[TRACES_]INSECURE` set to
anything but `true` stops startup, and `byward check --offline` reports it (#1143). v0.9.0 exported
such a setting over TLS; the trace exporters byward v0.9.1 builds would send it in plaintext, headers
included. Over `grpc` with a CA certificate or a client certificate set, the exporter would still
use TLS, but byward refuses that setting too, so one rule covers both protocols. Write the endpoint as
`https://` to keep TLS, or set the insecure variable to `true` (or unset it) if the collector really
answers plaintext. Run `byward check --offline` with the new
release's image before you switch.

## v0.9: gateway mode, one gateway at the same URL

Opt-in, nothing to do on upgrade: a resource is in gateway mode only when the resources file gives it
`upstreams` ([gateway mode](gateway.md)). It was a preview in v0.9, and is no longer one from v0.10. It serves
2026-07-28 and 2025-11-25 clients, and upstreams of either version
([what gateway mode serves](gateway.md#what-gateway-mode-serves)).

To serve the server you have from one gateway resource at the URL it has today, for example to add
upstreams beside it, run `byward init resources` in the proxy's environment
([commands](../reference/commands.md#byward-init-resources)). It writes one gateway resource at
`BYWARD_PUBLIC_URL`'s own path, exactly as written, with `BYWARD_UPSTREAM_URL` as the upstream `main`.
A public URL whose path no resource can have, such as one ending in `/` or holding a `%`-escape, is
refused, since the URL could not stay. The file holds no scope, gate rule or credential: move each
other per-resource setting into it, such as `scope`, `resource-name`, `resource-documentation` and
`scope-description` on the resource, and `upstream-credential-*`, `upstream-tls-*`,
`upstream-strip-headers`, `upstream-header-timeout`, `identity-headers`, `assertion-header`,
`assertion-claims`, `obo-scopes` and `obo-audience` on the upstream `main` (the *upstream* and *resource* keys in the
[settings reference](../reference/settings.md#resources-file)). The gate rules, such as
`BYWARD_GATE_ROLES`, may stay as the proxy-wide gate, which a resource's `gate-*` rules only narrow, or move onto the resource. Then
set `BYWARD_PUBLIC_URL` to the origin, set `BYWARD_RESOURCES_FILE`, and remove `BYWARD_UPSTREAM_URL`
and the other settings you moved, which startup refuses beside the file. Moving from direct mode to one gateway at the same URL:

- **The URL and the token audience stay the same.** Proxy tokens, grants and consents carry over
  when the resource keeps the scope it had (`BYWARD_SCOPE`, `mcp` by default), so nobody signs in
  again; only a sign-in in progress during the switch starts again.
- **`BYWARD_PUBLIC_URL` becomes the origin only,** and its path moves to the resource's `path`. A
  path in `BYWARD_PUBLIC_URL` beside a resources file is refused at startup, with a hint.
- **Tool names gain the upstream's prefix,** such as `main_create` for `create` (the upstream `init resources`
  names `main`): clients see the
  new names on their next list, and a saved name or an allow-list in a client needs the prefix.
- **Protocol fidelity follows the gateway's adapters,** not pass-through: byward reads and answers
  the MCP messages itself, so what the gateway does not serve does not pass through: for example
  resource subscriptions, argument completion, or a 2025-11-25 upstream's request for sampling or roots
  ([what gateway mode serves](gateway.md#what-gateway-mode-serves)).

To roll back, give the resource its single `upstream-url` again in place of `upstreams` (direct mode at
the same path), or remove the resources file as the
[v0.7 section](#v07-several-mcp-servers-from-one-byward) says.

## v0.9: sealing keys derived per purpose: every user signs in again once

From v0.9, each sealing key derives one key per purpose, and each token, code and cookie is sealed
and opened with its purpose's key only (#938, #985). Nothing to set and no new keys. Nothing that
v0.8 sealed opens in v0.9, and nothing v0.9 sealed opens in v0.8:

- **Every user signs in again once.** Access tokens and codes are refused, and a client's refresh
  then fails, because the grant's stored IdP tokens no longer open: the grant is revoked, and the
  user signs in again.
- **Each grant's stored IdP tokens and MCP session IDs are dropped.** A client whose session ID no
  longer opens gets 404 and starts a new session.
- **Sign-ins in flight fail**, and the consent page shows once more where a remembered consent would
  have skipped it.
- **With several replicas,** a v0.8 replica and a v0.9 replica refuse each other's tokens and
  cookies, so during a rolling upgrade sign-ins and requests fail when they reach the other release.
  Upgrade every replica at once, or expect failures until the last one is upgraded.
- **A rollback to v0.8 signs everyone out again**, for the same reason.

## v0.9: static client IDs without `+`, `%` or `:` for a client with a secret

A static client with a secret (`client_secret_basic` or `client_secret_post`) whose `client_id`
holds `+`, `%` or `:` stops startup, and `byward check --offline` reports it (#1005). Some clients
send HTTP Basic without form-encoding it, so such an ID would read as another one, or be refused as not form-encoded. A client without
a secret is not affected. Rename the client in the static clients file and in the client's own configuration
together; its users sign in again, because tokens name the old ID.

## v0.9: no resource path under `/doctor`

A resource whose `path` is `/doctor` or under it stops startup, and `byward check --offline` reports
it (#1004): the internal listener serves `/doctor/hidden-names` for `byward doctor`, and byward keeps
every path it serves off the resources' paths. Move the resource to another path, and point its
clients at the new resource URL. The flat settings (no resources file) are not affected.

## v0.9: schema migration

No breaking change. SQLite goes from schema v10 to v11, and PostgreSQL from v6 to v8, on first
start: both add the table `gateway_events`, through which a gateway resource's replicas tell each
other of list changes, and PostgreSQL adds the UNLOGGED table `gateway_relay`, through which a
parked call's answer reaches the replica holding the call. Back up the store first (step 2): a
rollback to v0.8 needs that backup.

## v0.8.0: schema migration, and one rate-limit budget across PostgreSQL replicas

No breaking changes. SQLite goes from schema v9 to v10, and PostgreSQL from v4 to v6, on first start:
v10 and v5 add the consent answers, so an answer given at one replica holds at every other; v6 adds
the `UNLOGGED` table `rate_limits`. Back up the store first (step 2): a rollback to v0.7.0 needs that
backup.

Only for the **PostgreSQL store**: `BYWARD_OAUTH_RATE_LIMITS` is now one budget across replicas. If you
divided the budgets by the number of replicas, set them back. Each request waits for the shared count
at most `BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT` (default 200 ms); past that, each replica applies the
budget alone ([several replicas](../reference/rate-limits.md#several-replicas)).

## v0.7: stdio isolation by default

The stdio isolation below is only for a **stdio upstream** (`BYWARD_UPSTREAM_COMMAND`, or a command
after `--`). The five changes at the end of this section apply to every deployment. No schema
migration: rolling back to v0.6.0 needs no restore, only the removal of the new settings
(`BYWARD_STDIO_ISOLATION`, `BYWARD_STDIO_ISOLATION_PATHS`, `BYWARD_AUDIT_MCP_METHODS`,
`BYWARD_OBO_HEADER_VALUE`, `BYWARD_OBO_CLIENT_KEY_FILE`, `BYWARD_OBO_CLIENT_KEY_ID`,
`BYWARD_OBO_CLIENT_KEY_ALG`, `BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE` and `BYWARD_RESOURCES_FILE`,
with the settings in a resources file given flat again).

### What breaks

`BYWARD_STDIO_ISOLATION` is new, and its default `auto` confines each upstream process with Landlock
where the kernel has it (Linux 5.13 or later, with `landlock` in the LSM list). A confined process
reaches only the system's read-only paths (`/usr`, `/lib`, `/bin`, `/etc`, `/opt` and the others),
its own session directory, four devices, and `BYWARD_STDIO_ISOLATION_PATHS`
([stdio upstream § 7](stdio-upstream.md#7-isolate-processes-from-each-other-and-from-byward)).

Where the kernel has Landlock:

- **A server that reads or writes files elsewhere fails** with "permission denied" (`EACCES`), such
  as Playwright's browsers in `/ms-playwright` or a filesystem server's `/srv/data`.
- **An upstream env file that sets `HOME` or `TMPDIR` is refused at startup:**
  `stdio: env HOME: with isolation, byward sets HOME inside each process's session directory; remove it`.
  byward sets both inside each process's session directory.
- **A command, or an absolute-path argument, that runs from `/`, or from a directory that holds or
  sits inside byward's keys, store, secret files or temporary directory, is refused at startup**, with
  "isolation cannot allow". Its secret files include each static client's `client_secret_file` and,
  with OTLP tracing, the exporter's client key ([#852](https://github.com/byward-dev/byward/pull/852)); these two are named
  by what they are, never by their path.

Where the kernel has no Landlock (macOS, Docker Desktop before 4.60, and the other hosts listed in
§ 7), `auto` starts the processes unconfined as before, with a warning at every start and a `doctor`
failure.

Five more changes, for every deployment, HTTP upstreams included:

- On Linux, byward makes itself non-dumpable at startup, and exits 1 if the call (`prctl`) is refused. The
  default seccomp profiles of Docker and containerd allow it; a custom profile must too.
- A URL setting or a static client's redirect URI with an invisible character in its path, query or
  fragment stops startup (CHANGELOG, [#781](https://github.com/byward-dev/byward/pull/781)). `check --offline` names it.
- With the PostgreSQL store, a client key (`sslkey`), password file (`passfile`, `~/.pgpass` by
  default) or service file that the driver reads stops startup when it has any permission for its
  group or others. Make it mode `0600`, owned by the proxy's user, or mount it read-only. `check --offline` names
  the file and where it was named ([PostgreSQL how-to](postgres.md#2-give-the-proxy-the-connection-string)).
- A static clients file (`BYWARD_STATIC_CLIENTS_FILE`) with a key given twice in one object, such
  as two `redirect_uris` in one client's entry (in any case: `Redirect_URIs` counts), stops startup, `check --offline` and `doctor`. v0.6
  kept the last value without a word. The error names the client and the field, for example
  `static clients: claude-code: redirect_uris: given twice; give each key once`; keep the value you
  mean and remove the other ([#882](https://github.com/byward-dev/byward/issues/882)).

- With OTLP tracing (`OTEL_TRACES_EXPORTER=otlp`), a client key named by
  `OTEL_EXPORTER_OTLP_CLIENT_KEY` or `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY` stops startup,
  `check --offline` and `doctor` when it is missing or has any permission for its group or others,
  unless `--dev` is set or it is on a read-only mount
  ([#852](https://github.com/byward-dev/byward/pull/852)). Make it mode `0600`, owned by the proxy's user,
  or mount it read-only. The refusal names the variable, not the path.

### How to tell

- **Before switching:** the new version's `check --offline` (step 3 above) shows the refusals, and a
  warning for each path `auto` had to add. Run it on the host that will run byward.
- **After switching:** `byward doctor`'s `stdio isolation` check passes and names the Landlock ABI
  when isolation is in effect. Where it fails or warns that isolation is off or unavailable, an
  `EACCES` is not isolation's.
- **An isolation `EACCES`:** the server's error appears in byward's log as an `upstream stderr`
  line naming a path. A path outside the session directory, the default paths and
  `BYWARD_STDIO_ISOLATION_PATHS` is isolation's. To confirm, start once with
  `BYWARD_STDIO_ISOLATION=off`: if the same request then succeeds, list that path rather than keep
  `off`.

### What to set

- **List each directory the server reads** in `BYWARD_STDIO_ISOLATION_PATHS`, comma-separated
  absolute paths, with `:rw` where it writes. Each must exist at startup, and none may hold or sit
  inside byward's keys, store, secret files or temporary directory.

  ```sh
  BYWARD_STDIO_ISOLATION_PATHS=/ms-playwright,/dev/shm:rw
  ```

- **Remove `HOME` and `TMPDIR`** from the upstream env file.
- **Move the command** out of `/` and out of byward's own directories, for example under `/opt`.
- **Keep secrets out of `/etc`, `/opt` and `/usr`,** for example under `/run/secrets/byward/`
  ([deploy](deploy.md)). Every confined process can read those paths. Under `auto`, byward isolates
  anyway and names the file in a warning at every start; under `on`, it refuses to start.
- **To require isolation**, set `BYWARD_STDIO_ISOLATION=on`: byward then refuses to start without
  Landlock, with a command directory that no rule allows, or with one of its own files under a
  default path.
- **To opt out**, set `BYWARD_STDIO_ISOLATION=off`. byward warns at every start that the processes
  are not isolated, and `BYWARD_STDIO_ISOLATION_PATHS` must then be unset.

## v0.7: several MCP servers from one byward

Opt-in, nothing to do on upgrade: without `BYWARD_RESOURCES_FILE`, byward serves one upstream at
`BYWARD_PUBLIC_URL` as before. To serve more, move the per-resource settings into a resources file
([several MCP servers](several-resources.md)). Start with the server you have, at the same URL:

```sh
# Before
BYWARD_PUBLIC_URL=https://mcp.example.com/mcp
BYWARD_UPSTREAM_URL=http://upstream:3001/mcp
BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/byward/upstream-credential
BYWARD_ASSERTION_HEADER=X-Byward-Identity
BYWARD_SCOPE_DESCRIPTION="Read and update your tickets."

# After
BYWARD_PUBLIC_URL=https://mcp.example.com
BYWARD_RESOURCES_FILE=/etc/byward/resources.json
```

```json
{"resources": [
  {"name": "tickets", "path": "/mcp", "upstream-url": "http://upstream:3001/mcp",
   "upstream-credential-file": "/run/secrets/byward/upstream-credential",
   "assertion-header": "X-Byward-Identity", "scope-description": "Read and update your tickets."}
]}
```

- **Move every per-resource setting you set.** Startup and `byward check --offline` refuse each one
  still given as a flag or variable, and name its key in the file. The keys are in the
  [settings reference](../reference/settings.md#resources-file); the IdP, keys, store, listeners and
  the proxy's gate stay where they are.
- **Keep the URL exactly.** The origin plus `path` must be the old `BYWARD_PUBLIC_URL`. Proxy tokens,
  grants and remembered consents are bound to that URL, so with the same one they carry over and
  nobody signs in again; with another, every client signs in again.
- **Open MCP sessions start again once.** A session ID now names its resource, so a session from
  before the move gets 404 and its client opens a new one, as the MCP transport has it.
- **A client must find the resource.** The root `/.well-known/oauth-protected-resource` answers 404
  with a resources file, so clients use the path-inserted document their 401 names. A client that
  sends no `resource` parameter is matched by the scope it asks for, and gets `invalid_target`
  unless exactly one resource has that scope.
- **To roll back,** remove `BYWARD_RESOURCES_FILE` and give the settings flat again, with the path back
  in `BYWARD_PUBLIC_URL`.

## v0.6.0: schema migration

No breaking changes. SQLite goes from schema v8 to v9, and PostgreSQL from v3 to v4, on first start.
Back up the store first (step 2): a rollback to v0.5.0 needs that backup.

If you lowered `BYWARD_REFRESH_TOKEN_LIFETIME` or `BYWARD_ACCESS_TOKEN_LIFETIME` on v0.5.0 and will
raise it again, run `byward revoke-all` once every replica runs v0.6.0. Otherwise a consent remembered
under the lower lifetime covers the longer grants until its own 30 days end.

## v0.5.0

- **A registered redirect URI follows the URL settings' host rule.** A static client with a refused
  URI stops startup; `check --offline` checks the static clients file. Write an internationalized
  host in its `xn--` form, percent-encode white space and invisible characters, and give a port from
  1 to 65535 or none. A stored DCR registration with such a URI loads as an unknown client, which
  registers again.
- **A stdio request times out after 5 minutes** without an answer. For a slower tool, raise
  `BYWARD_STDIO_REQUEST_TIMEOUT`, up to `1h`.
- **Give byward 30 s to stop:** `--stop-timeout 30` in Docker, `stop_grace_period: 30s` in Compose,
  `terminationGracePeriodSeconds: 35` with a 5 s `preStop` sleep in Kubernetes
  ([deploy § 10](deploy.md#10-give-it-time-to-stop)).
- **`revoke-user` with a key that starts with `-`** needs `--key=<user key>`.

## v0.4.0

Many values that loaded on v0.3.3 stop startup with exit 2. Run the new version's
`check --offline` and fix what it names. The [v0.4.0 release notes](https://github.com/byward-dev/byward/releases/tag/v0.4.0)
give the step for each refusal.

- **`BYWARD_PUBLIC_URL` with `:443` or `:80`** is refused. Dropping the port changes the public URL:
  register the redirect URI without the port first, then change the setting. Access tokens and
  pending authorization codes issued before get 401; refresh tokens keep working unless they send the old URL as `resource`,
  whose users sign in again; a user who signs in again sees consent once.
- **`BYWARD_ENTRA_CLIENT_ID`** must be in lower case.
- **A secret given both inline and from its file** is refused: remove the inline variable.
- **A secret-shaped value in a setting that is not secret** is refused: move it to its own setting's
  `_FILE`.
- **Scripts or alerts that match configuration errors** need to match the setting's name as given
  (`--listen` for a flag, `BYWARD_LISTEN` for a variable) and the reason, never the value.

## v0.3.1

Only if your `BYWARD_PUBLIC_URL` host has upper-case letters:

1. Register the lower-case redirect URI with your IdP, next to the old one.
2. Switch `BYWARD_PUBLIC_URL` to lower case and start v0.3.1.
3. Access tokens and pending authorization codes issued before get 401. A client that refreshes
   without a `resource`, or with the new URL, gets new tokens; one that sends the old URL signs in
   again. A user who signs in again sees consent once.
4. Point anything that pinned byward's issuer, or the identity assertion's issuer or JWKS URL, at the
   new values.

## v0.3.0

The SQLite store migrates from schema v6 to v8 on first start: back it up first (step 2).

- **Sealing key files** with any permission for their group or others are refused on a writable
  disk: `chmod 600` them, or put them on a read-only mount such as a secret volume.
- **A `BYWARD_PUBLIC_URL` host a browser would rewrite** (`127.1`, an IPv6 address not in its shortest
  form) stops startup. Write it as the error says, and register the redirect URI in that form.
- **A `BYWARD_TRUSTED_PROXIES` entry with an IPv6 zone or inside `fe80::/10`** is refused: give the
  proxy's routable address.
- **A setting for the upstream mode that is off** is refused: remove it from that deployment.

The [v0.3.0 release notes](https://github.com/byward-dev/byward/releases/tag/v0.3.0) list every other
value refused at startup.
