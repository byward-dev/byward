# Revoke access

How to cut off one user, every user, one app, an app-only caller, or everyone after a leaked
sealing key. Each section says how fast it takes effect and what the audit stream records. The
commands are in the [commands reference](../reference/commands.md); the token model behind them is
[ADR-0006](../adr/0006-token-model.md).

## What the proxy hands out

- **Access tokens** live at most 1 hour (`BYWARD_ACCESS_TOKEN_LIFETIME`, 5 minutes to 1 hour). They are sealed, and the proxy checks them against its
  revocation list on every MCP request, not against the IdP.
- **Refresh tokens** rotate on every use and end with the grant: by default 30 days at most, or 14 days
  unused (`BYWARD_REFRESH_TOKEN_LIFETIME`, `BYWARD_REFRESH_TOKEN_IDLE_LIFETIME`). Each refresh asks the IdP again and checks the [access gate](access-gate.md) again.
- **The revocation list** is held in memory and rebuilt from the store every 5 seconds. A proxy
  whose list is more than 30 seconds old refuses every token until it syncs again.

### How fast a revocation takes effect

After `revoke-user`, `revoke-all`, or anything else that revokes a grant, on every replica that uses
the same store:

| What the client has | Ends |
|---|---|
| Refresh tokens | with the revocation |
| New requests with an access token | at the next revocation-list sync, within about 5 seconds |
| An open stream: a `GET` stream or a `subscriptions/listen` | within about 20 seconds: the sync, then a check of each open stream every 15 seconds. That holds too for a stream whose token has expired by then |
| A call already running, a streamed answer included | when the call finishes. byward does not cut it off, and nothing limits how long an answer may stream once it has started. The exception: at a direct resource's HTTP upstream, a call whose body byward can't read as one for certain, such as one over 64 KiB, ends as an open stream does |

To end running calls too, restart byward (every replica), or stop the upstream.

A 2025-11-25 client's open `GET` stream also ends when byward starts to refuse its token, 30 seconds after the
expiry. At a gateway resource every open stream does. At a direct resource a `subscriptions/listen`, and the
stream of a client on an earlier revision, end only when the token is revoked or the stream closes
([known gaps](../security-posture.md#known-gaps)).

If a proxy can't read its store for more than 30 seconds, it can't tell who is revoked: it refuses every
request and ends every open stream within the next 15 seconds. Clients connect again once the store is back.

## One user

**Block them at the IdP or in the gate.** Disable the user, remove their app assignment, or take
them out of the group or role your gate requires. byward notices at their next refresh, so within an
hour: if the IdP refuses the refresh, or the user no longer passes the gate, the grant is revoked
and the user has to sign in again, which then fails. Until that refresh, their access token keeps
working. To narrow that window, lower `BYWARD_ACCESS_TOKEN_LIFETIME` (down to 5 minutes);
`byward revoke-user` closes it within seconds ([how fast](#how-fast-a-revocation-takes-effect)).
A short lifetime can cost more refreshes than one per lifetime, each with a request to the IdP: at 5 minutes,
Claude Code refreshed before nearly every request ([measured](size-replicas.md#the-oauth-endpoints)).

A client that holds an open stream and never refreshes is not noticed this way: on a direct resource
a stream that doesn't end with its token goes on until `revoke-user`, though it can send nothing once its token has expired.

**The IdP doesn't tell byward.** No IdP signal reaches byward when a user is disabled.
- Entra offers third-party resources neither Continuous Access Evaluation nor back-channel logout.
- Keycloak's back-channel logout doesn't fire when a user is disabled.
- Okta offers neither.

So make `byward revoke-user` a step of your own offboarding automation, right after the user is
disabled, and keep the access-token lifetime short. Each refresh asks the IdP again
([#901 findings](https://github.com/byward-dev/byward/issues/901#issuecomment-7677265152)).

**To cut them off within seconds,** also run, with the proxy's settings:

```sh
byward revoke-user <user key>
```

A key that starts with `-` goes as `--key=<user key>`.

It prints how many grants it deleted. After `no grant was deleted for this key`, compare the key with `user_key` in one of the
user's `token_issued` records: for a mistyped one, the user still has access. Don't compare it with a
`grant_revoked` record: the command writes one with the key you gave. It also prints the store it acted on: check that it is the proxy's. A mistyped setting that points at no
store is refused with exit code 2, and nothing is created.

It deletes the user's grants and remembered consents and records a cut-off. Their refresh tokens
stop at once; their access tokens are refused by every proxy using the same store at its next
revocation-list sync, and their open streams end [within about 20 seconds](#how-fast-a-revocation-takes-effect).
The user key is the `user_key` of the audit stream: with
Entra, `tid:oid`; with an OIDC IdP, the value of its subject claim
([`byward revoke-user`](../reference/commands.md#byward-revoke-user)).

`revoke-user` alone does not keep anyone out: a user who still passes the IdP and the gate can sign
in again. Do both.

It runs while the proxy runs: it writes to the same store, SQLite or PostgreSQL.

| Audit record | When |
|---|---|
| `grant_revoked`, `reason` `operator revoke-user`, `user_key` set | `revoke-user` ran. Written by the command to its standard error, and by each running proxy to its audit stream ([where it is recorded](#where-an-operator-revocation-is-recorded)) |
| `access_denied` and `grant_revoked` (`the access gate refused the user on refresh; grant revoked`) | a refresh found the user outside the gate |
| `grant_revoked` (`the IdP ended the session; grant revoked`) | the IdP refused the refresh |
| `login` failure (`the sign-in was revoked meanwhile`), or `consent_silent` failure (`access_denied`) for a `prompt=none` sign-in | `revoke-user` or `revoke-all` ran as byward was creating the sign-in's grant and its code, at the end of its handling of the IdP's callback: the sign-in ends, its client gets `access_denied`, and a WARN is logged. One that ran earlier, after the user finished at the IdP, even while byward was still redeeming the IdP's code or checking the access gate, does not end it this way: a sign-in from the consent page still gets its code, since its grant is newer than the revocation, and one that skipped the page finds its remembered consent revoked too and asks again (`consent_required` for `prompt=none`). Whether a revocation ends a sign-in or lands before it is decided by clock: the revocation takes its time from the host that ran the command, the grant from the proxy, so this holds only while both clocks are in sync |

## Everyone

```sh
byward revoke-all --yes
```

The same as `revoke-user` for every user at once, for incident response: every grant and remembered
consent goes, every token issued before it is refused within seconds, and open streams end
[within about 20 seconds](#how-fast-a-revocation-takes-effect). Everyone signs in again.
`--yes` is required; without it the command exits 2. It also runs while the proxy runs
([`byward revoke-all`](../reference/commands.md#byward-revoke-all)).

Audit: one `grant_revoked` record with `reason` `operator revoke-all`, on the command's standard
error and in each running proxy's audit stream ([where it is recorded](#where-an-operator-revocation-is-recorded)).

## Where an operator revocation is recorded

`revoke-user` and `revoke-all` write their `grant_revoked` record in two places:

- **The command** writes it to its own standard error once the revocation is stored.
- **Each running proxy** writes the same record (event, outcome, `reason` and, for `revoke-user`,
  `user_key`; never a grant ID or a token) to its audit stream at the first deny-list sync that finds
  it, within 5 seconds. With several replicas on PostgreSQL, each replica writes one. The
  records name no replica: tell them apart by your log collector's source (pod or host), and count one
  revocation per `user_key` and `reason` within a few seconds.

A proxy records only the revocations made after it started, by the clock of the host that ran the
command or, on PostgreSQL, the database's when that is later: one made while no proxy runs, or within a clock difference of a proxy's start, is only on
the command's standard error. When you run the command as a job, collect its output too.

## One app

Put it on the client denylist and restart the proxy (every replica):

```sh
BYWARD_CLIENT_DENYLIST=https://app.example.com/oauth/client.json,callback.example.net
```

An entry is a CIMD client ID (an `https` URL) or a host name that the app's redirect URIs return to.
A DCR client ID cannot be denied, since the app would just register again; deny its host. Static
clients are never checked: remove one from the [static clients file](../reference/static-clients.md)
and restart instead. An entry that names a static client stops the proxy from starting. The
setting's full rules are in [DCR settings](dcr.md#settings).

The denylist stops new registrations and sign-ins, and ends what an app already holds. An app
denied by a host is refused through every one of its redirect URIs, not only the one that returns
to the denied host; a sign-in under way when the entry is added gets no token, since `/token`
refuses its code and revokes the grant behind it.

- **Its next refresh** is refused and revokes the grant behind the refresh token: 401
  `invalid_client` for a denied CIMD client ID, 400 `invalid_grant` for an app denied by its
  redirect host. A code of its own that it has not redeemed yet, within the code's 60 s, revokes the
  grant behind it the same way; for a denied CIMD client ID, so does an expired or already redeemed
  code of its own.
- **One of its own tokens sent to `/revoke`** ends the grant behind it. A denied CIMD client ID is
  answered 401 and the grant is revoked with the denylist's reason; an app denied by its redirect
  host is still found, so it revokes its own token as usual: 200, reason
  `the client revoked a token (RFC 7009)`.
- **Its access tokens:**
  - for a denied CIMD client ID, they are refused at the next request;
  - for an app denied by its redirect host, a DCR app always, they keep working until they expire,
    at most an hour, unless the app refreshes first. Checking the host would need the app's
    registration on every request.

To cut an app denied by host off within seconds, also revoke its users with `revoke-user`, or everyone
with `revoke-all`. The audit stream's `login` and `token_issued` records carry both `client_id` and
`user_key`.

Audit:
- a refused DCR registration is `client_registered` with `outcome` `failure` and `reason`
  `invalid_redirect_uri`;
- a refused `/token` or `/revoke` request is `token_rejected` with `reason` `invalid_client` or
  `invalid_grant`;
- a grant revoked by a refresh, a code redemption as described above, or a denied CIMD client ID's
  `/revoke` is `grant_revoked` with `reason` `client on the operator's denylist; grant revoked` and
  the app's `client_id`.

## An app-only caller

An Entra app-only caller has no grant; its key is its service principal's `tid:oid`. Remove its
role assignment in Entra, and run `revoke-user` with that key to refuse the tokens it already holds:
[cut a caller off](app-tokens.md#cut-a-caller-off) explains why it can stay out for a while
even so. `revoke-all` refuses the tokens of app-only callers issued before it too.

The refusal lasts as long as such a token could be accepted: byward takes none more than 29 hours after its
issue, and keeps the revocation a minute longer.

Audit: `app_token_rejected` with `reason` `revoked` on each refused request, or `too_old` once the token is past
those 29 hours.

## A leaked sealing key

Anyone with a sealing key can seal access tokens the proxy accepts. `revoke-user` and `revoke-all`
only refuse tokens issued before they ran, so they cannot stop tokens sealed afterwards. Replace the
keys:

1. Optionally run `byward revoke-all --yes` first. It records the incident in the audit stream and
   deletes every grant and remembered consent at once.
2. Replace every file in the key directory with a new key ([sealing keys](sealing-keys.md)). Do not
   keep the old ones for a rotation overlap.
3. Restart every replica.

Every access token sealed with a removed key is refused, and each grant's IdP tokens no longer open,
so its next refresh revokes the grant. Everyone signs in again.

Audit: `key_loaded` for each new key at startup; a key rotation as such is not recorded. Without
`revoke-all`, each grant ends with `grant_revoked` and `reason`
`the grant holds no usable IdP refresh token; grant revoked` at its next refresh.

## After restoring the store

A restore from a backup loses the revocations recorded after the backup: an access token revoked
since then is accepted again until it expires, at most an hour, and an app-only token at most 29 hours after its
issue. Run `revoke-user` or `revoke-all`
again for those users.

The SQLite store finds a restore by itself at startup, with a few exceptions: after one of those, run
`byward revoke-all --yes` ([restores the proxy cannot detect](state.md#restores-the-proxy-cannot-detect)).
With the PostgreSQL store, also run `byward store new-epoch --yes`
([backup and restore](postgres.md#backup-and-restore)): refresh tokens from before the new epoch are
refused and every remembered consent is forgotten. It runs while the proxy runs, prints the new
epoch, and is audited as `store_restored` with `reason` `operator new-epoch`. With SQLite it exits 2.
