# How to keep the proxy's state

The broker keeps grants, authorization codes, refresh tokens, revocations, dynamic client
registrations and remembered consent in an embedded SQLite database
([ADR-0007](../adr/0007-state-and-storage.md)). Sealing keys are never stored there; they come from
the keys directory ([sealing-keys.md](sealing-keys.md)). For more than one replica, use the
PostgreSQL store instead ([postgres.md](postgres.md)).

Expired rows are deleted at startup and every 5 minutes while the proxy runs: codes, refresh tokens
and grants past their expiry (a grant takes its codes and refresh tokens with it), and revocations
once no token they cover is accepted any more: a grant's after 66 minutes (1 h access-token lifetime, 30 s
clock leeway, and a margin for wrong clocks), and a `revoke-user` or `revoke-all` cut-off after 29 hours and 6 minutes, since it also covers
[app-only tokens](app-tokens.md#cut-a-caller-off), accepted for at most 29 hours. Client registrations go when
they expire, or 24 h after registering if never used, earlier when 10,000 are stored ([DCR](dcr.md)); a
remembered consent goes 30 days after its Allow. The database stays the size of the live state.
The record of a used sign-in or client assertion goes 5 minutes after it expires, so a clock set back by less than that
doesn't make one usable again. Keep the host's clock synchronized (NTP): with SQLite there is no second clock to compare it
with, and one that jumps far ahead deletes rows early.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `BYWARD_DATA_DIR` | `/var/lib/byward` | Data directory, an absolute path. The settings below, the keys directory (`keys`) and the static clients file (`clients.json`) default to paths in it. |
| `BYWARD_STORE_DIR` | `state` in the data directory | State directory, an absolute path. Created with mode 0700; the database file `byward.db` (and its `-wal`/`-shm` files) is 0600. An unwritable directory stops startup. |
| `BYWARD_STORE_COUNTER_FILE` | `store-writes` next to the keys directory | Restore-detection counter, an absolute path **outside** the state directory. |
| `BYWARD_REFRESH_GRACE` | `30s` | How long a just-rotated refresh token is still accepted (0s–60s), for a client retrying a response it lost. |

The full list is in [the settings reference](../reference/settings.md).

## Restore detection

Every write to the store is also counted outside the database: in `store-writes.next` just before it is
committed, and in the counter file `store-writes` just after. At startup, a database that is behind them
was restored from an older copy. The proxy then:

- starts a new store epoch;
- refuses refresh tokens issued before the restore, so those users sign in again (their access
  tokens keep working until they expire, at most one hour);
- forgets every remembered consent, so users answer the consent page again;
- logs a warning with `"reason":"store_restore"` and the new epoch.

Revocations recorded after the backup are lost with the restore: an access token revoked since then
is accepted again until it expires (at most one hour; an app-only token at most 29 hours after its issue). If that matters, revoke those users again
after a restore.

This only works if the two counter files are **not** in the backup: keep them outside the state directory and
outside whatever backs the state directory up. `store-writes.next` is always beside the counter file.
The proxy refuses to start if the counter file is inside the state directory.

**A crash or a kill during a write is not a restore.** Since v0.11.0, only `store-writes.next` is then ahead, by
one: the proxy starts normally, nobody is signed out, and it logs `"reason":"store_write_interrupted"`. Before,
such a start could sign everyone out.

**If the counter files can't be written while the proxy runs,** such as on a full disk or in a read-only directory,
every write to the store fails and nothing is stored: sign-ins, token refreshes and revocations fail. If only
`store-writes` can't be written, the proxy keeps working and logs `"reason":"store_counter_unwritable"`. In both cases
a restart and every operator command, `revoke-user` and `revoke-all` too, fail until you fix it, and name the
counter file.

### Restores the proxy cannot detect

After one of these, run `byward revoke-all --yes`: everyone signs in again, and remembered consents are
forgotten too.

| Restore | What the proxy logs at its start |
|---|---|
| The counter files came back together with the database, such as from a snapshot of the whole data volume | nothing |
| The counter files are gone (lost, moved, or on a fresh pod's `emptyDir`), or older than the store | a warning, `"reason":"store_counter_missing"` |
| The copy is exactly one write old, and `store-writes` lacks that write: byward was killed just before it wrote the file, or could not write it (then it also logged `"reason":"store_counter_unwritable"` while running) | a warning, `"reason":"store_write_interrupted"`: the files look as after a crash |

**If you go back to v0.10 or older and restore a backup for it,** also delete `store-writes.next`. The older version
doesn't update that file, so after the next upgrade it would look like a restore, and everyone would sign in again.

On Linux, a power loss doesn't look like a restore: each write is synced to disk before the
counter file is. On macOS it can, since SQLite's sync there doesn't wait for the drive.

## Layouts

**Defaults (VM, Docker host, the container image):** everything lives in the data directory, and only
`state/` is backed up:

```text
/var/lib/byward/keys/2026-11-06    sealing keys (you create them, see sealing-keys.md)
/var/lib/byward/clients.json       static clients (optional while CIMD or DCR is on)
/var/lib/byward/store-writes       counter file, next to the keys directory; store-writes.next beside it
/var/lib/byward/state/             state directory: back this up, and only this
```

The proxy must be able to write the data directory (for the counter file) and the state directory;
startup fails otherwise. It logs the absolute path of each at startup.

**Kubernetes:** keys usually come from a read-only secret volume, whose parent directory is not
writable, so set `BYWARD_STORE_COUNTER_FILE` explicitly to a small writable volume that is not
part of the state backup. A per-pod `emptyDir` works but loses the counter on every pod restart, which
turns detection off for that start.

## Backups

Back up the state directory while the proxy is stopped, or with a tool that copies a consistent
SQLite snapshot. A documented Litestream setup with a restore drill is planned (ADR-0007 §8). Restoring
an older copy is safe: the proxy detects it at the next start as described above, with [a few exceptions](#restores-the-proxy-cannot-detect). Migrations are
forward-only, so an older proxy cannot open a database a newer one has upgraded; keep the backup taken
before an upgrade.
