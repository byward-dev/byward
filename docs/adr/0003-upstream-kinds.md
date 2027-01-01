# ADR-0003: Upstream kinds — HTTP relay; stdio processes never shared between users

- Status: Accepted; amended by ADR-0025, 2026-12-04 (#182), 2026-12-05 (#846), 2026-12-06 (#851), 2026-12-27 (#1166), 2026-12-27 (#1165), 2026-12-27 (#1198), 2026-12-28 (#1183), 2026-12-28 (#1255), 2026-12-31 (#1323), 2026-12-31 (#1315), 2027-01-01 (#1381), 2027-01-01 (#1409) and 2027-01-02 (#1204); amended by ADR-0035; amended by ADR-0036
- Date: 2026-11-05
- Issue: #2 (F1)

## Context

The proxy fronts MCP servers reached over HTTP and servers spawned as stdio processes. A stdio
server is built for exactly one client, and the spec says stdio implementations "SHOULD NOT"
use OAuth and take credentials from the environment — the proxy is how a stdio server gets
OAuth at all.

Prior art (source read 2026-11-05, see `docs/archive/research/reference-projects.md`):

- **Shared process, proxy re-serves** (sigbit, sparfenyuk, TBXark): loses sampling,
  elicitation, roots and most notifications; the proxy becomes an MCP implementation.
- **Shared process, raw relay with id rewriting** (ToolHive): needs an `initialize` cache and
  per-session notification routing, and still rejects server→client requests (ToolHive #5744).
  Sharing without that care leaked replies between clients (supergateway < 4.1.0,
  ContextForge #4205).
- **Process per MCP session** (agentgateway, supergateway `--stateful`, Docker gateway
  `--long-lived`): byte-transparent, full feature fidelity, no cross-client leakage.
- **Process per user** (stainless-api/mcp-front; nicknikolakakis/mcp-auth-gateway, which
  injects the IdP token into the child — effectively passthrough): small and unmaintained.
- No project passes the user's identity into a shared stdio process safely; ContextForge's
  header→env restart is documented as unsafe for more than one client.

Spec 2026-07-28 changes this for the modern era: "The server **MUST NOT** write JSON-RPC
_requests_ to `stdout`" (server→client requests use MRTR), and "an open connection, such as a
STDIO process, is not a conversation or session". An `initialize` "selects legacy semantics,
scoped to the stdio process".

Clients (read 2026-11-05): Claude Code 2.1.318 and claude.ai probe `server/discover` and use
2026-07-28 when offered (claude-ai-mcp #1027 server log); VS Code and Cursor speak 2025-11-25
only. claude.ai chat opens a fresh 2025-11-25 session before essentially every tool call
(claude-ai-mcp #583, open). Most clients never send DELETE.

Measured on macOS 2026-11-05: the reference stdio servers (`everything`, `filesystem`,
`memory`, `time`, `fetch`) are dual-era; `@playwright/mcp` is legacy-only. Warm start-up
0.3–0.5 s; 120–240 MB per process including the `npx`/`uvx` launcher (~40 % of it). Four
`memory` processes on one file lost no writes but every session saw every other session's
entities.

## Decision

1. **HTTP upstream: byte-transparent reverse proxy.** The inbound `Authorization` header is
   always removed (no token passthrough). The upstream receives the authenticated user's
   identity per F13, which is a v1 requirement (ADR-0004). _Amended by ADR-0025:_ an upstream 401
   or 403 is answered as a JSON-RPC response, which needs the request's `id`.
   _Amended by ADR-0036 (built after v0.7):_ byte-transparent in direct mode only. A resource in gateway mode
   reads, rewrites and routes MCP bodies to several upstreams; the inbound `Authorization` is still never
   forwarded.
2. **Invariant: an upstream process never serves more than one user.**
   _Amended by ADR-0035:_ nor more than one protected resource.
3. **Legacy-era traffic (2025-11-25): one upstream process per MCP session.** JSON-RPC is relayed
   unchanged — no id rewriting, no `initialize` cache; server→client requests and notifications
   behave as the server intends.
   _Amended by ADR-0036 (built after v0.7):_ in gateway mode a stdio upstream's process is keyed by
   principal type, user, resource and upstream, and for a legacy-era upstream also by the client's
   capabilities; gateway mode translates instead of relaying unchanged (ADR-0036 §3, §14).
4. **Modern-era traffic (2026-07-28): one upstream process per user** (keyed by the IdP subject),
   used only when the stdio server answers a `server/discover` probe. JSON-RPC ids are rewritten
   only to separate that user's concurrent MCP clients.
   _Amended 2026-12-31 (#1323):_ each user's own process is probed, and its answer counts for that
   user only: "not modern" for 10 minutes, and on while the user has a live 2025-11-25 session on
   that upstream, "modern" for the process's life and for the user's later processes for 24 hours.
   _Why:_ the first user's process decided for everyone, and a process answers what its user can
   make it answer. Rejected: a probe process of no user, which would need an environment without an
   identity that servers aren't written for. _Cost:_ with a 2025-11-25-only server, each user of a
   2026-07-28 client, and of any client of a gateway resource, who has no session with it starts one
   process every 10 minutes that is stopped after its answer, and at a process cap it can evict an
   idle one: another user's, or a session of the same user's on another upstream or from before that
   probe. A server that never answers the probe, which the official SDKs do answer, makes each user
   wait out its 10 seconds each time; a gateway's list, bounded by 10 seconds too, then leaves that
   upstream out once. Before, one user in 10 minutes met that. A shorter probe would take a slow
   start for a 2025-11-25 server.
   _Amended 2027-01-01 (#1409):_ "not modern" ends early when a process of that user answers
   `initialize` with a JSON-RPC error, or with version 2026-07-28 or later: the user's next 2026-07-28 request
   asks their process again. _Why:_ a server updated to 2026-07-28 refuses `initialize`, so the user
   could use it in neither version for the rest of the 10 minutes, or for as long as another session
   of theirs lived. Any error code counts, as 2026-07-28 leaves the code to the server; a gateway
   resource's own record follows the same rule (ADR-0036 §3). A verdict less
   than 30 seconds old stays, so a server that refuses every `initialize` is asked again at most once
   in 30 seconds. Rejected: ending it whenever a process exits, which would bring back the 10-second
   wait for servers that never answer the probe.
   _Amended 2027-01-02 (#1204):_ **a process that refuses the probe's version may be a modern one.** byward
   asks with 2026-07-28. A server of later versions only answers `-32022` and lists them in
   `data.supported`. That counts as modern when the list has a version and each one is a date from
   2026-07-28 on. _Why:_ such a process was stopped, and a client of its own version was sent to
   `initialize`, which it does not serve. An empty or missing list, or one with an older version or
   anything else in it, says "not modern", as before. The rule trusts the list to be complete: a server that
   leaves out a 2025-11-25 it still serves counts as modern for 24 hours, and no official SDK is known to do
   so. _A deviation:_ 2026-07-28 says of this error,
   whatever it lists, "Do **not** fall back to `initialize`" (basic/transports/stdio). But a server of 2025-11-25 and a later version, without
   2026-07-28, works today for a client of 2025-11-25 and 2026-07-28, since byward's 400 sends it to
   `initialize`. Given the server's own error instead, the TypeScript client would stop there; the Python
   client would go on to `initialize` (read in typescript-sdk 09a097de and python-sdk 528341bd, not run).
   _Cost:_ a client of the later version gets 2025-11-25 from that server, or the 400 when it speaks nothing
   older, as before. Look at this again when byward speaks 2027-03-30 (#1067): it then has a modern version
   in common with such a server. `-32021`, a capability the client did not declare, stays "not modern",
   though 2026-07-28 has it say modern: no server is known to answer the probe with it, and the official
   clients don't count it either.
5. **Guardrails:** per-upstream and per-user caps on live processes with least-recently-used
   eviction of idle ones; idle timeout (default 30 min); stderr always drained and logged; a
   crash fails only the affected session or user.
   _Amended by ADR-0035:_ with several stdio resources, the process key includes the resource,
   and a per-resource cap sits between the per-user cap (counted across resources) and the overall one.
6. **Placeholders in upstream `args`/`env`** (e.g. `{session_dir}`, a per-session temp
   directory removed on close) so servers with fixed-path state can be isolated. User-derived
   placeholders are decided in F13.
7. **stdio upstreams act as the operator's service identity.** The proxy gates who reaches the
   upstream; per-user credentials for stdio are v2, with F13.
8. **No legacy HTTP+SSE upstream** (deprecated in 2026-07-28, SEP-2596).

## Consequences

- Memory scales with concurrent sessions and users; the caps and idle timeout are mandatory
  configuration. Docs recommend launching servers directly rather than via `npx`/`uvx`.
- A legacy-only stdio server used from claude.ai chat costs one process per tool call (#583);
  the per-user cap bounds it. Session-scoped server state is lost in that client regardless of
  the proxy.
- Servers that share host state across instances (`memory`, Desktop Commander, sqlite, git on
  one repo) expose one session's data to another unless the operator isolates it with
  placeholders; docs must say so. Browser servers need `--isolated` or a per-session
  `--user-data-dir`.

## Alternatives considered

- **One shared stdio process for all users** — rejected: loses or rejects server→client features
  on 2025-11-25; on 2026-07-28 users share in-process state and an upstream cannot bind MRTR
  `requestState` to a principal it cannot see.
- **Proxy as the only MCP client, re-serving the upstream** — rejected: makes the proxy an MCP
  gateway (ADR-0001 non-goal).
- **Process per request** — rejected: 0.3–0.5 s per call, loses server state, no server→client
  requests.
- **Defer the modern era for stdio to v1.x** — rejected: claude.ai chat would fall back to
  2025-11-25 and spawn a process per tool call.
- **Legacy SSE upstream** — rejected: deprecated; no evidence of demand.

## Amendment 2026-12-04 (isolating stdio upstream processes with Landlock, #182)

**Context.** Every stdio upstream process runs as byward's own uid, whichever user it serves (§2
keeps users apart by process, not by permission). So one user's process can read:

- another user's `{session_dir}` files;
- another process's `/proc/<pid>/environ` and `/proc/<pid>/fd`: these need only a ptrace READ check,
  which Yama does not gate;
- another process's memory, where `kernel.yama.ptrace_scope` is 0 (Debian's kernel default) or the
  kernel has no Yama;
- byward's own files (the sealing and assertion keys, the store, the secret files) and byward's
  `/proc/<pid>/environ`: measured in #779 (`docs/security-posture.md`, threat model).

With the sealing keys and the store, one user's hostile or compromised upstream can mint access tokens
for any user and decrypt every user's IdP refresh token. With On-Behalf-Of (#141), each process
also holds its own user's downstream token.

The decisions below were grilled on 2026-12-04 and are recorded in #182. Research and measurements are
in the issue's Evidence section.

**Decision.**

1. **Threat model.** An upstream process must not read another upstream process's files,
   environment, file descriptors or memory, nor byward's own files and environment. Signals and
   Unix sockets are covered as far as the kernel allows (decision 6). The network is not.
2. **Mechanism: Landlock**, one domain per upstream process. It is the one mechanism that works in
   the shipped container unchanged: uid 65532, all capabilities dropped, the runtime's default
   seccomp profile. Docker (≥ 23.0, and 20.10.18 and later), containerd, CRI-O and Podman allow the
   three Landlock system calls in their default profiles.
3. **A re-exec launcher applies it.** Landlock restricts the calling process, and Go's `os/exec` runs
   no code between fork and exec. So byward starts `/proc/self/exe` with a hidden subcommand, the
   ruleset and the upstream command. The launcher:
   - dispatches before anything else in `main`;
   - locks its goroutine to its OS thread, and runs nothing else from there to the exec;
   - creates a ruleset for the running kernel's ABI and adds the rules;
   - sets `no_new_privs`;
   - calls `landlock_restrict_self` on that thread;
   - `execve`s the upstream command from that thread, with the environment byward built.

   Restricting the one thread is enough. Amended 2026-12-04, in the implementation: the design said
   every thread, through `syscall.AllThreadsSyscall`.
   - `execve` ends every other thread, so the command keeps only the calling thread's
     Landlock domain and `no_new_privs`, which are per thread.
   - `syscall.AllThreadsSyscall` fails with `ENOTSUP` in a cgo binary, and the race-detector tests
     are cgo binaries. One thread lets the same code run in the release build and under the tests.

   Any failure exits with a code of its own (121). The launcher writes the failed step and the error
   number, never a path, to a report pipe that byward passes as descriptor 3. byward reads that pipe
   until it closes. The launcher marks it close-on-exec, so an `execve` that succeeds closes it with
   nothing written, and byward reports anything written as the start error. The launcher never runs
   the command unconfined. The command inherits only the three stdio pipes (byward opens everything
   else close-on-exec), so nothing opened before the restriction escapes it.
4. **The rules.** Only these paths are reachable; everything else is denied.

   | Paths | Rights |
   |---|---|
   | `/usr`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/bin`, `/sbin`, `/etc`, `/proc`, `/opt` | read and execute (`READ_FILE`, `READ_DIR`, `EXECUTE`) |
   | `{session_dir}` | every right the ruleset handles, `RESOLVE_UNIX` included (ABI ≥ 9) |
   | `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` | read and write |
   | `BYWARD_STDIO_ISOLATION_PATHS`, each entry | read and execute; with a `:rw` suffix, read and write; both with `RESOLVE_UNIX` |

   - A default path that does not exist (`/lib32` on most images) is skipped.
   - An extra path must exist at startup, or startup refuses, naming the entry.
   - **2026-12-27 (#1165):** an extra path that is a `:rw` one, or inside it, is refused in every
     mode, naming both entries. byward resolves the extra paths once, at startup, but the launcher
     opens each rule's path again for every process. A process could replace the inner path with a
     symbolic link, and the next process, another user's, would be allowed the link's target. The
     check compares one upstream's extra paths only; across upstreams the launcher's refusal of a
     link is what holds (Known gaps).
   - **2026-12-27 (#1165):** the launcher opens each extra path, and each directory `auto` adds for
     the command and its absolute-path arguments, with `openat2` and `RESOLVE_NO_SYMLINKS`, so a link
     in any component fails the rule (ELOOP) and the start with it. Both are resolved at startup. A socket or a device listed as an extra path still works. `O_NOFOLLOW` would not do: with
     `O_PATH` it opens a final link itself, and it follows a link in an earlier component. The
     default paths still follow links, since `/lib` and `/bin` are links on merged-usr hosts; no
     process can write where they are.
   - **2026-12-27 (#1198):** a command, or an argument that names code (an absolute path, a path
     relative to byward's working directory, or a `--flag=` value, and a relative command), inside any isolated upstream's `:rw` extra path is refused, naming the command's path, or the argument by its position
     (never its text, which can be a token; amended 2026-12-28, #1255), why it is code and the
     setting. Any isolated upstream's, of any resource: one process could rewrite the file, no link
     needed, and the next process, another user's, would run it with its own rules and tokens. The
     check covers every upstream's command, one with isolation `off` included, since a confined
     process rewriting code that runs unconfined escapes its rules. An `off` upstream grants nothing,
     so its own `:rw` entries impose nothing; without Landlock nothing is confined and nothing is
     checked. An argument
     is code when it has an execute bit or one fixed list of script and module extensions, in any
     case (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.py`, `.pyc`, `.pyz`, `.sh`, `.bash`, `.zsh`, `.rb`, `.pl`, `.php`, `.jar`, `.wasm`, `.dll`, `.tsx` or `.jsx`). Any other file is data, as a database the server
     writes under `:rw` must be, and still works, as does a directory argument. byward cannot tell
     code from data in general: a script with another name and no execute bit, a path inside an
     argument in a form other than an absolute path, a path relative to byward's working directory
     (which the process inherits) or a `--flag=` value, a directory the program runs as code
     (`python /srv/app`, `node /srv/app`), and a file the server loads once it runs are not checked
     (Known gaps). Code goes on a read-only path; `:rw` is for data.
   - `HOME` and `TMPDIR` are `{session_dir}/home` and `{session_dir}/tmp`. With isolation on, the
     operator's env file may not set them: startup refuses it, naming the variable. A `HOME` outside
     the rules would fail at a server's first write, in a way that names no cause.
   - With isolation, every process gets a `{session_dir}`, whether or not its command names one.
   - Extra paths carry `RESOLVE_UNIX` so that naming a directory reaches a local database's socket
     in it.
   - **2026-12-04, the user's decision:** `auto` widens to the command and argument directories
     with a WARN. At startup byward checks the resolved command and each argument that is an
     absolute path to an existing file. One outside every rule has its directory added, read and
     execute, under `auto`, with a WARN at every start naming the directory and
     `BYWARD_STDIO_ISOLATION_PATHS`, and a `doctor` failure; `on` refuses to start. An added
     directory follows decision 5: one that contains or sits inside one of byward's own paths, or
     `/` itself, is refused in every mode. Files a server reads once it runs are not checked.
5. **byward's own paths and the allowed paths.** At startup, with isolation in effect, byward
   resolves symbolic links on each of its own paths and on each allowed path, then compares them.
   An overlap is a path that contains the other, in either direction.
   _Amended by ADR-0035:_ byward's own paths include every resource's secret files and
   session directories.
   - **byward's own paths:**
     - the sealing keys and assertion keys directories;
     - every secret file (`_FILE` settings) and the TLS key;
     - the store directory, its counter file and the static clients file;
     - each static client's `client_secret_file`, read from the static clients file, which then
       must be readable, as at startup;
     - the trace exporter's client key, `OTEL_EXPORTER_OTLP_CLIENT_KEY` or
       `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY`, when `OTEL_TRACES_EXPORTER` is `otlp`, the one
       exporter that reads it;
     - the temporary directory that holds every `{session_dir}`.

     The trace exporter's CA certificates are not secret and are not checked. Neither are its client certificates
     (`OTEL_EXPORTER_OTLP_[TRACES_]CLIENT_CERTIFICATE`), which the server they authenticate to is
     sent. 2026-12-05 (#846): the static clients' secret files and the trace exporter's client
     key were added, since no path setting names them. byward's messages name these two by what
     they are, never by their path, which a secret pasted where the path belongs would be.
     2026-12-06 (#851): the PostgreSQL driver's secret files (its client key, password file and
     service file) are not among them: the PostgreSQL store is refused beside a stdio upstream
     ([ADR-0007](0007-state-and-storage.md) §4), so the driver never runs where isolation does. Startup
     still refuses one with any permission for its group or others.

     _Amended 2026-12-31 (#1315):_ each of these paths counts where its symbolic links lead, and so
     does each key file and store file inside its directory. Paths are compared by name and by
     identity on disk, going up from each path. A path with a `..` is checked both as the kernel takes it and cleaned, since
     byward cleans some of its own when it joins a name to them. Two kinds of path a process may
     read but not change, so only a `:rw` extra path that holds one is refused: each link byward
     follows to one of its own paths, with each directory such a path steps out of again with `..`,
     and the files byward trusts (its program, its TLS certificate,
     an upstream's CA file, and what `SSL_CERT_FILE` and `SSL_CERT_DIR` name, links in that
     directory included). Startup makes the check before it opens the store, which replaces a
     counter file that is a link. A command path runs as written, not cleaned, so the checked
     program is the one that runs.

     _Amended 2027-01-01 (#1381):_ an own path also counts at each other place a mount shows it, or a
     part of it. byward reads `/proc/self/mountinfo` at startup, turns each own path into its
     file system and the path inside it, and finds every visible mount that shows that place. What is mounted
     inside an own directory is a part of it, except in the temporary directory, where byward makes its session
     directories at the top only. A directory above an own path counts as an entry a `:rw` path must not hold
     through another mount, since replacing it takes along an own path mounted in it. The
     rules above then apply to each of those names. This covers own files mounted again below an
     allowed path, and an allowed path that mounts a directory above them which byward sees only
     through a narrower mount. The rules on code inside a `:rw` path (#1198) and on an extra path nested in
     one (#1165) use the same lookup; no upstream process can replace a mount point, so that is not nested through one. A table that can't be read or understood is a warning, not a refusal: the
     comparison by name and identity still holds. Not recognised: a mount made after startup, a hard link, as no table lists a file's
     names, and one directory seen as two file systems (an overlay's layers, some network shares). NFS and btrfs
     subvolumes were tried on real mounts; SMB, CephFS and FUSE were not.
   - **An extra path that overlaps one of them is refused in every mode**, naming the setting and
     the entry (Q4). The operator chose that path, and dropping it fixes the overlap.
   - **A default path that contains one of them** depends on the mode. Examples: a secret under
     `/etc/byward/` (as `deploy.md` mounts the keys and the IdP secret today), a TLS key under
     `/etc/ssl/private/`, or a data directory or `TMPDIR` under `/opt`.
     - `on`: startup refuses, naming the setting and the default path.
     - `auto`: byward isolates anyway. It logs a WARN on every start naming the setting and the
       path an upstream process can read, and `doctor` fails.
   - **Why `auto` does not refuse:**
     - Landlock rules only allow access, so a file under an allowed directory can't be carved out.
     - Refusing would stop a working stdio deployment at its first upgrade (the user's call,
       2026-12-04).
     - Isolation that leaves one file reachable still closes every other read in the threat model.
   - **The exception is the temporary directory.** If it sits under a default path, every
     `{session_dir}` is readable by every upstream process, so cross-user file reads stay open. Its
     WARN says so. Writes stay confined, because default paths are read-only.
6. **ABI.** Landlock ABI 1 (Linux 5.13) is the minimum. The ruleset handles every filesystem right
   the running kernel's ABI has, and from ABI 6 both scopes (`LANDLOCK_SCOPE_SIGNAL`,
   `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`). go-landlock's BestEffort mode is not used: it succeeds
   without error even when the kernel has no Landlock.
7. **One setting, three modes**, `BYWARD_STDIO_ISOLATION`, default `auto`, plus
   `BYWARD_STDIO_ISOLATION_PATHS` (a comma-separated list of absolute paths, each optionally
   suffixed `:rw`). Like the other `BYWARD_STDIO_*` settings, they apply to a stdio upstream only.
   _Amended by ADR-0035:_ with a resources file, both are set per resource.

   | Mode | Landlock available | Landlock unavailable |
   |---|---|---|
   | `auto` | isolates; startup and `doctor` report the ABI (decision 8) and any own path under a default path (decision 5) | starts without isolation: a WARN on every start, naming the cause and the fix, and a `doctor` failure |
   | `on` | as `auto`, but refuses to start when one of byward's own paths sits under a default path | refuses to start, naming the cause |
   | `off` | no isolation; startup logs one WARN line and `doctor` reports a warning | the same |

   `auto` is the default rather than `on`, because Landlock is missing on hosts operators run today
   (see Hosts without Landlock below). It never degrades silently. Availability is decided once at
   startup. After that, a process that cannot be confined fails its own start, in every mode.
8. **What startup and `doctor` report.**
   - **Availability.** byward calls `landlock_create_ruleset` with `LANDLOCK_CREATE_RULESET_VERSION`
     and names the cause from the result:
     - `ENOSYS`: the kernel was built without Landlock;
     - `EOPNOTSUPP`: Landlock is built in but not in the active LSM list (`lsm=`);
     - any other error: the call was refused, for example by a seccomp profile older than the
       defaults above.
   - **The ABI**, and one line for each gap the running ABI leaves open:

     | Running ABI | Left open | Line (WARN at startup; warning in `doctor`) |
     |---|---|---|
     | below 3 | `truncate(2)` by path, which needs no write right: an upstream process can empty any file byward's uid can write, the store and keys included | "an upstream process can truncate byward's files (Landlock ABI < 3)" |
     | below 6 | signals to other upstream processes and to byward; abstract Unix sockets | "an upstream process can signal byward and other upstream processes, and connect to abstract Unix sockets (Landlock ABI < 6)" |
     | below 9 | `connect(2)` to pathname Unix sockets outside its rules, other processes' token sockets among them | "an upstream process can connect to Unix sockets outside its rules (Landlock ABI < 9); token sockets still refuse other processes" |

     - The truncate gap is integrity, not a read. It is reported because ABI 1 and 2 are common
       (Ubuntu 22.04, Amazon Linux 2023 on kernel 6.1, Debian 12).
     - `LANDLOCK_ACCESS_FS_REFER` needs no line: a ruleset that handles any filesystem right
       denies reparenting from ABI 1.
     - `IOCTL_DEV` below ABI 5 needs no line: a process can open only the four device files above.
   - Each line is the same at every start, so a log search finds it, and `doctor` prints the same
     text.

**Threat model.** What closes each read, on a host where each layer is in place.

- **Landlock** means this amendment, at ABI ≥ 1 unless the row says otherwise.
- **#786** means byward calling `prctl(PR_SET_DUMPABLE, 0)` on itself. A child's `execve` resets
  its own dumpable flag, so #786 protects byward only.
- **Yama** means `kernel.yama.ptrace_scope` ≥ 1, which gates only ptrace ATTACH checks.

| Read | Kernel check | Landlock | #786 | Yama ≥ 1 |
|---|---|---|---|---|
| Another user's `{session_dir}` files | filesystem | **closed** (not in its rules) | no | no |
| Another process's `/proc/<pid>/environ` | ptrace READ | **closed** (the Landlock ptrace hook checks READ and ATTACH alike) | no | no |
| Another process's fds: `/proc/<pid>/fd`, `pidfd_getfd` | READ; ATTACH | **closed** | no | `pidfd_getfd` only |
| Another process's memory: `/proc/<pid>/mem`, `process_vm_readv`, `ptrace` | ATTACH | **closed** | no | **closed** for non-descendants |
| byward's keys, store and secret files | filesystem | **closed**, except a file under a default path in `auto` (decision 5) | no | no |
| byward's `/proc/<pid>/environ` | ptrace READ | **closed** | **closed** | no |
| byward's fds | READ; ATTACH | **closed** | **closed** | `pidfd_getfd` only |
| byward's memory | ATTACH | **closed** | **closed** | **closed** (byward is the parent, not a descendant) |
| Writing outside its own `{session_dir}` (and the `:rw` extra paths) | filesystem | **closed** for contents; `truncate(2)` only from ABI 3; metadata by the seccomp filter (amendment 2026-12-28) | no | no |
| Changing another process's limits, priority, scheduling, CPUs or I/O priority, byward's included | same uid | **closed** by the seccomp filter, not Landlock (amendment 2026-12-30) | no | no |
| Another process's token socket | `connect(2)`, then the descendant check | refused from ABI 9; the descendant check refuses on every host | no | no |
| Signals to byward or another process | `kill_ok_by_cred` | **closed** from ABI 6 | no | no |

Left open by every layer:
- **Other processes' `/proc/<pid>/cmdline`, `stat` and `status`.** These are world-readable and
  pass no ptrace check (`fs/proc/base.c`), so a process can see another's command line, a
  `{session_dir}` path among it. Command lines hold no secrets: the startup log already shows them.
- **The network**, loopback included (decision 1).
- **`stat` of a file it cannot read.** Landlock handles no metadata rights, and the seccomp filter
  (amendment 2026-12-28) refuses changes only: a process still sees a file's mode, owner, size and
  times. Changing them, byward's keys or another user's `{session_dir}` included, is closed (#1183),
  except for an upstream whose `stdio-isolation-file-metadata` is `allow`.
- **Inode flags of a file it can open** (`chattr`, the `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR`
  ioctls). The seccomp filter does not look at `ioctl`, so a process can set flags such as
  `noatime` or `sync` on its own files and on a file of byward's uid under a read-only path. The
  ioctls need the file open, so byward's keys and another user's `{session_dir}` stay out of reach;
  `file_setattr(2)` (Linux 6.17), which sets the same flags by path, is refused. The immutable and
  append-only flags need `CAP_LINUX_IMMUTABLE`.
- **System V IPC, POSIX message queues and kernel keyrings of the same uid.** Landlock has no rule for
  them (it does refuse opening a POSIX message queue), and the seccomp filter does not refuse their
  calls. Measured under the launcher as uid 65532 (2026-12-30): a process reads and writes another
  process's System V shared memory segment, and removes its segments, semaphores and message queues,
  System V and POSIX. Without Docker's default seccomp profile, which refuses the keyring calls, it also
  revokes the uid's user keyring and the session keyring; reading a key was not tested. byward uses none
  of these; a server that does shares them with other processes of byward's uid. Ref #1340.
- **A descendant that leaves its process group** (`setsid`, `setpgid`), until byward shuts down.
  byward signals the process and its group (`kill(-pid)`), so the idle stop and every other stop of its process
  leave it running, outside the process caps. It stays in its process's Landlock domain, so it reads
  nothing more than its process could. On Linux, byward's shutdown ends it (amendment
  2026-12-28). When the shutdown's deadline passes, or a second stop signal ends byward at once,
  byward tries for 100 ms and can miss one; a container's PID 1 exiting, or stopping a systemd unit
  under `KillMode=mixed` (the deploy guide's setting) or `control-group`, ends that one.
- **Abstract Unix sockets below ABI 6.**
- **In `auto`, one of byward's own paths under a default path** (decision 5): that file or
  directory stays readable by every upstream process. If it is the temporary directory, every
  `{session_dir}` does too. Startup and `doctor` name it on every start.
- **An extra path given `:rw`**, which every user's process shares. The docs name this, and
  `{session_dir}` stays the only per-process writable place.
- Inside one user's process tree (a launcher such as `npx` and its server), all processes share
  one domain and can read each other, as they can today.

**How #141's descendant check and token socket work under the launcher.**

- **The PID is unchanged.** `execve` replaces the launcher's program but keeps its process, so
  `cmd.Process.Pid` is the upstream process's PID. Everything keyed on it works as it does today:
  - `Setpgid`, and the signals to the process and its group;
  - the reaper that closes the socket;
  - the descendant check's root.
- **The descendant check runs in byward, which is not confined.** It reads the peer's uid and PID
  with `SO_PEERCRED`, walks `/proc/<pid>/stat` up to the root, reads each parent again (#1176), confirms the peer by its
  pidfd, and last that the root has not been reaped (#1269).
  - A Landlock domain restricts only the processes inside it, never byward's reads of them.
  - #786 measured that byward's read of a child's `/proc/<pid>/stat` and of its own
    `/proc/self/fdinfo` still work when byward is not dumpable.
- **The socket stays at `{session_dir}/token.sock`**, created by byward before the start, as today.
  It is not added as a rule of its own:
  - it is already there, and the `{session_dir}` rule covers it, so there is no second path to keep
    in step with the socket's;
  - from ABI 9 the same rule's `RESOLVE_UNIX` lets the process connect to its own socket and to no
    other. The right applies to server sockets created outside the domain, and byward creates this
    one;
  - other processes' session directories cannot be listed, because byward's temporary directory is
    in no rule (decision 5);
  - with isolation, every process has a `{session_dir}` (decision 4), so the socket always has
    one.
- **Below ABI 9, the descendant check is the only refusal.** A process can learn another's socket
  path from that process's command line and connect to it. The check refuses the connection,
  because the peer is not a descendant of that socket's process. From ABI 9, Landlock refuses first,
  and the check stays for the hosts below.

**Hosts without Landlock**, where `auto` starts without isolation and `on` refuses. From the
vendors' kernel configs and sources, read 2026-12-04; the full table is in #182's research.

| Host | Landlock |
|---|---|
| GKE Container-Optimized OS before cos-133, so GKE Standard and Autopilot before 1.37.1 | absent (not in the kernel config) |
| Cloud Run first generation (gVisor) | absent as deployed; gVisor added ABI 1 only on 2026-12-03 |
| RHEL 9.0 to 9.5 | absent (enabled from 9.6, kernel 5.14.0-570, at ABI 5) |
| Docker Desktop before 4.60 | absent; measured on its 6.10.14 kernel (`ENOSYS`) |
| AWS Fargate | likely absent: based on Amazon Linux 2, whose kernels have none; AWS publishes no config |
| Cloud Run second generation, Azure Container Apps | unknown: no published kernel; a runtime probe is needed |
| macOS | no Landlock; byward's darwin builds are for development |

Present at a low ABI, so isolation applies with the gaps of decision 8:

| ABI | Hosts |
|---|---|
| 1 | Ubuntu 22.04: GKE and AKS node images |
| 2 | Amazon Linux 2023 on kernel 6.1 (the ECS default, EKS up to 1.32, Bottlerocket 1.32 and ecs-2); Debian 12 |
| 3 | Azure Linux 3.0 (AKS); Flatcar LTS |

Hosts from ABI 6 up close everything in the threat model except pathname sockets: Amazon Linux 2023
on 6.12, RHEL 9.7 and 10, Debian 13, COS 133, Bottlerocket on 6.12 and later.

**Consequences.**

- On a host with Landlock, an upstream server that is compromised or hostile reaches only its own
  user's data and the system's read-only files. byward's keys, store and secrets, and every other
  user's processes, are out of its reach.
- The default ruleset ran these servers unchanged, on Ubuntu 22.04 (ABI 4) and 24.04 (ABI 8), as
  uid 65532 with all capabilities dropped (8 of 8):
  - server-everything and server-memory (npx);
  - mcp-server-time (uvx);
  - mongodb-mcp-server, server-sequential-thinking, mcp-server-fetch and mcp-clickhouse;
  - github-mcp-server (Go).
- Some servers need extra paths:
  - Playwright needs `/ms-playwright` read-only and `/dev/shm` read-write;
  - the filesystem server needs its data directory.

  mcp-server-git was not tested.

  _Amended 2026-12-28 (#1183):_ npx and uvx that install the server at the process's start no longer
  start: the seccomp filter refuses the metadata changes their install makes. Installed in the
  image and run directly, the same servers start.
- A server that reads files elsewhere fails with `EACCES` until the operator names the path. The docs
  list the servers above and say how to find the path.
- Each process start adds one exec of byward's own binary. Its cost is to be measured in the
  implementation.
- `docs/security-posture.md` and `harden-a-deployment.md` §10 change with the implementation. The
  stdio Known gap narrows to the hosts without Landlock and the gaps of decisions 5 and 8.
- **Also in the implementation PR**, the docs' secret mounts move out of `/etc`. `deploy.md` mounts
  the sealing keys, the assertion keys and the IdP secret under `/etc/byward/`; they move to a path
  such as `/run/secrets/byward/`. CA certificates may stay under `/etc/byward/`.

**Considered.**

- **A uid per process.** Rejected: it needs `CAP_SETUID` and `CAP_SETGID`, which the image drops.
- **A user namespace per process** (bubblewrap, nsjail, gVisor's rootless mode). Rejected:
  - Docker, containerd and CRI-O allow `unshare` and `clone(CLONE_NEWUSER)` only with
    `CAP_SYS_ADMIN`; `unshare -U` was refused in the container;
  - a single-uid map would still give every process the same kernel uid, which separates nothing
    that is not hidden.
- **An external wrapper the operator configures.** Rejected: the guarantee would depend on each
  deployment's setup.
- **Requiring Landlock (`on` as the default).** Rejected for now: it would refuse GKE before 1.37.1,
  RHEL 9.0–9.5 and older Docker Desktop.
- **go-landlock's BestEffort mode.** Rejected: it degrades silently.
- **Making byward non-dumpable here.** Split out to #786: it protects byward's environment, fds and
  memory on every Linux host, Landlock or not, and needs no setting.

## Amendment 2026-12-28 (a metadata filter and a child subreaper, #1183)

#1166 named two gaps the Landlock amendment left: a process could change the metadata of any file
of byward's uid it can name, and a descendant that left its process group outlived every stop. This
amendment closes the first and, at shutdown, the second.

1. **A seccomp filter for metadata changes.** The launcher installs it after
   `landlock_restrict_self` and before the exec, on the same thread and under the same
   `no_new_privs`, so the command runs under both from its first instruction, and so does every
   process it starts. It refuses with `EPERM`, never `SIGSYS`, so a server that tries one fails
   softly:
   - `chmod`, `fchmod`, `fchmodat`, `fchmodat2`;
   - `chown`, `fchown`, `fchownat`, `lchown`;
   - `utime`, `utimes`, `utimensat`, `futimesat`;
   - `setxattr`, `lsetxattr`, `fsetxattr`, `setxattrat`, and the `removexattr` family;
   - `file_setattr` (Linux 6.17), which sets inode flags by path without opening the file;
   - `io_uring_setup`, as io_uring sets extended attributes without a system call the filter sees.

   arm64 has only the `*at` and descriptor forms; the filter names each arch's own numbers (x86-64
   and arm64, byward's release arches). A call of another ABI, a 32-bit or x32 one, kills the
   process: the filter's numbers are the 64-bit ones, and another ABI's numbers would pass it. On an
   arch with no table the launcher refuses to run the command, as it never runs one unconfined. A
   failed install is the launcher's failure step `seccomp`. A container's seccomp profile can refuse
   `seccomp(2)` itself, and then no process can start: startup probes it, so `auto` warns and
   `doctor` fails, naming the profile, and `on` refuses to start.
2. **Every metadata change, the process's own files included.** seccomp sees no paths, so it cannot
   allow `{session_dir}` and refuse byward's files. The cost, measured 2026-12-28 on arm64, kernel
   7.0: npm's cache lock refreshes itself with `utimes`, so `npx -y` stops with `ECOMPROMISED`
   ("Lock compromised"); uv sets permissions by path, so `uvx` stops with "Operation not
   permitted". Installed in the image (`npm install -g`, `uv pip install`, `go build`), the same
   servers start, and so does `go run pkg@version`. The stdio guide already advised installing the
   server in the image, and `npx` and `uvx` re-download it into each process's own `HOME` at every
   start. Startup and `doctor` warn when an isolated command runs `npx` or `uvx`. The same refusal
   meets ordinary work in `{session_dir}` that changes a mode or a time by path: `git init` and
   `git clone` (a `chmod` of `.git/config.lock`), `python -m venv`, `shutil.copy` and `copytree`,
   Node's `fs.copyFile`, `fs.cp` and `fs.utimes`, `cp -p`, `tar -x`. The upgrade guide lists them.

   So the refusal is a default with a way out, per upstream: `stdio-isolation-file-metadata`, `refuse`
   or `allow`. Without it, the only way to run such a server would be `stdio-isolation` `off`, which
   gives up Landlock too. Until the amendment of 2026-12-30, `allow` installed no filter at all, and such an
   upstream also started where a container's profile refuses `seccomp(2)`. Nothing in the rest of the filter
   did anything on its own: `io_uring_setup` was refused only because io_uring sets extended attributes,
   and another ABI's calls killed the process only because their numbers would pass the refusals.
   io_uring's file opens go through Landlock either way. Landlock, `no_new_privs` and the reaper stay the same.
   The cost: its processes can change the mode and times of every file of byward's uid they can name,
   without being able to open it. They can make byward's keys and secret files readable to other users
   of the machine, or unreadable to byward, whose next start then fails; and they can do the same to
   another user's `{session_dir}`, of any upstream. Startup and `doctor` warn while it is `allow`. It
   is refused with `stdio-isolation` `off`, and on a host without Landlock, where `auto` isolates
   nothing, it changes nothing. The first choice stays to build what the server needs, such as a venv
   or a clone, into the image.
3. **A child subreaper.** byward's main calls `prctl(PR_SET_CHILD_SUBREAPER)`, so a descendant
   whose parent ends becomes byward's child, not PID 1's. Not in `run`: a test binary runs `run`
   and starts children of its own. One `stdio.Reaper` per process registers every process a Manager
   starts, under the lock its scans take, so os/exec alone waits for those; any other child of
   byward is an orphan. A child byward had before the Reaper was made, by PID and start time, is no
   upstream's, such as a helper the entrypoint script starts before it execs byward: it is reaped
   when it exits and never killed. What is reparented to byward later is taken for an upstream's, so
   as PID 1 byward's stop also ends what `docker exec` or that helper leaves behind. On each `SIGCHLD` it reaps the orphans that exited, so none stays a zombie.
   At `Shutdown`, once every process is Done, it kills every orphan, waits for each, and looks again,
   since an orphan's own descendants become byward's as it dies; it returns when a look finds none,
   or at the shutdown's deadline.
   The kernel reparents a process's children before the process can be reaped, so by Done every
   descendant of a process that left its group is already byward's.
4. **What stays open.**
   - A descendant that left its group still outlives its own process's idle stop and every stop
     before shutdown: once reparented it names no process it belonged to.
   - At the shutdown's deadline, and on a second stop signal, byward does not wait for exits. It
     kills every child it has, looks again every 2 ms for what their end hands to it, and stops after
     100 ms or when none is alive; what is left then, or is not byward's yet, goes to PID 1. This
     takes no lock: an earlier version waited for the one the reaping holds, and could miss every
     orphan when children exited all the time. A pidfd opened before the process is checked keeps a
     reused PID from being signalled; without pidfds (before Linux 5.3, or refused by a seccomp
     profile), only a PID reused between the check and the signal could be.
   - A descendant that keeps starting a child and exiting can outrun the shutdown's kill loop, which ends
     one generation per look and waits for it. Seen only with byward and the descendant on one CPU: there
     it outran 3 stops of 4. Such a stop takes the shutdown's whole time, and what is left then goes to
     PID 1. `descendants` in the log counts what was killed or reaped, not what was left.
   - macOS has no subreaper; byward's darwin builds are for development.

**Considered.**

- **A cgroup per process, ended with `cgroup.kill`.** Rejected for now: it needs a delegated,
  writable cgroup, which the default container runtimes do not give.
- **Allowing the descriptor forms only** (`fchmod`, `utimensat` with a NULL path). Rejected.
  Measured, it lets Node's `fs.copyFile` and `touch` of an existing file work, but not `npx -y`,
  `uvx`, `git init`, `git clone`, `venv`, `shutil.copy` or `cp -p`, which change metadata by path. It
  would also let a process change the mode of a file of byward's uid that it may only read.
- **seccomp user notification, with byward checking each path.** Rejected: a path checked in
  another process can change before the call runs.
- **Refusing metadata changes always, without a setting.** Rejected once measured: it breaks not only
  installs at start but `git`, `venv` and ordinary copies, and pushed those servers to no isolation.

## Amendment 2026-12-29 (whose question it is, #1271)

A request that a 2025-11-25 upstream writes to stdout names no client request. byward gave it to the
oldest request in flight. While a call waited for its user, it was the oldest and took the questions of
every later call: that call got no first answer and was timed out, and in a gateway resource the waiting
call, whose stream is not read meanwhile (ADR-0036 §3), asked its user the other call's question next.

The upstream's request now goes to the oldest client request without an unanswered question, and to
the oldest when each has one. The bridge learns this from its own traffic: the questions it routes and
the answers the client posts. In direct mode a `ping` is routed the same way (next amendment) but is no
question, since the client answers it without its user. A question that the upstream cancels stays
counted, because a gateway's parked call goes on waiting for its client: a question under the wrong call
can be answered, a hanging one can't.

- **Refuse or queue a second call that could ask** — rejected: byward can't know that a call will ask,
  so it would serialize every call of a user whose first call waits, for up to 10 minutes.
- **Known gaps only** — rejected: the second call never worked.

## Amendment 2026-12-29 (who answers a ping, #1272)

A 2025-11-25 upstream may `ping` its client, and one with keepalive on may exit when no answer comes
(the go-sdk does, at the first miss by default). byward passed each ping to a client stream. In a gateway
resource nobody reads the stream of a parked call, so the ping went unanswered; with no stream open, in
either mode, byward answered it with an error. Either way such an upstream exited.

| Mode | A client stream can take the ping | None can |
|---|---|---|
| direct | the client answers | byward answers |
| gateway | byward answers | byward answers |

On stdio byward is the process's client: a ping asks whether it still reads and writes, and it does.
Direct mode stays transparent wherever a client can answer.

A ping, and byward's answer to it, are no traffic: they reset neither the idle timeout (§5) nor the quiet
time after which a full cap may stop a process held by streams alone. Otherwise a server with keepalive on
would never idle out. A client's answer to a ping is a message to the process, and counts.

A ping byward answers still ends the wait of `BYWARD_STDIO_REQUEST_TIMEOUT` for the call it would have gone
to, as its first message (ADR-0018 §7). Otherwise a gateway's call that works in silence past the timeout,
which used to succeed on such a server, would fail. That is one call: the oldest without an open question.
Of two silent calls the second is still timed out, as before.

- **The gateway keeps reading a waiting call's stream and answers pings only** — rejected: more state per
  waiting call, and it leaves the ping with nothing in flight.
- **byward answers every ping in direct mode too** — rejected: the client would no longer see them.

## Amendment 2026-12-30 (calls that change another process, #1298)

Isolation was said to keep a process from disturbing byward or another user's process. It covered
signals only (Landlock ABI 6). The kernel lets a process change the resource limits, priority, scheduling
policy, CPU affinity and I/O priority of any process of its uid, and Landlock has no hook there.

1. **The seccomp filter refuses those calls on another process**, with `EPERM`: `prlimit64`,
   `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `sched_setaffinity`, `setpriority` and
   `ioprio_set`. They pass only with PID 0, which is the caller itself. `setpriority` and `ioprio_set` also
   take a process group or a user, which is refused, as either can hold other processes. Reading another
   process's limits with `prlimit64` is refused too.
2. **A process that names itself by its own PID is refused.** A filter sees numbers, not whose they are.
   It could allow the launcher's PID, but a descendant that outlives the process keeps the filter, and the
   PID can by then be another process's. So `renice -p $$`, Python's `os.setpriority` with `os.getpid()`,
   `psutil.Process().nice(5)` and a thread's change by its thread ID (`pthread_setaffinity_np`) fail. glibc
   also uses the thread ID to start a thread with a CPU affinity, so that start fails: a program that
   binds its OpenMP threads (`OMP_PROC_BIND`, `OMP_PLACES`, `GOMP_CPU_AFFINITY`) ends with "Thread
   creation failed". Unset, the same program works. Answering such a call with success without doing it was rejected: a
   program would then rely on a setting it does not have. `nice`,
   `ionice`, `taskset`, `chrt` and `prlimit` in front of a command, `ulimit`, `os.nice`,
   `os.sched_setaffinity(0, …)` and Node's `os.setPriority(5)` work.
3. **It holds with `stdio-isolation-file-metadata` `allow` too.** That setting is about files. The filter
   then leaves out the metadata calls and `io_uring_setup`, and keeps the rest: a call of another ABI
   still kills the process. So such an upstream also needs `seccomp(2)`, and where a container's profile
   refuses it, no process can start under `auto` and `on` refuses to start, as for any other upstream.

The other calls that act on a process by PID or pidfd were checked in Linux 6.18's source and, where the
test kernel has them, by calling them: `kill` and its variants are Landlock's signal scope; `ptrace`,
`process_vm_writev`, `process_madvise`, `move_pages`, `migrate_pages`, `pidfd_getfd`, `kcmp` and core
scheduling (`PR_SCHED_CORE`) pass a ptrace check, which Landlock refuses; and `/proc` is read-only to the
process. `setpgid` stays allowed, as a shell with job control puts its jobs in groups with it. A process can
so leave the group byward started it in, which is why a stop signals the process too (#1327).
