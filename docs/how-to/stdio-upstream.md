# Put a stdio MCP server behind byward

byward can run a stdio MCP server itself and serve it over Streamable HTTP, behind the same
sign-in as an HTTP upstream. An upstream process only ever acts for one signed-in user
([ADR-0003](../adr/0003-upstream-kinds.md)):

- **MCP 2025-11-25** (VS Code, Cursor, MCP Inspector, and dual-era clients that fall back to it):
  each MCP session gets its own upstream process.
- **MCP 2026-07-28**, if your server speaks it: all of a user's requests, from all their MCP
  clients, share one upstream process for that user. byward asks each user's process
  `server/discover` on that user's first 2026-07-28 request (from v0.11; before, one user's
  process answered for every user). A server that does not answer it as a
  server of 2026-07-28 or later is treated as 2025-11-25 only, and clients fall back to that. Prefer a server that
  answers a request it doesn't know with an error, as the official SDKs do: one that stays silent makes
  each user wait 10 seconds, and leaves its tools out of a gateway's list that time. byward asks again after 10
  minutes, once the user has no 2025-11-25 session with that server, or sooner when the server refuses
  that user's `initialize` (the table in section 5).

Linux and macOS only, and one replica: the processes live on the replica that started them, so the
proxy refuses a stdio upstream together with the PostgreSQL store for several replicas
([postgres](postgres.md)). The byward image has no Node or Python; for a server that needs a
runtime, build your own image with it (section 6).

## 1. Give the command

After the flags, put `--` and the command:

```sh
byward --public-url https://mcp.example.com/mcp [other settings] -- /usr/local/bin/my-server --read-only
```

Or set it in the environment as a JSON array:

```sh
BYWARD_UPSTREAM_COMMAND='["/usr/local/bin/my-server","--read-only"]'
```

The command is never run through a shell. Give it either way, not both, and never together with
`BYWARD_UPSTREAM_URL`. A command that is not found stops startup with exit code 2.

To check the setup, give the same settings and command to `byward check --offline -- <command>`
before you start, and to `byward doctor -- <command>` once the proxy runs: it reports whether the
command is found, without starting it ([commands](../reference/commands.md)). Then sign in from an
MCP client and call a tool.

## 2. Environment of the upstream process

The process does **not** inherit the proxy's environment. It gets only:

| Variables | From |
|---|---|
| `PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TZ`, `LANG`, `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES` | the proxy's environment, if set |
| your variables | `BYWARD_UPSTREAM_ENV_FILE` (below) |
| `BYWARD_SUBJECT`, `BYWARD_ISSUER` | the proxy: the signed-in user's key (`tid:oid` for Entra) and the proxy's issuer URL |
| `BYWARD_PRINCIPAL_TYPE` | the proxy: `user`, or `client` for a headless caller with an [app-only token](app-tokens.md), whose `BYWARD_SUBJECT` is its service principal's `tid:oid`; absent without authentication |
| `BYWARD_DOWNSTREAM_TOKEN_SOCKET` | the proxy, with On-Behalf-Of on (`BYWARD_OBO_SCOPES`): the socket the process asks for its user's downstream API token ([On-Behalf-Of §5](downstream-apis.md#5-a-stdio-upstream)) |

So no `BYWARD_*` setting, sealing key or cloud credential of the proxy reaches the upstream through
its environment. The process still runs as byward's own uid. On a Linux host with Landlock, byward
confines it so that it cannot read byward's files, nor another process's files or environment
([§7](#7-isolate-processes-from-each-other-and-from-byward)). Without Landlock it can read every
file byward can read (the sealing and assertion keys, the store, the secret files): there, run an
upstream server you do not trust in a deployment of its own
([Harden a deployment](harden-a-deployment.md#isolate-stdio-upstream-processes)). byward's own
environment and memory are closed to it on Linux in either case: byward makes itself non-dumpable. The
user's identity is never in the arguments, and no token is ever in the environment: the process acts
as your service identity, and the proxy decides who may reach it. With On-Behalf-Of on, the process
asks for a downstream token when it needs one; byward checks that the asker is the process or one of
its descendants (a launcher such as `npx` puts the server two levels down). A server that takes a
credential command can run `byward downstream-token`, which prints the token
([On-Behalf-Of §5](downstream-apis.md#5-a-stdio-upstream)).

Give the upstream its own settings and secrets in a file of `KEY=VALUE` lines (blank lines and
lines starting with `#` are skipped):

```sh
# /run/secrets/upstream-env, mode 0600
API_KEY=sk-...
LOG_LEVEL=info
```

```sh
BYWARD_UPSTREAM_ENV_FILE=/run/secrets/upstream-env
```

Like every secret file, it must give its group and others no permission, unless it is on a
read-only mount, or the proxy refuses to start (ADR-0018 §11; `--dev` relaxes this). The values are
never logged; the startup log shows `<redacted>`. Names starting with `BYWARD_` are refused, so an
upstream can trust that `BYWARD_SUBJECT` comes from the proxy. Use the command for non-secret
options: its arguments are shown in the startup log, and every other upstream process can read them, isolated or
not. Never put a secret in the command.

## 3. Isolate state between sessions

Every session runs a fresh process, but processes share the host. Servers that keep state in a fixed
place (a `memory` server's file, a SQLite database, a browser profile, a git checkout) let one
session see another's data, including another user's. Give each process its own directory with the
`{session_dir}` placeholder, in an argument or an env-file value. The proxy creates the directory
before the process starts and removes it when the process exits:

```sh
byward ... -- /usr/local/bin/memory-server --file "{session_dir}/memory.json"
```

Browser servers need `--isolated` or `--user-data-dir={session_dir}`.

**One user's 2026-07-28 clients share a process.** At a direct resource, a 2025-11-25 MCP session has a process of
its own; 2026-07-28 clients have no session, so all of one user's go to one process. In a gateway resource, all of one
user's clients share that user's processes, whichever version they speak. A 2026-07-28 server's log messages don't say which request
they belong to: byward passes them on only while exactly one request in flight asked for them, so a message caused by
one client's call can appear in another client of the same user. They never reach another user.

This keeps sessions apart. Against a hostile server, which runs as byward's own uid, byward isolates
each process where the kernel has Landlock ([§7](#7-isolate-processes-from-each-other-and-from-byward)).

## 4. Limits

| Setting | Default | What happens at the limit |
|---|---|---|
| `BYWARD_STDIO_MAX_PROCESSES` | 64 | The least recently used idle process (any user's) is stopped so a new session can start |
| `BYWARD_STDIO_MAX_PROCESSES_PER_USER` | 8 | That user's own least recently used idle process is stopped; other users' processes are never touched |
| `BYWARD_STDIO_STREAM_IDLE_TIMEOUT` | `10m` | Only when no process is idle: a process held only by quiet streams, the one quiet longest, is stopped instead. `0` never stops such a process; otherwise at least `1m` |

What waits for a process that does not read its stdin is limited too, and so is what waits for a client that does not read: [§5](#5-what-clients-see) has those limits.

A process is idle when no request or stream of its own is open: a GET stream of its MCP session,
or any 2026-07-28 request of its user. If nothing is idle, a process whose only open use is streams
(a GET stream, a `subscriptions/listen`) and that has had no traffic for
`BYWARD_STDIO_STREAM_IDLE_TIMEOUT` can be stopped in its place. A process with any other request
open is never stopped. If there is none of either, the new session or request gets `503` with
`Retry-After: 10`, and the proxy logs `stdio process cap full: every process is in use`. Each stop
under a limit writes a `process_evicted` audit record, with `open_streams` when it ended streams.
The evicted session's client gets `404` and starts a new session; a `subscriptions/listen` gets its
completion result (`"resultType":"complete"`), and the client listens again. A process that is
stopping still counts until it has exited.

A process also stops after 30 minutes without traffic, counted from when its last request or
stream ended; a process in use never idles out, even with no traffic. A 2025-11-25 server's `ping` is
not traffic, nor is byward's answer to it, so a server with keepalive on stops by this timeout too
(since v0.10.0; before, it could exit at its first ping with nothing open). A client's answer to a
`ping` is traffic.

**Long-lived streams hold slots while they carry traffic.** A quiet stream gives up its process
under a full cap once it has been quiet for `BYWARD_STDIO_STREAM_IDLE_TIMEOUT`, so idle streams
cannot starve other users. Nothing is stopped while the caps have room. Traffic is any message the
process reads or writes, except a 2025-11-25 server's `ping` and byward's own answer to it; the
proxy's keep-alive comments do not count. Streams that keep carrying notifications, and long
2026-07-28 requests, still hold their slots: one user can hold up to
`BYWARD_STDIO_MAX_PROCESSES_PER_USER` busy slots, and that many users together can fill
`BYWARD_STDIO_MAX_PROCESSES`, after which everyone else gets `503`. With the defaults (8 and 64)
that is 8 users. If your users keep busy streams open, raise the upstream limit or lower the
per-user one; watch `byward_stdio_processes` and the log line above. Size the limits by memory: a Node or Python
server is 120–240 MB per process, about 40 % of it the `npx`/`uvx` launcher. Install the server in
the image and run it directly; under isolation, an install at each start fails ([§7](#7-isolate-processes-from-each-other-and-from-byward)).

**byward does not limit the memory, CPU, disk or child processes of an upstream process.** One that uses up the memory,
the process IDs or the temporary directory can stop byward, and with it every user's server. Limit memory and
process IDs for the container or service: Docker's `--memory` and `--pids-limit`, systemd's `MemoryMax=` and
`TasksMax=`, in Kubernetes a memory limit and the kubelet's `podPidsLimit`. Give `TMPDIR` a volume with a size limit. That protects
the rest of the machine, but byward is inside the same limits, so run a server you don't trust in a byward
deployment of its own, or in its own container as an HTTP upstream.

**byward must be able to write its temporary directory** (`TMPDIR`, or `/tmp`) when a process gets a `{session_dir}`:
with isolation, with the placeholder, or with a downstream token (On-Behalf-Of or token exchange). With a read-only root filesystem, mount a volume there.
Without one byward starts, but no process does, and every MCP request gets 502 (in a gateway resource, this
upstream's tools are missing and calls to them fail). `byward doctor` fails its `upstream` check then, when you
run it in the proxy's container.

Some clients start a new session for almost every tool call (claude.ai chat) and few ever end one,
so per-user processes pile up until the idle timeout or the per-user limit reclaims them.

## 5. What clients see

| Situation | Client gets |
|---|---|
| `initialize` without a session | A new process and an `Mcp-Session-Id` (sealed to the user when authentication is on) |
| `initialize` whose process cannot start, cannot be reached, or ends before sending anything | `502` with no `Mcp-Session-Id`, never `404`, which a dual-era client would take for a legacy HTTP+SSE server; the client can retry. If the upstream had already sent something on the stream, the stream ends with a JSON-RPC error (`-32603`) |
| Any other request without a session | `400` with a JSON-RPC error; dual-era clients fall back to `initialize` |
| A 2026-07-28 request, and the server answers `server/discover` with a `DiscoverResult` (a non-empty `supportedVersions`), or refuses its version (`-32022`) and lists only versions from 2026-07-28 on (from v0.11) | Served by the user's upstream process; the client's request ids and progress tokens are mapped to the proxy's own on the way in and back on the way out, so the user's clients never see each other's answers |
| A 2026-07-28 request, and the server answers `server/discover` with anything else, such as the same refusal with an older version in its list (as a Go SDK server of older versions only answers), another error (as the official Python, TypeScript and Go SDKs answer a request they do not know before `initialize`), or does not answer it in time | The same `400`; byward asks a process of the same user again after 10 minutes, once that user has no 2025-11-25 session with that server, or sooner, but not within 30 seconds of the last time, when the server refuses that user's `initialize`, as one updated to 2026-07-28 does. In those 30 seconds a gateway resource's calls to that server are unavailable too. Each user's own process is asked, and its answer counts for that user only. That a server answered as in the row above is kept for the user's later processes for 24 hours |
| A 2026-07-28 request whose `server/discover` cannot be written to the upstream process, or whose process exits before answering it | `502`, as is every request on that process until it ends; nothing is decided about the server, so the user's next process is asked again. A server that exits on a request it does not know never gets the `400` fallback |
| A message (either era: a request, a notification or a response) with a top-level key repeated, or the method or id in another case (`METHOD`, `ID`); a 2026-07-28 request with a key in `params` or in `params._meta` that is repeated, or a key at the top level, in `params` or in `params._meta` that differs only in case from a key byward reads (`Params`), or an id or progress token that is not a string or an integer | `400`: the proxy does not guess which value is meant |
| A 2026-07-28 request whose client closes its stream | The upstream gets `notifications/cancelled` for it |
| A request the upstream does not read, or sends nothing for, within `BYWARD_STDIO_REQUEST_TIMEOUT` (default `5m`, `1s` to `1h`) | The stream's last event is the answer the HTTP relay gives for its header timeout: a `tools/call` gets a tool result with `isError` that says the call may have run, another request a JSON-RPC error (`-32603`) with `data.upstreamTimeout`. byward logs `upstream did not answer in time`, with `reason` `no answer within …`, or `the process did not read the request within …`. A 2026-07-28 upstream that has read the request gets `notifications/cancelled` for it; a 2025-11-25 upstream's late answer is dropped. The process keeps serving its other requests. An `initialize` gets the same answer as plain JSON, with no `Mcp-Session-Id`, and its process is stopped, as for any `initialize` that fails. The time covers the wait for the process to read the request and for the first message of its answer, together: an answer that has started is not limited, a 2025-11-25 server's `ping` counts as the first message of the oldest call in flight that has no open question, and the GET stream is never timed, nor is a `subscriptions/listen` once the process has read it |
| A request the upstream process read only a part of when that time was up | The same answer, but byward stops the process (`reason` `partial_write`): it could not tell where the next message starts. Its other open requests get the answer for a process that exited. A 2026-07-28 server's process serves all of its user's clients, and [without authentication](#without-authentication) everyone's, so they all lose it |
| A client that leaves, or a gateway list that gives up after 10 s, when the process has read only a part of the message | The process goes on: byward writes the rest of the message, for which the process has what is left of `BYWARD_STDIO_REQUEST_TIMEOUT`, and then tells a 2026-07-28 upstream that the request is cancelled. Messages after it wait meanwhile. If the time passes first, the process is stopped (`partial_write`) |
| A notification, or a client's answer to the upstream, that the process does not read within that time | `502`; if it had read a part, byward stops it as above. A client's answer is then lost: byward does not ask again, and the question counts as answered |
| A 2026-07-28 request whose `MCP-Protocol-Version`, `Mcp-Method` or `Mcp-Name` header is missing or does not match its body | `400` with `HeaderMismatch` (`-32020`): byward checks these for the server, which never sees headers |
| `subscriptions/listen` | Its stream carries the acknowledgement and the notifications the client asked for, under the client's own request id; it ends when the client closes it (the upstream gets `notifications/cancelled`), when the upstream answers it, when the upstream tears it down, or with a completion result (`"resultType":"complete"`, the client's id as `subscriptionId`) when byward ends it: its quiet process is stopped under a full cap ([limits](#4-limits)), or byward shuts down (the upstream gets `notifications/cancelled`) |
| A `subscriptions/listen` stream or a session's GET stream with nothing to send for 15 s | A comment line (`:`), which clients ignore, keeps it open through proxies that cut quiet connections: nginx `proxy_read_timeout` and an AWS ALB's idle timeout default to 60 s, Cloudflare's proxy read timeout to 125 s. If the comment cannot be written, the client is gone: a listen is cancelled on the upstream |
| `GET` or `DELETE` without a session | `405`: only a 2025-11-25 MCP session has them |
| A session that ended, or another user's | `404`; the client starts a new session |
| The upstream process crashes, exits or closes its stdout | Open requests, a `subscriptions/listen` too, get a JSON-RPC error (`-32603`, `upstream process exited`), later ones `404`. Within an MCP session, a message that was being written gets `502` if the process had a part of it, as it may have acted on it (since v0.11.0; before, `404`), and `404` if it had nothing; a 2026-07-28 request or an `initialize` gets `502` either way. The process is not restarted; one that closed stdout but keeps running is stopped after 5 s |
| The upstream process closes its stdin but keeps running | The next message to it fails: that request gets `404` within an MCP session (`502` if a part of it was written), or `502` for a 2026-07-28 request once byward knows the server speaks that era, and the process is stopped 5 s later (`reason` `stdin_closed`). An `initialize` gets `502` too, and the process is stopped the same way. See the [stop reasons](../reference/observability.md#stdio-upstream-stop-reasons). The slot is free for another of the user's upstream processes once the process has exited |
| The upstream asks the client something (sampling, elicitation, roots) while no stream is open | The proxy answers the upstream with a JSON-RPC error (`-32603`, `client not connected`) |
| A 2025-11-25 upstream sends a `ping` | In direct mode the client answers it, on the stream of a request in flight or the GET stream; byward answers it with an empty result when no stream is open, the stream is full or the client leaves before the ping is written. In a [gateway resource](gateway.md) byward always answers it, also while a call is parked for its user. Since v0.10.0 ([#1272](https://github.com/byward-dev/byward/issues/1272)); before, byward answered with an error, or a parked call's upstream got no answer |
| `DELETE` with the session | `204`; the process is stopped |
| An `MCP-Protocol-Version` header other than the version the upstream's `InitializeResult` negotiated for this MCP session, or the header repeated | `400` with a JSON-RPC error; no header at all, or an empty one, passes (2025-11-25 transports, Protocol Version Header) |

Messages the upstream sends during a request go out on that request's stream. A 2025-11-25 server's
question (elicitation, sampling, roots) doesn't say which request it belongs to: with several in flight it goes to
the oldest one with no unanswered question, so it can show under another call of the same user, and the
answer still reaches the right question ([known gaps](../security-posture.md#known-gaps)). Messages outside any
request go to the session's GET stream; a second GET replaces the first. Until a GET stream is open,
up to 256 notifications wait. Streams cannot be resumed (`Last-Event-ID` is ignored). With authentication, a
2025-11-25 client's GET stream starts with an event ID and ends when byward starts to refuse its token; the
client then opens another, which brings the notifications the first had not sent yet.

**A server must keep reading its stdin.** Since v0.11.0, byward's own messages to it are limited while it does not: answers to
its requests (such as a `ping`, or a question no client can take) until 1024 of them, or 1 MiB, wait, and at most 1024 cancellations. An answer of any size is still taken while less than that waits. A server that causes one more answer
than that without reading the answers is stopped (`reason` `stdin_unread`). Cancellations past the limit are dropped,
and byward logs `cancellation not sent: the upstream process does not read its stdin`, at most once a minute per
process; the process is never stopped for an unread cancellation, because its clients cause them. An answer or a cancellation waits at most 30 s and is then dropped, without a log line; an answer the server had read only a part of by then stops it (`partial_write`).

**A client must keep reading too.** byward holds a server's message in memory from its first byte until it is written
to the client, dropped or answered. Since v0.11.0 that is limited in bytes, beside the limits on the number of messages:

| Limit | Past it |
|---|---|
| 16 MiB waiting for the clients of one process | Its next notification is dropped (first the oldest of those that wait for a GET stream), and a request of its own gets the JSON-RPC error `client not connected`; byward logs either with `reason` `bytes_full`. An answer is never dropped. A message of any size is still taken while less than that waits |
| 48 MiB for all stdio processes together, what byward is still reading and its unread answers to them included | byward stops one process (`reason` `messages_full`): it takes the user whose processes hold the most, and of those the one that holds the most. That process's open requests get the answer for a process that exited, and a stream whose client isn't reading is cut off. A larger message, up to 64 MiB, gets through only while byward holds no other message of any stdio process, however small: keep answers under 48 MiB |

**Two large answers at the same time can stop a process, even when both clients read.** An answer counts until all of it
is written, so a 30 MiB and a 20 MiB answer at once are over 48 MiB: byward stops the process of the user who holds
more, here the one with 30 MiB, and the other answer arrives whole. You see this WARN line, with the process and the user key:

```
stdio messages over byward's memory limit: stopping the largest process of the user who holds the most
```

Its `reason` is `messages_full`, as is that of the `stopping upstream process` line after it. The user's client gets
an error for the call, or a stream that breaks off, and its next request starts a new process (a 2025-11-25 client first gets `404`, and then starts a
new session). If you see it:

- Have the server answer in smaller parts: pages, a narrower query, or a link to the data.
- Look for a client that leaves its stream open without reading it, if the user's answers are small.
- More memory for byward doesn't raise the limits. They are fixed, and chosen for the Helm chart's 512 MiB. What the
  server processes use themselves comes on top ([limits](#4-limits)).

The upstream's stderr is logged, one record per line, tagged with the upstream, the process ID and
the user key. Lines are cut at 8 KiB and rate-limited per process: 200 at once, then 20 a second, and byward logs how many it left out. byward's own lines about
what a process writes to its stdout, such as a dropped notification, have the same limit, counted apart (`upstream output lines suppressed`), and name at most 128 bytes of a method. Make sure your server never
writes credentials to stderr.

## 6. Container image

The byward image has no Node or Python. Build your own image from the runtime and copy the binary in
([ADR-0019](../adr/0019-packaging.md)):

```dockerfile
FROM node:26-slim
RUN npm install -g @modelcontextprotocol/server-everything@2.2.1
COPY --from=ghcr.io/byward-dev/byward:<version> /usr/local/bin/byward /usr/local/bin/byward
COPY --from=ghcr.io/byward-dev/byward:<version> --chown=node:node /var/lib/byward /var/lib/byward
USER node
ENTRYPOINT ["/usr/local/bin/byward", "--", "mcp-server-everything"]
```

```dockerfile
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin
RUN uv tool install mcp-server-time==2026.11.4
COPY --from=ghcr.io/byward-dev/byward:<version> /usr/local/bin/byward /usr/local/bin/byward
COPY --from=ghcr.io/byward-dev/byward:<version> --chown=65532:65532 /var/lib/byward /var/lib/byward
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/byward", "--", "mcp-server-time"]
```

`<version>` is the byward release you run, such as `v0.5.0`: a stdio upstream needs v0.1.0 or
later, and the On-Behalf-Of token socket (section 2) v0.2.0 or later. Pin both images by
digest in production. The repository's tested example is
[`docs/examples/stdio-node/Dockerfile`](../examples/stdio-node/Dockerfile).

## 7. Isolate processes from each other and from byward

On Linux with Landlock (5.13 or later, with `landlock` in the kernel's LSM list), byward starts each
upstream process confined ([ADR-0003](../adr/0003-upstream-kinds.md), amendment 2026-12-04). It
works in the shipped image unchanged: uid 65532, all capabilities dropped, the runtime's default
seccomp profile. A confined process reaches only:

| Paths | It may |
|---|---|
| `/usr`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/bin`, `/sbin`, `/etc`, `/proc`, `/opt` | read and execute |
| its own `{session_dir}` | read, write and execute |
| `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` | read and write |
| each path in `BYWARD_STDIO_ISOLATION_PATHS` | read and execute; with `:rw`, also write |

Everything else is denied, so the process cannot read another process's `{session_dir}`,
environment, file descriptors or memory (System V shared memory excepted, below), nor byward's keys,
store and secret files. A seccomp filter
refuses every change to a file's mode, owner, times and extended attributes with "operation not
permitted" (`EPERM`), the process's own files included (#1183). It also refuses changing another
process's limits, priority, scheduling, CPU affinity or I/O priority, byward's included (#1298). The network is not restricted. Every
process gets a `{session_dir}`, with `HOME` and `TMPDIR` inside it, so the env file may not set
`HOME` or `TMPDIR`.

**Install the server in the image.** An install changes file metadata, so a launcher that installs
the server at each start fails under isolation. Measured 2026-12-28 on Linux 7.0 (arm64):

| Server | Installed in the image, run directly | Installed at each start |
|---|---|---|
| server-filesystem 2.6.0, server-everything 2.5.1 (Node) | starts (`npm install -g`) | `npx -y` fails: `npm error code ECOMPROMISED`, "Lock compromised" |
| mcp-server-fetch, mcp-server-time (Python) | starts (`uv pip install`, or `uv tool install` as in [§6](#6-container-image)) | `uvx` fails: "Operation not permitted (os error 1)" |
| a go-sdk v1.9.1 server (Go) | starts (`go build`) | `go run pkg@version` starts, with `GOPATH` and `GOCACHE` in `HOME` |

Startup and `doctor` warn when an isolated command runs `npx` or `uvx`. An install at each start
also downloads the server again into every process's own `HOME`.

**What else the filter breaks.** A server gets the same error when it changes a mode or a time while it
runs, in `{session_dir}` too:

| Fails | Works |
|---|---|
| `git init`, `git clone` ("chmod on …/config.lock failed") | `git config --file`; reading a repository |
| `python -m venv`; `shutil.copy`, `copy2`, `copytree`; `os.chmod`, `os.utime` | `shutil.copyfile`; `pathlib.Path.touch` |
| Node's `fs.copyFile`, `fs.cp`, `fs.utimes`, `fs.chmod` | `fs.writeFile` with a `mode`, `fs.rename`, `fs.mkdtemp` |
| `cp -p`, `cp -a`, `tar -x`, `touch`, `chmod` | `cp`, `mkdir`, `mv`, `sed -i`, writes |

A process changes its own limits and priority only when it names itself as process 0, as `nice`, `ionice`,
`taskset`, `ulimit` and Python's `os.nice` do. By its own PID it is refused: `renice -p $$`,
`psutil.Process().nice(5)`, `os.setpriority(os.PRIO_PROCESS, os.getpid(), 5)`. The same goes for a child
named by its PID, and for a thread named by its ID: `pthread_setschedparam`, or starting a thread with its own
scheduling policy. `prlimit --pid $$ --nofile` and psutil's `rlimit` fail even when they only read a limit.

A server that binds its threads to CPUs names each thread by its ID, so that is refused too, with file
metadata allowed as well. With OpenMP (scikit-learn, for example) and `OMP_PROC_BIND`, `OMP_PLACES` or
`GOMP_CPU_AFFINITY` set, it can exit with `libgomp: Thread creation failed: Operation not permitted`: unset
them for that upstream. If it must bind its threads, the only way is `stdio-isolation` `off` for that upstream,
which gives up all of the isolation. onnxruntime works, but logs `pthread_setaffinity_np failed` for each
thread unless you set its `intra_op_num_threads`.

A 32-bit or x32 program is killed at its first system call. Fix the server first where you can: build
the venv or the clone in the image. If it must change file metadata while it runs, set
`BYWARD_STDIO_ISOLATION_FILE_METADATA=allow`, or `"stdio-isolation-file-metadata": "allow"` for that one
resource or gateway upstream in the resources file. Everything in the table's left column then works, and the process still
opens only the paths above and changes no other process's limits or priority. But it can change the mode and times of files it cannot open:

- byward's keys and secret files: readable to other users of the machine, or unreadable to byward, whose
  next start then fails;
- another user's `{session_dir}`, of any upstream.

Mount the keys and secret files read-only where you can: the change then fails with "read-only file
system". Where byward cannot write to the directory above the keys either, set
`BYWARD_STORE_COUNTER_FILE` to a path it can write ([Deploy](deploy.md)). Other upstreams stay refused. Startup and `doctor` warn while it is `allow`. It is refused with
`BYWARD_STDIO_ISOLATION=off`. On a host without Landlock, `auto` isolates nothing and the setting changes
nothing.

The filter needs the `seccomp` system call, which Docker's default profile allows. Where a container's
profile refuses it, no process can start, with file metadata allowed too: startup warns, `doctor`
fails, and `on` refuses to start.

**Shared memory and other IPC stay open.** Isolation does not cover System V shared memory, semaphores and
message queues, removing POSIX message queues, or kernel keyrings (#1340). A process can read and change another process's
System V shared memory, another user's included, and remove the rest. Docker's default seccomp profile refuses
the keyring calls. byward uses none of these. If a server does, give that upstream a container or a system
user of its own, with its own byward or as an HTTP upstream. That separates it from other upstreams, not
its own users from each other: don't let it keep one user's data there.

**Descendants outside the process group.** byward stops a process and the group it started it in, so a
descendant in a session of its own (`setsid`) or in another group, such as a child of a process that moved
there, outlives the stop of its process.
On Linux byward is a
child subreaper: such a descendant becomes byward's child when its parent ends, and byward's
shutdown kills it (#1183). Until the shutdown it keeps running. At the shutdown's deadline, or on a
second stop signal, byward tries for 100 ms and can miss one. A descendant that keeps starting a child
and exiting can outrun the shutdown, most likely where byward has a single CPU: the stop then takes the
shutdown's whole time, and the last ones still outlive byward. `descendants` in the log counts what was
killed or reaped, not what was left. byward never kills a child it had before it started its upstreams, such as a helper your entrypoint script starts before `exec byward`; it takes
a process handed to it later for an upstream's, so as PID 1 its stop also ends what a `docker exec`
leaves running. Run byward in a container, as PID 1 or under
the init `--init` adds, which exits with byward, or under systemd with `KillMode=mixed`
([Deploy](deploy.md)), so whatever remains ends with byward.

| `BYWARD_STDIO_ISOLATION` | Landlock available | Landlock unavailable |
|---|---|---|
| `auto` (default) | isolates | starts unconfined, with a warning at every start and a `doctor` failure |
| `on` | isolates; refuses to start when byward's keys, store, a secret file or its temporary directory sits under a path above | refuses to start, naming why |
| `off` | does not isolate; a warning at every start | the same |

**Servers that read files elsewhere.** These read nothing outside the paths above, as uid 65532
(measured before the seccomp filter, through `npx` and `uvx`; install them in the image now):
server-everything, server-memory, mcp-server-time, mcp-server-fetch, mcp-clickhouse,
mongodb-mcp-server, server-sequential-thinking, and github-mcp-server. Others need a path:

```sh
BYWARD_STDIO_ISOLATION_PATHS=/ms-playwright,/dev/shm:rw   # Playwright's browsers and shared memory
BYWARD_STDIO_ISOLATION_PATHS=/srv/data                    # the filesystem server's directory
```

A server that reads a file outside its paths fails with "permission denied" (`EACCES`) in its stderr
log. Add the directory it names. A `:rw` path is shared by every user's process; `{session_dir}`
stays the only place that is one process's own.

**Paths inside a `:rw` path.** byward refuses an extra path that is a `:rw` path of the same
upstream or inside one, under `auto` and `on`, such as `/srv/data:rw,/srv/data/models`: a process could replace `/srv/data/models` with
a symbolic link, and the next process would be allowed whatever it points to. The `:rw` path already
allows reading everything inside it, so drop the inner entry; to keep the inner directory read-only,
list it beside the writable one instead, for example `/srv/models,/srv/data:rw`. An extra path reached
through a link inside a `:rw` path is refused too: a process could point the link elsewhere. An entry counts
as inside when the `:rw` path holds it through another mount too, unless it is a mount point itself, which no
upstream process can replace. Each extra path,
and each directory `auto` adds for the command, is opened without following symbolic links: a
process start whose path has become a link fails, naming the path. Startup does not compare the
paths of different upstreams, so don't list one upstream's path, or a directory its command names,
inside another's `:rw` path: a process of the second could make every start of the first fail.

**The command itself.** At startup byward checks the command, and each argument that is an absolute
path to an existing file, such as `node /app/server.js`. Under `auto`, one outside every path above
has its directory allowed, read and execute, with a warning at every start and a `doctor` failure
naming it; list the directory in `BYWARD_STDIO_ISOLATION_PATHS` to accept it and silence them.
Under `on`, startup refuses. Files the server reads only once it runs are not checked.

**Code never under a `:rw` path.** byward refuses a command, or an argument that is code, of any
stdio upstream, one with isolation `off` included, inside any isolated upstream's `:rw` extra path,
another resource's included, such as
`node /srv/shared/tools/server.js` with `/srv/shared:rw`: one upstream process could rewrite the
file, and the next process, another user's, would run what it wrote. That includes code the `:rw` path holds through
another mount, such as `/app/server.js` with one volume at `/srv/shared` and its `app` directory at `/app`. An argument is code when it is
executable or ends in `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.py`, `.pyc`, `.pyz`, `.sh`, `.bash`, `.zsh`, `.rb`, `.pl`, `.php`, `.jar`, `.wasm`, `.dll`, `.tsx` or `.jsx`, in any case. An argument counts as a path when it is absolute, relative to byward's working
directory, which the process inherits (`node server.js`), or the value of a `--flag=value`
argument, absolute or relative (`--script=/srv/shared/x.js`, `--require=./hook.js`); a command
given as a relative path (`./server`) is read from the working directory too. A command whose path
has a `..` after a link is checked and run as the system reads it: the `..` steps up from where the
link leads. The refusal
names an argument by its position, the first after the program being argument 1, and the setting that
gives the command, never by its text, which can be a token. Any other file is data
and is allowed, such as `--db-path /srv/shared/app.db` for a server that writes its database, and
so is a directory argument, such as a filesystem server's root. Keep code on a read-only path, such
as `/opt/tools`, and `:rw` for data. byward cannot tell code from data in general, so it does not
catch a script with another name and no execute bit, a path inside an argument in another form
(`--script /srv/shared/x.js` is checked, `-s/srv/shared/x.js` and `--a=b=/srv/shared/x.js` are not), a module the server loads
once it runs, or a directory the program runs as code: `python /srv/shared/app` (its
`__main__.py`), `node /srv/shared/app` (its `package.json` main or `index.js`), `uv run --directory`,
`npm --prefix` or `dotnet run --project` pointing there. Don't keep any of those under a `:rw` path
either. The check reads the file at each start, so a process that makes a data
file executable there makes the next start refuse, naming the argument by its position. Don't run byward with its
working directory inside a `:rw` path: any argument naming an executable file there is refused, so a
process could create one and block the next start. `byward check --offline` and `doctor` read
relative paths against their own working directory: run them from the service's. The check reads the mode bits the file system reports, and
`noexec` does not clear them. If your share shows every file executable, as a CIFS mount of a server
without the Unix extensions does, the check refuses data arguments there: mount it with the bits
cleared (for CIFS, `file_mode=0660,dir_mode=0770`, see mount.cifs(8)) or keep data outside `:rw`.

**byward's own files.** byward refuses an extra path, or a command directory, that holds or sits
inside its keys, store, secret files or temporary directory. The secret files include each static
client's `client_secret_file` and, with `OTEL_TRACES_EXPORTER=otlp`, the trace exporter's client key
(`OTEL_EXPORTER_OTLP_CLIENT_KEY`, `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY`).

From v0.11, links and second names count too ([upgrading](upgrade.md#v011-stdio-isolation-refuses-more-paths-around-bywards-own-files)):

- A key file or store file that is a symbolic link counts where it leads, and so does any other of
  these paths. A Kubernetes Secret volume holds its files as links inside the volume, so it counts as
  the volume.
- A `:rw` path is also refused when it holds one of those links, a directory that one of these paths
  steps out of again with `..`, or a file every process may read but
  none may change: byward's own program, its TLS certificate, an upstream's CA file, and what
  `SSL_CERT_FILE` and `SSL_CERT_DIR` name, the files a certificate directory links to included. An
  upstream's client certificate is a secret file, as it holds the private key.
- Paths are compared by name and by identity on disk, so another spelling of a directory is
  recognised.
- A second mount of byward's own files counts too ([upgrading](upgrade.md#v011-a-second-mount-of-bywards-own-files-stops-startup)). byward reads the mount table
  (`/proc/self/mountinfo`) at startup, and refuses `/data` when the keys are mounted at `/keys` and
  again at `/data/keys`, or when the host's `/srv` is mounted at `/data` and `/srv/keys` at `/keys`.
  A part of byward's own directories counts as well, and so does a volume mounted inside one of them: with one
  at `/keys/part` and again at `/data`, `/data` is refused. The temporary directory is the exception: what was
  mounted inside it before byward started holds no session directory.
  A `:rw` path is also refused when it shows a directory above byward's own files through another mount, as
  with a volume at `/data`, its directory `app` also at `/app`, and the store on its own volume at
  `/app/conf/state`: a process could replace `/data/app/conf`, and the store with it.
  The message names the mount. Two separate directories of one volume, such as two Kubernetes
  `subPath` mounts, are fine. If byward can't read the table, it warns at every start.
- These second names are **not** recognised, so keep them out of the paths you list:
  - a hard link to one of byward's files, in a directory you list or under `/etc`, `/opt` or `/usr`;
  - a mount made after byward started;
  - the same files on what the kernel sees as another file system: a container's files reached through
    a mount of the host's image storage, or a network share mounted twice as two file systems. NFS (versions 3 and 4) and
    btrfs subvolumes were tried; SMB, CephFS and FUSE file systems were not.

Keep byward's keys, store, secret files and temporary directory out of `/etc`, `/opt` and
`/usr` too: a file there is readable by every process. Under `auto` byward then isolates anyway and
names the file at every start and in `doctor`; under `on` it refuses to start. Mount secrets under a
path such as `/run/secrets/byward/` ([Deploy](deploy.md)).

**What startup and `doctor` report.** The `stdio isolation` check passes with the Landlock ABI, and
the same line names the file metadata Landlock leaves open at every ABI. A
kernel below ABI 9 leaves gaps, each a warning at every start and in `doctor`, worded the same so a
log search finds it:

| ABI | Line |
|---|---|
| below 3 | an upstream process can truncate byward's files (Landlock ABI < 3) |
| below 6 | an upstream process can signal byward and other upstream processes, and connect to abstract Unix sockets (Landlock ABI < 6) |
| below 9 | an upstream process can connect to Unix sockets outside its rules (Landlock ABI < 9); token sockets still refuse other processes |

Hosts without Landlock include GKE before 1.37.1, RHEL 9.0 to 9.5, Cloud Run's first generation,
Docker Desktop before 4.60 and, likely, AWS Fargate. Ubuntu 22.04 nodes run ABI 1, and Amazon Linux
2023 on kernel 6.1 and Debian 12 run ABI 2. The full list is in the ADR.

On Docker Desktop, Landlock's allow rules don't take effect on bind-mounted host directories, so
an upstream process can't run or read anything there: put the command and the
`BYWARD_STDIO_ISOLATION_PATHS` entries on a named volume or in the image.

## Without authentication

With `--insecure-no-auth` ([ADR-0027](../adr/0027-insecure-no-auth.md)) **anyone who can reach the
proxy starts upstream processes**, bounded only by `BYWARD_STDIO_MAX_PROCESSES`, and every process
runs as the same anonymous user (`BYWARD_SUBJECT=anonymous`, `BYWARD_ISSUER=urn:byward:no-auth`).
Session IDs are not sealed. The proxy logs this as a warning at every start. Use it only to try
a server out on your own machine.
