# ADR-0029: stdio upstreams get downstream tokens from a token socket

- Status: Accepted; amended by ADR-0035
- Date: 2026-11-14
- Issue: #141 (PR #236), #181 (PR #283), #244 (PR #247), #307 (PR #312), #1289 and #1326; amends ADR-0017

## Context

Recorded after the fact. The design was first written as the ADR-0017 amendment "2026-11-08 (#141:
stdio upstreams)", which stays as written; this ADR records it as a decision of its own, with the
command and checks added since.

On-Behalf-Of (ADR-0017) gives an HTTP upstream its user's downstream token in a header on every
request. A stdio process gets its environment once, when it starts, and serves one user (ADR-0003),
so a token that expires within the hour cannot reach it that way. The 2026-11-07 settings note
therefore refused On-Behalf-Of with a stdio upstream.

Every upstream process, whatever its user, runs as byward's uid, so file permissions cannot keep one
user's process away from another's token. Issue #141 asked for the threat model first: another local
process must not obtain a user's token.

Delivery mechanisms tried on 2026-11-07 (ADR-0017, #141 amendment):

- An inherited file descriptor (fd 3) does not survive `npx`: npm's child process gets only the
  standard streams. `uvx` and `sh -c` keep it, but npx servers are the common case.
- A token file would be readable by every process of byward's uid, and would store the token,
  against ADR-0017 §4.
- The token in each request's `_meta` would reach byward's own logs whenever a server logs its
  requests to stderr.

Some stdio servers and SDKs take a command that prints a token (a credential command) rather than
code that calls a socket (#181).

## Decision

1. **A token socket per process.** With On-Behalf-Of on (`BYWARD_OBO_SCOPES`), each stdio process
   gets a Unix socket, `token.sock`, in its own session directory (`os.MkdirTemp`, so 0700; the
   socket 0600), named in `BYWARD_DOWNSTREAM_TOKEN_SOCKET` in the process's environment. The process
   writes one JSON object on one line (`{}`) and reads one line back: `{"access_token","expires_at"}`
   (RFC 3339, UTC), or `{"error"}` with `consent_required`, `interaction_required`,
   `sign_in_expired`, `no_user`, `unavailable`, `failed`, `refused` or `bad_request`. The socket
   answers within 40 s (the exchange takes at most 30 s).
   - 2026-12-30 (#1326): it answers up to 16 connections at once, and the next one waits. It served one at a
     time, so one that sent nothing kept the next one waiting for up to 40 s. The peers are still checked one by one
     (§4), which waits for nothing they send. A refused peer takes no such place: up to 4 of them at once are given
     1 s to send a request, and any more are refused without it. At most 4 refusals a second are logged, and as many
     `unavailable` answers (#1289, below); the next line of the kind says how many were not (`suppressed`).
   - 2026-12-30 (#1289): an accept that fails while the socket is open, as when byward is out of file
     descriptors, no longer ends it. byward warns, at most once a minute, and accepts again, after 5 ms and then twice as long
     each time, up to 1 s. When the accept works but the check of the peer (§4) finds no descriptor
     (`EMFILE`, `ENFILE`), the peer gets `unavailable` and no token, and the log says why; every other failed
     check refuses.
   - 2026-12-30 (#1326): a connection that was admitted but asks only after the socket is closed is `refused`.
2. **Which user, which grant.** The token is for the process's user, exchanged for the stored IdP
   token of the grant whose request the process served last, from the same cache as an HTTP
   upstream's. An app-only caller acts for no user: `no_user`. An expired, revoked or signed-out
   grant or stored IdP token: `sign_in_expired`; byward never refreshes IdP tokens outside a
   request, and the client's next request renews it.
   _Amended by ADR-0035:_ with several resources, the socket answers only its own resource's
   downstream token.
3. **The same check before every request.** byward gets the token before a request reaches the
   process, as for an HTTP upstream. A refusal is answered in the proxy's name (ADR-0025 shapes,
   ADR-0017 2026-11-07) and never starts or reaches a process. A refusal on the socket by the IdP
   is recorded like one on a request: the `downstream_token_refused` audit event, the metric, the
   error log with the admin-consent URL.
4. **Who may ask: the spawned process and its descendants only.**
   - The peer's uid must be byward's (`SO_PEERCRED`; `LOCAL_PEERCRED` on macOS).
   - Its parent chain must reach the spawned process within 64 steps (`/proc/<pid>/stat`;
     `kern.proc.pid` on macOS).
   - On Linux 6.5 and later the peer is pinned with `SO_PEERPIDFD`, and its pidfd's `fdinfo` is
     read again after the walk: a peer that has exited shows `Pid: -1` and is refused. Only
     `ENOPROTOOPT` (an older kernel) goes unpinned; any other error refuses.
   - 2026-12-29 (#1176): once the walk has reached the spawned process, each parent link is read again,
     from that process down to the peer, and a changed one refuses. The pidfd pins only the peer: until
     then, on every kernel, an ancestor that exited during the walk, with its PID reused inside the
     upstream's tree, passed. On Linux a process gets a new parent before its old parent's PID is free,
     and one older than itself, so a link that still holds shows that its parent had not exited. A pidfd
     for each ancestor was not needed. On macOS, for development only, that order is not established: the
     second read narrows the race there and is not shown to close it.
   - 2026-12-29 (#1269): last, the spawned process must not have been reaped. The socket closes only after
     the reap, and from the reap on that process's PID could be another process's, which passed. Closing it
     before would not be enough: a connection already accepted is checked after it. byward asks the
     `os.Process` it started, with signal 0, and `os.ErrProcessDone` refuses. A pidfd of byward's own was
     built first and dropped: the `os` package has one already, and is right without one too. Checked in the
     source of Go 1.27.5:
     - With a pidfd, the signal goes through it, and fails with `ESRCH` once the process is reaped.
     - Without one (before Linux 5.4, or where one of the calls fails, as under a seccomp profile), `Wait`
       waits until the process has exited, marks it done, waits for signals under way, and only then
       reaps it. Go's documentation does not promise that order. It needs `waitid`: where that call is
       missing (`ENOSYS`), the process is marked done just after the reap, as on macOS. The tests fail if
       a reaped process is no longer known as done, with and without pidfds; none can see the order
       itself.
     - It holds because only `cmd.Wait` reaps the process: the reaper of orphans (#1183) leaves every
       upstream process alone.
     - macOS has neither a pidfd nor that wait: the process is marked done just after the reap, which
       leaves a gap of that length, for development only.
   - Any other peer gets `refused`, logged with its process ID. Its request is read (at most 1 s
     and 64 KiB) before the answer, so its write does not fail with a broken pipe (#244), unless 4 others
     are being read. Both limits are in §1.
5. **`byward downstream-token [--json]`** is the credential command (#181). It reads only
   `BYWARD_DOWNSTREAM_TOKEN_SOCKET`, loads no configuration and logs nothing. It prints the token
   alone on stdout (with `--json`, the token and `expires_at`); on an error answer, the code alone on
   stderr and exit 1; an unset variable or wrong arguments exit 2 without asking the socket. It
   passes the ancestry check because the server starts it. The whole call is bounded at 90 s.
6. **The socket path must fit.** A socket path is at most 107 bytes on Linux and 103 on macOS. With
   On-Behalf-Of, startup, `check --offline` and `doctor` refuse a temporary directory whose longest
   session socket path would not fit, naming `TMPDIR` (#312).
7. **The host's ptrace setting is a warning, not a refusal.** With `kernel.yama.ptrace_scope` 0 or
   no Yama, one process can read another of the same uid's memory, and the token it holds. byward
   warns at startup, in `check` and in `doctor`; the operator may isolate processes by other means.
   - 2026-12-05 (#182): only where Landlock does not isolate the processes. A process confined by
     Landlock cannot attach to one outside its own domain, and each process has a domain of its own.
8. `BYWARD_OBO_HEADER` has no effect with a stdio upstream; setting it refuses to start.

## Consequences

- An upstream author changes one thing: read the token from the socket (or run
  `byward downstream-token`) when calling the downstream API, and ask again before `expires_at`. A
  server that reads only a static environment variable cannot get a token that expires within the
  hour without a restart.
- Older Linux kernels (before 6.5) and macOS leave a narrow race for the peer itself: one that hands its connection to
  another process and exits, with its PID reused inside the upstream's tree before the check, would
  pass. On macOS, `LOCAL_PEERPID` names the last process to use the peer's socket, so a connection
  handed on is checked against its new holder. macOS is for development only.
- Per-user isolation of upstream processes (a uid or sandbox per user) is not built: #182, open.
- A long `TMPDIR` that worked without On-Behalf-Of now refuses to start once it is turned on.

## Considered options

- An inherited file descriptor, a token file, and the token in `_meta`: rejected, see Context.
- Refuse to start when `ptrace_scope` is 0: Debian's kernel default, and the operator may isolate
  processes another way.
- No credential command: servers that take only a command would need a wrapper of their own.
