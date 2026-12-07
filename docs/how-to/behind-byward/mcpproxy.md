# mcpproxy-go behind byward

> Verified on 2026-12-04 with mcpproxy-go 0.76.0 (released 2026-11-29, the latest release),
> Keycloak 26.8.2 and byward built from `main`, as described in
> [How this was verified](#how-this-was-verified). Two small test MCP servers stood behind
> mcpproxy. Not run: another IdP, real third-party MCP servers, stdio servers inside mcpproxy, and
> mcpproxy on a loopback listener beside byward.
>
> On this page, **(run)** marks a result seen in that run, **(source)** something read in
> mcpproxy-go's v0.76.0 code or docs, and **(not run)** a claim nobody checked here.

[mcpproxy-go](https://github.com/smart-mcp-proxy/mcpproxy-go) (MIT) collects many MCP servers
behind one endpoint. A client sees a few tools of its own instead of every server's:
- `retrieve_tools` finds tools by a search (BM25);
- `call_tool_read`, `call_tool_write` and `call_tool_destructive` call them;
- new servers and changed tools are held in quarantine.

It has no sign-in of its own for MCP clients outside the machine: its `/mcp` takes an API key or an
agent token (`mcp_agt_…`).

byward adds the users, in front of mcpproxy:
- every user signs in through your IdP, approves the client and passes the
  [access gate](../access-gate.md);
- byward's audit records who sent each request;
- mcpproxy accepts only byward, which holds the one agent token.

```text
MCP client ──► byward ──► mcpproxy ──► MCP server 1
  (sign-in, gate, audit)   (search,    ──► MCP server 2
                            quarantine)
```

> **mcpproxy sees one caller.** Every user reaches it with the same agent token, so its scopes,
> rate limits and activity log apply to byward as a whole: each row of its activity log names the
> token (`agent_name: byward`), never the user **(run)**. The record per user is byward's audit
> (`mcp_request_handled`, with the user key and the client) **(run)**. To give an upstream server
> the user too, forward byward's identity assertion through mcpproxy
> ([step 4](#4-optional-tell-upstream-servers-who-the-user-is)).

## When this setup is useful

- **Useful when:** many MCP servers' tools should sit behind one endpoint, with tool search
  (`retrieve_tools`), quarantine of new servers and changed tools, and tool tiers (`call_tool_read`,
  `call_tool_write`, `call_tool_destructive`), and the servers need no token of the user's own.
- **Not the best fit when:**
  - **One MCP server:** put it behind byward alone; there are no other servers' tools to search
    or collect.
  - **Each server needs the user's own token:** mcpproxy keeps one shared session per upstream
    server. It forwards a client header only with `tools/call`, and never forwards `Authorization`
    ([step 3](#3-configure-byward), [step 4](#4-optional-tell-upstream-servers-who-the-user-is)).
    Use [agentgateway behind byward](agentgateway.md) instead: it exchanges a token per server.
- **What it costs:**
  - a second service to run and secure, reachable only by byward ([step 1](#1-run-mcpproxy-where-only-byward-reaches-it));
  - an agent token to replace before it expires ([step 2](#2-create-the-agent-token));
  - one caller at mcpproxy: its activity log names byward, never the user (above).

## 1. Run mcpproxy where only byward reaches it

```json
{
  "listen": "0.0.0.0:8080",
  "require_mcp_auth": true,
  "enable_socket": false,
  "mcpServers": [
    {"name": "notes", "url": "http://notes:8000/mcp", "protocol": "streamable-http", "enabled": true, "quarantined": false},
    {"name": "calc", "url": "http://calc:8000/mcp", "protocol": "streamable-http", "enabled": true, "quarantined": false}
  ],
  "profiles": [
    {"name": "byward", "servers": ["notes", "calc"], "management_tools": false, "code_execution": false}
  ]
}
```

- **`require_mcp_auth: true`.** mcpproxy's default is `false`, and then a request with no token
  is served as an anonymous administrator (source: `mcpAuthMiddleware`, `internal/server/server.go`).
  With it on, a request without a valid key or token gets 401 **(run)**.
- **Reachable only by byward.** Put mcpproxy on a network only byward shares, and publish no
  port. In the run it listened on `0.0.0.0:8080` inside a Docker network, with no host port
  **(run)**. The agent token is the only check on that network: anyone else who reaches mcpproxy
  with it is byward.
- **`enable_socket: false`.** mcpproxy's docs say to set this "on headless installs": a caller on
  the socket is trusted without the API key (source: `docs/configuration/config-file.md`).
- **`"quarantined": false`.** mcpproxy holds a server first seen in its config file for review
  unless the entry says this (source: `docs/features/security-quarantine.md`). Approve your own
  servers this way, or through its review flow.
- **A profile for byward's token** (next step). Without one, the token sees mcpproxy's management
  tools `upstream_servers` and `quarantine_security` and its `code_execution` tool. As user A, the
  run listed every upstream server with `upstream_servers` **(run)**. mcpproxy refused `add`:
  "Agent tokens cannot perform 'add' operations on upstream servers" **(run)**. With the profile
  above, none of the three tools is listed **(run)**.
  - The profile sets no `max_tier`. Under a `read` or `write` cap, mcpproxy blocks every tool with no
    tier annotation unless the profile classifies it ("blocked by profile: notes:add_note has no
    tier annotation") **(run)**. To cap, list your servers' tools in `tools.classify`.
- **Telemetry.** mcpproxy sends an anonymous daily heartbeat unless it is turned off, for example
  with `MCPPROXY_TELEMETRY=false` (source: `docs/features/telemetry.md`; **not run**).

## 2. Create the agent token

```sh
mcpproxy token create --name byward --profile byward --expires 90d
(umask 077; printf 'Bearer %s\n' '<the mcp_agt_… token>' > upstream-credential)
```

- The token is shown once. byward sends the whole line, `Bearer <token>`, as its
  [upstream credential](../upstream-credential.md).
- **Expiry:** `--expires` defaults to 30 days. When the token expires or is revoked, every user's
  request gets mcpproxy's 401. byward answers the client "The upstream MCP server rejected the
  proxy's credentials; ask your operator." and logs `upstream refused the request` **(run)**,
  so alert on that line. To rotate, create a new token, replace the file and restart byward.

## 3. Configure byward

```sh
BYWARD_UPSTREAM_URL=http://mcpproxy:8080/mcp
BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/upstream-credential   # holds: Bearer mcp_agt_…
BYWARD_ASSERTION_HEADER=X-Byward-Assertion
```

The agent token and byward's identity assertion both default to `Authorization`, so one of them
must move. Both choices work **(run)**:

| | `Authorization` | Other header | Works because |
|---|---|---|---|
| **Use this** | `Bearer mcp_agt_…` | `X-Byward-Assertion`: the assertion | mcpproxy reads the token from `Authorization: Bearer` (source: `ExtractToken`, `internal/httpapi/server.go`) and ignores the other header. mcpproxy can forward that header to an upstream server ([step 4](#4-optional-tell-upstream-servers-who-the-user-is)). |
| Also works | the assertion | `X-API-Key: mcp_agt_…` (`BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-API-Key`, file holds the bare token) | mcpproxy reads `X-API-Key` before `Authorization` (source: `ExtractToken`), so it never looks at the assertion. It relies on that order, and the assertion can never reach an upstream server: mcpproxy never forwards `Authorization` (source: its `forward_headers` deny list). |

byward removes a client's own copies of both headers before setting its own
([upstream credential](../upstream-credential.md#what-byward-guarantees)), so a client can neither
send the token nor forge the assertion.

Set the [access gate](../access-gate.md) as for any upstream. A user it denies gets byward's "You
don't have access to this server" page and no token, so none of their requests reaches mcpproxy
**(run)**.

## 4. Optional: tell upstream servers who the user is

mcpproxy can copy named client headers to an upstream server on each `tools/call`
(`forward_headers`, streamable HTTP upstreams only; source: `docs/configuration/upstream-servers.md`):

```json
{"name": "notes", "url": "http://notes:8000/mcp", "protocol": "streamable-http", "enabled": true,
 "quarantined": false, "forward_headers": ["X-Byward-Assertion"]}
```

- The notes server then received `X-Byward-Assertion` with the signed-in user's `sub` **(run)**.
  Before `forward_headers` was set, it received no identity header, no `Authorization` and no
  `X-API-Key` **(run)**: mcpproxy passes on neither byward's token nor its assertion by itself. mcpproxy's own log held no JWT **(run)**.
- mcpproxy's docs warn that forwarded values are "unverified client assertions". The identity
  assertion is signed by byward, so an upstream server can verify it
  ([identity assertion](../identity-assertion.md)). It must accept:
  - `aud` = byward's upstream URL, which is mcpproxy's address, not its own: `http://mcpproxy:8080/mcp`
    in the run **(run)**;
  - `iss` = byward's issuer **(run)**;
  - a lifetime of 60 s **(run)**.
  No upstream server in the run verified the signature **(not run)**.
- It is sent only with `tools/call`, never with `initialize`, `tools/list` or mcpproxy's own
  background calls, since mcpproxy keeps one shared session per upstream server (source: the same
  page). An upstream server can therefore know the user per call, not per session.

## How this was verified

On 2026-12-04, on one machine:

| Part | Version | How it ran |
|---|---|---|
| mcpproxy-go | 0.76.0, `mcpproxy-0.76.0-linux-arm64.tar.gz`, SHA-256 checked against the release's `checksums.txt` | Docker (`debian:trixie-slim`), the config above, no host port |
| Two MCP servers, `notes` and `calc` | Python `mcp` 1.30.0 (FastMCP, streamable HTTP) | Docker, same network |
| Keycloak | 26.8.2 | Docker, `start-dev` with https on a test CA |
| byward | `main` (3c2309c9) | Docker, same network, with `--dev` (public URL `http://localhost:…/mcp`) and `BYWARD_GATE_ROLES=grafana-editor` |

A scripted MCP client (Python `mcp` 1.30.0) registered with byward, signed in through byward's
consent page and Keycloak's login, and called tools through byward. User A had the gate's role;
user B did not.

1. **Both header choices of step 3:** A's session reached mcpproxy-go (`initialize` answered by
   `mcpproxy-go`).
   - `retrieve_tools` found the tool searched for. For "multiply two numbers" it returned
     `calc:multiply` with `call_with: call_tool_read`; for "convert celsius" it returned the
     converter, which answered 212 for 100.
   - `call_tool_read` `calc:multiply` {6, 7} returned 42.
   - `call_tool_write` `notes:add_note` saved a note, and `notes:list_notes` returned it.
   - Without `forward_headers`, the notes server received no identity header, no `Authorization`
     and no `X-API-Key`.
2. **User B:** denied by the gate. byward's audit recorded `access_denied`, reason `role`.
   mcpproxy logged nothing during B's attempt.
3. **Straight to mcpproxy from the same network, without byward**, each got 401:
   - no credential: "Authentication required. Provide an API key or agent token.";
   - a made-up bearer JWT: "Invalid authentication token";
   - a made-up agent token: "Agent token invalid: token not found".
4. **The token's reach:**
   - Without a profile, `upstream_servers` `list` worked for A, and `add` was refused.
   - With the profile of step 1, the tool list had no management tools and no `code_execution`.
   - Adding `max_tier: write` blocked the unannotated tools until they were classified.
5. **Forwarding** (step 4): the notes server got `X-Byward-Assertion` with A's `sub`,
   `aud` `http://mcpproxy:8080/mcp`, and `iss` byward's issuer, valid for 60 s.
6. **mcpproxy's activity log** named `agent_name: byward` for every call. byward's audit recorded
   `mcp_request_handled` for each request, with A's user key.
7. **Revoked token** (`mcpproxy token revoke`): the next request got byward's "rejected the proxy's
   credentials" answer, and byward logged the 401.
