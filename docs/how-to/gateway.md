# Serve several MCP servers as one (gateway mode)

Since v0.9.0; v0.9 called it a preview ([upgrade guide](upgrade.md#v09-gateway-mode-one-gateway-at-the-same-url)).
How to put several MCP servers behind one byward URL, as one MCP server: one sign-in, one consent, one
list of tools, prompts and resources. Background: [ADR-0036](../adr/0036-resource-modes.md). Terms:
[CONTEXT.md](../../CONTEXT.md) (**gateway mode**, **direct mode**).

**Real clients:** only Claude Code has used gateway mode so far: 2.1.311 on v0.10.0-rc.2, on 2027-01-01,
with Microsoft Entra ID and two HTTP upstreams, one for each MCP version below. It signed in once, called
tools of both, answered a form question from each, picked up a new tool by itself, and kept working while
one upstream was down. Claude.ai, VS Code and the other [clients](connect-a-client.md) have not been run
with it.

## What gateway mode serves

- **2026-07-28 and 2025-11-25 clients.** A 2025-11-25 client initializes and gets a session of the
  gateway resource's own, sealed and bound to the caller and the resource. It opens at any replica;
  without authentication, only at the replica that issued it, and not after a restart. A session
  lasts as long as a grant (`BYWARD_REFRESH_TOKEN_LIFETIME`), or 24 hours without authentication. An
  expired session, one of another caller or of another resource, or one tampered with gets `404`, and
  the client initializes again. For a 2025-11-25 client:
  - its `initialize` answer declares tools, prompts and resources, each with `listChanged`, and no
    resource subscriptions;
  - its session's `GET` stream carries `notifications/tools/list_changed`, and its prompts and
    resources counterparts, for its caller's lists, at whichever replica it opens; a `GET` without a
    valid session, and a `DELETE`, get `405`;
  - an upstream's answer that asks the client for input, or refuses the request because the client
    can't give any (`-32021`), becomes a tool result with `isError`, or `-32603` for a prompt or
    resource; so does, for a tool, a refusal because the call lacks `Mcp-Param-*` headers (`-32020`).

  For a 2026-07-28 client:
  - its `server/discover` answer declares tools, prompts and resources, each with `listChanged`, and
    no resource subscriptions;
  - a `subscriptions/listen` is acknowledged with the list kinds it asks for of `toolsListChanged`,
    `promptsListChanged` and `resourcesListChanged`, never `resourceSubscriptions`, and then carries
    `notifications/tools/list_changed`, and its prompts and resources counterparts, for its caller's
    lists, each naming the listen's id as its `subscriptionId`. A filter that is not an object, or a
    list key that is not `true` or `false`, gets `-32602`. The listen ends when the client closes it,
    or with its completion result (`"resultType":"complete"`) once a new
    request with the caller's token would be refused for its age (30 s after it expires, or 29 h after an app-only token's issue), once it is
    revoked (checked at each change and each 15 s keep-alive), or at shutdown. A 2025-11-25 session's
    `GET` stream ends then too ([what that means for a Go SDK client](#known-gaps));
  - a 2025-11-25 client's `subscriptions/listen` gets `-32601`: its session's `GET` stream listens;
  - a 2026-07-28 upstream's answer that asks the client for input (`input_required`) reaches the
    client as the upstream gave it, and the client's retry, at any replica, reaches the upstream with
    the upstream's `requestState` untouched. A `requestState` that starts with `byw_rs_`, as that of
    another byward's gateway resource does, reaches the client inside one of this gateway's: the retry
    must then come from the same caller, for the same tool, prompt or resource, within 10 minutes.
    Without authentication, it must also reach the replica that gave the state. The retry needs the
    upstream's list, as any call does: if that list has expired and can't be fetched again, the answer
    doesn't reach the upstream, and the client is told to try again later.
- **2026-07-28 and 2025-11-25 HTTP upstreams,** to clients of either version. byward asks each
  upstream `server/discover` before its first request and keeps the answer for 10 minutes, for every
  caller (a [stdio upstream's](stdio-upstream.md) is kept for each caller, as a process serves one user). An
  upstream that gives no verdict (no answer, an unreadable one, or an HTTP status other than `200`,
  `400`, `404` or `405`, such as a `5xx`, `401`, `403` or `429`) is unavailable for that request,
  and the next one asks again. byward asks without the client's query, so an upstream that answers
  `401` or `403` without a key there stays unavailable: have it take the key in a header, and
  configure that as its [upstream credential](upstream-credential.md). Requests that arrive while
  byward asks wait for its answer. An upstream taken for 2025-11-25 whose `initialize` is answered as a 2026-07-28 server would is asked
  again at the next request, then at most once every 30 seconds, and the request it answered so is
  sent as 2026-07-28 instead. A 2025-11-25 client's sessions with the 2025-11-25 upstreams are
  opened at its `initialize`, all at once within 10 seconds, and sealed into its own session, so any
  replica serves them without opening another. Each is bound to its upstream's name and URL: once an
  upstream is pointed at another URL, its sealed session is never sent there. No replica sends such
  a session a `DELETE` (see [Known gaps](#known-gaps)). Otherwise a 2025-11-25 upstream is spoken to
  in a session of the caller's own, held in memory at the replica and never given to the client:
  for a 2026-07-28 client, for an upstream that had not answered by then, one whose session ID is
  over 256 characters or not visible ASCII, or one that ended the sealed session. That session is
  ended with a `DELETE` once it has gone unused for 10 minutes (where byward holds no `GET` stream in
  it, below, at the next request to that upstream), when it is the least recently used of 1000, and at shutdown. Such an upstream is
  offered no roots or sampling, and elicitation only for a client that declares it: a 2026-07-28
  client's call parks, and a 2025-11-25 client gets it passed on in a sealed session (both below).
  An `elicitation/create` it was not offered gets `-32602`, and a `ping` its empty result (a stdio
  upstream's at any time, also while a call is parked). Each replica that holds or adopts a session with a 2025-11-25
  upstream tries to hold a `GET` stream in it, as the caller, to hear its `list_changed`, unless the
  upstream answers the `GET` with `405` or `404`, or is stdio: there the `GET` would keep the
  process from eviction while the session lasts (ADR-0036 §14 as amended). The upstream lets one replica at a time hold it: the
  others get `409`, counted in `byward_gateway_listener_contended_total`, and ask again every 30 s,
  so one of them takes over when the holder stops. A `GET` that fails, one refused with `401` or `403`
  or for want of a downstream token among them, is asked again after 1 s, then up to 30 s apart. The stream ends when the session goes unused for
  10 minutes, at shutdown, or once the caller's token is refused for its age or, within 15 s (from v0.11; before, only at the
  session's 10 minutes), is revoked. A request the
  upstream sends on that stream is answered in the session: a `ping` with its empty result, an
  `elicitation/create` with `-32602`, since no call waits on that stream to route it to, and any other
  request with `-32601`.
- **A 2026-07-28 upstream's list changes, heard through a listen.** While a caller has a client
  stream open at a replica, a 2025-11-25 session's `GET` stream or a `subscriptions/listen`, that
  replica holds one `subscriptions/listen` of its own, as the caller, to each 2026-07-28 HTTP upstream
  that serves the caller: one per caller and upstream, however many streams the caller opens. It
  asks for every list kind, with byward's own `_meta`, and counts against the upstream's stream cap.
  It ends with the caller's last stream there or at shutdown. It carries the token of a stream that
  was open when it was opened, one that had not expired or been revoked. It goes on with that token
  after that stream closes, as long as another of the caller's streams is open, and ends within 15 s
  of the token being refused for its age or revoked; the next one carries another stream's, so one client's
  revoked grant does not cut off another client of the same user. While no such token is left, no
  listen is open. One the upstream ends or fails is opened again after 1 second, then twice as long
  each time, up to 30 seconds. A token is passed over for at least 30 seconds when byward answers
  its request itself: it can get no downstream token for the user, or the upstream answers `401` or
  `403`, or not in time. Another of the caller's streams' tokens is then used, if there is one;
  while there is none, one that joins is tried at once. An upstream that answers a caller's listen
  `404`, `405` or `-32601` is not asked again for that caller for 10 minutes, and its changes reach
  that caller when its lists expire; other callers' listens go on. Both waits last while the caller
  has a stream open: when its last one has closed, its next one is asked for at once. An upstream
  that byward takes for 2025-11-25, as a router's brief `404` to the era probe makes it do, is asked
  for no caller's listen for up to 10 minutes. After that it is asked again, for the streams still
  open. A change the upstream makes while no listen is open is not announced when one opens again:
  the client sees it once its list expires. Each replica with a stream of the caller holds its own,
  so a change may reach a stream on another replica twice.
- **A 2025-11-25 upstream's elicitation, passed to a 2025-11-25 client.** In a sealed session, the
  upstream is offered elicitation as the client declared it (`form`, `url`), and never roots or
  sampling. An `elicitation/create` it sends during a call reaches the client on that call's event
  stream, its ID rewritten as `<upstream>.<the original ID in base64url>`. The client's answer,
  posted to any replica, goes into the sealed session with the original ID: byward answers `202`
  once the upstream takes it, and `502` when it does not. An answer whose ID names no upstream of the
  session, or one that no longer serves the caller, gets `400`, and goes nowhere. The upstream's request gets `-32602` instead when the client
  declared no elicitation, or not the request's mode, its call did not accept `text/event-stream`, or the session is the
  replica's own; see [Known gaps](#known-gaps). A call waiting on the client's answer counts toward
  the caller's cap of waiting calls on the upstream, as a parked call does: past it, the upstream's
  request gets `-32602` and the call goes on. Notifications the upstream sends during a call are
  not passed on.
  A call the client gives up on is cancelled at the upstream with `notifications/cancelled`.
- **Parked calls.** When a 2025-11-25 upstream asks a question during a call, and the 2026-07-28
  client declared form elicitation, the call waits up to 10 minutes for the client's answer, which
  the client sends with the `requestState` it got. The answer may reach any replica: on PostgreSQL,
  one that does not hold the call hands it over through the store
  ([parked gateway calls](postgres.md#parked-gateway-calls)).
- **List changes on every replica.** A change one replica hears, from a 2025-11-25 upstream or from
  a 2026-07-28 upstream (above), or from a left-out upstream that answers again, reaches the
  caller's 2025-11-25 sessions and 2026-07-28 listens on every replica within a few seconds, through
  the store. An upstream that sends many changes has them combined: the first is told at once, and
  those that follow are told together at least 1 second later, once per caller and kind. Streams on
  the replica that heard a change don't wait for the store. The other replicas hear of it once it is
  written, one write at a time per upstream, so with many callers connected and a slow store the
  last caller's other replicas wait for the writes before it. Without authentication there is no
  store, so a change reaches only the replica that heard it. A stdio upstream's change is not heard:
  a client's list of it is fetched anew when it expires.
- **Its own streams capped:** at most 256 open at once per gateway resource and process, a session's
  `GET` stream or a `subscriptions/listen`, beside each upstream's own caps
  ([rate limits](../reference/rate-limits.md#mcp-in-flight-caps)).
- **A left-out upstream's list retried in the background,** after 1 second, then twice as long each
  time, up to 30 seconds, until it answers, no caller has found it out for a minute, or the caller it
  lists for has an expired or revoked token.
- **Tools, prompts and resources, merged** under prefixed names, each call routed to its own upstream.
- **Tool permissions per caller set:** `callers` and an upstream's `tools`, `prompts` and `resources`
  rules ([settings reference](../reference/settings.md#resources-file)), and `byward check --offline`
  showing who may reach which tool ([step 6](#6-see-who-can-reach-which-tool)).
- **Tool groups** (a preview of the draft "Progressive Disclosure via Groups" extension, which is not
  merged into MCP yet: this may change when the draft does), with `"merged-addons": ["groups"]` on
  the gateway resource. See [What clients see](#3-what-clients-see).
- **Each upstream's own settings:** URL, credential (from a file or a variable), header strips, mTLS,
  identity assertion and its claims, and downstream tokens: the HTTP upstream's keys marked
  *upstream* in the [settings reference](../reference/settings.md#resources-file).
- **App-only callers** by caller set: a resource's `gate-app-callers` names the sets of apps it
  admits, and an upstream that needs On-Behalf-Of is left out of their lists and calls
  ([app-only tokens](app-tokens.md#beside-a-resources-file)).
- **stdio upstreams,** each with its own `upstream-command`, environment file, timeouts and
  isolation; `stdio-max-processes-per-resource` is the resource's key and caps the processes of all
  its stdio upstreams together. A user's list starts a process of each, so a resource's stdio
  upstreams may not outnumber `BYWARD_STDIO_MAX_PROCESSES_PER_USER` or that cap. A 2025-11-25
  client's sessions with stdio upstreams are never sealed into its own, as a stdio upstream's
  processes live on the replica that started them. A stdio upstream's `list_changed` is not heard,
  since a `GET` in its session would keep the process from eviction; it reaches clients when their
  list expires
  ([stdio upstreams in a gateway resource](several-resources.md#stdio-upstreams-in-a-gateway-resource)).

**Planned, not built:** each item names its issue; none is a promise of behaviour until it merges.

| Planned | Issue |
|---|---|
| The search view (`tools-view: search`) | [#981](https://github.com/byward-dev/byward/issues/981) |

## 1. Write the resources file

A resource with `upstreams` is in gateway mode. Start from `byward init resources`
([commands](../reference/commands.md#byward-init-resources)), or from the shape 3 example,
[3-one-gateway.jsonc](../examples/shapes/3-one-gateway.jsonc):

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/byward-dev/byward/main/docs/reference/resources-file.schema.json",
  "resources": [
    {"name": "tools", "path": "/mcp", "resource-name": "Tools", "scope": "tools",
     "upstreams": [
       {"name": "weather", "upstream-url": "http://weather:9000/mcp",
        "upstream-credential-env": "WEATHER_API_KEY", "upstream-credential-header": "X-Api-Key"},
       {"name": "files", "upstream-url": "http://files:9000/mcp", "assertion-claims": ["email"]},
     ]},
  ],
}
```

- **The resource keeps the resource's keys** (such as `name`, `path`, `scope`, `resource-name`,
  `resource-documentation`, `scope-description` and the `gate-*` rules); **each upstream has its own `name` and the upstream's keys.** A key at the other
  level is refused at startup, and names the level it belongs to.
- **An upstream's `name`** is 1 to 64 characters `a`–`z`, `0`–`9` and single hyphens, none first or
  last, not shaped like a secret, and unique in its resource. It is the prefix of everything the upstream serves.
- **1 to 32 upstreams** per gateway resource, each with `upstream-url` (HTTP) or `upstream-command`
  (stdio).
- **Secrets come from a file or a variable,** exactly one per secret, never the secret itself:
  `upstream-credential-file`, a path relative to the resources file's directory or absolute, or
  `upstream-credential-env`, the name of a variable byward reads.
- **mTLS to an upstream:** `upstream-tls-client-cert-file` and `upstream-tls-ca-file`, per upstream
  ([mTLS to the upstream](upstream-mtls.md)).
- **Comments and trailing commas are allowed,** and `$schema` points an editor at the
  [generated schema](../reference/resources-file.schema.json); byward does not read it.

The other shapes have examples beside it, each loaded by a test as startup loads it:
[one server](../examples/shapes/1-one-server.env),
[several resources](../examples/shapes/2-several-resources.jsonc),
[resources of either mode](../examples/shapes/4-mixed.jsonc) and
[groups by team](../examples/shapes/5-groups-by-team.jsonc) ([guide](#group-servers-by-team)).

## 2. Point byward at it

```sh
BYWARD_PUBLIC_URL=https://mcp.example.com          # the origin only: the resource has its path
BYWARD_RESOURCES_FILE=/etc/byward/resources.json   # an absolute path
WEATHER_API_KEY=...                                # the variable the file names
```

Gateway mode needs the resources file: there is no gateway in the flat settings. Everything
[several resources](several-resources.md#2-point-byward-at-it) says about the file applies: the
origin-only public URL, per-resource settings refused as flags or variables, and the IdP, keys and
store staying where they are.

## 3. What clients see

- **Prefixed names.** A tool `forecast` of `weather` is `weather_forecast`; a prompt `summary` of
  `files` is `files_summary`; a resource `file:///notes.txt` of `files` is
  `files+file:///notes.txt`. Calls are routed by exact lookup in the caller's own list, never by
  splitting a name.
- **Resource URIs inside results, prefixed** when the caller's resources list holds them, so the
  client can read them back: a `resources/read`'s `contents[].uri`, and a resource link's or an
  embedded resource's URI in a tool's or a prompt's result. A URI that already names another upstream's
  resource there, such as `other+file:///x`, gets this upstream's name in front (from v0.11), so it reads nothing at the
  other. Any other URI is left as the upstream gave it (see [Known gaps](#known-gaps)).
- **Hidden names.** A tool or prompt whose prefixed name is over 128 characters, or outside
  `A`–`Z`, `a`–`z`, `0`–`9`, `_`, `-` and `.`, and a resource whose URI is not absolute, is never
  listed, and a call to it is unknown (`-32602`). byward logs a WARN and writes a `tool_hidden`,
  `prompt_hidden` or `resource_hidden` audit record once per upstream and name on each replica,
  for each upstream's first 1000 such names and one more; past them, no further ones.
- **Per caller.** Each caller's lists are fetched with that caller's identity and kept for 1 minute
  to route their calls; one caller's list never resolves another's call. A list stays on the replica
  for an hour after it was last fetched, so a call still resolves through an upstream left out of a
  list; a caller who lists nothing for an hour frees the lists its upstreams answered. A failed list
  is kept, so the caller hears when that upstream answers again; the replica keeps at most 10,000 lists.
- **Resource templates** list as empty: a read made from a template cannot be routed by exact lookup.
- **Long names.** A tool whose prefixed name is over 64 characters stays listed, but some clients
  refuse such names. byward logs a WARN and writes a `tool_name_long` audit record once per upstream
  and tool on each replica, only for a tool some caller may see, for each upstream's first 1000 such
  tools and one more.
  Rename the upstream shorter.
- **Instructions.** `server/discover` and a 2025-11-25 `initialize` carry `instructions`: how names
  are prefixed, and the upstreams the caller's tool permissions give anything of, so an upstream
  whose every tool the caller is refused is not named. An upstream's own instructions are never
  passed on.
- **Tool groups (preview).** With `"merged-addons": ["groups"]` on the gateway resource, `server/discover`
  declares the extension `io.modelcontextprotocol/groups`. A 2026-07-28 client that declares it in a
  request's client capabilities gets each upstream's tools in a group named after the upstream
  (`groups/list`, `groups/get`), and not in `tools/list`; every other request, and every 2025-11-25
  client, gets the flat list. A group holds only the tools the caller may see, and is never a
  permission: a call to a tool is decided as before, whether or not its group was fetched. An unknown
  group, and an upstream the caller sees no tool of, both get `-32002`.

  ```json
  {"resources": [{"name": "tools", "path": "/mcp", "merged-addons": ["groups"], "upstreams": [
    {"name": "weather", "upstream-url": "http://weather:9000/mcp"}
  ]}]}
  ```

## 4. When an upstream fails

- **It is left out, and the rest are served.** An upstream whose list takes longer than 10 seconds,
  fails, or holds more than 1000 items is left out of that list: the list is partial, with
  `ttlMs` 0, and byward writes an `upstream_omitted` audit record naming the list's `mcp_method`, and
  counts `byward_gateway_upstream_omitted_total` by reason.
- **An upstream that has none of a kind** answers that list with method not found (`-32601`): it is
  not left out, its list of that kind is empty.
- **It is retried in the background,** after 1 second, then twice as long each time, up to 30
  seconds. A retry is not a served list: it is not audited or counted.
- **A call to a left-out upstream** resolves from the caller's last good list, which is never served
  as a list. It gets a tool result with `isError` for a tool, and `-32603` naming the upstream for a
  prompt or resource. A name with no good list behind it is unknown (`-32602`).
- **Some errors a 2026-07-28 upstream sends with HTTP 400 or 404 are its answer, not an outage:** those
  MCP gives that status, which are `-32020`, `-32021` and `-32602` with `400`, and `-32601` with `404`. A
  2026-07-28 client gets the error with that status. A 2025-11-25 client gets it with `200`, or byward's
  message for one it can do nothing about (`-32021`, and `-32020` for a tool). Any other error with `400` or
  `404` counts as the upstream being unavailable, and so does `-32022`, since it refuses the version
  byward itself chose. The exception is an upstream that sends a JSON-RPC error with `401` or `403`: byward
  relays any such error with `200` and audits the call as `upstream_refused`.

## 5. Check it

- **`byward check --offline`** reads the file as startup does, upstream by upstream; each error names
  the resource and the upstream, such as `BYWARD_RESOURCES_FILE: resource tools: upstream weather:
  upstream-url`.
- **`byward --print-config`** shows each resource's keys and each upstream's.
- **`byward doctor`** warns about each name the running proxy hid, with its resource and upstream,
  read from the internal listener. It sees only names some caller's list has held, on the replica it
  reaches, since that replica started ([commands](../reference/commands.md#byward-doctor)).
- **Audit and metrics:** each routed call's `mcp_request_handled` record names its `upstream`
  (for the methods `BYWARD_AUDIT_MCP_METHODS` records, `all` by default), with
  `mcp_tool`, `mcp_prompt` or `mcp_resource`; a name the caller's list lacks has the reason
  `unknown_tool`, `unknown_prompt` or `unknown_resource`, and a call answered that its
  upstream is temporarily unavailable is a failure with the reason `upstream_unavailable`, or `busy`
  when byward's own cap refused it. When the call itself reaches its upstream
  and is refused there (401 or 403), is not answered in time or loses its stdio process, the reason is
  `upstream_refused`, `upstream_timeout` or `upstream_exited`; when byward gets no downstream token for
  it, `downstream_token_refused`. An upstream that already fails the caller's list so gives
  `upstream_unavailable`, or `unknown_tool` when byward has no earlier list of it for the caller
  ([observability](../reference/observability.md)).
- **A tool call answered that its upstream is unavailable or did not answer in time:** the answer says "the
  call may have run: check before calling again" when the upstream may have run it, and "try again later"
  only when it did not, such as when byward could not connect. Look at the upstream's own log to see
  whether the tool ran. For a prompt or resource it always says "try again later".

## 6. See who can reach which tool

`byward check --offline` prints the effective access: a line per resource, upstream, kind and caller
set, before `configuration OK`. With the [settings reference's example](../reference/settings.md#resources-file),
plus an upstream `weather` with no rules:

```text
access resource tools, upstream files at http://files:9000/mcp, tools: get (toolset read), list (toolset read) ← users in caller set staff (rule files.tools[0])
access resource tools, upstream files at http://files:9000/mcp, tools: every one ← users in caller set admins (rule files.tools[1])
access resource tools, upstream files at http://files:9000/mcp, resources: every one ← users in caller set admins (rule files.resources[0])
access resource tools, upstream files at http://files:9000/mcp, resources: every one ← users in caller set staff (rule files.resources[0])
access resource tools, upstream weather at http://weather:9000/mcp, tools: every one ← every user the gate admits (no rules here)
access resource tools, upstream weather at http://weather:9000/mcp, prompts: every one ← every user the gate admits (no rules here)
access resource tools, upstream weather at http://weather:9000/mcp, resources: every one ← every user the gate admits (no rules here)
```

`files` has no prompts line: once an upstream has a rule, a kind no rule allows goes to nobody.

- **`--explain`** adds every condition a caller must meet: the IdP, the gates, and the caller set.
- **`--as groups=<id>`** (or `roles=`) prints only what a caller with those claims reaches, such as
  the staff group's `get`, `list` and resources of `files`, and all of `weather`. It is a claim set,
  not a user: check contacts no IdP.
- **In CI,** save the report of the configuration you approved, and fail on anything it adds:

  ```sh
  byward check --offline --json > approved-access.json   # once, after review
  byward check --offline --diff approved-access.json --no-new-access
  ```

  Access a rule or caller set newly gives, or a name pointed at another server, fails it; narrowing
  never does. What counts is in the
  [commands reference](../reference/commands.md#effective-access).

## Group servers by team

Give each team one URL for its servers, and only to that team. Each group is a gateway resource with a
`gate-roles` of its own; a server for everyone stands beside them without one. The example is
[5-groups-by-team.jsonc](../examples/shapes/5-groups-by-team.jsonc):

| URL | Servers behind it | Who gets a token |
|---|---|---|
| `https://mcp.example.com/mcp/engineering` | `tickets`, `builds` | users with the role `Engineering.User` |
| `https://mcp.example.com/mcp/finance` | `invoices`, `budgets` | users with the role `Finance.User` |
| `https://mcp.example.com/mcp/handbook` | one server, in direct mode | everyone who can sign in |

```jsonc
{"name": "finance", "path": "/mcp/finance", "resource-name": "Finance tools", "scope": "finance",
 "scope-description": "Use the finance team's invoices and budgets.",
 "gate-roles": ["Finance.User"],
 "upstreams": [
   {"name": "invoices", "upstream-url": "http://invoices:3002/mcp"},
   {"name": "budgets", "upstream-url": "http://budgets:3003/mcp"},
 ]},
```

1. **Create a role per team at the IdP** and assign it to the team. With Entra, these are app roles on
   byward's one app registration.
   - **For the handbook, with Entra:** if **Assignment required** is on for the app (`byward init entra` turns
     it on), only people assigned to the app can sign in, and Global Administrators. Assign everyone who should
     use the handbook too, for example a group of all staff. Others get Entra's error AADSTS50105, not byward's
     page.
   - **With another IdP,** it must send the roles and groups in the ID token, and each value must match exactly:
     Keycloak sends a group as `/staff` by default. Your IdP's guide shows how:
     [Keycloak](keycloak.md#2-roles-and-groups-in-the-token), [Okta](okta.md),
     [Auth0](auth0.md#2-roles-in-the-id-token), [others](oidc.md#4-who-may-sign-in).
   - **Groups instead of roles:** write `gate-groups`. With Entra, these are the groups' object IDs, and
     [Entra must send them](access-gate.md#entra-recommended-setup). With both keys, a user must pass both.
   - **Google** sends neither roles nor groups, so this setup doesn't work with it.
2. **Don't put the team roles in `BYWARD_GATE_ROLES`.** The proxy-wide gate settings apply to every resource,
   so a user without one of those roles couldn't use the handbook.
   - **With Entra,** leave them unset. Everyone who can sign in to the app can then use the handbook: with
     **Assignment required** off, that is your whole tenant, guests too unless you restrict them. byward warns at
     each start that its gate is empty.
   - **With another IdP,** byward refuses to start while the handbook has no gate. Give it one that all your
     staff pass, such as `"gate-groups": ["staff"]`. Set `BYWARD_GATE_ALLOW_EMPTY=true` only if everyone with an
     account at the IdP may use the handbook ([empty gate](access-gate.md#empty-gate)).
3. **Check who gets what** with `byward check --offline --explain` ([step 6](#6-see-who-can-reach-which-tool)).
   Each line of a group shows its role, such as `if roles in Finance.User (resource gate)`. It can't see what
   the IdP sends, so also sign in once as a user of each team.

**What users do.** They add each URL they need to their client as a server of its own, and sign in to
each. With Claude Code:

```sh
claude mcp add --transport http finance https://mcp.example.com/mcp/finance
claude mcp add --transport http handbook https://mcp.example.com/mcp/handbook
```

Someone in both teams adds both groups. A token for one URL gets `401` at every other.

**What someone without the role sees.** After signing in, the browser shows "You don't have access to this
server. Ask your operator for access." They get no token and see none of the group's tools. The client
isn't told, so it waits until its own sign-in times out. (A client that signs in silently, with
`prompt=none`, gets the error `access_denied` instead, and no page is shown.) The URLs themselves are
[not secret](several-resources.md#1-write-the-resources-file).

**When someone loses the role,** their next refresh fails. The client has to sign in again, which ends at the
same page ([how to cut them off at once](several-resources.md#3-decide-who-may-use-which-server)).

**A gate, tool permissions, or both:**

| You want | Use |
|---|---|
| A whole group of servers for one team | `gate-roles` or `gate-groups` on the resource |
| One endpoint for several teams, with different tools for each | `callers`, and `tools` rules on the upstreams |
| A group for one team, with some tools for only part of it | Both: the gate decides who gets the endpoint, and the rules narrow the tools inside it. A user must pass both. |

Once an upstream has any rule, everything no rule allows is hidden: its other tools, and its prompts and
resources too. So also write a rule for what the rest of the team may use, and `prompts` and `resources` rules
if the server has them. An upstream without rules stays open to everyone the gate admits.

Of the MCP clients, only Claude Code has been run with gateway mode so far, and that run had one gateway
resource, not one per team.

## Known gaps

- **A 2025-11-25 client's sealed upstream sessions are never ended by byward.** A client's `DELETE`
  gets `405`, and no replica knows when the client is done, so each session opened at an
  `initialize` lives until the upstream expires it. A client that initializes often leaves that
  many sessions open at each 2025-11-25 upstream
  ([security posture](../security-posture.md#known-gaps), [#969](https://github.com/byward-dev/byward/issues/969)).
- **A 2025-11-25 upstream's elicitation reaches a 2025-11-25 client only in a sealed session.** In
  a session of the replica's own (the upstream had not answered at `initialize`, its session ID was
  over 256 characters or not visible ASCII, or it ended the sealed one), the client's answer could
  reach another replica, which does not hold that session, so the elicitation gets `-32602`. A session
  with a stdio upstream is never sealed, so its elicitation always gets that answer
  ([security posture](../security-posture.md#known-gaps), [#978](https://github.com/byward-dev/byward/issues/978)).
- **A 2025-11-25 upstream's `elicitation/create` in URL mode never reaches a 2026-07-28 client.** Only
  a form parks. byward answers the upstream `-32602`, with an `upstream_request_refused` audit record
  whose reason is `not_declared`, and the call goes on without the user's input. A call the upstream
  fails with `-32042` instead reaches the client as that error. A 2025-11-25 client that declared
  `url` gets the question in a sealed session.
- **A call can outlive its client when a replica is killed or the store is down.** With several replicas, a client's answer can
  go through one replica to a call held at another. When the first is killed, not shut down, while it
  waits, or can't reach the store as its client leaves, the call isn't cancelled: it runs until it ends, for at most 20 minutes after it parked, or 10
  minutes after the upstream's next question
  ([parked gateway calls](postgres.md#parked-gateway-calls)). In v0.10 such a call also runs on when its client just leaves
  or the first replica is shut down, and a client that then calls the tool again can run it twice
  ([#1370](https://github.com/byward-dev/byward/issues/1370)).
- **A 2025-11-25 stdio upstream's question can show under another call of the same user** when several
  of that user's calls are in flight, since its messages don't say which call they belong to. The answer
  still reaches the question it answers ([security posture](../security-posture.md#known-gaps),
  [#1271](https://github.com/byward-dev/byward/issues/1271)).
- **Some list changes are not announced.** A 2026-07-28 client then sees the change once its list's
  `ttlMs` has passed; a 2025-11-25 client, whose lists carry no `ttlMs`, when it next lists. The
  client is not told of a change that:
  - any upstream makes while the client has no stream open, such as between its token's expiry and its
    reconnect, about a second later ([#1349](https://github.com/byward-dev/byward/issues/1349));
  - a 2025-11-25 upstream makes once the caller's token has expired, or once the caller has sent it no
    request for 10 minutes, even while the client's own stream is open: byward's session with it, or its `GET`
    stream there, has ended. The caller's next request there starts it again; a client that only opens its
    own stream again does not ([#1349](https://github.com/byward-dev/byward/issues/1349));
  - a 2025-11-25 upstream makes while byward waits to ask again for a `GET` stream that failed there, up to 30 s;
  - a 2025-11-25 upstream sends while one replica takes over its `GET` stream from another that
    stopped: up to 30 s, or longer after a host or network failure
    ([security posture](../security-posture.md#known-gaps));
  - a 2026-07-28 upstream makes while byward has no listen open there
    ([security posture](../security-posture.md#known-gaps));
  - the store doesn't take, when the client's stream is at another replica than the one that heard the
    change. byward doesn't write it again. Of several that wait together and fail in a row, it logs the first, then
    how many more. Failures further apart each get a line;
  - a stdio upstream makes, or a 2025-11-25 upstream that offers no `GET` stream.
- **Resource templates list as empty.** An upstream's templates are not shown, and reading a URI made
  from one gets "Resource not found", unless the caller's resources list holds that URI
  ([#1250](https://github.com/byward-dev/byward/issues/1250)).
- **Resource subscriptions, argument completion and log levels are not served.** `resources/subscribe`,
  `resources/unsubscribe`, `completion/complete` and `logging/setLevel` get `-32601` "Method not
  found".
- **A 2026-07-28 client hears no more list changes after its token's expiry.** byward ends its
  `subscriptions/listen` when it starts to refuse the token. The Go SDK (v1.9.1), TypeScript SDK (v2.6.0)
  and Python SDK (v2.4.1) don't open it again by themselves; the session goes on
  ([#1331](https://github.com/byward-dev/byward/issues/1331)).
- **byward doesn't compare `Mcp-Param-*` headers with the call's arguments.** A 2026-07-28 client copies some
  arguments of a call into these headers. byward passes them to a 2026-07-28 upstream as the client sent them, and at a
  direct resource to any HTTP upstream: MCP has a server in between forward one it doesn't recognize and otherwise
  ignore it. MCP requires the upstream server to compare those its tool declares and to refuse a mismatch. If something between byward and
  the upstream routes or limits by such a header, remember that a signed-in user can set it to anything
  ([security posture](../security-posture.md#known-gaps)).
- **A 2025-11-25 client can't call a tool that needs `Mcp-Param-*` headers.** When a 2026-07-28 upstream's tool
  declares `x-mcp-header` and the upstream checks the header, it refuses the call with `-32020`: such a client
  doesn't send these headers, and byward doesn't add them. The client is told that the tool needs headers it can't send. A 2026-07-28 client, or a direct resource, isn't
  affected ([#1367](https://github.com/byward-dev/byward/issues/1367)).
- **Over 16 upstreams, a 2025-11-25 client's session ID may be too long for a proxy in front.** It
  carries a session ID for each 2025-11-25 upstream, up to 256 characters each, and may pass the
  8 KB header limit of a proxy in front of byward. byward warns at startup above 16 upstreams.
- **A link to a resource the upstream does not list cannot be followed.** A resource URI inside a
  result is prefixed only when the caller's resources list holds it. A tool's resource link need not
  be listed (the MCP spec says so), and such a link, or one to a resource the caller's tool
  permissions hide, keeps the upstream's URI, so reading it back gets "Resource not found"
  ([#1011](https://github.com/byward-dev/byward/issues/1011)). A call whose result holds a resource
  link reads the caller's resources list first, so when an upstream's list is slow, that call waits
  up to the 10 s list timeout, at most once per caller per minute at each replica (sooner after an
  upstream's `list_changed`).
- **A link can name another upstream's resource before the caller's list holds it.** A URI such as
  `other+file:///new` in one upstream's result gets that upstream's name in front only when the caller's
  resources list holds it at that moment. If `other` lists the resource later, or its list could not be
  fetched, a client that follows the link reads it at `other`, as the caller, who may read it there anyway.
  byward can't tell such a URI by its form: `git+https://…` is an ordinary URI too
  ([#1321](https://github.com/byward-dev/byward/issues/1321)).
