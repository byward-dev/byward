# Serve several MCP servers from one byward

On `main`, in v0.7 ([upgrade guide](upgrade.md#v07-several-mcp-servers-from-one-byward)). How to put
several MCP servers behind one byward, each its own **protected resource**: its own URL, its own
audience, its own consent and, if you want, its own access rules. One IdP app registration, one set
of keys and one store serve them all. Background: [ADR-0035](../adr/0035-several-protected-resources.md).
Terms: [CONTEXT.md](../../CONTEXT.md).

## When to use it

- **Each MCP server is its own trust boundary.** A token for one is refused at every other (security
  invariant 21), each upstream gets only its own credential, identity assertion and downstream
  token (invariant 22), and a user consents to each one separately.
- **Without a resources file nothing changes.** byward serves one upstream at `BYWARD_PUBLIC_URL`,
  as before.
- **To merge several servers behind one URL**, as one MCP server with one tool list, see
  [gateway mode](gateway.md). It can also allow tools by role or group. To give each team one URL for
  its servers, see [group servers by team](gateway.md#group-servers-by-team). For a policy language, put a
  gateway behind byward instead: [agentgateway behind byward](behind-byward/agentgateway.md).

## 1. Write the resources file

Start with the server you have, at the URL your clients already use, and add the second one beside
it. This file serves `tickets` at `https://mcp.example.com/mcp` and `finance` at
`https://mcp.example.com/mcp/finance`:

```json
{"resources": [
  {"name": "tickets", "path": "/mcp", "upstream-url": "http://tickets:3001/mcp",
   "resource-name": "Tickets", "scope": "tickets", "scope-description": "Read and update your tickets.",
   "gate-roles": ["Tickets.User"]},
  {"name": "finance", "path": "/mcp/finance", "upstream-url": "http://finance:3002/mcp",
   "upstream-credential-file": "finance-credential", "assertion-header": "X-Byward-Identity",
   "resource-name": "Finance", "scope": "finance", "scope-description": "Read your invoices and budgets.",
   "gate-roles": ["Finance.User"]}
]}
```

- **`name`** names the resource in audit records, metrics, errors and `--print-config`: 1 to 32
  characters `a`–`z`, `0`–`9` and `-`, unique. **`path`** is where it is served: absolute, no
  trailing slash, unique, and not a path byward serves itself, such as `/token` or `/.well-known/…`
  (`internal/config/resources.go`).
- **`resource-name`** is what the consent page and the protected resource metadata call it.
- **Give each resource its own `scope`.** A client that sends no `resource` parameter is matched to
  the one resource whose scope it asks for; when two resources share a scope, that client gets
  `invalid_target` (`internal/broker/resources.go`, `requestedResource`). The default scope is `mcp`.
- **The URLs are not secret.** A client that asks for a resource byward doesn't serve gets an error that lists the
  URL of every resource, without a sign-in. Each resource still needs one, but don't put anything in
  a `path` that others shouldn't read.
- **Every key is a resource's own.** A key the resource leaves out takes the setting's default, never
  the value of a flag, a variable or another resource. The keys are in the
  [settings reference](../reference/settings.md#resources-file), and a JSON Schema is in
  [resources-file.schema.json](../reference/resources-file.schema.json).
- **Values are JSON strings**, numbers and durations included (`"16"`, `"5m"`). A true-or-false
  key (`identity-headers`, `assertion-unverified-email`) takes `true` or `false`, a list and
  `upstream-command` an array of strings. `""` and `null` are refused.
- **Secrets come from files:** `upstream-credential-file`, and `upstream-env-file` for a stdio
  server. A relative path is read from the resources file's own directory; here
  `finance-credential` sits beside the file. Where the platform gives secrets only as variables,
  `"upstream-credential-env": "FINANCE_TOKEN"` names the variable instead; never both, and never the
  secret itself in the file.
- **The credential and the identity assertion never share a header.** `finance` sends its upstream
  credential in `Authorization`, the default, so its assertion goes to `X-Byward-Identity`; startup
  refuses the file otherwise ([identity assertion](identity-assertion.md)).

## 2. Point byward at it

```sh
BYWARD_PUBLIC_URL=https://mcp.example.com          # the origin only: each resource has its path
BYWARD_RESOURCES_FILE=/etc/byward/resources.json   # an absolute path
BYWARD_GATE_ROLES=Tickets.User,Finance.User        # who may use byward at all (step 3)
```

Keep the IdP, key, store and listener settings you have. They stay flags or variables and apply to
every resource. With the file set:

- **`BYWARD_PUBLIC_URL` with a path is refused**, with a hint. The issuer and the IdP's redirect URI
  (`/callback/<idp>`) stay on that origin, so the IdP registration does not change.
- **Every per-resource setting given as a flag or variable is refused**, and the error names the key
  to use instead, for example `BYWARD_UPSTREAM_URL is set, but with BYWARD_RESOURCES_FILE each
  resource sets it for itself: give it as the key upstream-url of a resource in the file, or of an
  upstream in a gateway resource, and remove it here`. A resource's own key, such as `scope`, and a
  stdio key are given on a resource only.
- **`BYWARD_APP_ROLES` and `BYWARD_APP_CLIENT_IDS` are refused:** beside a resources file, app-only
  callers are named per gateway resource, by a caller set its `gate-app-callers` names
  ([app-only tokens](app-tokens.md#beside-a-resources-file), ADR-0036 §7).

In a container, mount the file and its secret files read-only into one directory, for example
`-v "$PWD/byward-resources:/etc/byward:ro"`.

## 3. Decide who may use which server

The proxy's gate (`BYWARD_GATE_ROLES` and the other gate settings) still decides who may use byward at all. A resource's own rule
lists, with the same keys (`gate-roles`, `gate-groups`, `gate-tenants`, `gate-email-domains`,
`gate-hosted-domains`), narrow it for that resource: a user must pass both, at sign-in to that
resource and at every refresh of its grant. A resource that gives none adds none
([access gate](access-gate.md#per-protected-resource), security invariant 25).

**With Entra, give each server an app role** on byward's one app registration, such as
`Tickets.User` and `Finance.User`, and assign them to the users or groups who need each server.
List every role in `BYWARD_GATE_ROLES`, where any one is enough, and each server's in its own
`gate-roles`. If one server is for everyone, leave `BYWARD_GATE_ROLES` unset instead
([group servers by team](gateway.md#group-servers-by-team)). A user with only `Tickets.User` then signs in
to `tickets` and is turned away at `finance`. Groups work the same way through `gate-groups`; the
[Entra recommended setup](access-gate.md#entra-recommended-setup) applies to both.

**To take someone off one server**, remove their role or group for it at the IdP. It takes effect at
their next refresh of that server's grant, at most one access-token lifetime later
(`BYWARD_ACCESS_TOKEN_LIFETIME`, 1 hour by default). To cut them off at once, also run
`byward revoke-user <user key>` ([revoke access](revoke-access.md#one-user)). It ends all their
grants, on every server: they sign in and consent again to the others, and the gate refuses them
the one you removed. Revocation, the client deny list and the token lifetimes are byward-wide;
there is no per-resource form yet.

## 4. What users see

- **Each server is its own MCP server in the client.** Add each URL, `https://mcp.example.com/mcp`
  and `https://mcp.example.com/mcp/finance`, as its own entry. The client discovers each one from
  the `resource_metadata` in its 401 and signs in to each separately.
- **One sign-in and one consent per server.** The IdP is usually already signed in, so the user sees
  byward's consent page for each server, naming it by its `resource-name`, or by host and path
  without one. A consent for one server never covers another.
- **The root metadata answers 404.** `/.well-known/oauth-protected-resource` belongs to no one
  resource, so a client uses the path-inserted document its 401 names, such as
  `/.well-known/oauth-protected-resource/mcp/finance` ([endpoints](../reference/endpoints.md)).
- **claude.ai at a path other than `/mcp` works:** it fetched the path-inserted metadata, sent that
  URL as `resource`, and signed in and called tools there (run, 2026-12-09, claude.ai web). Two
  resources from one file have not yet been run with claude.ai.

## 5. stdio servers

A resource is stdio when it gives `upstream-command` instead of `upstream-url`:

```json
{"name": "files", "path": "/mcp/files", "upstream-command": ["/usr/local/bin/files-mcp", "--stdio"],
 "upstream-env-file": "files.env", "stdio-max-processes-per-resource": "16"}
```

- **One process per user per resource,** never shared with another user or another resource. Each
  resource has its own timeouts, `stdio-isolation`, `stdio-isolation-paths` and `stdio-isolation-file-metadata`, and its process gets
  only its own resource's downstream token from the token socket ([stdio upstream](stdio-upstream.md)).
- **The caps are checked in order:** the user's processes across every resource
  (`BYWARD_STDIO_MAX_PROCESSES_PER_USER`, 8 by default), then the resource's own
  (`stdio-max-processes-per-resource`, unset by default, at most `BYWARD_STDIO_MAX_PROCESSES`), then
  every process (`BYWARD_STDIO_MAX_PROCESSES`, 64 by default). When a cap is full, byward stops a
  least recently used idle process that frees a slot under it, and `process_evicted` records
  `user_cap`, `resource_cap` or `upstream_cap`; when none can be stopped, the request is refused as
  busy (`internal/upstream/stdio/stdio.go`).
- **Isolation:** with Landlock in effect, a process reaches no other resource's secret files or
  session directory (security invariant 24). Without it, processes share byward's uid, as the
  [security posture](../security-posture.md#known-gaps) says.
- **The PostgreSQL store is refused** when any resource is stdio, a gateway resource's stdio
  upstream included, as it is for a flat stdio upstream: its processes live on one replica. Use
  SQLite.

### stdio upstreams in a gateway resource

A gateway resource's upstreams may be stdio, each with its own `upstream-command`, environment file,
timeouts and isolation (ADR-0036 §14):

```json
{"name": "tools", "path": "/mcp", "stdio-max-processes-per-resource": "40", "upstreams": [
  {"name": "files", "upstream-command": ["/usr/local/bin/files-mcp"], "upstream-env-file": "files.env"},
  {"name": "notes", "upstream-command": ["/usr/local/bin/notes-mcp"]},
  {"name": "weather", "upstream-url": "http://weather:9000/mcp"}]}
```

- **One process per user per upstream,** never shared with another user, upstream or resource.
  With Landlock in effect, an upstream's process reaches neither the secret files nor the session
  directories of the resource's other upstreams, and its token socket gives only its own upstream's
  downstream token (security invariant 24).
- **`stdio-max-processes-per-resource` is the gateway resource's key,** never an upstream's, and caps
  the processes of all its stdio upstreams together.
- **Processes start when first needed.** A user's first list starts a process of every stdio upstream
  at once, and waits for each up to the list timeout; a slower one is left out of that list and
  recovers in the background.
- **Sizing.** A user who reaches every stdio upstream holds a process of each, so:
  - the stdio upstreams of one gateway resource may not outnumber `BYWARD_STDIO_MAX_PROCESSES_PER_USER`
    (8 by default) nor the resource's `stdio-max-processes-per-resource`; startup is refused otherwise,
    as one user's list would always leave some out;
  - with N stdio upstreams, `stdio-max-processes-per-resource` lets about ⌊cap/N⌋ users list at once,
    and `BYWARD_STDIO_MAX_PROCESSES` (64 by default) serves about ⌊`BYWARD_STDIO_MAX_PROCESSES`/N⌋ users across the proxy:
    size it at concurrent users × stdio upstreams. `byward check --offline` prints that number;
  - a user can hold a process of each stdio upstream that speaks 2025-11-25 per elicitation variant
    their clients declare (none, form, form+url), so fewer users fit.

## 6. Check it

- **`byward check --offline`** reads the file and its secret files as startup does, and checks
  each resource's upstream or command. Every error names the place, such as
  `BYWARD_RESOURCES_FILE: resource finance: upstream-url`.
- **`byward --print-config`** shows the global settings, then each resource's path and keys.
- **`byward doctor`** checks each resource: its metadata, its 401 challenge and its upstream. Each
  result names its resource, `(resource finance)`, and the root metadata passes when it answers 404.
  doctor fails if any resource fails ([commands](../reference/commands.md#byward-doctor)).
- **Audit and metrics:** records about a resource carry `resource`, its `name`, and the request,
  upstream and downstream-token metrics gain a `resource` label
  ([observability](../reference/observability.md)).
