# Slack behind byward: one shared bot token, and where per-user Slack lives

> **Not run.** No Slack workspace was available for this page. Everything about Slack and the MCP
> server comes from their documentation and source, read on 2026-12-05: Slack's developer docs,
> and slack-mcp-server v1.3.0 (released 2026-05-14, with no newer release by that date). The byward
> settings are the ones the [DBHub](dbhub.md) and [mcpproxy-go](mcpproxy.md) runs verified for the same pattern:
> one upstream credential, the assertion moved out of its way.
>
> On this page, **(docs)** marks something Slack's developer documentation says, **(source)**
> something read in slack-mcp-server's v1.3.0 code or docs, and **(not run)** a claim nobody checked
> here.

Behind byward, every user signs in through your IdP before any Slack tool runs, and byward's audit
records who called which tool. **Slack itself sees one caller: the bot.** Every user reads what the
bot can read, and Slack's own records name the bot, never the user. This page explains why that is
the most byward can do for Slack today, and where per-user Slack access lives instead.

## Why not per-user Slack

Per-user access would need a Slack token for each user. None of Slack's paths to one goes through
byward:

| Path | Why it doesn't work behind byward |
|---|---|
| **Slack's MCP server** (`https://mcp.slack.com/mcp`) | It needs a client "backed by a registered Slack app", with "your app's `client_id` and `client_secret`", and supports no Dynamic Client Registration **(docs)**. "Only apps published in the Slack Marketplace and internal apps can use MCP" **(docs)**. Each user consents to that app and the MCP client holds the user's Slack token. byward never passes a user's token on, so it cannot stand between a client and Slack's MCP server. |
| **Sign in with Slack** | It grants only `openid`, `email` and `profile`, in an OAuth flow separate from any other scopes: "Each set of scopes must be requested in separate OAuth flows" **(docs)**. That identifies a user; it does not let a server read their channels. |
| **Token exchange from your IdP** | The Slack pages read here document no RFC 8693 token exchange at Slack. Its OpenID token endpoint accepts `authorization_code` and `refresh_token` only **(docs)**. The one exception is enterprise-managed authorization, below. |
| **Enterprise-managed authorization (EMA)** | An MCP client can trade an ID-JAG from your IdP for a short-lived Slack user token, with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` at `oauth.v2.user.access` **(docs)**. But "Enterprise-managed authorization is only available to organizations on the Enterprise Grid plan", the token is "for MCP server" **(docs)**, and the IdP must issue ID-JAGs. Okta does; Microsoft Entra and Keycloak don't ([ADR-0034](../../adr/0034-enterprise-managed-authorization-id-jag.md)). The client does this exchange with Slack itself, and byward has no part in it. |

**For per-user Slack, use Slack's own MCP server**, with an MCP client that Slack's app approval
admits. With Enterprise Grid and an IdP that issues ID-JAGs, EMA lets the IdP decide who gets
access. byward is not in either path.

## The pattern: a shared bot token

[slack-mcp-server](https://github.com/korotovsky/slack-mcp-server) (MIT; about 257,000 npm downloads
a month in December 2026) reads Slack with the token you give it. Its last release, v1.3.0, was on
2026-05-14, and its `master` branch has changed only in docs since. Nearly 100 issues and pull requests are open, and the owner answered the question "is it still
alive and maintained?" on 2026-11-27 with "I'll try to prioritize some issues and PRs soon". Check
its activity before you depend on it.

```text
MCP client ──► byward ──────────────► slack-mcp-server ──► Slack Web API
  (signs in)   (sign-in, gate, audit,   (one bot token)
               adds the API key)
```

### Use a bot token, and only a bot token

Give the server **`SLACK_MCP_XOXB_TOKEN`**, a bot token (`xoxb-`). Then:

- it reads only conversations the bot is a member of. Slack's `conversations.history` gives a bot
  token "any conversation the relevant bot is a member of" **(docs)**. Invite the bot to the
  channels your users may read, and to no others.
- the server leaves out `conversations_search_messages` and `conversations_unreads` with a bot token
  **(source)**. Slack's `search.messages` lists only a user-token scope **(docs)**.

**Never put a user's token behind byward**: not `SLACK_MCP_XOXP_TOKEN` (`xoxp-`, a user OAuth
token), and not `SLACK_MCP_XOXC_TOKEN` with `SLACK_MCP_XOXD_TOKEN` (a browser session token and
cookie). With either, every signed-in user would act as that person, reading their private
channels and DMs, and Slack would record that person as the actor. If `SLACK_MCP_XOXP_TOKEN` is
set beside the bot token, the server uses it and ignores the bot token **(source)**, so set only
`SLACK_MCP_XOXB_TOKEN`.

## 1. Run the MCP server where only byward reaches it

```sh
slack-mcp-server --transport http
SLACK_MCP_XOXB_TOKEN=xoxb-…
SLACK_MCP_API_KEY=<a long random key>
SLACK_MCP_HOST=127.0.0.1            # the default; another address only on a network only byward reaches
SLACK_MCP_PORT=13080                # the default
SLACK_MCP_ENABLED_TOOLS=conversations_history,conversations_replies,channels_list,users_search,usergroups_list
```

- **`--transport http`** serves Streamable HTTP at `/mcp` **(source)**. The docs' table lists only
  `stdio` and `sse`, but the v1.3.0 code also takes `http`.
- **`SLACK_MCP_API_KEY`** is the server's only check of a caller: a bearer token, compared in
  constant time **(source)**. Without it, the server checks nobody. **It guards tool calls and the
  two resources only:** `initialize`, `tools/list` and `resources/list` answer without the key, so
  a direct caller learns the tool names and the workspace's name (in the resource URIs) **(source,
  not run)**. Bind it where only byward reaches it, such as the loopback of the same pod.
- **`SLACK_MCP_ENABLED_TOOLS`** lists the tools to offer. Set it. Left empty, the server also offers
  `conversations_join`, `conversations_leave`, `conversations_mark`, `usergroups_create`,
  `usergroups_update` and `usergroups_users_update`, which change Slack as the bot **(source)**. The
  list above keeps reads only. Posting (`conversations_add_message`) and reactions stay off unless
  you name them there or set their own variable, such as `SLACK_MCP_ADD_MESSAGE_TOOL` with channel
  IDs **(source)**. Anything you turn on, every signed-in user can do, as the bot.
- The server caches the workspace's users and channels in files (`SLACK_MCP_USERS_CACHE`,
  `SLACK_MCP_CHANNELS_CACHE`; by default in its working directory) **(source)**. Keep them on a
  volume only it reads.
- The image is `ghcr.io/korotovsky/slack-mcp-server:v1.3.0` **(source)**.

## 2. byward

```sh
BYWARD_UPSTREAM_URL=http://127.0.0.1:13080/mcp
BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/slack-mcp-api-key
BYWARD_ASSERTION_HEADER=X-Byward-Identity
```

```sh
(umask 077; printf '%s\n' 'Bearer <the SLACK_MCP_API_KEY value>' > /run/secrets/slack-mcp-api-key)
```

- The key goes in `Authorization`, the default of `BYWARD_UPSTREAM_CREDENTIAL_HEADER`, where the
  server reads it **(source)**. byward removes every `Authorization` a client sends before it sets
  its own ([Give the upstream the proxy's own credential](../upstream-credential.md)).
- The identity assertion also defaults to `Authorization`, so it moves to `X-Byward-Identity`. The
  server reads no header but `Authorization` **(source)**, so it ignores the assertion. Slack can't
  use it either.
- Gate who may use Slack at all with the [access gate](../access-gate.md), such as
  `BYWARD_GATE_ROLES`. Every admitted user reads every channel the bot is in.
- byward records each MCP request as `mcp_request_handled` in its
  [audit stream](../../reference/observability.md#audit-stream), with the user key, the client and,
  when the client sends the `Mcp-Name` header, the tool's name. That is the only record of which user read what: Slack's own logs name the bot.

**Or as a stdio upstream.** byward can also start the server itself
([stdio upstream](../stdio-upstream.md)), with `--transport stdio` and the token in
`BYWARD_UPSTREAM_ENV_FILE`. The server then listens on no port, and needs no API key: it checks
nothing on stdio **(source, not run)**.

## What to check in your own run

These are the checks the issue asks for. None of them was run here:

1. A signed-in user calls `conversations_history` on a channel the bot was invited to, and gets its
   messages. On a channel the bot is not in, Slack answers `not_in_channel` **(docs)**.
2. byward's audit has an `mcp_request_handled` record for the call, with that user's key.
3. A direct `tools/call` to the server without the API key is refused, and with a wrong key too.
4. `tools/list` through byward shows only the tools in `SLACK_MCP_ENABLED_TOOLS`.

## Sources

Read on 2026-12-05:

- Slack: [Slack MCP server](https://docs.slack.dev/ai/slack-mcp-server/),
  [enterprise-managed authorization](https://docs.slack.dev/authentication/enterprise-managed-authorization/),
  [Sign in with Slack](https://docs.slack.dev/authentication/sign-in-with-slack/),
  [`openid.connect.token`](https://docs.slack.dev/reference/methods/openid.connect.token/),
  [`conversations.history`](https://docs.slack.dev/reference/methods/conversations.history/),
  [`search.messages`](https://docs.slack.dev/reference/methods/search.messages/).
- slack-mcp-server v1.3.0: `cmd/slack-mcp-server/main.go` (transports), `pkg/server/auth/sse_auth.go`
  (the API key), `pkg/server/server.go` (tool registration), `pkg/provider/api.go` (token
  precedence), `docs/03-configuration-and-usage.md`.
