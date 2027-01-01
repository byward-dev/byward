# Connect a client to an MCP server behind byward

For people who use an MCP server that byward protects, and for the operator who hands them its URL.
You need that URL, for example `https://mcp.example.com/mcp`, and an account at the organisation's
identity provider (IdP). Enter the URL exactly as you got it, path included.

## Which clients were run

Each client below signed in through byward v0.9.0-rc.1 with Microsoft Entra ID on 2026-12-24. Claude Code
was run again on v0.10.0-rc.2 on 2027-01-01, and is the only one run with [gateway mode](gateway.md),
with several servers from one byward, and with a revoked access.

| Client | Version | Registers with | Called a tool | Renewed its access without a new sign-in |
|---|---|---|---|---|
| [Claude Code](#claude-code) | 2.1.311 | CIMD | yes | yes, on 2027-01-01 |
| [Claude.ai](#claudeai) | web | CIMD | yes | not observed |
| [ChatGPT](#chatgpt) | web | CIMD | yes | yes |
| [VS Code](#vs-code) | 1.151.1 | CIMD | not seen; it signed in and listed the tools | yes |
| [Copilot CLI](#copilot-cli) | 1.0.129 | CIMD | yes | yes |
| [Cursor](#cursor) | 3.32.10 | DCR | yes | yes |

The runs recorded results, not every click. Steps taken from a client's own documentation or help say
so, with the date they were read; menu names may have changed since.

## What you see when you sign in

1. **byward's consent page** opens in the browser. It names the app and the MCP server, how long the
   access lasts, and where the app returns to. If you just started connecting this app, tick the box
   and choose **Allow**. If you didn't, choose **Deny**.
2. **Your IdP's sign-in** follows. If you are already signed in there, it may pass without a question.
3. **The browser returns to the client,** which can now use the server's tools.

Under the app's name, **Trust** says how byward knows the app. "An app calling itself “X”" means that the name is
only the app's own word, whatever it says:

- **"Identified by its web address"**: the app published a client metadata document (CIMD).
- **"Trusted by your operator"**: your operator listed the app or its host as trusted. byward
  may then skip this page for 30 days after you allow the app.
- **"Not verified"**: the app registered itself (DCR) under a name nobody checked. Cursor shows this.

The client renews its access by itself until the time on the consent page is over. You sign in again
after that, or sooner if you don't use it for a long time or your access is revoked
([the lifetimes](revoke-access.md#what-the-proxy-hands-out)).

## Claude Code

1. Add the server. `my-mcp` is a name you choose:

   ```sh
   claude mcp add --transport http my-mcp https://mcp.example.com/mcp
   ```

2. Run `/mcp` inside Claude Code, select the server and authenticate, or run
   `claude mcp login my-mcp` from a shell.
3. `claude mcp list` shows the server as connected.

- **To sign out:** `claude mcp logout my-mcp`. **To remove the server:** log out first, then
  `claude mcp remove my-mcp`, which deletes the stored tokens but doesn't revoke them
  ([Claude Code docs](https://code.claude.com/docs/en/mcp), read 2026-12-28).
- **Clear authentication,** in `/mcp`, signs you out too: it revoked the access at byward.
- **Questions from the server:** it showed a form and a link to open, and both answers reached the server.
  Through a gateway resource it showed a form from each upstream; a link was not tried there.
- **Several servers, or the same one added twice:** each entry had its own consent page and its own
  sign-in at byward. The second entry for the same server didn't use the first one's.
- **Several servers behind one URL:** the tools had their server's prefix, such as `a_whoami`. A tool that a
  server added showed up by itself. While one server was down, a call to its tool got "The upstream b is temporarily
  unavailable; try again later.", and the other server's tools worked.
- **After your access is revoked,** a call fails with `MCP server "my-mcp" needs you to sign in again (run /mcp
  to re-authenticate)`. The tool list may still show, from Claude Code's own copy. Authenticate again
  in `/mcp`: the consent page comes back, and the tools work again.
- **For the operator:** CIMD, host `claude.ai`. A fixed client ID also works
  ([static client](quickstart-entra.md#optional-claude-code-as-a-static-client)).

## Claude.ai

1. Open [claude.ai/customize/connectors](https://claude.ai/customize/connectors) and choose **Add**,
   then **Add custom connector**.
2. Enter the server's URL, choose **Continue**, then **Add**.
3. Choose **Connect**, and sign in.

These steps, and the limits here, are from [Claude's docs](https://claude.com/docs/connectors/custom/add-unlisted.md),
read 2026-12-05: a Free plan has one custom connector, and on Team and Enterprise only an Owner adds one.

- **Questions from the server:** it showed a form, and the answer reached the server. It also showed a
  link, but wouldn't open it, because the test server's link was a local `http://` address. An
  `https://` link was not tried.
- **For the operator:** CIMD, host `claude.ai`. Claude.ai connects from Anthropic's cloud, so byward
  must be reachable from the internet over `https` on port 443.

## ChatGPT

1. Open [chatgpt.com/plugins](https://chatgpt.com/plugins), choose **+**, then **Add custom MCP server**.
2. Enter a name and the server's URL as the connection URL, and choose OAuth as the authentication.
3. Tick "I understand", choose **Create as a plugin**, and sign in.

These steps, and the plans here, are from [OpenAI's help](https://help.openai.com/en/articles/12584461),
read 2026-12-05: Business, Enterprise and Edu can use every tool, and Pro only tools that read. On
Business only admins and owners can add a server; on Enterprise and Edu, also members they allow. Whether
Free and Plus can add one was not confirmed. It also says Developer mode need not be on first; the
account in the run had it.

- **Questions from the server didn't work in this run.** For a form, the test server answered that the
  client had not declared support, most likely on ChatGPT's side. For a link, ChatGPT itself reported
  "MCP input requires an elicitation-capable caller".
- **For the operator:** CIMD, host `chatgpt.com`. ChatGPT connects from OpenAI's cloud, so byward must
  be reachable from the internet over `https` on port 443.

## VS Code

1. Run **MCP: Add Server** from the Command Palette.
2. Choose HTTP, enter the server's URL, and give it an ID.
3. Sign in when the browser opens.

These steps are from the [VS Code docs](https://code.visualstudio.com/docs/copilot/customization/mcp-servers),
read 2026-12-05.

- **What was seen:** VS Code 1.151.1 signed in and listed the tools. No tool call was seen. Copilot
  Chat ran in VS Code's agent host, which reads its servers from `~/.copilot/mcp-config.json`, not from
  the list you added to, and it sent no token. The last tool call seen through byward was with
  VS Code 1.142.0, on 2026-11-28.
- **Asked to sign in twice, or stuck at "Starting":** see the [CIMD notes](cimd.md#app-notes).
- **Questions from the server:** not tried, since no tool was called.
- **For the operator:** CIMD, host `vscode.dev`. This version was run against byward on the same machine,
  over `http://localhost`, not over `https`.

## Copilot CLI

1. Add the server. This writes it to `~/.copilot/mcp-config.json`:

   ```sh
   copilot mcp add --transport http my-mcp https://mcp.example.com/mcp
   ```

2. Start `copilot`, and sign in when the browser opens. `/mcp` manages the servers.
3. `copilot mcp list` shows the servers you added, and `copilot mcp remove my-mcp` removes one.

The commands are from the help of Copilot CLI 1.0.129, read 2026-12-28. How the sign-in starts was not
recorded.

- **Questions from the server:** it showed a form and a link to open, and both answers reached the server.
- **For the operator:** CIMD, host `github.com`. It was run against byward on the same machine, over
  `http://localhost`, not over `https`.

## Cursor

1. Add the server to `~/.cursor/mcp.json`, beside any servers already there:

   ```json
   {"mcpServers": {"my-mcp": {"url": "https://mcp.example.com/mcp"}}}
   ```

2. Open Cursor's MCP settings, enable the server, and sign in.

The run confirmed the sign-in, but the menu path to those settings was not recorded.

- **Questions from the server:** it showed a form, and the answer reached the server. It can't show a
  link to open: Cursor doesn't declare support for that.
- **For the operator:** DCR, so `BYWARD_DCR` must stay on. Cursor registered twice in the run and used
  the second registration; byward deletes an unused one after 24 hours at the latest. Older versions can fail
  ([Cursor and DCR](dcr.md#cursor)). This version was run against byward on the same machine, over
  `http://localhost`, not over `https`.

## Several servers from one byward

Add each server's URL as its own entry. byward asks for consent for each one
([what users see](several-resources.md#4-what-users-see)). Of the clients here, only
[Claude Code](#claude-code) was run this way.

## When it doesn't work

| What you see | Why | What to do |
|---|---|---|
| "You don't have access to this server." | Your account doesn't pass the operator's [access gate](access-gate.md). The client isn't told, so it waits until its own sign-in times out. | Cancel in the client, ask the operator for access, then sign in again. |
| "You have not been given access to this service." | With Entra: you are not assigned to the application (AADSTS50105). | Ask the operator to [assign you](access-gate.md#entra-recommended-setup). |
| "This app is not registered with the proxy." | byward doesn't know the app or doesn't allow it: its registration expired, its kind of registration is off, or its host is not allowed or is denied. | Connect again from the client. If the message stays, the operator checks the settings below and byward's log. |
| VS Code: "Failed to fetch authorization server metadata from all attempted URLs" | In the run, a tunnel in front of byward answered with its own web page. ngrok's free plan does this to browsers and apps built like one. | Operator: remove that page, or use another way in. |
| A client built on the Go SDK stops with "exceeded 5 retries without progress" | Its open `GET` stream was ended six times. The Go SDK (v1.9.1) counts each ended stream that brought no new event ID, and closes the session at the sixth ([go-sdk#1175](https://github.com/modelcontextprotocol/go-sdk/issues/1175)). byward starts most 2025-11-25 clients' streams with a new event ID, so their end doesn't count. A reverse proxy that cuts idle streams, or restarts of byward, can still cause this for a client on an earlier revision, and at a direct HTTP upstream that answers the stream compressed or runs without authentication. | Operator: raise the reverse proxy's idle timeout for the MCP path. Client's developer: set a higher `MaxRetries` on `StreamableClientTransport`, or `DisableStandaloneSSE: true` if it needs no notifications. |
| You have to sign in again | Your access ended or was [revoked](revoke-access.md#one-user). | Sign in again. If that is refused, ask the operator. |

## For the operator: what to allow

Both kinds of registration are on by default, and any CIMD host is allowed. If you changed that:

| Clients | Needs |
|---|---|
| Claude Code, Claude.ai | [`BYWARD_CIMD`](cimd.md#settings) on, and `claude.ai` in `BYWARD_CIMD_ALLOWED_HOSTS` when it is set |
| ChatGPT | the same, with `chatgpt.com` |
| VS Code | the same, with `vscode.dev` |
| Copilot CLI | the same, with `github.com` |
| Cursor | [`BYWARD_DCR`](dcr.md#settings) on |

A host in `BYWARD_CIMD_TRUSTED_HOSTS` is allowed too. A CIMD or DCR app
that [`BYWARD_CLIENT_DENYLIST`](dcr.md#settings) names is always refused.

## Not yet verified

With every client above, Claude Code included:

- what it shows after a refused sign-in, AADSTS50105 included;
- a link to open, asked by a server in [gateway mode](gateway.md).

With every client but Claude Code:

- what it shows after `byward revoke-user`;
- the same server added twice in one client;
- several servers from one byward, each added as its own entry;
- several servers behind one URL (gateway mode).
