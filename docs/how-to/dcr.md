# Let apps register themselves (DCR)

Cursor, Gemini CLI and MCP Inspector register with **Dynamic Client Registration** (RFC 7591):
they send their name and redirect URIs to `/register` and get a client ID back. This is on by
default, and the proxy advertises the endpoint in its metadata (`registration_endpoint`). The MCP
specification (2026-07-28) keeps DCR for compatibility; apps that publish a client metadata
document use [CIMD](cimd.md) instead. Background: [ADR-0008](../adr/0008-client-registration.md)
§2–3 and §8–10.

Anyone who can reach the proxy can register an app. A registration grants nothing by itself: every
sign-in still shows the consent page, marks the app **"Not verified"**, and passes the access gate.

## Settings

| Setting | Default | Effect |
|---|---|---|
| `BYWARD_DCR` | `true` | `false` stops serving `/register` (404) and advertising it. Apps registered earlier are unknown from then on; turning it back on brings back those that have not expired. |
| `BYWARD_CLIENT_DENYLIST` | — | Comma-separated entries the proxy refuses: a CIMD client ID (an `https` URL) or a host name. A host refuses every DCR or CIMD app that returns to it; a subdomain is another host. Give a host in its ASCII (`xn--`) form; the proxy refuses at startup an entry that is not a host name, a client ID whose host is not ASCII once percent-decoded, an IP address among them (a browser reaches one by other spellings too, such as `127.1`). Spellings of the same host or URL match too: letter case, a trailing dot, an internationalized host written in Unicode (and as browsers with older IDNA tables map it: `ß` as `ss`), and for a URL an IP address's spelling (`https://127.1/…` is `https://127.0.0.1/…`, and `[::ffff:8.8.8.8]` is `8.8.8.8`), `:443` and percent-encoding in the path. Two entries that match the same spellings (the same host, or the same URL once folded as above) still load, with a warning that names them by place. Static clients are never checked. |

A DCR client ID alone cannot be denied: the app would just register again. Deny the host it
returns to instead. An app already signed in loses its grant at its next refresh, but its current
access token keeps working until it expires, at most an hour ([one app](revoke-access.md#one-app)).

## What the proxy accepts

- **Redirect URIs** follow the [redirect policy](../adr/0009-redirect-uri-policy.md): `https`, or
  `http` on a loopback host; no custom schemes. URIs that fail are **dropped** and the
  registration keeps the others. If none passes, the answer is 400 `invalid_redirect_uri`. A host
  on the denylist refuses the registration.
- **Authentication:** `none` (the default) or `private_key_jwt` with `jwks` or `jwks_uri`, which
  is fetched through the SSRF guard. A client secret is never issued, and a registration asking for
  one is refused.
  To change the key, see [rotating a client's key](cimd.md#rotating-a-clients-key).
- **Sizes:** a name of at most 100 bytes, at most 10 redirect URIs of 512 characters, a `jwks_uri` of
  at most 512 characters, and a `jwks` of at most 16 KiB and 10 keys. The stored registration is at
  most 28 KiB. A longer redirect URI is dropped, as any that fails the policy; anything else larger is
  refused with 400, naming the field.
- **Grants:** `authorization_code`, optionally `refresh_token`; `response_type` `code`. Scopes
  other than the proxy's scope and `offline_access` are dropped.
- **No management endpoint** (RFC 7592): an app cannot read, change or delete its registration.

The answer (201) echoes every registered field, with the values the proxy substituted, as RFC
7591 §3.2.1 requires.

### Cursor

Use a current Cursor. 3.29.9 is verified; 2.6.22 fails, because it registers only
custom-scheme callbacks. The first release that works is not known.
- **Registration:** the desktop app registers `cursor://anysphere.cursor-mcp/oauth/callback`
  together with `https://www.cursor.com/agents/mcp/oauth/callback`. The `cursor://` URI is
  dropped and logged; the https one is kept.
- **Sign-in:** Cursor sends the https callback at `/authorize`, so the consent page says
  "Returns to www.cursor.com". The authorization code passes through cursor.com, which relays it
  to the desktop app at `http://localhost:8787/callback`. PKCE (RFC 7636) keeps a relayed code
  useless without the verifier the app holds.
- **Older Cursor** (2.6.22): the proxy refuses its registration with `400 invalid_redirect_uri`,
  because no callback passes the redirect policy. Update Cursor.

The consent page shows Cursor as "An app calling itself “Cursor”", with the trust "Not verified", as
every DCR client: the name is what the app registered, not something the proxy checked. Registration, sign-in and the relay
were observed against real Entra on 2026-11-06.

## Limits and lifetime

| Control | Value |
|---|---|
| Rate limit | 30 registrations per minute per client address, at most 10 at once (IPv6 grouped by /64); over it, 429 with `Retry-After` ([rate limits](../reference/rate-limits.md)) |
| Cap | 10,000 live registrations. At the cap, a new registration replaces the oldest one never used; when every one has been used, the answer is 503 `temporarily_unavailable` with `Retry-After: 60` |
| Never used | deleted 24 h after registering if the app never redeemed a code, or earlier at the cap |
| Lifetime | 90 days after the last use: every code redemption or refresh renews it, at most once a day |

An expired or deleted registration is unknown: the sign-in page says the app is not registered,
`/token` answers 401 `invalid_client`, and the app registers again.
A store failure while registering is 503 with `Retry-After: 60`, never a refusal. A store failure
while loading a registration at sign-in or `/token` is a store outage, logged at error as "loading a
client registration failed": the sign-in page answers 503, and `/token` answers 503
`temporarily_unavailable` with `Retry-After: 5`.

## Watching it

Every registration and every refusal is audited as `client_registered`, with outcome `success`
and reason `dcr`, or outcome `failure` and the reason: `invalid_redirect_uri`,
`invalid_client_metadata`, `full`, `unavailable` or `rate_limited`. Those audit records are
rate-limited per client address. `byward_dcr_registrations_total` counts the same outcomes
([observability](../reference/observability.md)). A registration deleted at the cap to make room for
a new one is audited as `client_evicted`, with its client ID, under the same rate limit, and counted in
`byward_dcr_registrations_evicted_total`: if that rises, 10,000 registrations are stored
([what to do](respond-to-alerts.md#client-registrations-full)). Dropped redirect URIs are logged at info as
"client registration dropped redirect URIs", with the client ID and the URIs (scheme, host and
path, never the query). A client whose keys at its `jwks_uri` are refused or cannot be fetched is
logged as for a CIMD client, "client metadata refused" or "client metadata unavailable", with the
client ID and the cause.
