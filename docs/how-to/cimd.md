# Let apps sign in with a client metadata document (CIMD)

Claude, Claude Code and VS Code identify themselves with a **Client ID Metadata Document**: their
client ID is an `https` URL, and the document at that URL names the app and lists where it may
return after sign-in. The proxy fetches the document when the app first connects, so these apps
need no registration. This is on by default, and the proxy advertises it in its metadata
(`client_id_metadata_document_supported`). Background: [ADR-0008](../adr/0008-client-registration.md) §4 and §8.

## Settings

| Setting | Default | Effect |
|---|---|---|
| `BYWARD_CIMD` | `true` | `false` stops accepting and advertising CIMD clients. Static clients still work. |
| `BYWARD_CIMD_TRUSTED_HOSTS` | — | Hosts whose documents you vouch for, for example `claude.ai,vscode.dev`. Their apps show as "Trusted by your operator". Consent for their apps is remembered for 30 days per user ([ADR-0010](../adr/0010-consent-screen.md) §2-3); apps of other hosts are asked every time. |
| `BYWARD_CIMD_ALLOWED_HOSTS` | — | When set, only these hosts and the trusted ones may publish documents; any other app is refused before its document is fetched. Empty allows any host. |

Hosts are exact, comma-separated ASCII names, with no scheme, port, path or wildcard: letters,
digits and `- . _` only, at least one dot, no leading, trailing or double dot, and no label that
starts or ends with a hyphen. A subdomain is a different host. An internationalized host goes in its
`xn--` form. An IP address (`203.0.113.5`, `::1`) and a name ending in a number (`127.1`,
`0x7f.0.0.1`, `mcp.10`), which a browser reads as an IPv4 address, are refused at startup: an address
is reached by other spellings too, which no entry could match.

A client ID's host matches an entry in any letter case and with one trailing dot, so
`https://claude.ai./…` is the trusted `claude.ai`; the document's `client_id` must still be its URL
exactly. A client ID whose host is not ASCII once decoded, such as `https://b%C3%BCcher.example/…`,
is refused before its document is fetched: lowering it can name another host than the one its
`xn--` form dials (`g%C4%B0thub.com` lowers to `github.com`, and is dialed as `xn--github-qyd.com`).
MCP clients send an internationalized host in its `xn--` form.

Entries that name the same host (in any letter case), and an allowed host that is also trusted
(trusted hosts are always allowed), still load, with a warning that names them by their place in the
list. When every allowed host is also trusted there is no such warning: removing them all would
empty `BYWARD_CIMD_ALLOWED_HOSTS`, which allows any host.

Any other host's apps show as "Identified by its web address". Every CIMD app's consent page shows
the host that published its document ("Published by"), and warns when the app returns to an
address outside that host's registrable domain (for example claude.ai returning to evil.example;
app.example.com returning to auth.example.com is not flagged).

## What the proxy checks

- **The URL**:
  - `https` on port 443, with a path other than `/`;
  - no user information, query, fragment or `.`/`..` segments;
  - at most 512 characters.
- **The fetch** goes through the SSRF guard:
  - only public addresses, checked after DNS resolution;
  - no redirects, and no environment proxy;
  - at most 5 KB and 5 s.
- **The document**:
  - `client_id` equals the URL exactly, and `client_name` is present;
  - `redirect_uris` follow the [redirect policy](../adr/0009-redirect-uri-policy.md);
  - `authorization_code` is among the grant types. Refresh tokens are issued if `refresh_token` is too, whether or not the app asks for `offline_access`; without it, none are, even with `offline_access`, and the consent page says "up to 1 hour";
  - no client secret. The auth method is `none` or `private_key_jwt`, with `jwks` or `jwks_uri`, which is fetched through the guard too.
- **Caching**:
  - a document is cached for its `Cache-Control` lifetime, kept between 1 minute and 24 hours. A `no-store` document is still reused for 1 minute;
  - errors and invalid documents are never cached;
  - if a refetch fails for a network reason, a timeout, a 5xx, 403, 408 or 429, the last valid copy keeps working for up to 24 hours after it was fetched. Any other 4xx or an invalid document ends it at once;
  - each URL is fetched at most once at a time, and a failing URL at most every 10 seconds;
  - from one [site](../reference/outbound-connections.md#what-counts-as-a-site), documents the proxy doesn't hold are fetched up to 60 times a minute, and those it holds up to 600 times; past that, the held copy keeps working;
  - at most 1,000 documents are held. When a new one needs room, those of apps nobody signed in with go first, then the one used least recently.

If an app's document is refused for good (for example, it no longer matches, is invalid or gone)
when it refreshes, redeems one of its own codes or sends one of its own tokens to `/revoke`, the
grant behind that token or code is revoked, so restoring the document does not bring it back; a
temporary fetch failure never revokes anything.

**To withdraw an app**, its publisher serves 404 or 410 at the document's URL. A 403 counts as a
temporary failure, because it is also what a site answers a sender it blocks: the app's grants stop
refreshing at most 24 hours after the last successful fetch, but they aren't revoked, and work again
if the document comes back.

**To withdraw an app's keys** at a `jwks_uri`, its publisher serves a key set without them, `{"keys":[]}` for
all. The proxy refuses them once it has loaded that set: when the keys it holds are as old as the document may be
cached, or an hour old if that is less. Taking the key set down is slower: while requests for it fail, a 404
included, the proxy uses the keys it holds until they are a day old.

A refused app sees "This app is not registered with the proxy". If its document can't be fetched
for now, the app sees "Try again in a minute", or HTTP 503 with `Retry-After: 60` at `/token` and `/revoke`. The proxy never redirects
back to the app in either case. Each refusal is logged as a warning, "client metadata refused", with the client ID (when it is a valid one) and the reason: the document, or
the keys at a `jwks_uri`, was unacceptable, and `/token` and `/revoke` answer 401 `invalid_client`.
A temporary failure is logged as "client metadata unavailable" and answered with 503 and
`Retry-After: 60`: network trouble, a timeout, a 5xx, 408 or 429 while fetching the document or the
keys, a 403 for the document, or a fetch the proxy held back for its own limits. `byward_cimd_fetches_total` counts fetches by outcome
([observability](../reference/observability.md)).

## Rotating a client's key

This is for a client that signs in with `private_key_jwt`, whether it has a metadata document, registered itself
([DCR](dcr.md)) or is a [static client](../reference/static-clients.md).

**While a client's key set holds more than one signing key, its assertions must name theirs in the `kid` header.**
Without a `kid`, byward accepts an assertion only when the set holds exactly one signing key: a valid public key whose
`use` is `sig` or left out. OpenID Connect Core 1.0
[§10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing) asks for a `kid` too when a set holds several keys.

**With a `kid`,** a client changes its key without an outage. If its assertions have none yet, first give the
current key a `kid` in the key set, wait until byward sees it (step 2), and send it.

1. Add the new key to the key set, with a `kid` of its own. Leave the old key in.
2. Wait until byward can see it:

   | Where the keys are | When byward accepts a new `kid` |
   |---|---|
   | At a `jwks_uri` | A minute after you publish it. byward requests the set again for a `kid` it doesn't know, at most once a minute, so an assertion sent sooner can be refused |
   | `jwks` in a metadata document | Once the document's cache time has passed (1 minute to 24 hours, as above) |
   | `jwks` or `jwks_file` of a static client | After a restart |
   | `jwks` in a dynamic registration | Never: a registration can't be changed. The client registers again, and its users sign in again |

   It takes longer while byward can't load the set, or while a cache in front of it serves the old one.
3. Sign with the new key and its `kid`. If byward refuses an assertion for its key, it revokes nothing and the
   refresh token stays valid, so the client can try again. An authorization code expires after a minute, though, and the
   TypeScript SDK may drop its tokens after such a refusal: the user then signs in again.
4. Wait 6 minutes, until the last assertion signed with the old key has expired, and remove the old key.

**A removed key still works for a while,** which matters when it has leaked:

| Where the keys are | How long byward may still accept a removed key |
|---|---|
| At a `jwks_uri`, registered client | A minute, or an hour while byward's own [limits](../reference/outbound-connections.md#what-counts-as-a-site) hold its request back |
| At a `jwks_uri`, client with a metadata document | As long as the document may be cached, an hour at most; up to a day while the set can't be loaded |
| `jwks` in a metadata document | The document's cache time; up to a day while the document can't be loaded |
| `jwks` or `jwks_file` of a static client | Until a restart |
| `jwks` in a dynamic registration | Until the registration expires, 90 days after its last use |

A cache in front of the set or the document adds its own time.

**Without a `kid`,** a client can't avoid a gap. The set may hold only one key, so the new key has to replace the old
one. byward refuses the new key until it has loaded the changed set, normally within the times in the table above. With
`jwks` in a dynamic registration, the client registers again instead.

**The TypeScript and Python MCP SDKs' own helpers send no `kid`,** and have no option for one, in the versions that were
the latest on 2027-01-02. The client can sign its own assertion instead:

| SDK | The helper | Where to plug in your own |
|---|---|---|
| TypeScript, `@modelcontextprotocol/sdk` 1.32.3 and `@modelcontextprotocol/client` 2.6.0 | `createPrivateKeyJwtAuth`, also when its key is a JWK with a `kid` | the provider's `addClientAuthentication` |
| Python, `mcp` 2.4.1 | `SignedJWTParameters.create_assertion_provider()` | `assertion_provider`, for example of `OAuthApp` |

Only `@modelcontextprotocol/sdk` 1.32.3 was run against byward: refused with two keys in the set, accepted with one.
The others were read, not run.

## App notes

**VS Code** may ask you to sign in twice when you add the server. If the server stays at
"Starting", sign in again from VS Code (the run re-authenticated through VS Code's UI). Both were
observed against Entra on 2026-11-06; the cause is not known.
