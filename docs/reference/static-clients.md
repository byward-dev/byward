# Static clients file

Static clients are MCP clients the operator registers in advance (ADR-0008). They are listed in one
JSON file, given by `BYWARD_STATIC_CLIENTS_FILE` (`--static-clients-file`), by default
`clients.json` in the data directory (`/var/lib/byward/clients.json`). The file is read
once at startup; a change needs a restart (ADR-0020 §9). Static clients are shown on the consent
page as trusted by the operator (ADR-0008 §8).

**The file is optional while CIMD or DCR is on** (both are by default), because apps can then
register themselves:

| CIMD or DCR | The default path is absent | The file lists no clients | A path you set is absent |
|---|---|---|---|
| on | starts, with no static clients | starts, with no static clients | startup error |
| both off | startup error | startup error | startup error |

A path you set must exist, so a typo stops startup instead of silently dropping your clients. A
file that exists but cannot be read, or a dangling symlink at the default path (a broken mount),
is always an error. The startup log line `client sources`
shows the active sources, for example `static_clients=0 cimd=true dcr=true`.

Field names follow RFC 7591. Unknown fields, trailing data after the JSON object and inline secrets
are startup errors, so a typo never silently weakens a client. The file may hold `//` and `/* */`
comments and trailing commas (ADR-0036 §9); a file that does not parse is refused by line and
column, never with its text. A `jwks_file` stays strict JSON, a key set as RFC 7517 writes it.

## Example

```json
{
  "clients": [
    {
      "client_id": "claude-code",
      "client_name": "Claude Code",
      "token_endpoint_auth_method": "none",
      "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"]
    },
    {
      "client_id": "nightly-report",
      "client_name": "Nightly report",
      "token_endpoint_auth_method": "private_key_jwt",
      "redirect_uris": ["https://reports.example.com/oauth/callback"],
      "jwks_file": "keys/nightly-report.jwks.json"
    },
    {
      "client_id": "intranet-portal",
      "token_endpoint_auth_method": "client_secret_basic",
      "redirect_uris": ["https://portal.example.com/mcp/callback"],
      "client_secret_file": "secrets/intranet-portal"
    }
  ]
}
```

## Fields

| Field | Required | Rules |
|---|---|---|
| `client_id` | yes | Printable ASCII without spaces, at most 255 characters, unique in the file. The value the client sends as `client_id`. A client with a secret (`client_secret_basic` or `client_secret_post`) may not hold `+`, `%` or `:` in it: some clients, the MCP TypeScript SDK among them, send HTTP Basic without form-encoding it. byward form-decodes it (RFC 6749 §2.3.1), so `+` would read as a space and `%` as an escape, and Basic ends the client ID at the first `:` (RFC 7617 §2): each would make it another ID, or one that fails to decode. A client without a secret never sends HTTP Basic, so its ID may be a URL. |
| `client_name` | no | Shown on the consent page; defaults to `client_id`. At most 100 bytes of UTF-8, no control characters. |
| `token_endpoint_auth_method` | yes | `none` (public client, PKCE only), `private_key_jwt`, or `client_secret_basic` or `client_secret_post` for a client with a secret. There is no default. The two secret methods mean the same: the client may send its secret either way, HTTP Basic or the form body, one per request (RFC 6749 §2.3.1); a request that sends both is refused. |
| `redirect_uris` | with the `authorization_code` grant | 1 to 10 URIs, each at most 512 characters, following the redirect URI policy below. A client without the `authorization_code` grant lists none, and cannot sign in through `/authorize`. |
| `grant_types` | no | The grants the client may use: `authorization_code`, `refresh_token` and `urn:ietf:params:oauth:grant-type:jwt-bearer`, each at most once, with `refresh_token` only beside `authorization_code`. Left out, the client has `authorization_code` and `refresh_token`. An empty list, or a grant not in that list, is a startup error. The jwt-bearer grant is for redeeming an ID-JAG, with `BYWARD_ID_JAG` on ([ID-JAGs](../how-to/id-jag.md), ADR-0034). |
| `client_secret_file` | with a secret method | Path to a file holding the client secret (at least 32 bytes; a trailing newline is ignored). Only with `client_secret_basic` or `client_secret_post`. |
| `jwks` | with `private_key_jwt` | The client's public signing keys as an inline JWK Set. |
| `jwks_file` | with `private_key_jwt` | Path to a file holding that JWK Set. Give `jwks` or `jwks_file`, not both. |

Relative paths in `client_secret_file` and `jwks_file` are resolved against the directory of the
clients file.

**Secret methods in the metadata:** while a client here uses `client_secret_basic` or
`client_secret_post`, the authorization server metadata lists both methods after `none` and
`private_key_jwt`, so a client that picks its method from that list sends its secret, either way
(ADR-0008 §1, §5).
Without one, only `none` and `private_key_jwt` are listed, which is what CIMD and DCR clients may use.

**Secrets** are never written inline: a `client_secret` field is a startup error that points to
`client_secret_file`. Keep secret files readable only by the proxy (`0600`). To make a new secret,
`openssl rand -hex 32` writes one with only `0-9a-f`. Some clients, the MCP TypeScript SDK among them,
send HTTP Basic without the form-encoding RFC 6749 §2.3.1 asks for. byward accepts the secret either
way, and a hex secret reads the same either way.

**Keys** for `private_key_jwt` must be public keys only (a private key is a startup error), at least
one must be usable for signing, and RSA keys need at least 2048 bits. The client signs its assertion
with the matching private key; the proxy checks `aud` (the token endpoint, or the issuer as its sole
value, as RFC 10070 asks), a short `exp` and a single-use `jti` (ADR-0008 §6).
With more than one signing key, the assertion must name its key in the `kid` header. To change the key, see
[rotating a client's key](../how-to/cimd.md#rotating-a-clients-key).

## Redirect URI policy (ADR-0009)

- **https** URIs must match exactly what the client sends.
- **Loopback http** is allowed only on `localhost`, `127.0.0.1` and `[::1]`. Any port matches, so a
  client that picks a free port at sign-in works with one registered URI. The host is compared
  literally: `localhost` does not match `127.0.0.1`, so register both when a client may use either
  (Claude Code 2.1.229 sent `127.0.0.1`).
- No fragments, no user info, no wildcards, and the scheme in lower case.
- Other schemes, including custom app schemes, are refused.

## Limits

At most 1000 clients and 1 MiB per file. Each key appears once in each object: a key given twice,
in an entry, at the top level or inside `jwks`, is a startup error, since JSON readers would keep the
last value without a word. Field names that differ only in case, such as `redirect_uris` and
`Redirect_URIs`, count as one key, since the proxy reads field names regardless of case. Errors name the client (or its position) and the field, and never contain
a secret.
