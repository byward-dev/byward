# Identity assertion reference

What an HTTP upstream receives on every request, and how to verify it. Setup:
[identity assertion how-to](../how-to/identity-assertion.md). Decisions:
[ADR-0016](../adr/0016-identity-propagation.md). This contract is public interface: the RFC 9068
claims are fixed, and byward's own claims are only ever added to.

## On the wire

```http
Authorization: Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6IjIwMjYtMTEtMDEiLCJ0eXAiOiJhdCtqd3QifQ...
```

The header is `BYWARD_ASSERTION_HEADER` (default `Authorization`), and the value is always
`Bearer <JWT>`. Every copy of that header the client sends is removed first, in any spelling (`_` is
read as `-`), so a client can never supply the assertion. The client's own token never reaches the
upstream, whichever header carries the assertion.

The value is about 0.5 KB with ES256. With ML-DSA it is about 4.9 KB (ML-DSA-65) or 6.7 KB
(ML-DSA-87), so every proxy and server between byward and the upstream must accept a header that
long ([ML-DSA, preview](#ml-dsa-preview)).

## The JWT

Header:

| Field | Value |
|---|---|
| `alg` | the signing key's: `ES256` for a P-256 key, or `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` for an ML-DSA key ([ML-DSA, preview](#ml-dsa-preview)) |
| `typ` | `at+jwt` (RFC 9068 §2.1) |
| `kid` | the signing key's ID: its file name in `BYWARD_ASSERTION_KEYS_DIR` |

Claims:

| Claim | Always | Value |
|---|---|---|
| `iss` | yes | byward's issuer: the public URL's origin, e.g. `https://mcp.example.com`, whichever IdP signed the user in |
| `aud` | yes | `BYWARD_UPSTREAM_URL` exactly as configured, e.g. `http://mcp-upstream.internal:3001/mcp` |
| `sub` | yes | the user key, per IdP: see [The user key](#the-user-key-sub) |
| `client_id` | yes | the MCP client's ID at byward (a static ID, a CIMD URL or a DCR ID); for an app-only caller, its Entra application (client) ID |
| `principal_type` | yes | `user`, or `client` for a headless caller with an [app-only token](../how-to/app-tokens.md): check it before treating `sub` as a person |
| `iat` | yes | issued at, seconds |
| `exp` | yes | `iat` + 60 seconds |
| `jti` | yes | 128 random bits, base64url |
| `roles` | `roles` opted in (default) | the user's roles, when they have any: Entra app roles, or for an `oidc` IdP the ID token claim `BYWARD_OIDC_ROLES_CLAIM` names (`roles` by default) |
| `groups` | `groups` opted in | the user's groups: Entra group IDs, or for an `oidc` IdP the claim `BYWARD_OIDC_GROUPS_CLAIM` names (`groups` by default); left out when there are too many ([Groups](#groups)) |
| `email` | `email` opted in, and the IdP verified it or `BYWARD_ASSERTION_UNVERIFIED_EMAIL` is `true` | display only, never for authorization ([Email](#email)) |
| `email_verified` | exactly when `email` is | `true` when the IdP vouched for the address; `false` when only `BYWARD_ASSERTION_UNVERIFIED_EMAIL` let it through (every Entra email) |
| `name` | `name` opted in | display only |

A claim the user has no value for is left out; it is never sent empty. An app-only caller's
assertion carries its app roles when `roles` is opted in, and never `groups`, `email`,
`email_verified` or `name`. Roles and
groups can be up to one hour old ([How fresh the claims are](#how-fresh-the-claims-are)).

Example (from `internal/assertion/testdata/assertion.golden.json`; `jti` is random):

```json
{
  "aud": "http://upstream.internal:3001/mcp",
  "client_id": "https://claude.ai/oauth/claude-code-client-metadata",
  "email": "alex@contoso.example",
  "email_verified": true,
  "exp": 1794042060,
  "groups": ["22222222-2222-2222-2222-222222222222"],
  "iat": 1794042000,
  "iss": "https://mcp.example.com",
  "jti": "<random>",
  "name": "Alex",
  "principal_type": "user",
  "roles": ["byward.user"],
  "sub": "00000000-0000-0000-0000-000000000001:11111111-1111-1111-1111-111111111111"
}
```

### The user key: `sub`

`sub` is who the caller is; authorize on it, never on `email` or `name`. Read `principal_type` first:
only `user` is a person.

| Caller | `sub` |
|---|---|
| user, Entra | `tid:oid`: the tenant and object IDs, lower-case GUIDs; stable and opaque |
| user, `oidc` IdP | the value of the ID token claim `BYWARD_OIDC_SUBJECT_CLAIM` names (`sub` by default). byward warns at start when that claim is one users can change (`email`, `preferred_username`, `upn` or `name`) |
| app-only caller (Entra only) | its service principal's `tid:oid` |

### Email

- `email` and `name` are personal data ([ADR-0021](../adr/0021-observability.md) §4): opt in only
  when the upstream needs them.
- `email` is asserted only when the IdP vouched for it: an [OIDC IdP](../how-to/oidc.md)'s ID token
  said `email_verified: true`. Otherwise it is left out, and every start logs that it is.
  `email_verified` comes with every asserted `email` (ADR-0016, 2026-11-07 amendment).
- Entra's email is display only ([ADR-0012](../adr/0012-entra-specifics.md) §3), and byward never
  treats it as verified. With Entra, `email` therefore asserts nothing unless
  `BYWARD_ASSERTION_UNVERIFIED_EMAIL` is `true`. That setting asserts any IdP's unverified email,
  marked `email_verified: false`, and every start logs that it does.
- Even a verified email is a display value: it can change, and it is not a unique identifier (OIDC
  Core §5.7; Microsoft: "Never use it for authorization"). Never authorize on it; use `sub`.

### Groups

`groups` can be large. With 200 groups, Entra's overage limit, a proxy token is about 11 KiB; with
roles only it stays under 1 KiB. Groups that do not fit in a token are left out entirely, with a
warning in the log. An Entra user over the overage limit has no groups asserted. Either way the
upstream sees no `groups` claim, never a partial list.

### How fresh the claims are

The claims come from the user's proxy token, which byward seals at sign-in and at every refresh, so
a request needs no database lookup. Roles and groups in an assertion can therefore be up to **one
access-token lifetime (1 hour) old**, the same as the [access gate](../how-to/access-gate.md). A
removed role stops being asserted at the client's next refresh. To end a user's access at once, use
`byward revoke-user` ([revoke access](../how-to/revoke-access.md#one-user)).

## Keys

- JWKS at `/.well-known/jwks.json` on the public and the internal listener, `Cache-Control: public,
  max-age=300`, or exported with `byward jwks`. It holds the ES256 keys only, always. ML-DSA keys
  are in a second document, `/.well-known/jwks-ml-dsa.json`, served the same way while an ML-DSA key
  is in the key directory, or exported with `byward jwks --ml-dsa`
  ([ML-DSA, preview](#ml-dsa-preview)). Which of the three an upstream should use, and when
  the plain-http internal listener is safe, is
  [step 2 of the how-to](../how-to/identity-assertion.md#2-point-the-upstream-at-the-public-keys).
- The key whose ID sorts last signs. Older keys stay in the JWKS until you remove their files, so a
  rotation needs no change in an upstream that fetches the JWKS
  ([rotation](../how-to/identity-assertion.md#5-rotate-the-signing-key)).
- With an HTTP upstream, the authorization server metadata advertises the JWKS that holds the
  signing key as `jwks_uri`, at `/.well-known/openid-configuration` and
  `/.well-known/oauth-authorization-server`, so a verifier that only uses OIDC discovery finds it
  (see [By discovery](#by-discovery)). Beside it, `id_token_signing_alg_values_supported` lists the
  algorithms of the keys there, such as `["ES256"]`. OpenID Connect Discovery defines that field for
  ID tokens and requires `RS256` in it; byward issues no ID tokens and has no RSA key, so it lists
  only what it signs with. The keys verify
  identity assertions only: proxy tokens are opaque `byw_` strings, so an MCP client has nothing
  to verify with them. With a stdio upstream there is no assertion and no `jwks_uri`
  ([below](#stdio-upstream)).

## stdio upstream

A stdio upstream gets no assertion: each user's process is started by the proxy, which sets who it
acts for in its environment. The process can trust these, since the operator's own variables may not
start with `BYWARD_`:

| Variable | Value |
|---|---|
| `BYWARD_SUBJECT` | the user key, as `sub` above |
| `BYWARD_ISSUER` | byward's issuer, as `iss` above |
| `BYWARD_PRINCIPAL_TYPE` | `user`, or `client` for an app-only caller |
| `BYWARD_DOWNSTREAM_TOKEN_SOCKET` | with On-Behalf-Of on: the socket to ask for the user's downstream token |

The rest of the process's environment, and how sessions map to processes, is in
[the stdio how-to](../how-to/stdio-upstream.md).

## Without authentication

With `BYWARD_INSECURE_NO_AUTH` ([ADR-0027](../adr/0027-insecure-no-auth.md)) there is no
identity to assert: an HTTP upstream gets no assertion header, and a stdio process runs as
`BYWARD_SUBJECT=anonymous` with `BYWARD_ISSUER=urn:byward:no-auth`.

## Verifying

Check the signature against the JWKS, accepting only the algorithm byward signs with (`ES256`, or
the ML-DSA one after a [switch](#ml-dsa-preview)), then `iss`, `aud`, and `exp` with a leeway of about
30 seconds. Check `typ` = `at+jwt` where the library allows it, so no other JWT signed by these keys
is mistaken for an assertion. Rely on `sub` for who the user is.

The audience is **`BYWARD_UPSTREAM_URL` exactly as you set it**, for example
`http://mcp-upstream.internal:3001/mcp`. That is often an internal name, not the public URL, and a
verifier that expects anything else refuses every request. The issuer is byward's public origin
(`https://mcp.example.com`).

There is no replay cache: the 60-second lifetime and the per-upstream `aud` bound replay.

These examples are the verifiers byward's contract tests run (`internal/assertion/gosdk_contract_test.go`,
`scripts/assertion/`). Examples, not a library. The contract tests also run an ES256-only verifier on
go-jose v4.1.7, a release from before ML-DSA, which accepts the proxy's EC assertions.

### Go: go-sdk

```go
import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

// keys is byward's /.well-known/jwks.json; audience is byward's BYWARD_UPSTREAM_URL.
func verifier(keys jose.JSONWebKeySet, audience string) auth.TokenVerifier {
	return func(_ context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
		tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil || len(tok.Headers) != 1 || tok.Headers[0].ExtraHeaders["typ"] != "at+jwt" {
			return nil, auth.ErrInvalidToken
		}
		k := keys.Key(tok.Headers[0].KeyID)
		if len(k) != 1 {
			return nil, auth.ErrInvalidToken
		}
		var c jwt.Claims
		var extra struct {
			ClientID string   `json:"client_id"`
			Roles    []string `json:"roles"`
		}
		if err := tok.Claims(k[0].Key, &c, &extra); err != nil {
			return nil, auth.ErrInvalidToken
		}
		if err := c.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{audience}, Time: time.Now()}, 30*time.Second); err != nil {
			return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
		}
		return &auth.TokenInfo{UserID: c.Subject, Expiration: c.Expiry.Time(),
			Extra: map[string]any{"client_id": extra.ClientID, "roles": extra.Roles}}, nil
	}
}

// handler = auth.RequireBearerToken(verifier(keys, "http://mcp-upstream.internal:3001/mcp"), nil)(mcpHandler)
```

This is the verifier the contract test runs, so it checks only what the test needs. In your
upstream, also check the issuer (`Issuer` in `jwt.Expected`, byward's public origin) when it trusts
more than one proxy, and read `principal_type` before treating `sub` as a person.

### TypeScript: the MCP TypeScript SDK

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';

const keys = createRemoteJWKSet(new URL('https://mcp.example.com/.well-known/jwks.json'));
const verifier = {
  async verifyAccessToken(token) {
    try {
      const { payload } = await jwtVerify(token, keys, {
        algorithms: ['ES256'],
        typ: 'at+jwt',
        issuer: 'https://mcp.example.com', // byward's public origin
        audience: 'http://mcp-upstream.internal:3001/mcp', // byward's BYWARD_UPSTREAM_URL, exactly
        clockTolerance: 30,
      });
      return { token, clientId: payload.client_id, scopes: [], expiresAt: payload.exp, extra: { sub: payload.sub, roles: payload.roles } };
    } catch (e) {
      throw new InvalidTokenError(e.message);
    }
  },
};
app.use('/mcp', requireBearerAuth({ verifier }));
```

### Python: FastMCP

```python
from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import JWTVerifier

verifier = JWTVerifier(
    jwks_uri="https://mcp.example.com/.well-known/jwks.json",
    issuer="https://mcp.example.com",  # byward's public origin
    audience="http://mcp-upstream.internal:3001/mcp",  # byward's BYWARD_UPSTREAM_URL, exactly
    algorithm="ES256",
)
mcp = FastMCP("my-server", auth=verifier)
```

FastMCP's `JWTVerifier` does not check `typ`.

Tested versions: go-sdk 1.8.0, the TypeScript SDK 1.32.1 with jose 6.2.13, FastMCP 4.1.3.

### By discovery

Some verifiers take only an issuer and find the keys through OIDC discovery:
`<issuer>/.well-known/openid-configuration` → `jwks_uri`. Give them byward's issuer, its public
origin (`https://mcp.example.com`). The discovery document names that issuer, so the assertion's
`iss` matches it. byward's contract test follows this path (`TestAVerifierUsingDiscoveryFindsTheAssertionKeys`),
and `byward doctor` checks it ("identity assertion keys (discovery)"). The snippets below are not run
by byward's tests; their field names are from each project's code or docs, checked 2026-11-07.

**MCP Toolbox for Databases** (`generic` auth service, v1.19.0; run end to end in
[the how-to](../how-to/behind-byward/mcp-toolbox.md)). It has no JWKS field: it reads `jwks_uri`
from `<authorizationServer>/.well-known/openid-configuration` and checks `iss` against the
document's `issuer` and `aud` against `audience`. It does not check `typ`, so the audience is what
binds the assertion to this upstream. Its key library takes the algorithm from the JWK's `alg`,
which byward sets to `ES256`. Leave `scopesRequired` unset: the assertion has no `scope` claim.

```yaml
kind: authService
name: byward
type: generic
mcpEnabled: true
authorizationServer: https://mcp.example.com            # byward's public origin
audience: http://mcp-upstream.internal:3001/mcp         # byward's BYWARD_UPSTREAM_URL, exactly
```

**OpenSearch.** Its `jwt` authenticator takes the JWKS directly (`jwks_uri`, OpenSearch 3.3 and
later); its `openid` authenticator uses discovery (`openid_connect_url`):

```yaml
http_authenticator:
  type: jwt
  challenge: false
  config:
    jwks_uri: https://mcp.example.com/.well-known/jwks.json
    # or, with type: openid:
    # openid_connect_url: https://mcp.example.com/.well-known/openid-configuration
    required_issuer: https://mcp.example.com
    required_audience: http://mcp-upstream.internal:3001/mcp
    subject_key: sub
    roles_key: roles
```

[OpenSearch MCP behind byward](../how-to/behind-byward/opensearch-mcp.md) has a verified run of the
`jwt` authenticator with the OpenSearch MCP server.

**Go: go-oidc** (v3.22.0). Discovery checks that the document's `issuer` is the one given, and the
verifier takes its algorithms from the document's `id_token_signing_alg_values_supported` when
`SupportedSigningAlgs` is unset. Without that list it accepts only `RS256` and refuses every
assertion, and below Go 1.27 it drops the ML-DSA algorithms from the list, so name the algorithm
anyway, as below. Check `typ` yourself: go-oidc does not.

```go
provider, err := oidc.NewProvider(ctx, "https://mcp.example.com") // fetches the discovery document
if err != nil {
	return err
}
v := provider.Verifier(&oidc.Config{
	ClientID:             "http://mcp-upstream.internal:3001/mcp", // aud: byward's BYWARD_UPSTREAM_URL
	SupportedSigningAlgs: []string{oidc.ES256},
})
tok, err := v.Verify(ctx, raw) // checks the signature, iss, aud and exp; tok.Subject is the user key
```

Without discovery, `oidc.NewVerifier("https://mcp.example.com", oidc.NewRemoteKeySet(ctx, jwksURL), cfg)`
does the same with the JWKS URL given directly.

## ML-DSA (preview)

byward can sign the assertion with ML-DSA (FIPS 204), a signature believed to resist quantum
computers. It is a preview: no upstream that byward's how-tos cover verifies an ML-DSA assertion at
its latest release yet (#817). Grafana is closest; its support is tracked in grafana/grafana#139728.

- **The key decides.** There is no setting: the key whose ID sorts last signs, and its type gives
  `alg`. An ML-DSA key is a seed-only PEM PKCS#8 file
  ([how-to](../how-to/identity-assertion.md#ml-dsa-keys-preview)); byward accepts ML-DSA-44, -65 and
  -87, and warns at start for -87 because of its header size. ML-DSA-65 is the documented choice.
- **Its own JWKS.** ML-DSA public keys (`kty` `AKP`, RFC 9964, each with its `alg`) are served at
  `/.well-known/jwks-ml-dsa.json`, never in `/.well-known/jwks.json`. An `AKP` key beside an EC key
  makes many verifiers refuse the whole set, and so stop verifying ES256 too: Grafana 13.3.2,
  mcp-trino 4.3.1, go-jose before v4.1.9 or on Go before 1.27, go-oidc 3.16 and earlier, authlib,
  and jwx v3's default parse (#789).
- **Discovery follows the signing key.** `jwks_uri` names the ML-DSA document, and
  `id_token_signing_alg_values_supported` its algorithm, only while an ML-DSA key signs.
- **What can verify it:** go-jose v4.1.9 on Go 1.27 and panva/jose 6.3.1 on Node 24, which byward's
  tests and contract lane run, and go-oidc v3.22.0 on Go 1.27, checked by hand for #817. FastMCP's
  `JWTVerifier` cannot: joserfc 1.8.0, its current release, has no ML-DSA. The Go example above works unchanged with
  `jose.MLDSA65` in place of `jose.ES256`; in TypeScript, `algorithms: ['ML-DSA-65']`, and Node prints
  an experimental-feature warning for ML-DSA.
