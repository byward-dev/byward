# Keys and secrets reference

Every key, certificate and secret byward holds or uses: its algorithm, where it comes from, what it
may be used for, and how long to use it (ASVS 5.0.0 11.1.1, 11.1.2). Algorithms and what a quantum
computer would change are in [Cryptography](../security-posture.md#cryptography); the tokens the
keys protect are in the [token model](../security-posture.md#token-model).

## Policy

- **The operator makes every long-term key; byward makes none** (ADR-0007 §5, ADR-0016 §10). byward
  only reads them.
- **Every key is a file.** A key or another PEM secret given inline refuses to start outside
  `--dev`; only a scalar secret may come from its own variable (ADR-0036 §2). A secret file with
  any permission for its group or others is refused unless it is on a read-only mount, and a
  world-writable key file always (`internal/secretfile`, [secure defaults](../security-posture.md#secure-defaults)).
  Deliver them from a secrets manager ([hardening](../how-to/harden-a-deployment.md#sealing-keys-and-secret-files)).
- **Read at start.** byward reads a key or secret once, when it starts; a change takes a restart.
  It has no reload signal. Two exceptions: the TLS pair, read again at the next handshake after
  either file changes, and the Entra federated token, read at every token request.
- **Each key has one use**, in the table below. The sealing key ring serves seven kinds of artifact,
  but each of its keys derives one key per purpose, and only that derived key seals and opens the
  purpose's artifacts (ADR-0006 §8).
- **Every replica holds the same keys**, by design: any replica must open what another sealed. A
  stdio upstream process can read them, since it runs as byward's user (Known gaps, #182).
- **Cryptoperiods** follow NIST SP 800-57 Part 1 Rev. 5 (May 2020), Table 1, as the column below
  gives them. Rotate each key within its period, and at once when it may have leaked. The column
  is NIST's suggestion; your own policy may be shorter.
- **This list changes with the code.** A change that adds or removes a key or secret setting
  updates it.

## Inventory

| Key or secret | Algorithm | Comes from | Used only for | NIST cryptoperiod | Rotate by |
|---|---|---|---|---|---|
| Sealing keys | AES-256-GCM, 32 random bytes, random 96-bit nonce | The operator, `openssl rand -base64 32`; one file per key in `BYWARD_KEYS_DIR` (`internal/token/keyring.go`) | Sealing access tokens and codes, and boxing the login cookie, the IdP tokens at rest, the consent flow, the consent hint cookie and the upstream's MCP session IDs (invariant 13), each with its purpose's own derived key and its purpose as associated data (`internal/server/wire_parts.go`) | Symmetric data-encryption key: under 2 years to seal; to open, until what it sealed has expired | Adding a file whose name sorts last, restarting, and removing the old one after the refresh-token idle lifetime plus a day, 15 days by default ([sealing keys](../how-to/sealing-keys.md#rotating)). Also before a key seals 2^32 artifacts of one purpose, the random-nonce bound (`internal/token/token.go`) |
| Identity assertion signing keys | ES256, ECDSA P-256 | The operator; one PEM file per key in `BYWARD_ASSERTION_KEYS_DIR` (`internal/assertion/keys.go`) | Signing the identity assertion to the HTTP upstream; the public halves are served as the JWKS | Private signature key: 1 to 3 years | Adding a key whose name sorts last, restarting, and removing the old one at least 6 minutes later ([identity assertion](../how-to/identity-assertion.md#5-rotate-the-signing-key)) |
| TLS certificate and key | As the certificate says; byward checks no size | The operator or the platform: `BYWARD_TLS_CERT_FILE`, `BYWARD_TLS_KEY_FILE` (`internal/servingcert`) | The public listener's TLS | Private authentication key: 1 to 2 years | Replacing both files; the next handshake serves them. A warning from 30 days before the end date ([TLS](../how-to/tls.md)) |
| Entra client certificate | RSA, 2048 bits or more; `PS256` client assertions with `x5t#S256` | The operator: `BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE` (`internal/idp/entra/certificate.go`) | Authenticating byward at Entra's token endpoint: sign-in, refresh and On-Behalf-Of | Private authentication key: 1 to 2 years | Uploading the new certificate beside the old one, replacing the file, restarting, deleting the old one ([certificate](../how-to/entra-certificate.md)). An expired one refuses to start |
| Entra client secret | A shared secret | Entra: `BYWARD_ENTRA_CLIENT_SECRET_FILE`; `BYWARD_ENTRA_CLIENT_SECRET_EXPIRES_AT` warns from 30 days before its end | As the certificate | Symmetric authentication key: under 2 years | Adding a new secret in Entra, replacing the file, restarting, deleting the old one |
| Entra federated token | A JWT the platform issues; byward signs nothing | The platform: `BYWARD_ENTRA_FEDERATED_TOKEN_FILE` | As the certificate | The platform's | The platform; byward reads the file at every request ([federated credential](../how-to/entra-federated-credential.md)) |
| OIDC client key | RSA, 2048 bits or more, with `PS256` or `RS256`; or P-256 with `ES256` | The operator: `BYWARD_OIDC_CLIENT_KEY_FILE` (`internal/idp/clientauth.go`) | Authenticating byward at the OIDC IdP's token endpoint, and at its token exchange without an exchange client | Private authentication key: 1 to 2 years | Registering the new key at the IdP, replacing the file and key ID, restarting, removing the old key |
| OIDC client secret | A shared secret | The IdP: `BYWARD_OIDC_CLIENT_SECRET_FILE` | As the OIDC client key | Symmetric authentication key: under 2 years | As the Entra client secret, at the IdP |
| Token-exchange client key or secret | As the OIDC client's | `BYWARD_OBO_CLIENT_KEY_FILE` or `BYWARD_OBO_CLIENT_SECRET_FILE`, with `BYWARD_OBO_CLIENT_ID` | The RFC 8693 token exchange only ([downstream APIs](../how-to/downstream-apis.md)) | As the OIDC client's | As the OIDC client's |
| Static client secrets | Shared secrets of 32 bytes or more, compared as SHA-256 digests in constant time | The operator: `client_secret_file` in `BYWARD_STATIC_CLIENTS_FILE` (`internal/registration/static.go`) | Authenticating that static client at `/token` and `/revoke` | Symmetric authentication key: under 2 years | Giving the client the new secret, replacing the file, restarting ([static clients](static-clients.md)) |
| Static client public keys | RSA, 2048 bits or more, or P-256; `RS256`, `PS256` or `ES256` assertions | The operator: `jwks` or `jwks_file` in the static clients file | Verifying that client's `private_key_jwt` assertions | Public authentication key: 1 to 2 years | The client's owner makes the new key; add it beside the old one, restart, remove the old one |
| Upstream credential | An opaque header value, at most 4096 bytes | The operator or the upstream: `BYWARD_UPSTREAM_CREDENTIAL_FILE` | Requests to the HTTP upstream ([upstream credential](../how-to/upstream-credential.md)) | The issuer's policy | Replacing the file and restarting |
| stdio upstream environment | Secrets as `KEY=VALUE` lines | The operator: `BYWARD_UPSTREAM_ENV_FILE` | Each stdio upstream process's environment ([stdio upstream](../how-to/stdio-upstream.md)) | The issuer's policy | Replacing the file and restarting |
| PostgreSQL password | In the connection string, with `sslmode=verify-full` | The operator: `BYWARD_STORE_POSTGRES_DSN_FILE` (`internal/store/postgres`) | Connecting to the store ([PostgreSQL](../how-to/postgres.md)) | The database's policy | Adding the new password in PostgreSQL, replacing the file, restarting, removing the old one |

**Not keys, listed for completeness:**

- **Trust anchors:** the system's trust store, or a private CA through `SSL_CERT_FILE` or
  `SSL_CERT_DIR` ([private CA](../how-to/private-ca.md)); for PostgreSQL, the connection string's
  `sslrootcert`. The IdP's signing keys and a client's `jwks_uri` keys are fetched, and again every
  hour while in use, so a key no longer listed there is refused within the hour,
  or within a day while that fetch fails ([outbound connections](outbound-connections.md)).
- **Hashes:** refresh tokens, spent logins, spent client-assertion `jti`s and answered consent flows'
  IDs are stored as SHA-256 digests, without a key.
- **Downstream tokens** from On-Behalf-Of or token exchange: held in memory only, at most
  10,000, each dropped 60 s before it expires (`internal/downstream`).
- **The stdio token socket** has no secret: it is mode `0600` and answers only its upstream
  process and that process's descendants.
- **Random values** that live for one flow (PKCE verifier, `state`, `nonce`, IDs): from
  `crypto/rand`.

## Changing an algorithm

How a new algorithm would replace one in use (ASVS 11.2.2). A release makes the change; an operator
cannot choose an algorithm by a setting.

- **Sealing.** Every sealed token and box carries a format version and its key ID in its header
  (`internal/token/token.go`, `internal/token/box.go`). A release that changes the cipher for tokens
  changes their version, and an access token of another version is refused
  (`TestAVersion1AccessTokenIsRefused`), so the client refreshes. Stored IdP tokens are boxes: a
  release that changes the box version must still open the old one, or every grant ends. They are
  sealed again, with the current key, at each refresh; there is no command that seals them all again
  at once.
- **The identity assertion.** ES256 stays for now. ML-DSA keys would be published in a separate
  JWKS once an upstream in the how-tos verifies them, so verifiers that cannot parse them keep
  working ([Cryptography](../security-posture.md#cryptography), #789).
- **The IdP's and clients' signatures.** byward verifies what the IdP issues. Its JWKS parser skips
  a key it cannot use, so an IdP that adds a key of a new algorithm does not break sign-in.
- **TLS.** Go's defaults, including the hybrid post-quantum key exchange; they change with the Go
  release byward is built with ([Cryptography](../security-posture.md#cryptography)).
