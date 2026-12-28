# OpenID Foundation conformance runs, not certification

How byward, as an OpenID Connect client (`BYWARD_IDP=oidc`), does in the OpenID Foundation's
[conformance suite](https://gitlab.com/openid/conformance-suite). **byward is not certified, and
nobody but the project has reviewed these runs.** Certification needs every module of a plan to
finish, and 15 of byward's 38 can't: 14 because byward never calls the UserInfo Endpoint, one because
it refuses the sign-in.

- **Run:** 2026-12-28, byward at commit `6b99a717`.
- **Suite:** `release-v5.3.6`, commit `20a8e959`, run locally in Docker:
  - server image `sha256:d138e9c6001468a676446ae817573203f824788b85cda968b7a998428f887510`;
  - nginx image `sha256:71628b8fe29dabad0cb27ca73ba0a20689d9d0ffd56bf02b050fbff802e9cbe1`.
- **Suite source read:** commit `60e2c1d8`, which has no image. `git diff 20a8e959 60e2c1d8` changes
  five files, `pom.xml` and the suite's browser code, and none of its relying-party tests.

## Results

Each plan ran twice, once per client authentication method byward has (`client_secret_post` and
`private_key_jwt`). Every module that ran with both gave the same result with both. One,
`invalid-sig-hs256`, applies only with a secret, so there are 75 runs of 38 modules:

| Plan | Modules | Passed | Waiting | Skipped | Failed |
|---|---|---|---|---|---|
| Config (`oidcc-client-config-certification-test-plan`) | 6 | 3 | 2 | 1 | 0 |
| Comprehensive (`oidcc-client-test-plan`; not a certification plan) | 29 | 15 | 12 | 1 | 1 |
| Refresh token (`oidcc-client-refreshtoken-test-plan`; not a certification plan) | 3 | 2 | 1 | 0 | 0 |
| **All, counted once** | **38** | **20** | **15** | **2** | **1** |
| **All, as run** | **75** | **39** | **30** | **4** | **2** |

The Comprehensive plan holds the Config plan's six modules too, so those six count twice.
[oidf-rp-results.tsv](oidf-rp-results.tsv) has every run's result, what byward answered and why it refused.

### What a pass shows

Most of the suite's passes don't prove by themselves that byward checked anything. The table's last
two columns, byward's own answer and its logged reason, do. Of the 20 passed modules:

- **12 would pass whether or not byward accepted the token.** 11 of them send a bad ID token or
  refresh response and expect the client to stop. The suite notices a client that carries on only by
  its UserInfo request, and byward never sends one. The twelfth, `kid-absent-multiple-jwks`, sends a
  valid ID token without a key ID: the suite lets the client refuse it or try every key. byward
  refused in all 12:

  | Module | byward refused because of |
  |---|---|
  | `nonce-invalid` | the nonce |
  | `invalid-iss`, `refresh-token-invalid-issuer` | the issuer |
  | `invalid-aud`, `missing-aud` | the audience |
  | `missing-sub`, `refresh-token-invalid-sub` | the subject: missing, or another user's on refresh |
  | `missing-iat` | the missing `iat` |
  | `invalid-sig-rs256`, `invalid-sig-es256` | the signature |
  | `invalid-sig-hs256` | the algorithm: byward allows no HMAC algorithm, so it never got to the invalid signature |
  | `kid-absent-multiple-jwks` | the missing `kid`, with several keys published |

- **`discovery-issuer-mismatch`** (in two plans) fails a client that goes on to the authorization
  endpoint, so its pass does show that byward refused.
- **`discovery-jwks-uri-keys`** (in two plans) passes once the client has fetched the keys from the
  address discovery gave. byward then accepted the sign-in too.
- **`discovery-openid-config`** (in two plans), **`discovery-webfinger-acct`** and
  **`discovery-webfinger-url`** pass at the first discovery request, and take a later request as an
  error. byward accepted the discovery in `discovery-openid-config`, so the driver stops the browser
  there, before the authorization endpoint. byward has no WebFinger: it takes its issuer from its
  configuration, and it refused the two WebFinger sign-ins because the issuer differed.

## Every module that did not pass

Names are without their prefix, `oidcc-client-test-`. "Waiting" means the suite still expected a
request when the driver stopped the module. No waiting module had a failed check or a warning in its log.

| Module | Plan | Result | Why |
|---|---|---|---|
| `oidcc-client-test` (its full name) | Comprehensive | Waiting | No UserInfo call. byward accepted the sign-in and issued its tokens. |
| `idtoken-sig-rs256` | Comprehensive | Waiting | The same. |
| `signing-key-rotation-just-before-signing` | Config, Comprehensive | Waiting | The same: byward verified the token with the new key. It fetched the keys only after the rotation, so this doesn't show a refetch; `signing-key-rotation` does. |
| `signing-key-rotation` | Config, Comprehensive | Waiting | The same: byward accepted both sign-ins, before and after the rotation. See [key rotation](#key-rotation-within-a-minute). |
| `refresh-token` | Refresh token | Waiting | The same: the refresh succeeded. |
| `scope-userinfo-claims`, `userinfo-bearer-header`, `userinfo-bearer-body`, `userinfo-invalid-sub`, `userinfo-signed`, `aggregated-claims`, `distributed-claims` | Comprehensive | Waiting | They test the UserInfo call or its response, so byward has nothing to test. It accepted the sign-in from the ID token alone. |
| `kid-absent-single-jwks` | Comprehensive | Waiting | byward refused the sign-in. See [no key ID](#an-id-token-without-a-key-id). |
| `idtoken-sig-none` | Config, Comprehensive | Skipped | byward refused the unsigned ID token: it doesn't allow the algorithm `none`. The suite allows both answers, and records "skipped" when no UserInfo request follows. |
| `client-secret-basic` | Comprehensive | Failed | It requires `client_secret_basic`, which byward doesn't have. |

- **No UserInfo call:** in the code flow, the suite ends these success modules only after a
  UserInfo request. byward reads its claims from the ID token and never sends one.
- **The Basic certification plan was not run.** It fixes `client_secret_basic`, so byward would fail
  at its token requests. Its modules are in the Comprehensive plan.
- Whether byward should get `client_secret_basic` and an optional UserInfo call is open:
  [#1235](https://github.com/byward-dev/byward/issues/1235).

### An ID token without a key ID

In `kid-absent-single-jwks` the ID token names no key (`kid`), and the suite publishes four signing
keys of different types, one of them RSA. The suite expects the client to pick the RSA key by its
type. byward accepts a token without a `kid` only when the IdP publishes a single signing key. That
follows [OIDC Core §10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing): "If there
are multiple keys in the referenced JWK Set document, a kid value MUST be provided in the JOSE
Header."

### Key rotation within a minute

byward fetches the IdP's keys again for an unknown `kid` at most once a minute
([ADR-0011](../adr/0011-idp-adapters.md) §7). The driver therefore waits 61 seconds before the
second sign-in of `signing-key-rotation`. Without that wait, byward refused it. A real user can meet
this: if the IdP starts signing with a new key less than a minute after byward last fetched the
keys, sign-ins fail until the minute is over. An IdP that publishes a new key before it signs with
it makes this unlikely.

## The raw logs are not published

The suite can export each plan's full log. Those exports hold the private keys, client secret and tokens
the suite and the driver made for the run. They are worthless afterwards, but key material doesn't
belong in this repository, and redacting it would break the suite's signatures over the files. The
table and the script below let anyone repeat the runs instead.

## Run it again

It needs Docker, OpenSSL and the network, and takes about six minutes:

```sh
sh scripts/oidf-rp/run.sh
```

[The script](../../scripts/oidf-rp/run.sh) starts the pinned suite with a certificate from a throwaway
CA, runs [the driver](../../internal/server/oidfrp_test.go) and fails if the results differ from the
table. The driver runs byward's own server code, a fresh one per module, without `--dev`, and plays the
user's browser and an MCP client. The suite's authorization endpoint has no login page, so nobody
signs in by hand. The suite's exports stay in `build/oidf-rp/results`, which git ignores.
