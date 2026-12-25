# How to run the FIPS 140-3 variant

Each release also ships a FIPS 140-3 variant of byward: the same code, built with Go's
`GOFIPS140=v1.26.0` ([ADR-0019](../adr/0019-packaging.md), amended 2026-12-13). It uses the
FIPS 140-3 validated Go Cryptographic Module v1.26.0
([CMVP certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581)),
and runs in FIPS 140-3 mode by default.

> Needs a release published after this page was added. Earlier releases have no `-fips` image or
> archives.

Use it when a policy you must meet asks for FIPS 140-3 validated cryptography. Otherwise use the
standard build: Go says programs that do not need FIPS 140-3 "should not enable FIPS 140-3 mode"
([go.dev/doc/security/fips140](https://go.dev/doc/security/fips140)).

## How to describe it

Say that byward **uses the FIPS 140-3 validated Go Cryptographic Module (certificate #5581)**. Never
say byward is "FIPS certified" or "FIPS validated": the certificate covers Go's module, not byward,
and not the rest of your deployment. Go says that using a validated module "may not—on its own—satisfy
all relevant regulatory requirements".

All of byward's own cryptography comes from Go's standard library, which calls the module: sealing
(AES-256-GCM), hashes, signatures (ECDSA, RSA, Ed25519, ML-DSA), random numbers and TLS. byward
links no other cryptography library.

## 1. Get it

| Artifact | Name |
|---|---|
| Container image | `ghcr.io/byward-dev/byward:vX.Y.Z-fips`, linux/amd64 and linux/arm64. There is no moving tag |
| Archives | `byward-fips_X.Y.Z_linux_amd64.tar.gz`, `byward-fips_X.Y.Z_linux_arm64.tar.gz` |

Linux only: the darwin archives are for development and have no FIPS variant. The image contract
(binary path, state directory, uid 65532) is the standard image's, so a `COPY --from` image works the
same way with the `-fips` tag. The variant is signed, attested and listed in `checksums.txt` like
the standard build: verify it with the commands in
[packaging](../reference/packaging.md#verifying-a-release), using the `-fips` tag or archive name.

## 2. Check it

```sh
go version -m byward | grep GOFIPS140   # build GOFIPS140=v1.26.0-cd900eea
byward doctor
```

Doctor's **FIPS 140-3 mode** check passes with "on, with the Go Cryptographic Module v1.26.0 (CMVP
certificate #5581)". It warns when:

- the `-fips` build runs with `GODEBUG=fips140=off`, which turns FIPS 140-3 mode off;
- the standard build runs with `GODEBUG=fips140=on`: the mode is on, but its module is the
  standard library's own, which has no certificate;
- `GODEBUG=fips140=only` is set. Go means this mode for "testing, assessment, and debugging", not
  production: an algorithm that is not approved returns an error or panics. For example, an IdP
  whose keys carry an `x5c` certificate chain cannot be parsed, since go-jose computes the leaf
  certificate's SHA-1 thumbprint: sign-in gets `502`, and the log's "JWKS unavailable" names the
  `x5c` chain. `byward doctor` reports it in the `entra signing keys` and `ID-JAG issuer` checks;
  the oidc adapter's checks do not load the IdP's key set, so they do not detect it.

Doctor reports its own process, so run it with the same binary and the same `GODEBUG` as the proxy.

## 3. What changes in FIPS 140-3 mode

**TLS, on the listener and every outbound connection** (the IdP, an https upstream, PostgreSQL,
OTLP, client metadata documents). Go's TLS negotiates only what FIPS 140-3 approves
(`crypto/tls`, `defaults_fips140.go` in Go 1.27.5):

- TLS 1.2 and 1.3 only. TLS 1.0 and 1.1 are dropped; byward's listener refuses them in any build.
- AES-GCM cipher suites only: ChaCha20-Poly1305 is dropped. In TLS 1.2, only the ECDHE suites with
  AES-GCM remain of Go's defaults.
- TLS 1.2 needs the Extended Master Secret extension ([RFC 7627](https://www.rfc-editor.org/rfc/rfc7627))
  on both sides: a TLS 1.2 peer without it fails the handshake. TLS 1.3 is not affected.
- Key exchange: the hybrids X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the
  classical P-384, P-521 and P-256.
  Plain X25519 is dropped, while the hybrid X25519MLKEM768 stays. A peer that offers only X25519
  as its classical group still connects when it offers a hybrid group.
- Certificates: RSA of 2048 bits or more, ECDSA on P-256, P-384 or P-521, Ed25519 and ML-DSA. A peer
  with a smaller RSA key fails the handshake. So does byward's own listener certificate
  (`BYWARD_TLS_CERT_FILE`) with another key: `doctor` does not check its key type.

A peer that supports none of these fails to connect. Test the IdP, the upstream, PostgreSQL and the
OTLP collector with the `-fips` build before you switch.

**PostgreSQL: use SCRAM-SHA-256.** MD5 password authentication uses MD5, which FIPS 140-3 does not
approve: in FIPS 140-3 mode it still connects, and under `GODEBUG=fips140=only` it panics (both
run against PostgreSQL 18). Make the driver refuse it: add `require_auth=scram-sha-256` to the
connection string in `BYWARD_STORE_POSTGRES_DSN_FILE` ([PostgreSQL how-to](postgres.md#2-give-the-proxy-the-connection-string)):

```sh
postgres://byward:<password>@db.internal.example:5432/byward?sslmode=verify-full&sslrootcert=/etc/byward/db-ca.pem&require_auth=scram-sha-256
```

A server that asks for MD5 then fails the connection at startup with `authentication method
requirement "scram-sha-256" failed: server requested md5 authentication`. SCRAM-SHA-256 is
PostgreSQL's default `password_encryption` since version 14.

**Sealing keys.** byward seals with AES-256-GCM and a random 96-bit nonce, the construction of
FIPS 140-3 Implementation Guidance C.H that limits each key to 2^32 seals. Each purpose seals with
its own key, derived from the key file, so the count is per purpose: access tokens, codes, and boxes
of each kind. Rotate before then ([sealing keys](sealing-keys.md#limits)).

**Memory.** Module v1.26.0 seeds its random number generator from a CPU jitter entropy source, which
"consumes 32 MiB of BSS memory" (Go). It is resident: a program that only reads random bytes peaked
at 35 MiB built with `GOFIPS140=v1.26.0` and at 2.5 MiB without it (Linux arm64, Go 1.27.5). Add
about 33 MiB to each replica's memory in [sizing](size-replicas.md).

## What it does not cover

- **The other side of each connection.** The ingress, the IdP, PostgreSQL and the upstream run their
  own cryptography. Whether they are validated is their vendors' claim, not byward's. The
  [post-quantum hops](harden-a-deployment.md) byward does not control are the same hops.
- **Your operating environment.** CMVP certificates list the operating environments the module
  was tested on. Check that yours is listed, or what your policy asks when it is not.
- **Choosing the algorithms.** byward sets no cipher suites or key exchange groups of its own, and
  has no setting for them: FIPS 140-3 mode filters Go's defaults. So there is no way to ask for pure
  ML-KEM-1024 alone, as CNSA 2.0 does.
