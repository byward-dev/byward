# Architecture decision records

Decisions for byward, one file each. ADRs 0003–0024 came from the v0.1 features (F1–F22 in
[`docs/archive/features.md`](../archive/features.md)), grilled with the procedure in
[`docs/quality-lenses.md`](../quality-lenses.md); later ADRs and amendments come from GitHub issues.
An ADR is changed only by an amendment: a later ADR (`ADR-NNNN`) or a dated section or note in the
ADR itself, with its issue. The last column lists both.

| ADR | Decision | Feature | Amendments |
|---|---|---|---|
| [0001](0001-scope-auth-only-proxy-entra-first-class.md) | Scope: auth-only proxy, public OSS, Entra first-class | — | ADR-0035; ADR-0036; 2026-11-06 (rate limiting) |
| [0002](0002-repo-structure-for-agents.md) | Repository structure optimised for coding agents | — | 2026-11-14 (§2, features.md archived; §8, skills) |
| [0003](0003-upstream-kinds.md) | Upstream kinds: HTTP relay; stdio processes never shared between users | F1 | ADR-0025; ADR-0035; ADR-0036 (§1, §3); 2026-12-04 (#182, Landlock isolation) |
| [0004](0004-spec-revisions-pass-through.md) | Spec revisions: serve both eras, pass through, never translate | F2 | ADR-0007; ADR-0036 (superseded for gateway mode); 2026-11-06 (#61); 2026-11-07 (#168) |
| [0005](0005-auth-modes-broker-only.md) | Auth modes: broker only (a loopback no-auth mode added by ADR-0027) | F3 | ADR-0027; ADR-0035 |
| [0006](0006-token-model.md) | Token model: minted, sealed proxy tokens with a revocation deny list | F4 | ADR-0007; 2026-11-14 (#287); 2026-11-28 (#722); 2026-12-13 (#804, #938); 2026-12-14 (#985); 2026-12-18 (#1075); 2026-12-27 (#1179); 2026-12-28 (#1242); 2026-12-29 (#1247, #1243) |
| [0007](0007-state-and-storage.md) | State and storage: one store interface, embedded SQLite by default | F5 | ADR-0035; ADR-0036 (§4); 2026-11-07 (#150); 2026-11-13 (#227, PostgreSQL); 2026-11-14 (#365, §5: no generated keys) |
| [0008](0008-client-registration.md) | Client registration: static, CIMD and DCR, strictly validated | F6 | ADR-0032 (§4, §8–9); 2026-11-14 (#338); 2026-12-14 (#997, §6); 2026-12-30 (#1302, §3) |
| [0009](0009-redirect-uri-policy.md) | Redirect URI policy: exact HTTPS, any-port loopback, re-checked at /token | F8 | ADR-0010; 2026-11-06 (DCR); 2026-11-17 (diagnostics) |
| [0010](0010-consent-screen.md) | Consent screen: before the IdP, per client, remembered only for trusted clients | F7 | 2026-11-06 (#90, slices 1.4, 1.6, 2.1); 2026-11-07 (#126); 2026-11-14 (#287, #363); 2026-11-28 (#722) |
| [0011](0011-idp-adapters.md) | IdP adapters: small interface, generic OIDC with presets, Entra on top | F9 | ADR-0026; ADR-0030; 2026-11-14 (#286, #306) |
| [0012](0012-entra-specifics.md) | Entra specifics: v2, tid+oid, own API scope at login, certificate credentials | F10 | — |
| [0013](0013-discovery-and-errors.md) | Discovery and errors: both well-known paths, one issuer, `iss` everywhere | F16 | ADR-0035 |
| [0014](0014-token-validation.md) | Token validation: header only, sealed checks, no store on the request path | F11 | ADR-0022; 2026-11-07 (#64) |
| [0015](0015-access-gate.md) | Authorization: an access gate at login and refresh, no per-request denials | F12 | 2026-11-06 (slice 1.5); 2026-11-07 (#126); ADR-0014 (#64); ADR-0011 (#286); ADR-0035 (§1); ADR-0036 (Context, §1, §6) |
| [0016](0016-identity-propagation.md) | Identity propagation: an RFC 9068 assertion for the upstream, strip then inject | F13 | 2026-11-07 (#151, #64); 2026-11-08 (#187, #207); 2026-11-14 (#330) |
| [0017](0017-delegation-obo.md) | Delegation: proxy-side Entra On-Behalf-Of (v0.2, amended) | F14 | ADR-0029; ADR-0033; 2026-11-06 (release); 2026-11-07 (slice 4.2); 2026-11-08 (#195, #141) |
| [0018](0018-hardening.md) | Hardening: Origin and Host checks, bounded HTTP, Rewrite-only proxying | F17 | ADR-0032 (§1–2); 2026-11-06 (OAuth rate limits; #102, #103, #105); 2026-11-07 (#167); 2026-11-14 (§13, invariants list moved); 2026-12-29 (#1203); 2026-12-30 (#1305) |
| [0019](0019-packaging.md) | Packaging: a signed container image and Linux binaries for servers | F19 | 2026-11-13 (#183, TLS) |
| [0020](0020-configuration.md) | Configuration: flags and env, secrets from files, one registry | F18 | 2026-11-17 (#458, §6); ADR-0031 (§4, §6); ADR-0032 (§4); ADR-0035 (§3); ADR-0036 (§2, §3) |
| [0021](0021-observability.md) | Observability: redacted logs, an audit stream, one request ID, telemetry off by default | F20 | 2026-11-06; ADR-0036 (§15) |
| [0022](0022-machine-to-machine.md) | Machine-to-machine: accept Entra app-only tokens, opt-in (v0.2, amended) | F15 | ADR-0034 (§10); ADR-0035; 2026-11-06 (release); 2026-11-07 (#64); 2026-12-30 (#1295, #1344) |
| [0023](0023-project-governance.md) | Project governance: 0.y.z with a stability contract, Apache-2.0 §5, disclosed AI help | F22 | — |
| [0024](0024-testing-strategy.md) | Testing strategy: a Docker-free check, a client simulator, conformance three ways | F21 | ADR-0027; 2026-11-06 (real clients); 2026-11-07 (#164); 2026-11-14 (§7) |
| [0025](0025-upstream-refusal.md) | Upstream refusals are answered as JSON-RPC responses | F1 | — |
| [0026](0026-idp-adapters-go-jose-only.md) | IdP adapters depend only on go-jose | F9 | — |
| [0027](0027-insecure-no-auth.md) | `--insecure-no-auth`, a loopback-only mode without authentication | F3 | — |
| [0028](0028-product-name-byward.md) | The product is named byward | — | — |
| [0029](0029-stdio-downstream-token-socket.md) | stdio upstreams get downstream tokens from a token socket | F14 | ADR-0035 |
| [0030](0030-oidc-roles-groups-claims.md) | Configurable roles and groups claims for OIDC IdPs | F9 | — |
| [0031](0031-setting-shapes.md) | Setting shapes: display and refusal | F18 | — |
| [0032](0032-one-host-rule.md) | One host rule: one parser, a rule per setting class, one host-name character set | F17, F18 | 2026-11-21 (#521, §6); 2026-11-26 (#524, §2 class S); 2026-11-26 (#644, §2); 2026-11-26 (#656, §2) |
| [0033](0033-downstream-tokens-token-exchange.md) | Downstream tokens by RFC 8693 token exchange | F14 | — |
| [0034](0034-enterprise-managed-authorization-id-jag.md) | Enterprise-Managed Authorization: the broker redeems ID-JAGs, built when a mainstream client ships it | F15 | — |
| [0035](0035-several-protected-resources.md) | Several protected resources on one byward: a resources file, one upstream per resource | F1 | ADR-0036 (§1, §2, §7, §8, Consequences); 2026-12-08 (#872, §11 seams); 2026-12-08 (#863, §11 stdio pool) |
| [0036](0036-resource-modes.md) | Resource modes: direct mode, and gateway mode over several upstreams with optional tool permissions (accepted 2026-12-13 after its §17 prototype; built after v0.7) | F1, F2, F12, F18 | 2026-12-12 (§§18–25; #917); 2026-12-13 (#907, the §17 prototype's phases 1–5; §10 rewritten for several replicas) |

## Writing a new ADR

- Next number: one above the highest in this table; file `NNNN-short-slug.md`.
- Header: title, `Status`, `Date`, `Issue`. Then Context, Decision, Consequences, and Considered
  options when the rejected alternatives are worth remembering.
- An ADR is not rewritten after acceptance. A later ADR that changes it adds an
  "_Amended by ADR-NNNN_" note at the affected line; a change recorded in the ADR itself is a dated
  "## Amendment" section or "_Amended <date> (#n)_" note. Either way, add it to the Status line and
  to the Amendments column here.
- Add the row to this table in the same PR.
