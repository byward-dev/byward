# ADR-0011: IdP adapters — small interface, generic OIDC with presets, Entra on top

- Status: Accepted; amended by ADR-0026 and ADR-0030, and 2026-11-14 (#286, #306; §5's leeway reference corrected)
- Date: 2026-11-05
- Issue: #10 (F9)

## Context

The broker (ADR-0005) is an OAuth client of one **IdP** and uses only the IdP's ID token for identity
at login (ADR-0006). Competitors (source, 2026-11-05): dex uses small capability interfaces with code
per IdP; oauth2-proxy, Pomerium (11 methods) and sigbit use one large interface; ToolHive is
config-driven (`subject_claim`); agentgateway an enum; babs and lethek generic OIDC only. None defends
against IdP mix-up on its IdP leg except dex's per-connector callback. GitHub (no OIDC, no ID token) is
supported by half of them.

OIDC Core §3.1.3.7: `iss` "MUST exactly match", `aud` contains our client ID and no untrusted extra
audiences, `azp`, `exp`, `nonce` checked if sent, signature algorithm agreed. IdP quirks (official
docs): Google's `iss` has two forms and `email_verified` may be a string; Okta's org authorization
server tokens "aren't intended for validation or use by your own apps"; Auth0's issuer ends in a slash
(observed on a live tenant); Keycloak's issuer is `/realms/{realm}`. Entra sends no RFC 9207 `iss`
(confirmed in a real tenant). go-oidc v3.21.0 de-duplicates parallel JWKS refetches but does not
rate-limit them (`oidc/jwks.go`).

## Decision

1. **A small interface** in `internal/idp`, split by capability: `Authenticator` (login URL with
   `state`, `nonce`, PKCE; callback returning an `Identity` — stable subject key, display claims, raw
   claims for authorization rules — plus the IdP tokens); optional `Refresher`, whose errors are
   classed as *sign in again*, *temporarily unavailable* (5xx, timeouts and `invalid_client`, so a
   broken credential never signs everyone out) or *fatal*; optional `Revoker` (best effort, ADR-0006).
2. **`internal/idp/oidc`, the generic adapter.** IdP presets (`google`, `okta`, `auth0`, `keycloak`)
   are data: issuer templates, accepted issuers, required scopes, claim quirks (`email_verified` as
   bool or string, optional `hd` check). `subject_claim` defaults to `sub`; setting it to a mutable
   claim (`email`, `preferred_username`, `upn`) logs a startup warning.
   _Amended 2026-11-14 (#286):_ the roles and groups claims are configurable too (below).
   _Amended by ADR-0030:_ the decision in full.
   _Amended 2026-12-14 (#1022):_ the adapter no longer checks `hd`; Google gets it as a hint, and
   the access gate's hosted domains decide (ADR-0015).
3. **`internal/idp/entra` builds on the generic adapter** (ADR-0012); its subject key is fixed.
4. **Client credentials are an injected service** shared by all adapters: client secret from
   `*_FILE`; `private_key_jwt` with a key file; a client assertion read from a file on every call
   (workload identity). No vendor SDK. _Amended 2026-11-14 (#306):_ the signing algorithm (below).
5. **ID token validation per OIDC Core §3.1.3.7:** exact `iss`; `aud` contains our client ID with no
   untrusted extra audiences; `azp`; `exp`; `iat` within a 30 s skew leeway; `nonce` always sent
   and checked; an algorithm allowlist per IdP (never `HS*` or `none`); signatures always verified,
   including on the direct token-endpoint flow.
6. **Mix-up defence:** a callback path per IdP (`/callback/{idp}`, RFC 9700 §4.4.2.2), the expected
   issuer bound into the sealed `state`, and `iss` required whenever the IdP advertises it. An `iss`
   the IdP sends without advertising it must still equal its issuer (RFC 9207 §2.4 leaves it to local
   policy; #1024). Entra, whose organizations issuer is a template, sends none and is not checked.
7. **Discovery and JWKS:** go-oidc's key set with a rate limit on refetching for an unknown `kid`;
   discovery is lazy with bounded retries and never caches errors; the last good discovery and JWKS
   stay in memory if a refresh fails; readiness is false until discovery succeeds. Presets compare
   issuers exactly as configured and startup checks them against the discovered `issuer`.
   _Amended by ADR-0026:_ the key set is our own (go-jose only).
   _Amended 2026-12-30 (#1300):_ a JWKS is also loaded again for its age, and a set that can't be is
   used for a day at most (below).
8. **Not in v0.1:** GitHub and other non-OIDC providers; several IdPs per proxy (the per-IdP callback
   keeps it possible); PAR, DPoP and IdP logout toward the IdP; on-disk discovery or JWKS caches.
9. **Libraries:** `coreos/go-oidc` v3.21.0, `golang.org/x/oauth2` v0.37.0, `go-jose` v4.1.9.
   _Amended by ADR-0026:_ only `go-jose` v4.1.6.

## Consequences

- An IdP's `error_description` is never shown to users raw; user pages and operator hints are mapped.
- A preset's defaults are public interface: changing one is a breaking change.
- One adapter test suite runs against the fake IdP's profiles and Keycloak (F21); a real-tenant Entra
  lane is a scheduled extra, not the main gate.

## Amendment 2026-11-14 (#286, #306): claims and the client assertion's algorithm

Recorded after the fact. Neither change is in v0.2.0-rc.1: both are on `main`, #286 with #302 and
#306's algorithm setting, `BYWARD_OIDC_CLIENT_KEY_ALG`, with #321. Item 2 describes the signing on
`main`; v0.2.0-rc.1 signs as item 2 does with the setting unset.

1. **Roles and groups claims (#286):** for an OIDC IdP, the access gate and the identity assertion
   read roles and groups from the ID token claims `BYWARD_OIDC_ROLES_CLAIM` and
   `BYWARD_OIDC_GROUPS_CLAIM` name, `roles` and `groups` by default for every preset, so an IdP
   that sends them in a namespaced claim (`https://example.com/roles`) works. A blank or padded
   name, or a claim of the sign-in itself such as `aud`, is a configuration error: `aud` holds our
   client ID, so a gate on it would admit every user of the IdP.
2. **The client assertion's algorithm (#306):** `private_key_jwt` signs with
   `BYWARD_OIDC_CLIENT_KEY_ALG`: PS256 (the default) or RS256 for an RSA key, ES256 for an EC P-256
   key, and the IdP's client must accept that algorithm. RS256 is for an IdP that refuses PS256
   without advertising it (Okta, `Preset.RefusedAssertionAlgs`) (`internal/idp/clientauth.go`;
   [OIDC how-to](../how-to/oidc.md)).

## Amendment 2026-12-27 (#1106): the subject claim refuses the sign-in's own claims

`BYWARD_OIDC_SUBJECT_CLAIM` refuses the claims of the sign-in itself that the roles and groups
claims refuse (amendment 2026-11-14, item 1), with one list (`protocolClaims`,
`internal/config/config_idp.go`), except `sub`, its default. A claim the IdP sets per sign-in
rather than per user would be the user key: `nonce`, `jti` or `at_hash` gives a user a new
identity at each sign-in; `exp`, `iat`, `nbf`, `auth_time` or `amr` is not a string, so nobody
signs in; and `iss`, `aud` or `azp` makes every user of the IdP one user, sharing grants, consent
and stdio processes (an `aud` sent as a list lets nobody sign in). A deployment that named one
stops starting, so this is a breaking change.

## Amendment 2026-12-28 (#1256): the subject claim refuses a claim many users share

`BYWARD_OIDC_SUBJECT_CLAIM` also refuses the claims that name a user's organization (`sharedClaims`,
`internal/config/config_idp.go`): `hd`, a Google Workspace domain; `tid`, an Entra tenant;
`org_id` and `org_name`, an Auth0 Organization
([Auth0: organizations in tokens](https://auth0.com/docs/manage-users/organizations/using-tokens));
and `organization`, a Keycloak one, which its Organization Membership mapper sends as a single string
when Multivalued is off.
Every user of the organization has the same value, so as the user key it makes them one user, sharing
grants, consent and stdio processes. The roles and groups claims still accept them, because there they
merge nobody: those settings read only an array of strings (ADR-0030), so a claim sent as a string
gives no role or group. To admit one Google Workspace domain, use `BYWARD_GATE_HOSTED_DOMAINS`.

The list holds the names of the providers byward documents. Any other claim that many users share is
still accepted ([known gaps](../security-posture.md#known-gaps)). A deployment that named one of the
five stops starting, so this is a breaking change.

## Amendment 2026-12-30 (#1300): a JWKS is reloaded hourly and used for a day at most

§7 reloaded a JWKS only for an unknown `kid`, so a key the IdP had withdrawn stayed trusted until a
token named a key byward didn't know, or until a restart. Now (`KeySet`, `internal/idp/jwks.go`):

1. **A set is loaded again once it is 1 hour old,** at its next use. A key it no longer lists is
   refused from then on.
2. **When a reload fails, the old set is used until 24 hours after its last successful load.** After
   that, sign-in, refresh and the ID-JAG grant fail as unavailable, which can be retried. An app-only
   token gets 401 `invalid_token`, as before when the keys can't be fetched, with the audit reason
   `keys_unavailable`.
3. **Both numbers are Microsoft's advice for this cache:** "The time-to-live of keys in the cache
   should be configured to 24 hours, with refreshes happening every hour. This makes sure the system
   can respond quickly to keys being removed, but has enough cache duration to not be affected by
   problems in fetching keys."
   ([Signing key rollover](https://learn.microsoft.com/en-us/entra/identity-platform/signing-key-rollover),
   read 2026-12-30.) The day doesn't end sign-in sooner in a full IdP outage: sign-ins and refreshes
   need the token endpoint, so they fail from its start. It counts when only the JWKS can't be
   fetched, and for app-only tokens and ID-JAGs, which byward checks without asking the IdP.
4. **The caller that finds the set due waits for the reload,** as does every caller that comes while it
   runs, since otherwise the first token after a quiet time would be checked against the old set. The
   wait ends with the fetch: at most 18 s for the IdP's keys (three tries of 5 s each and the pauses
   between them; 23 s with an OIDC IdP since #1337, below), 6 s for a client's. After a failure, later tries run in the background while the old
   set is in use and nobody waits, unless none was made for an hour.
5. **One limit of one load a minute covers both reasons to reload,** and a load for either restarts the
   hour. So unknown key IDs neither add fetches nor keep a withdrawn key in use.
6. **An answer without a `keys` array is a failed reload.** An empty array is a set without keys: it
   withdraws them all, and the next token brings another load a minute later.
7. **The JWKS's `Cache-Control` is ignored.** Entra sends `max-age=86400`, which would make the reload
   daily. Each fetch sends `Cache-Control: no-cache`, so that a cache on the way that honours it, as
   Squid does, asks the IdP instead of answering with an old set. nginx and Varnish ignore it unless
   configured otherwise: behind such a cache a withdrawn key passes for as long as the cache keeps the set,
   and up to an hour more.
8. **The same rule holds for a client's `jwks_uri`** (ADR-0008 §2, §4), where a set is also loaded again
   once it is as old as the client's document may be cached or, for a DCR client, after a minute; a DCR
   client's keys are not used when that fails, until a request succeeds, also when a limit holds the next ones back. One set serves
   every client that names the `jwks_uri`, each by its own rule (#1406). Only a failed reload of the IdP's keys is
   logged: a client could fill the log with its own.

Other libraries, read at their latest GitHub release on 2026-12-30:

| Library | Loads the keys again after | When that fails |
|---|---|---|
| go-oidc v3.22.0 | never for their age | not applicable |
| panva/jose v6.3.1 | 10 minutes | the check fails; the old set is not used |
| auth0/go-jwt-middleware v3.4.1 | the answer's `max-age`, or 15 minutes; in the background from 80% of it | the old set is used until that time, then the check fails |
| Microsoft.IdentityModel 8.25.0 | 12 hours | the current set stays |

The discovery document, with the JWKS's URL, was still read once per process: see the next amendment.

## Amendment 2026-12-30 (#1337): a changed discovery document is followed without a restart

With an OIDC IdP, byward kept the first discovery document it read until a restart. If the IdP moved its
JWKS, byward refused the new keys, and then either trusted a withdrawn key for as long as the old URL
served it, or refused every token once its keys were a day old. If the IdP moved another endpoint,
sign-ins failed. Now (`document`, `internal/idp/oidc/document.go`), for the configured issuer and for an
ID-JAG issuer of its own (ADR-0034 §2):

1. **A load of the keys reads the document first,** unless it was read less than a minute ago, and takes
   the keys from the `jwks_uri` it names.
   The limits of the amendment above stay: a load at an hour or for an unknown `kid`, at most one a
   minute, the old set for a day at most when loads fail. By age alone, a new key at a new URL would be refused for
   up to an hour. Only when the keys can't be loaded, an old URL that still answers would hide the move.
   A document taken at any other time that names another `jwks_uri` makes the keys due at once (`KeySet.MovedTo`):
   they are loaded from there at their next use, within the limit of one load a minute. Otherwise keys just
   loaded from the old URL, after a read of the document that failed, would pass for fresh for another hour.
2. **The authorization and token endpoints follow within an hour:** a document an hour old is read again
   at its next use. The caller waits for that as for a reload of the keys.
3. **At most one read a minute, for either reason,** with one try of 5 s. So a token can wait 23 s for the
   keys: 5 s for the document and 18 s for the JWKS.
4. **A document is taken whole or refused whole,** by the checks of the first read: exactly the
   configured `issuer`, and an authorization endpoint, a token endpoint and a `jwks_uri` that are each a valid `https`
   URL. A refused or unreadable one leaves the old one in use, for any time: byward goes on
   loading the keys from the URL it names. A warning says so at each failed read. So while no new
   document is taken and the old URL still serves a key the IdP withdrew, that key is accepted, with no limit
   of a day: each load succeeds. A limit there would end every sign-in when only the document fails.
   Once a new document is taken, the key is refused at the next load, which point 1 makes due.
5. **byward sends its client credential to a token endpoint that changed while it runs,** and with it
   authorization codes, users' refresh tokens and, for a token exchange, their IdP access tokens. Before, that
   took a restart. Accepted: the document comes from the issuer over `https`, as at start, and
   whoever controls it already controls sign-in. A log line names each endpoint that changed.
6. **Whether a callback without `iss` is refused follows the document too** (RFC 9207). One that stops
   promising `iss` relaxes that check while byward runs, as it would at a restart, and the log line
   says so. An `iss` that is there is always compared.
7. **Sign-ins under way go on.** The login cookie holds nothing from the document, and the callback uses the
   current one. A sign-in fails once, and the user starts again, when the IdP doesn't know the code at its new token
   endpoint, or when it begins to promise `iss` between the start and a callback that has none.
   Rejected: keeping the endpoint in the cookie, which would send the code to an endpoint the IdP has left.

Of the libraries above, Microsoft.IdentityModel 8.25.0 also reads the document and the keys together, every 12 hours by
default and when a token's key, signature or issuer doesn't match.
go-oidc v3.22.0 reads the document once, when its provider is made.
