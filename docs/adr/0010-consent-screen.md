# ADR-0010: Consent screen — before the IdP, per client, remembered only for trusted clients

- Status: Accepted; clarified 2026-11-06 (#90), 2026-11-07 (#126), 2026-11-14 (#287, #363), 2026-11-28 (#722); amended 2026-11-06 (slices 1.4, 2.1), 2026-12-27 (#1178), 2027-01-01 (#1309)
- Date: 2026-11-05
- Issue: #8 (F7)

## Context

The MCP spec: proxies with a static client ID "**MUST** obtain user consent for each dynamically
registered client before forwarding to third-party authorization servers", and "**MUST** clearly
display the redirect URI hostname". The MCP security best practices require proxies to "Maintain a
registry of approved `client_id` values per user" and "Check this registry **before** initiating the
third-party authorization flow"; the page MUST name the client, "Display the specific third-party
API scopes being requested", show the redirect URI, implement CSRF protection and prevent framing;
consent cookies MUST be `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, signed and bound to the
client; `state` is stored "**only after** consent" and set "**immediately before**" the IdP redirect.
OWASP ASVS 5.0.0 10.7.1 (L2): "If the identity of the client cannot be assured, the authorization
server must always explicitly prompt the user for consent"; 10.7.2 adds "the lifetime of these
authorizations"; 10.7.3 asks for review and revocation. RFC 9700 §4.16 requires clickjacking
prevention; RFC 6749 §4.1.2.1 forbids redirecting to an invalid redirect URI.

Competitors (source, 2026-11-05): Pomerium, agentgateway and sigbit have no real per-client consent.
ToolHive and babs are the references: ToolHive requires exactly one matching `Origin`, labels names
"(not verified)" and checks the user after the callback; babs denies with `access_denied` + `state` +
`iss` and runs without JavaScript. lethek notes the flow ID is not CSRF protection. FastMCP
remembers per browser for 365 days and breaks on double clicks (#5774).

Clients open the page in the system browser (VS Code, Gemini CLI, Claude Code, Cursor) or the same
tab (Inspector web); claude.ai, ChatGPT and mobile contexts are undocumented; none frames it.
Browser cookies therefore cannot carry remembered consent reliably. Safari does not accept `Secure`
cookies over `http://localhost`. Browsers disagree on whether `form-action` blocks the redirect after
a form submission (MDN), and ToolHive omits it for that reason. Entra shows its own consent unless an
admin grants tenant-wide consent, and labels unverified publishers "Unverified".

## Decision

1. **Consent happens before the IdP redirect**, for every client.
2. **When to ask:** static clients and verified CIMD hosts (ADR-0008 client trust levels) are asked
   once and then remembered; domain CIMD hosts and DCR clients are asked every time (ASVS 10.7.1).
3. **Remembered consent is a server-side registry** keyed by user (`tid`+`oid` for Entra), client,
   redirect URI and resource, scopes a subset of those approved, 30 days. A sealed `__Host-` cookie is
   only a hint for the check before the IdP redirect; without it we ask. After the callback the
   registry is checked for the actual user; a mismatching hint is discarded and the page is shown.
   `prompt=consent` forces the page.
   _Clarified 2026-11-06 (#90):_ the 30 days run from the Allow and do not slide with use (ASVS
   5.0.0 10.7.2, a lifetime); a new Allow for the same key replaces the approved scopes and the
   lifetime, so an older approval never outlives its own 30 days. The registry also keys on the
   IdP issuer. A loopback redirect URI is keyed without its port, which ADR-0009 §2 lets vary
   (Claude Code picks a new one every run); this lets a local process reuse a remembered loopback
   client without a page, which the security posture states as accepted. On a mismatch after the
   callback the IdP sign-in is discarded (no grant, no code) and the page is shown for the same
   request, so Allow leads to a new IdP sign-in. Every revocation forgets in the same transaction
   as the grants. Only `prompt=consent` is honoured; `prompt=none` is #126.
   _Clarified 2026-11-07 (#126):_ `prompt=none` never shows the page. With a hint and a live
   consent it signs in with the IdP's own `prompt=none`. Otherwise the client gets
   `consent_required` (a client asked every time, no consent, or another user behind the hint after
   the callback) or `login_required` (no hint: the user is unknown, and §1 keeps the IdP out until
   consent is established), and the IdP's own silent errors pass through. A silent IdP round trip
   without a hint is left for later, if a real client needs it.
   _Clarified 2026-11-14 (#287):_ a consent records what the page approved: the requested scopes,
   plus `offline_access` exactly when the page said "up to 30 days", and never otherwise, even when
   requested (ADR-0006, amendment 2026-11-14). A later request is checked against the client's
   current registration: a consent given while the page said "up to 1 hour" does not cover a grant
   that refreshes, so the page is shown again (`consent_required` for `prompt=none`).
   _Clarified 2026-11-14 (#363):_ a consent written before that rule, or by a replica still on an
   older binary during a rolling upgrade, carries no mark of it, and its `offline_access` does not
   count: it may have been approved on a page that said "up to 1 hour". The store keeps the mark as
   the `approved_at` it was written with, so an older binary's re-approval unmarks the consent.
   _Clarified 2026-12-02 (#727):_ a consent also records the lifetime its page showed: the grant's,
   or one access token's (§4). It covers a request only while that lifetime is at least the one the
   page would show now, so after an operator raises either lifetime the page is shown again
   (`consent_required` for `prompt=none`); lowering one keeps the consent. A consent that recorded
   none (written before #727, or re-approved by a replica on an older binary, kept like the #363
   mark) reads as 720 hours: before v0.5.0 (#722) no page showed longer, and v0.5.0 under the
   default setting showed the same, so an operator who never changes the setting sees no new pages.
   A consent v0.5.0 wrote under a lowered lifetime reads longer than its page showed, until its own
   30 days end; the security posture lists it as a known gap.
4. **The page shows:** the client name with its trust level (control characters stripped, 80
   characters), the CIMD host, the redirect host (loopback: "an app on this computer" plus a warning;
   punycode beside Unicode; a warning if it differs from the CIMD host), the upstream, the IdP ("You'll
   sign in with Microsoft Entra next"), the IdP scopes we request in operator-supplied plain words with
   the raw strings behind a disclosure, the lifetime ("up to 30 days"), and the operator's name and
   optional logo. Advertised scopes without operator text are a startup warning.
   _Clarified 2026-11-06 (slice 1.6):_ the lifetime shown is how long the grant will last: up to 30
   days with `offline_access` (refresh tokens), otherwise one access-token lifetime, 1 hour
   (ADR-0006 §5). _Clarified 2026-11-14 (#287):_ up to 30 days for a client that registered the
   `refresh_token` grant when the login started (`/authorize`), which gets refresh tokens with or
   without `offline_access` (ADR-0006, amendment 2026-11-14); otherwise 1 hour.
   _Clarified 2026-11-28 (#722):_ both are the configured lifetimes, worded as ADR-0006's amendment
   2026-11-28 says. A consent remembered under a shorter grant lifetime still covers a longer one
   after an operator raises it, for at most its own 30 days (that amendment's Consequences).
   _Clarified 2026-12-02 (#727):_ no longer: a consent covers no longer lifetime than its page
   showed (§3).
   _Amended 2026-11-06 (slice 2.1):_ "differs from the CIMD host" means **a different registrable
   domain** (eTLD+1, the public suffix list via `golang.org/x/net/publicsuffix`). Comparing exact
   hosts would warn on ordinary setups such as a document on `app.example.com` returning to
   `auth.example.com`, and a warning that fires on legitimate apps teaches users to ignore it.
   `claude.ai` returning to `evil.example`, or `alice.github.io` to `bob.github.io` (`github.io` is a
   public suffix), still warns. Hosts without a registrable domain (an IP address) are compared
   exactly. A loopback redirect gets only the loopback warning.
   _Amended 2027-01-01 (#1309):_ a client called "X (Trusted by your operator)" could pass for a trusted one. The name of
   a client the operator doesn't vouch for (any trust level but "Trusted by your operator") is now introduced in words
   wherever it stands: "An app calling itself “X” wants to use …". So is the client ID that stands in for a name that
   shows as nothing. Quotation marks alone don't do: many characters look like one, and a screen reader may skip them.
   The usual ones in the name become a single mark, so it doesn't end them by accident; that is no promise about the
   others. The trust level has a line of its own. Characters that show as blank count as spaces, and a character keeps
   at most four combining marks, so that a name can't draw over the lines beside it.
5. **CSRF:** exactly one `Origin` equal to our configured public URL (never the `Host` header);
   missing or `null` is rejected; `Sec-Fetch-Site: same-origin` as a second check; a `__Host-`
   binding cookie whose name includes an instance ID; a sealed single-use flow token (10 minutes)
   consumed atomically, with an idempotent double submit; `state` set only after Allow.
6. **Headers on every response:** CSP `default-src 'none'; script-src 'none'; object-src 'none';
   base-uri 'none'; frame-ancestors 'none'` plus same-origin styles and images (no `form-action`);
   `X-Frame-Options: DENY`; `Cache-Control: no-store`; `Referrer-Policy: same-origin`; no
   `Cross-Origin-Opener-Policy: same-origin`. No external assets. _Amended 2026-11-06 (slice 1.4):_
   `no-referrer` made Chromium post the consent form with `Origin: null` (Fetch serialises the
   origin as `null` for a non-CORS POST under that policy), which §5 rejects; `same-origin` still
   sends no referrer to any other origin.
7. **Page behaviour:** server-rendered, no JavaScript; Allow and Deny equal in weight, neither
   auto-focused; Allow accepted only after about 1 s (server-side); WCAG 2.2 AA; an expired flow gets
   a "start again from your app" page. _Amended 2026-12-27 (#1178):_ the delay counts from the
   page's render, and a page that opens byward's under its own can wait it out, so it does not stop
   double-clickjacking: the user's first click closes the attacker's page and the second lands on
   Allow. Allow now also needs a required checkbox above the buttons ticked ("I want to allow <app>
   to use <server> as me"), checked server-side: an Allow without it shows the page again, with a
   notice, and is audited as `authorization_refused` with reason `unconfirmed`. Deny needs no tick
   (`formnovalidate`), and the form does not restore the tick (`autocomplete="off"`). The box is a
   native checkbox with a label, so it works by keyboard (Tab, Space) and is announced as required.
   Enter in the box submits the form with its default button (implicit submission), which would be
   Deny, the first: the form's first button is a hidden one with `action=review`, which byward takes
   as no answer and answers with the page again. A disabled default button would not do: Chromium
   then presses the next one. The box sits inside its label with no `id`, and nothing on the page is
   a fragment target, so an `/authorize` URL ending `#confirm` neither scrolls to the box nor focuses
   it. It keeps `script-src 'none'`. It does not stop a lure that leads the user to click at both
   positions in turn; security-posture.md lists that under Known gaps.
8. **Deny** returns `access_denied` with `state` and `iss` to a validated redirect URI only; anything
   else gets an error page.
9. **IdP leg:** `response_mode=query`, never `form_post`, so the `SameSite=Lax` binding survives.
10. **Development mode** on loopback `http` uses cookies without the `__Host-` prefix (Safari),
    logged as development-only and refused otherwise. Cookie formats are versioned.
11. **Revocation:** operator commands in v0.1 (they also end the grant, ADR-0006); a user-facing
    "connected apps" page is v0.2.
12. **Audit events** for consent shown, granted, denied and remembered consent used; metrics per
    client trust level.

## Consequences

- **Known gap:** ASVS 10.7.3 (L2, user review and revocation) is met only through the operator until
  the v0.2 page; the security-posture page says so.
- **Known gap (#1178):** the confirmation box stops one click and a double click at one spot from
  allowing; a lure that leads the user to click at the box or its label and then at Allow still can.
- Users in ephemeral or mobile browser sessions may see the page more often; that is the safe outcome.
- Without tenant-wide admin consent, users see Entra's consent after ours; the Entra setup guide (F10)
  recommends admin consent and covers publisher verification and user assignment.
- Test matrix (F21): Claude Code or Gemini CLI, Inspector web, claude.ai web automated; mobile and
  ChatGPT checked by hand before each release.

## Considered options

- Consent after the IdP login (we would know the user) — rejected: the spec requires it before.
- Remembered consent in a browser cookie only (FastMCP) — rejected: unreliable across client browser
  contexts and weaker than per user.
- Always ask every client — rejected: the best practices require a per-user registry, and ASVS allows
  remembering clients whose identity is assured.
- `form-action 'self'` or babs's interstitial page — rejected: Chrome would block the post-submit
  redirect; the interstitial adds a hop for no extra protection given no scripts and `base-uri 'none'`.
- Rich authorization requests, consent receipts, passkey re-confirmation, a per-user "always deny"
  list, i18n and custom templates — later or rejected.
