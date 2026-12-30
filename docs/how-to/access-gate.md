# Restrict who can sign in (the access gate)

The access gate decides which users may use the proxy at all. It is checked when a user signs in
and at every refresh; never on individual MCP requests. A user the gate turns away sees
"You don't have access to this server. Ask your operator for access." MCP clients never get a 403
for a user gate decision. At sign-in the client receives no error redirect either: it waits until
its own sign-in times out. At a refresh it gets `invalid_grant`, and the user has to sign in again. Background: [ADR-0015](../adr/0015-access-gate.md).

Headless callers with [app-only tokens](app-tokens.md) have their own gate (`BYWARD_APP_ROLES`,
`BYWARD_APP_CLIENT_IDS`), checked on every MCP request, which answers `403` when it refuses;
`BYWARD_GATE_TENANTS` applies to them too.

## Settings

Every list is optional. When several are set, a user must pass all of them. Within one list, any
one entry is enough.

| Setting | Matches | Notes |
|---|---|---|
| `BYWARD_GATE_TENANTS` | Entra `tid` | Tenant GUIDs. It must include your tenant (byward is single-tenant: `BYWARD_ENTRA_TENANT` is a GUID, ADR-0012 §2). |
| `BYWARD_GATE_ROLES` | `roles` (an OIDC IdP: the claim named by `BYWARD_OIDC_ROLES_CLAIM`, [OIDC how-to](oidc.md#4-who-may-sign-in)) | App role values, case-sensitive. The user needs at least one. |
| `BYWARD_GATE_GROUPS` | `groups` (an OIDC IdP: the claim named by `BYWARD_OIDC_GROUPS_CLAIM`) | Entra: group object IDs. An OIDC IdP: the claim's values, exactly (Keycloak sends full paths such as `/byward-users` unless "Full group path" is off). If Entra leaves the groups out because the user is in too many (over 200), the user is denied. |
| `BYWARD_GATE_EMAIL_DOMAINS` | email domain | Only verified emails, exact domain (no subdomains). OIDC IdPs only ([OIDC how-to](oidc.md)): not available with Entra, whose `email` is not verified. A verified address doesn't prove membership of a company: with Google, use `BYWARD_GATE_HOSTED_DOMAINS` for that ([why](google.md#3-who-may-sign-in)). |
| `BYWARD_GATE_HOSTED_DOMAINS` | Google `hd` | Google Workspace domains, with `BYWARD_IDP=google` only. With exactly one domain, Google is also asked to show only that Workspace's accounts. |
| `BYWARD_GATE_ALLOW_EMPTY` | — | Allows an empty gate where the proxy otherwise refuses to start (see below). |

All lists are comma-separated. An invalid entry, such as a tenant that is not a GUID or an email
domain with Entra, or a list that is set but names nothing, stops the proxy at startup with a
message naming the setting, for example `BYWARD_GATE_TENANTS: want tenant IDs, each a GUID such as 00000000-0000-0000-0000-000000000000; got entry 1 of 1 (7 characters, not shown): it is not a GUID`.

## Per protected resource

Since v0.7 ([upgrade guide](upgrade.md)). With a [resources file](../reference/settings.md#resources-file),
a resource may give its own rule lists, with the same keys: `gate-tenants`, `gate-roles`,
`gate-groups`, `gate-email-domains` and `gate-hosted-domains`. A user must pass the proxy's gate and
the resource's rules, at sign-in for that resource and at every refresh of its grant. A resource's
rules narrow the gate, never widen it.

```json
{"resources": [
  {"name": "files", "path": "/files", "upstream-url": "http://files:9000/mcp"},
  {"name": "admin", "path": "/admin", "upstream-url": "http://admin:9000/mcp", "gate-roles": ["MCP.Admin"]}
]}
```

With `BYWARD_GATE_ROLES=MCP.User`, a user with `MCP.User` alone can use `files` but not `admin`, and
one with `MCP.Admin` alone can use neither.

- **A resource that gives no rules** adds none: the proxy's gate alone decides there.
- **Checked as the proxy's are:** an entry the IdP cannot use, such as an email domain with Entra or
  a tenant other than yours, stops the start, named by the resource and its key
  (`BYWARD_RESOURCES_FILE: resource admin: gate-email-domains: …`).
- **`gate-allow-empty` is the proxy's only.** A resource gives none.
- **`gate-hosted-domains`:** only the proxy's single domain is sent to Google as the `hd` hint.
- **The denial** is the same page, `invalid_grant` at refresh and `access_denied` audit event as for
  the proxy's gate. The event's `reason` names the rule, not whether the proxy's gate or the
  resource's refused.

## Empty gate

- **Single-tenant Entra:** every user of your tenant can sign in, including guests unless you
  restrict them. The proxy starts, and logs a warning at every start.
- **An OIDC IdP** (Google, Okta, Keycloak, Auth0, generic): anyone with an account could sign in,
  so the proxy refuses to start unless `BYWARD_GATE_ALLOW_EMPTY=true`. With that setting it logs a
  warning at every start. What to gate on, per IdP: [Keycloak §2](keycloak.md#2-roles-and-groups-in-the-token),
  [Okta §4](okta.md#4-who-may-sign-in), [Google §3](google.md#3-who-may-sign-in), and for Auth0 or
  another IdP the [OIDC how-to §4](oidc.md#4-who-may-sign-in).

With a resources file, the proxy's empty gate counts only at the resources that give no rules of
their own: each one gets its own warning, or, with an OIDC IdP, is named in the refusal. A resource
whose own rules narrow the gate needs neither, so a file whose every resource gives rules starts
without `BYWARD_GATE_ALLOW_EMPTY` and warns about nothing.

## Entra: recommended setup

1. In the enterprise application, set **Assignment required** to **Yes**. Users who are not
   assigned are then stopped by Entra itself (AADSTS50105).
2. Define an app role, for example `MCP.User`, assign it to the users or groups who should have
   access, and set `BYWARD_GATE_ROLES=MCP.User`.
3. Know the two gaps:
   - Global Administrators can sign in regardless of **Assignment required**. The role gate still
     applies to them.
   - An assignment to **Default Access** carries no `roles` claim, so such users fail a role gate.
4. Group-based access is opt-in. Emit only the groups assigned to the application
   (`groupMembershipClaims: ApplicationGroup`), which keeps users well under the overage limit.
   Nested groups do not count.

The gate is read at startup, so a change needs a restart. It then takes effect at each user's next sign-in, or at their next
refresh, at most one access-token lifetime later. Every denial is an `access_denied` audit event
([observability reference](../reference/observability.md)) whose `reason` is the rule that refused
the user (`tenant`, `role`, `group`, `groups_unavailable`, `email_domain` or `hosted_domain`), with
the user's pseudonymous key (`user_key`), the client ID and the request ID.
