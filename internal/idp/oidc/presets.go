package oidc

import (
	"errors"
	"net/url"
	"strings"
)

// Preset is a named set of defaults for the generic adapter (ADR-0011 §2). Presets are data; a
// change to one is a breaking change.
type Preset struct {
	// Label names the IdP on the consent page.
	Label string
	// HostedDomains: the IdP signs in accounts of hosted domains, named by the hd claim and the hd
	// hint (Google Workspace), so the gate's hosted-domain list applies.
	HostedDomains bool
	// Scopes requested besides openid.
	Scopes []string
	// AuthParams are added to the authorization URL.
	AuthParams url.Values
	// AlsoAcceptIssuer returns an extra `iss` value that identifies the same issuer, or "".
	AlsoAcceptIssuer func(issuer string) string
	// EmailVerifiedAsString accepts "true"/"false" for email_verified.
	EmailVerifiedAsString bool
	// CheckIssuer rejects issuers this IdP does not mean for third-party validation.
	CheckIssuer func(issuer string) error
	// ClientCheckedFirst: measured that the token endpoint authenticates the client before it looks
	// at the code, so doctor's made-up code tells a refused credential from an accepted one
	// (invalid_grant). The measurements, 2026-11-13, are on each preset.
	ClientCheckedFirst bool
	// RefusedAssertionAlgs are client assertion algorithms the IdP refuses without advertising it
	// (#306): a key that would sign with one is warned about at startup, by check, and by doctor unless
	// its probe passed; the fix of a refused client assertion signed with one leads with what to use
	// instead.
	RefusedAssertionAlgs []string
	// ExchangeSetup is what the operator configures at the IdP for an RFC 8693 token exchange by
	// byward's client (ADR-0033): the fix named when the IdP refuses one. "" is the generic advice.
	ExchangeSetup string
	// IDJAGIssuer derives the issuer of the IdP's ID-JAGs from the configured issuer, when it is
	// another (ADR-0034 §2); nil means the configured issuer.
	IDJAGIssuer func(issuer string) string
}

// Presets by name; "" is plain OIDC.
var Presets = map[string]Preset{
	"": {
		Scopes: []string{"profile", "email", "offline_access"},
	},
	// Google: two `iss` forms and string email_verified (ADR-0011); refresh tokens come from
	// access_type=offline, not an offline_access scope (developers.google.com, OAuth 2.0 for web
	// server apps, 2026-11-06).
	// Google returns a refresh token only on the first code exchange for a user and client, so
	// every sign-in asks for consent again (prompt=consent) to get one: without it a user's second
	// grant could never refresh (developers.google.com, OAuth 2.0 for web server apps, Step 1 and 5,
	// 2026-11-06).
	// A user's decline comes back as access_denied; admin_policy_enforced and org_internal are among
	// the errors Google may show on its own page, and any that did come back is an IdP failure, not a
	// decline (developers.google.com, OAuth 2.0 for web server apps, Errors and Step 4, 2026-12-18; #1034).
	"google": {
		Label:         "Google",
		HostedDomains: true,
		Scopes:        []string{"profile", "email"},
		AuthParams:    url.Values{"access_type": {"offline"}, "prompt": {"consent"}},
		AlsoAcceptIssuer: func(iss string) string {
			if iss == "https://accounts.google.com" {
				return "accounts.google.com"
			}
			return ""
		},
		EmailVerifiedAsString: true,
		// A web client: a wrong secret is invalid_client 401, a made-up code with the right one
		// invalid_grant 400 (measured 2026-11-13).
		ClientCheckedFirst: true,
	},
	// Okta: only custom authorization servers (https://{domain}/oauth2/{id}) issue tokens meant for
	// our validation (ADR-0011); refresh needs offline_access (developer.okta.com, 2026-11-06).
	// Okta answers a bad client assertion invalid_client 401 and a made-up code with a good one
	// invalid_grant (measured 2026-11-13).
	// Okta documents one access_denied on the redirect, "The resource owner or authorization server
	// denied the request.", for a decline and a refusal alike (a user not assigned to the app, no
	// access policy rule), so a refusal reads as the user declining (developer.okta.com, Error codes,
	// 2026-12-18; #1034; docs/how-to/okta.md).
	"okta": {
		Label:              "Okta",
		ClientCheckedFirst: true,
		ExchangeSetup:      "on the custom authorization server, add an access policy rule for byward's client that allows the Token Exchange grant and the scopes in BYWARD_OBO_SCOPES, and give the client the Token Exchange grant (Okta documents the exchange for an API Services app; byward's exchange with Okta is #774)",
		Scopes:             []string{"profile", "email", "offline_access"},
		// Okta refuses PS256 ("The client_assertion JWT signature algorithm is invalid.") and its
		// discovery lists no client assertion algorithms (measured 2026-11-13, #306).
		RefusedAssertionAlgs: []string{"PS256"},
		// Okta's org authorization server issues its ID-JAGs (developer.okta.com, Validate an ID-JAG):
		// its issuer is the origin of the custom server's issuer, which ADR-0034 §2 derives and the
		// discovery check (issuer equal, exactly) verifies, also on a custom domain.
		IDJAGIssuer: func(iss string) string {
			u, err := url.Parse(iss)
			if err != nil {
				return ""
			}
			return u.Scheme + "://" + u.Host
		},
		CheckIssuer: func(iss string) error {
			if !strings.Contains(iss, "/oauth2/") {
				return errors.New("okta: use a custom authorization server issuer (https://{domain}/oauth2/{id}), not the org authorization server")
			}
			return nil
		},
	},
	// Auth0: the issuer ends in a slash (ADR-0011); refresh needs offline_access (auth0.com docs,
	// 2026-11-06).
	// A wrong secret is access_denied 401 ("Unauthorized"), a made-up code with the right one
	// invalid_grant 403 (Free plan, EU tenant, measured 2026-11-13).
	// Its On-Behalf-Of token exchange (measured 2026-12-04, #747) answers 400 invalid_request for the
	// OBO switch off on the exchange client, no client grant to an API that requires one, a target API
	// that does not allow skipping consent, and a subject token that is opaque (a sign-in without
	// BYWARD_OIDC_AUDIENCE), expired or invalid; 400 invalid_target for an unknown audience; and, as on
	// sign-in, access_denied 401 for a wrong exchange client secret.
	// An Action's api.access.deny(reason) arrives as access_denied with the Action's own reason as
	// error_description (Auth0 support, Troubleshooting the access_denied Error); with no fixed text it
	// reads as the user declining (#1034; docs/how-to/auth0.md).
	"auth0": {
		Label:              "Auth0",
		ClientCheckedFirst: true,
		ExchangeSetup: "on the exchange client (BYWARD_OBO_CLIENT_ID, a Custom API client of the API in BYWARD_OIDC_AUDIENCE), turn on On-Behalf-Of Token Exchange (Token Exchange tab); " +
			"if the API in BYWARD_OBO_AUDIENCE requires a client grant for user access, grant the exchange client user-delegated access with the scopes in BYWARD_OBO_SCOPES; " +
			"turn on Allow Skipping User Consent for Verifiable First-Party Clients on that API; and check that BYWARD_OBO_AUDIENCE is the identifier of an API in the tenant, and BYWARD_OIDC_AUDIENCE that of byward's own (docs/how-to/auth0.md)",
		Scopes: []string{"profile", "email", "offline_access"},
		CheckIssuer: func(iss string) error {
			if !strings.HasSuffix(iss, "/") {
				return errors.New("auth0: the issuer ends with a slash, e.g. https://{tenant}.auth0.com/")
			}
			return nil
		},
	},
	// Keycloak: the issuer is {base}/realms/{realm} (ADR-0011). It answers a wrong secret
	// unauthorized_client 401, a wrong key invalid_client 400, and a made-up code with a right one
	// invalid_grant (26.8.0, measured 2026-11-13; TestIntegrationKeycloakDoctorChecksTheClientCredential).
	// Keycloak sends access_denied only for a user's cancel or consent denial, and server_error for an
	// error it does not translate (OIDCLoginProtocol.translateError, main, 2026-12-18; #1034).
	"keycloak": {
		Label:              "Keycloak",
		ClientCheckedFirst: true,
		// The three console steps of docs/how-to/keycloak.md, measured on Keycloak 26.8.2 (#430).
		ExchangeSetup: "on byward's client, turn on Standard token exchange (Settings, Capability config); add the client scope whose Audience mapper adds BYWARD_OBO_AUDIENCE to the client as an optional client scope, and name that scope in BYWARD_OBO_SCOPES; and, as Keycloak documents, an Audience mapper that puts byward's own client ID in its access tokens (docs/how-to/keycloak.md)",
		Scopes:        []string{"profile", "email"},
		CheckIssuer: func(iss string) error {
			if !strings.Contains(iss, "/realms/") {
				return errors.New("keycloak: the issuer is {base}/realms/{realm}")
			}
			return nil
		},
	},
}
