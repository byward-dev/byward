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
	"okta": {
		Label:              "Okta",
		ClientCheckedFirst: true,
		ExchangeSetup:      "on the custom authorization server, add an access policy rule for byward's client that allows the Token Exchange grant and the scopes in BYWARD_OBO_SCOPES, and give the client the Token Exchange grant (Okta documents the exchange for an API Services app; a separate exchange client is #747)",
		Scopes:             []string{"profile", "email", "offline_access"},
		// Okta refuses PS256 ("The client_assertion JWT signature algorithm is invalid.") and its
		// discovery lists no client assertion algorithms (measured 2026-11-13, #306).
		RefusedAssertionAlgs: []string{"PS256"},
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
	"auth0": {
		Label:              "Auth0",
		ClientCheckedFirst: true,
		Scopes:             []string{"profile", "email", "offline_access"},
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
