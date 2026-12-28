package config

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/host"
)

// OIDCPresets are the IdP values that select the generic OIDC adapter with a preset (ADR-0011 §2);
// "oidc" selects it without one.
var OIDCPresets = []string{"google", "okta", "auth0", "keycloak"}

// OIDCDefaultIssuers are the issuers of presets that have one, used when BYWARD_OIDC_ISSUER is
// unset.
var OIDCDefaultIssuers = map[string]string{"google": "https://accounts.google.com"}

// defaultIssuersHelp lists OIDCDefaultIssuers for the settings help.
func defaultIssuersHelp() string {
	var parts []string
	for _, p := range slices.Sorted(maps.Keys(OIDCDefaultIssuers)) {
		parts = append(parts, p+" defaults to "+OIDCDefaultIssuers[p])
	}
	return strings.Join(parts, ", ")
}

// idp reads the IdP: Entra, or the generic OIDC adapter. The two families' settings never mix: a
// setting of the other family refuses to start, naming it and BYWARD_IDP.
func (c *Config) idp(v *Values) []error {
	var err error
	if c.IdP, err = parseWord(v.value("idp"), append([]string{"entra", "oidc"}, OIDCPresets...)...); err != nil {
		return []error{err}
	}
	oidc := c.IdP == "oidc" || slices.Contains(OIDCPresets, c.IdP)
	other, otherIdP := GroupOIDC, "oidc" // the other IdP, whose settings must stay unset
	if oidc {
		other, otherIdP = GroupEntra, "entra"
	}
	errs := c.mixedIdPSettings(v, other, otherIdP)
	if oidc {
		return append(errs, c.oidcIdP(v)...)
	}
	return append(errs, c.entraIdP(v)...)
}

// mixedIdPSettings refuses each given setting of group other, the other IdP's settings, named as the
// operator gave them; otherIdP names that IdP in the message. Keyed on the group, a new setting of it
// is refused with no list to edit (#658).
func (c *Config) mixedIdPSettings(v *Values, other Group, otherIdP string) []error {
	var mixed []string
	for _, n := range v.order {
		if val := v.byKey[n]; val.Setting.Group == other && val.Source != SourceDefault {
			mixed = append(mixed, val.nameAsGiven())
		}
	}
	if len(mixed) == 0 {
		return nil
	}
	return []error{errorf("%s cannot be used with %s=%s: they configure the %s IdP; remove them, or set %s to match",
		strings.Join(mixed, ", "), v.NameAsGiven("idp"), c.IdP, otherIdP, v.NameAsGiven("idp"))}
}

// requiredForIdP is an error for each named setting left empty.
func (c *Config) requiredForIdP(v *Values, names ...string) []error {
	var errs []error
	for _, s := range names {
		if v.empty(s) {
			errs = append(errs, errorf("%s is required with %s=%s (or set %s to try the proxy without sign-in)", v.NameAsGiven(s), v.NameAsGiven("idp"), c.IdP, v.NameAsGiven("insecure-no-auth")))
		}
	}
	return errs
}

// entraIdP reads the Entra settings (ADR-0012).
func (c *Config) entraIdP(v *Values) []error {
	c.EntraClientSecret = parseText(v.value("entra-client-secret"))
	c.EntraFederatedTokenFile, c.EntraClientCertificate = parseText(v.value("entra-federated-token-file")), parseText(v.value("entra-client-certificate"))
	var errs []error
	var err error
	if c.EntraTenant, err = parseTenant(v.value("entra-tenant")); err != nil {
		errs = append(errs, err)
	}
	if c.EntraClientID, err = parseEntraClientID(v.value("entra-client-id")); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, c.requiredForIdP(v, "entra-tenant", "entra-client-id")...)
	hasSecret, hasCert := v.given("entra-client-secret"), v.given("entra-client-certificate")
	var set []string // the Entra app's credentials given: exactly one (ADR-0012 §5)
	for name, given := range map[string]bool{"entra-client-secret": hasSecret, "entra-federated-token-file": c.EntraFederatedTokenFile != "", "entra-client-certificate": hasCert} {
		if given {
			set = append(set, v.NameAsGiven(name)) // as the operator gave it (#619)
		}
	}
	for _, name := range []string{"entra-client-secret", "entra-client-certificate"} {
		if err := v.emptySecret(name); err != nil {
			errs = append(errs, err)
		}
	}
	slices.Sort(set)
	switch {
	case len(set) == 0:
		errs = append(errs, errorf("%s, %s or %s is required with %s=%s (or set %s to try the proxy without sign-in)", v.NameAsGiven("entra-client-secret"),
			v.NameAsGiven("entra-client-certificate"), v.NameAsGiven("entra-federated-token-file"), v.NameAsGiven("idp"), c.IdP, v.NameAsGiven("insecure-no-auth")))
	case len(set) > 1:
		errs = append(errs, errorf("%s are set together: Entra gets one credential, so keep only one of them", strings.Join(set, " and ")))
	case c.EntraFederatedTokenFile != "":
		if err := absolute(v, "entra-federated-token-file", c.EntraFederatedTokenFile); err != nil {
			errs = append(errs, err)
		}
		if !v.empty("entra-client-secret-expires-at") {
			errs = append(errs, errorf("%s has no effect with %s: a federated token has no secret to expire; remove it", v.NameAsGiven("entra-client-secret-expires-at"), v.NameAsGiven("entra-federated-token-file")))
		}
	case hasCert:
		if !v.empty("entra-client-secret-expires-at") {
			errs = append(errs, errorf("%s has no effect with %s: byward reads the certificate's own end date; remove it", v.NameAsGiven("entra-client-secret-expires-at"), v.NameAsGiven("entra-client-certificate")))
		}
	}
	if c.EntraClientSecretExpiresAt, err = parseSecretExpiry(v.value("entra-client-secret-expires-at")); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// parseTenant reads BYWARD_ENTRA_TENANT: the tenant ID, a GUID, or nothing (required elsewhere).
func parseTenant(val Value) (string, error) {
	return parseEntraID(val, "the tenant ID, a GUID such as 00000000-0000-0000-0000-000000000000 (Entra admin center, Overview, Tenant ID)")
}

// parseEntraID reads an Entra ID setting: empty, or a GUID. A domain name is named as one
// (guidReason), the likely mistake; a refused value is never shown (#495).
func parseEntraID(val Value, want string) (string, error) {
	raw := val.Given.raw()
	if raw == "" {
		return "", nil
	}
	if reason := guidReason(raw); reason != "" {
		return "", refusedForm(val, whole, raw, want, reason)
	}
	return raw, nil
}

// parseEntraClientID reads BYWARD_ENTRA_CLIENT_ID: empty (refused as missing by requiredForIdP) or
// the app registration's GUID, which the Entra adapter also requires, in lower case: the ID token's
// aud is compared with it exactly, so an upper-case letter would fail every sign-in (#514). A value
// refused here is never shown: a client secret pasted in its place is the likely mistake.
func parseEntraClientID(val Value) (string, error) {
	const want = "the application (client) ID, a GUID in lower case such as 00000000-0000-0000-0000-000000000000 (Entra admin center, App registrations, your app, Overview, Application (client) ID)"
	raw, err := parseEntraID(val, want)
	if err != nil || raw == strings.ToLower(raw) {
		return raw, err
	}
	return "", refusedForm(val, whole, raw, want, "it has upper-case letters; write it in lower case, since the ID token's audience is compared with it exactly")
}

// protocolClaims are ID token claims about the sign-in itself, never a claim about the user (the
// subject, roles or groups; the subject claim may be sub): the registered claims of RFC 7519 §4.1
// and the ID token claims of OpenID Connect Core 1.0 (§2, §3), plus sid, the session ID an IdP adds
// for logout. amr is an array of strings, so it would otherwise be read as roles without an error.
var protocolClaims = []string{"iss", "sub", "aud", "azp", "exp", "iat", "nbf", "jti", "nonce", "auth_time", "acr", "amr", "sid", "at_hash", "c_hash"}

// sharedClaims are claims about the user that name their organization, so all its users share the
// value: hd, a Google Workspace domain; tid, an Entra tenant; org_id and org_name, an Auth0
// Organization; organization, a Keycloak one.
var sharedClaims = []string{"hd", "tid", "org_id", "org_name", "organization"}

// oidcIdP reads the generic OIDC adapter's settings (ADR-0011 §2).
func (c *Config) oidcIdP(v *Values) []error {
	var errs []error
	issuer, issuerErr := parseIssuer(v.value("oidc-issuer"))
	if issuerErr != nil {
		errs = append(errs, issuerErr)
	}
	c.OIDCIssuer = issuer
	var err error
	if c.OIDCClientID, err = parseName(v.value("oidc-client-id"), "a client ID"); err != nil {
		errs = append(errs, err)
	}
	c.OIDCClientSecret, c.OIDCClientKey = parseText(v.value("oidc-client-secret")), parseText(v.value("oidc-client-key"))
	if c.OIDCClientKeyID, err = parseName(v.value("oidc-client-key-id"), "a key ID"); err != nil {
		errs = append(errs, err)
	}
	var scopeErrs []error
	c.OIDCScopes, scopeErrs = parseChecked(v.value("oidc-scopes"), oidcScopeEntries)
	errs = append(errs, scopeErrs...)
	if c.OIDCSubjectClaim, err = parseUserClaimName(v.value("oidc-subject-claim"), "sub", subjectClaim); err != nil {
		errs = append(errs, err)
	}
	if c.OIDCRolesClaim, err = parseUserClaimName(v.value("oidc-roles-claim"), "https://example.com/roles", gateClaim); err != nil {
		errs = append(errs, err)
	}
	if c.OIDCGroupsClaim, err = parseUserClaimName(v.value("oidc-groups-claim"), "https://example.com/groups", gateClaim); err != nil {
		errs = append(errs, err)
	}
	if c.OIDCName, err = parseWording(v.value("oidc-name"), 80); err != nil {
		errs = append(errs, err)
	}
	if c.OIDCAudience, err = parseAudience(v.value("oidc-audience"), "one audience, such as an Auth0 API identifier"); err != nil {
		errs = append(errs, err)
	}
	if c.OIDCIssuer == "" {
		c.OIDCIssuer = OIDCDefaultIssuers[c.IdP]
	}
	if c.OIDCIssuer == "" {
		errs = append(errs, c.requiredForIdP(v, "oidc-issuer")...)
	}
	if u, err := url.Parse(c.OIDCIssuer); issuerErr == nil && c.Dev && err == nil && u.Scheme == "http" && host.LoopbackAsWritten(u.Hostname()) {
		// --dev lets the oidc adapter use an http issuer on a loopback host, and http endpoints on
		// loopback with it (AllowLoopbackHTTP); every relaxation is logged (security invariant 12, #355).
		c.OIDCLoopbackHTTP = true
		c.Relaxations = append(c.Relaxations, "http IdP issuer on loopback ("+v.display("oidc-issuer")+"): discovery over http, and the IdP's sign-in page, token endpoint and signing keys over http too where it lists them on loopback")
	}
	errs = append(errs, c.requiredForIdP(v, "oidc-client-id")...)
	secretName, keyName := v.NameAsGiven("oidc-client-secret"), v.NameAsGiven("oidc-client-key") // each named here only when not given: the variable to set
	hasSecret, hasKey := v.given("oidc-client-secret"), v.given("oidc-client-key")
	for _, name := range []string{"oidc-client-secret", "oidc-client-key"} {
		if err := v.emptySecret(name); err != nil {
			errs = append(errs, err)
		}
	}
	switch {
	case !hasSecret && !hasKey:
		// A public client would let anyone who knows the client ID start the proxy's flow at the IdP.
		errs = append(errs, errorf("%s or %s is required with %s=%s: the proxy is a confidential client", secretName, keyName, v.NameAsGiven("idp"), c.IdP))
	case hasSecret && hasKey:
		errs = append(errs, bothSet(v.NameAsGiven("oidc-client-secret"), v.NameAsGiven("oidc-client-key")))
	}
	if c.OIDCClientKeyID != "" && !hasKey {
		errs = append(errs, errorf("%s is set without %s", v.NameAsGiven("oidc-client-key-id"), keyName))
	}
	if !v.empty("oidc-client-key-alg") && !hasKey {
		errs = append(errs, errorf("%s is set without %s", v.NameAsGiven("oidc-client-key-alg"), keyName))
	} else if c.OIDCClientKeyAlg, err = parseKeyAlg(v.value("oidc-client-key-alg")); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// parseKeyAlg reads BYWARD_OIDC_CLIENT_KEY_ALG or BYWARD_OBO_CLIENT_KEY_ALG: PS256, RS256 or ES256, or nothing.
func parseKeyAlg(val Value) (string, error) {
	raw := val.Given.raw()
	if raw != "" && !slices.Contains([]string{"PS256", "RS256", "ES256"}, raw) {
		return "", refusedForm(val, whole, raw, "PS256 or RS256 (an RSA key) or ES256 (an EC P-256 key)", "it is not one of them")
	}
	return raw, nil
}

// parseClaimName reads a claim name, matched exactly: a blank or padded one, or one with a control or
// formatting character, would never match.
func parseClaimName(val Value, example string) (string, error) {
	raw := val.Given.raw()
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", refusedForm(val, whole, raw, "a claim name such as "+example, "it is blank or has white space at an end")
	}
	if reason := nameCharReason(raw); reason != "" {
		return "", refusedForm(val, whole, raw, "a claim name such as "+example, reason)
	}
	return raw, nil
}

// A userClaim is what a claim setting reads about the user: the one protocol claim it may name, why
// the others are refused, and whether the claim must be one user's alone (never one of sharedClaims).
type userClaim struct {
	allowed, why string
	oneUser      bool
}

var (
	// aud holds our client ID, so a gate on it would admit every user of the IdP.
	gateClaim = userClaim{why: "not roles or groups; name the claim the IdP sends them in"}
	// nonce, jti or at_hash would give a user a new identity at each sign-in; exp, iat, nbf,
	// auth_time or amr is not a string, so nobody would sign in; iss, aud or azp would make every
	// user of the IdP one user, sharing grants, consent and stdio processes (#1106), and a shared
	// claim would do that to every user of an organization (#1256).
	subjectClaim = userClaim{allowed: "sub", oneUser: true, why: "not the user's own; name the claim the IdP identifies each user by, such as sub or oid"}
)

// parseUserClaimName reads a claim about the user (the subject, roles or groups): a claim name, and
// never one of the sign-in itself (protocolClaims) but the one the setting allows, which is shown,
// since it is one of that fixed list. A claim that must be one user's is not one of sharedClaims.
func parseUserClaimName(val Value, example string, claim userClaim) (string, error) {
	name, err := parseClaimName(val, example)
	if err == nil && name != claim.allowed && slices.Contains(protocolClaims, name) {
		return "", refusedMeaning(val, whole, name, "a claim name such as "+example, "it is a claim of the sign-in itself, "+claim.why)
	}
	if err == nil && claim.oneUser && slices.Contains(sharedClaims, name) {
		return "", refusedMeaning(val, whole, name, "a claim name such as "+example, "it is a claim more than one user shares, "+claim.why)
	}
	return name, err
}

// parseSecretExpiry reads the client secret's end date: a date (midnight UTC) or an RFC 3339 time,
// such as the endDateTime that `az ad app credential list` prints, or nothing.
func parseSecretExpiry(val Value) (time.Time, error) {
	raw := val.Given.raw()
	if raw == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, refusedForm(val, whole, raw, "a date such as 2027-11-06 or an RFC 3339 time", "it is neither")
}

// parseIssuer reads BYWARD_OIDC_ISSUER as given; empty means a preset's issuer or none. It refuses,
// before the startup log lists the settings, every issuer the oidc adapter would refuse for its form,
// and one with a user name or password, a query or a fragment, which an issuer never has (OpenID
// Connect Discovery 1.0 §3, RFC 8414 §2) and which the adapter accepts on an https issuer: no absolute
// http(s) URL with a host. A refused issuer is never shown (ADR-0031 §1), where the adapter's error
// would show its path. An http issuer off loopback, which the adapter always refuses, is refused here
// as the parser read it, by its scheme alone; whether http on loopback is allowed (only with --dev)
// stays the adapter's.
func parseIssuer(val Value) (string, error) {
	raw := val.Given.raw()
	if raw == "" {
		return "", nil
	}
	const want = "the issuer URL, exactly as the IdP's discovery document states it, such as https://idp.example.com/realms/mcp"
	u, reason := parseHTTPURL(raw)
	if reason == "" && hasQueryOrFragment(raw) {
		reason = "it has a query or a fragment, which an issuer never has"
	}
	if reason != "" {
		return "", refusedForm(val, whole, raw, want, reason)
	}
	if u.Scheme == "http" && !host.LoopbackAsWritten(u.Hostname()) { // the adapter's own rule (oidc.checkURL)
		return "", refusedMeaning(val, whole, "http on a host that is not loopback", want, "give https; an issuer is http only on a loopback host, with --dev")
	}
	return raw, nil
}

// oidcScopeEntries is BYWARD_OIDC_SCOPES's entries: scopes, none with a space, a backslash or a double
// quote. A refused scope is never shown (ADR-0031 §1).
var oidcScopeEntries = entryCheck{"a scope such as openid or email", func(s string) string {
	if !isScopeToken(s) {
		return scopeCharsReason
	}
	return ""
}}
