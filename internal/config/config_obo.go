package config

import "strings"

// oidcScopes are login scopes, never a downstream API's.
var oidcScopes = map[string]bool{"openid": true, "profile": true, "email": true, "offline_access": true}

// scopeSlash is the index of the "/" that ends a scope's API part (https://graph.microsoft.com in
// https://graph.microsoft.com/User.Read), or -1 when s is not an API and a scope. The API is an
// https:// or api:// URI, or an app ID (a GUID), as for an API known by its application ID, e.g.
// AKS's server app 6dae42f8-4368-4678-94ff-3960e28e3630/.default (#196).
func scopeSlash(s string) int {
	if id, scope, ok := strings.Cut(s, "/"); ok && isGUID(id) && scope != "" && !strings.Contains(scope, "/") {
		return len(id)
	}
	for _, scheme := range []string{"https://", "api://"} {
		rest, ok := strings.CutPrefix(s, scheme)
		if !ok {
			continue
		}
		// The API part needs a host and no empty segment: https:///x/y and https://a//b are typos.
		if j := strings.LastIndex(rest, "/"); j > 0 && j < len(rest)-1 && rest[0] != '/' && !strings.Contains(rest, "//") {
			return len(scheme) + j
		}
	}
	return -1
}

// onBehalfOf reads the downstream token settings: Entra's On-Behalf-Of (ADR-0017), full scope URIs of
// one downstream API, or an oidc IdP's token exchange (ADR-0033), an audience and plain scope names;
// and a header of its own for an HTTP upstream, with the token's form in it. A stdio upstream asks a
// socket for its token instead, so a header or form set for it would have no effect: their StdioHints
// refuse them.
func (c *Config) onBehalfOf(r *Resource, v *Values) []error {
	oboHeaderName := v.NameAsGiven("obo-header")
	var errs []error
	switch c.IdP {
	case "", "entra": // a refused IdP has its own error, and its scopes are read as Entra's
		var scopeErrs []error
		r.Upstream.OBOScopes, scopeErrs = parseOBOScopes(v.value("obo-scopes"))
		errs = append(errs, scopeErrs...)
		if c.IdP == "entra" && v.given("obo-audience") {
			errs = append(errs, errorf("%s is set, but Entra addresses the downstream API by its scope URIs in %s, not an audience: leave %s unset (ADR-0033 §4)",
				v.NameAsGiven("obo-audience"), v.NameAsGiven("obo-scopes"), v.NameAsGiven("obo-audience")))
		}
		for _, name := range []string{"obo-client-id", "obo-client-secret", "obo-client-key", "obo-client-key-id", "obo-client-key-alg"} {
			if c.IdP == "entra" && v.given(name) {
				errs = append(errs, errorf("%s is set, but Entra's On-Behalf-Of is made by the sign-in app, with its own credential: leave %s unset (ADR-0033 §4)",
					v.NameAsGiven(name), v.NameAsGiven(name)))
			}
		}
	default:
		errs = append(errs, c.tokenExchange(r, v)...)
	}
	form, err := parseWord(v.value("obo-header-value"), "bearer", "bare")
	if err != nil {
		errs = append(errs, err)
	}
	r.Upstream.OBOHeaderValue = form
	h, err := parseHeaderName(v.value("obo-header"))
	if err != nil {
		return append(errs, err)
	}
	r.Upstream.OBOHeader = h
	// Authorization is allowed once the assertion and the upstream credential use other headers:
	// the client's own Authorization is always removed before byward sets its headers (#195).
	switch {
	case sameHeader(h, r.Upstream.AssertionHeader):
		errs = append(errs, errorf("%s names the header that already carries the identity assertion (%s); move the assertion to a header of its own%s, or use another header here%s",
			oboHeaderName, v.NameAsGiven("assertion-header"), suchAs("assertion-header", h), suchAs("obo-header", h)))
	case sameHeader(h, r.Upstream.CredentialHeader):
		errs = append(errs, errorf("%s names the header that already carries the operator's upstream credential (%s); use a header of its own%s", oboHeaderName, v.NameAsGiven("upstream-credential-header"), suchAs("obo-header", h)))
	}
	return errs
}

// tokenExchange reads an oidc IdP's token exchange settings (ADR-0033 §4): the audience that turns it
// on, the scopes, plain names, and the exchange client, when it is not the sign-in client. Each IdP
// that cannot exchange as configured is refused with the fix.
func (c *Config) tokenExchange(r *Resource, v *Values) []error {
	audienceName, scopesName, idpName := v.NameAsGiven("obo-audience"), v.NameAsGiven("obo-scopes"), v.NameAsGiven("idp")
	clientIDName, secretName, keyName := v.NameAsGiven("obo-client-id"), v.NameAsGiven("obo-client-secret"), v.NameAsGiven("obo-client-key")
	var errs []error
	r.Upstream.OBOScopes, errs = parseExchangeScopes(v.value("obo-scopes"))
	c.OBOClientID, c.OBOClientSecret = parseText(v.value("obo-client-id")), parseText(v.value("obo-client-secret"))
	c.OBOClientKey, c.OBOClientKeyID = parseText(v.value("obo-client-key")), parseText(v.value("obo-client-key-id"))
	for _, name := range []string{"obo-client-secret", "obo-client-key"} {
		if err := v.emptySecretFile(name); err != nil {
			errs = append(errs, err)
		}
	}
	hasClientID, hasSecret, hasKey := v.given("obo-client-id"), v.given("obo-client-secret"), v.given("obo-client-key")
	credentialName := secretName // the exchange client's credential, as given
	if hasKey && !hasSecret {
		credentialName = keyName
	}
	switch {
	case hasClientID && !hasSecret && !hasKey:
		errs = append(errs, errorf("%s is set without %s or %s: the exchange client authenticates with its own secret or key", clientIDName, secretName, keyName))
	case hasSecret && hasKey:
		errs = append(errs, bothSet(secretName, keyName))
	case !hasClientID && (hasSecret || hasKey):
		errs = append(errs, errorf("%s is set without %s", credentialName, clientIDName))
	}
	// The key's ID and algorithm are read as the sign-in key's are (oidcIdP), kept apart at two callers (AGENTS.md).
	if c.OBOClientKeyID != "" && !hasKey {
		errs = append(errs, errorf("%s is set without %s", v.NameAsGiven("obo-client-key-id"), keyName))
	}
	var err error
	if !v.empty("obo-client-key-alg") && !hasKey {
		errs = append(errs, errorf("%s is set without %s", v.NameAsGiven("obo-client-key-alg"), keyName))
	} else if c.OBOClientKeyAlg, err = parseKeyAlg(v.value("obo-client-key-alg")); err != nil {
		errs = append(errs, err)
	}
	if r.Upstream.OBOAudience, err = parseAudience(v.value("obo-audience"), "one audience, such as a Keycloak client ID"); err != nil {
		return append(errs, err)
	}
	if r.Upstream.OBOAudience == "" && (hasClientID || hasSecret || hasKey) && v.resource == "" { // with a resources file, any resource's audience will do (modeAcrossResources)
		errs = append(errs, errorf("%s and %s are for the token exchange, which %s turns on: set %s too, or leave them unset (ADR-0033 §4)",
			clientIDName, credentialName, audienceName, audienceName))
	}
	switch {
	case r.Upstream.OBOAudience == "" && len(r.Upstream.OBOScopes) > 0:
		errs = append(errs, errorf("%s is set without %s: with %s=%s, the downstream API's scopes go with its audience; set %s too, or leave %s unset (ADR-0033 §4)",
			scopesName, audienceName, idpName, c.IdP, audienceName, scopesName))
	case r.Upstream.OBOAudience == "":
	case c.IdP == "google":
		errs = append(errs, errorf("%s is set, but Google has no user token exchange: leave %s unset (ADR-0033 §1)", audienceName, audienceName))
	case c.IdP == "okta":
		errs = append(errs, errorf("%s is set, but byward's token exchange with Okta is not verified yet: Okta answers it only on an org with its NHI Authentication Tokens SKU (#774); leave %s unset",
			audienceName, audienceName))
	case c.IdP == "auth0":
		if !hasClientID {
			errs = append(errs, errorf("%s is set without %s: Auth0 lets only a Custom API client exchange a token, not byward's sign-in client; set %s and %s to the Custom API client of byward's Auth0 API (docs/how-to/auth0.md)",
				audienceName, clientIDName, clientIDName, credentialName))
		}
		if c.OIDCAudience == "" {
			errs = append(errs, errorf("%s is set without %s: without it Auth0 gives byward's sign-in an opaque access token, which it cannot exchange; set %s to the identifier of byward's Auth0 API (docs/how-to/auth0.md)",
				audienceName, v.NameAsGiven("oidc-audience"), v.NameAsGiven("oidc-audience")))
		}
	case c.IdP == "keycloak" && len(r.Upstream.OBOScopes) == 0:
		errs = append(errs, errorf("%s is set without %s: Keycloak answers \"Requested audience not available\" unless the client scope that adds the audience is requested; set %s to that client scope (docs/how-to/keycloak.md)",
			audienceName, scopesName, scopesName))
	}
	return errs
}

// parseAudience reads BYWARD_OBO_AUDIENCE or BYWARD_OIDC_AUDIENCE: one audience as the IdP names it,
// a client ID or a URI, with no white space; want names the setting's kind of audience.
func parseAudience(val Value, want string) (string, error) {
	raw := val.Given.raw()
	if raw != "" && (strings.TrimSpace(raw) != raw || len(strings.Fields(raw)) != 1) {
		return "", refusedForm(val, whole, raw, want, "it has white space")
	}
	return raw, nil
}

// parseExchangeScopes reads BYWARD_OBO_SCOPES for a token exchange: space-separated plain scope names
// (RFC 6749 §3.3 scope-tokens), never a sign-in scope. It is parseOBOScopes's skeleton for another
// form of scope, kept apart at two callers (AGENTS.md).
func parseExchangeScopes(val Value) ([]string, []error) {
	raw := val.Given.raw()
	const want = "space-separated scope names of the downstream API, such as a Keycloak client scope"
	scopes := strings.Fields(raw)
	if raw != "" && len(scopes) == 0 {
		return nil, []error{listsNothing(val)}
	}
	var errs []error
	for i, sc := range scopes {
		at := entry{i, len(scopes)}
		switch {
		case oidcScopes[strings.ToLower(sc)]:
			errs = append(errs, refusedMeaning(val, at, strings.ToLower(sc), want, "it is a sign-in scope, not a downstream API's"))
		case !isScopeToken(sc):
			errs = append(errs, refusedForm(val, at, sc, want, scopeCharsReason))
		}
	}
	return scopes, errs
}

// parseOBOScopes reads BYWARD_OBO_SCOPES: space-separated full scope URIs of one downstream API. A
// scope refused for its form is never shown (ADR-0031 §1), and two scopes for different APIs are
// named by their places in the list.
func parseOBOScopes(val Value) ([]string, []error) {
	raw := val.Given.raw()
	const want = "scope URIs of one API such as https://graph.microsoft.com/User.Read, api://<app>/<scope> or <app ID>/<scope>"
	scopes := strings.Fields(raw)
	if raw != "" && len(scopes) == 0 {
		return nil, []error{listsNothing(val)}
	}
	var errs []error
	resource, first := "", 0
	for i, sc := range scopes {
		at, j := entry{i, len(scopes)}, scopeSlash(sc)
		switch {
		case oidcScopes[strings.ToLower(sc)]:
			errs = append(errs, refusedMeaning(val, at, strings.ToLower(sc), want, "it is a sign-in scope, not a downstream API's; give the API's scopes, e.g. https://graph.microsoft.com/User.Read"))
		case j < 0:
			errs = append(errs, refusedForm(val, at, sc, want, "it is not a scope URI"))
		case resource == "":
			resource, first = sc[:j], i
		case sc[:j] != resource:
			errs = append(errs, refusedMeaning(val, whole, entry{first, len(scopes)}.and(at), want, "they are for different APIs; Entra issues a token for one API per request"))
		}
	}
	return scopes, errs
}
