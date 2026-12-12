package fakeidp

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// RFC 8693 token exchange (ADR-0033), as Keycloak 26.8.2's standard token exchange (V2) was measured
// to answer it (#430's spike, 2026-12-02). The generic profile only.
const (
	GrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant-type URN, not a credential
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"   //nolint:gosec // G101: a token-type URN, not a credential
)

// Keycloak's measured token-exchange answers. Treat them as read-only, as the other failures.
var (
	// ExchangeNotEnabled: the client's "Standard token exchange" switch is off.
	ExchangeNotEnabled = Failure{Error: "invalid_request", Description: "Standard token exchange is not enabled for the requested client"}
	// AudienceNotAvailable: no client scope the client requested adds the audience (one on the client
	// without its Audience mapper, or none requested); Keycloak appends the audience to the
	// description.
	AudienceNotAvailable = Failure{Error: "invalid_request", Description: "Requested audience not available"}
	// ScopeNotOnClient: a requested scope that is not one of the client's (Keycloak 26.8.2 answered
	// 400 invalid_scope in the integration test; the description is the fake's own wording).
	ScopeNotOnClient = Failure{Error: "invalid_scope", Description: "Invalid scopes"}
	// ClientNotInAudience: the subject token names neither the requesting client in its aud nor as
	// the client it was issued to.
	ClientNotInAudience = Failure{Status: http.StatusForbidden, Error: "access_denied", Description: "Client is not within the token audience"}
	// SubjectNotAnAccessToken: a subject_token_type other than an access token (an ID token, a JWT).
	SubjectNotAnAccessToken = Failure{Error: "invalid_request", Description: "Parameter 'subject_token' supports access tokens only"}
	// RequestedTypeUnsupported: a requested_token_type other than an access token (a refresh token).
	RequestedTypeUnsupported = Failure{Error: "invalid_request", Description: "requested_token_type unsupported"}
	// ExchangeInvalidClient: a wrong client secret on a token exchange.
	ExchangeInvalidClient = Failure{Status: http.StatusUnauthorized, Error: "unauthorized_client", Description: "Invalid client or Invalid client credentials"}
	// InvalidSubjectToken: a subject token that is not this IdP's, has expired, or whose session
	// ended (the user logged out or was disabled).
	InvalidSubjectToken = Failure{Error: "invalid_request", Description: "Invalid token"}
)

// Auth0's measured On-Behalf-Of token-exchange answers (#747, 2026-12-04, a Free-plan EU tenant),
// for a Custom API client (Client.ResourceServer). Treat them as read-only, as the other failures.
var (
	// Auth0ExchangeOff: the On-Behalf-Of Token Exchange switch on the Custom API client is off.
	Auth0ExchangeOff = Failure{Error: "invalid_request", Description: "Profile not enabled for client"}
	// Auth0NoClientGrant: the audience is an API that requires a client grant for user access, and
	// the client has none (Auth0 names the client and the API).
	Auth0NoClientGrant = Failure{Error: "invalid_request", Description: "Client is not authorized to access resource server"}
	// Auth0UnknownAudience: the audience is no API of the tenant.
	Auth0UnknownAudience = Failure{Error: "invalid_target", Description: "Invalid audience specified."}
	// Auth0OpaqueSubject: the subject token is not a JWT, as a sign-in without an audience gets.
	Auth0OpaqueSubject = Failure{Error: "invalid_request", Description: "Not supported JWT type in subject token."}
	// Auth0TokenTypeMissing: subject_token_type or requested_token_type is not an access token's (measured
	// for a missing requested_token_type).
	Auth0TokenTypeMissing = Failure{Error: "invalid_request", Description: "Invalid subject_token_type."}
	// Auth0InvalidSubject: the subject token is expired, not the tenant's, or not for the client's API.
	Auth0InvalidSubject = Failure{Error: "invalid_request", Description: "Failed to verify access token"}
	// Auth0WrongSecret: a wrong client secret, as at sign-in.
	Auth0WrongSecret = Failure{Status: http.StatusUnauthorized, Error: "access_denied", Description: "Unauthorized"}
	// Auth0RateLimited: the tenant's rate limit (measured once while probing).
	Auth0RateLimited = Failure{Status: http.StatusTooManyRequests, Error: "access_denied", Description: "Too Many Requests"}
)

// WithTokenExchangeUnadvertised leaves the token-exchange grant out of the generic discovery
// document, as the Okta custom authorization server does although it supports the grant.
func WithTokenExchangeUnadvertised(on bool) Option {
	return func(s *settings) { s.exchangeUnadvertised = on }
}

// Exchanges is the form of every token-exchange request the fake received, in order, client
// authentication included, so a test can assert the exact request.
func (p *IdP) Exchanges() []url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]url.Values, len(p.exchanges))
	for i, f := range p.exchanges {
		out[i] = f.Clone()
	}
	return out
}

// EndSessions ends every user's session at the IdP: their access tokens no longer exchange
// (Keycloak's answer after a logout without offline_access).
func (p *IdP) EndSessions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessionsEndedAt = p.cfg.clock()
}

// tokenExchange answers an RFC 8693 request by client c as Keycloak does, or as Auth0 does for a
// Custom API client. Its subject token check is oboUser's (token.go) with Keycloak's answers. Caller
// holds p.mu.
func (p *IdP) tokenExchange(form url.Values, c Client) (map[string]any, *Failure) {
	if c.ResourceServer != "" {
		return p.auth0Exchange(form, c)
	}
	if form.Get("requested_token_type") == TokenTypeIDJAG {
		return p.issueIDJAG(form, c)
	}
	switch {
	case !c.TokenExchange:
		return nil, failure(ExchangeNotEnabled)
	case form.Get("subject_token_type") != TokenTypeAccessToken:
		return nil, failure(SubjectNotAnAccessToken)
	case form.Has("requested_token_type") && form.Get("requested_token_type") != TokenTypeAccessToken:
		return nil, failure(RequestedTypeUnsupported)
	}
	now := p.cfg.clock()
	j, err := parseJWS(form.Get("subject_token"))
	if err != nil {
		return nil, failure(InvalidSubjectToken)
	}
	exp, hasExp := numericDate(j.claims["exp"])
	iat, _ := numericDate(j.claims["iat"])
	if !p.signedHere(j) || j.claims["iss"] != p.issuerFor("") || !hasExp || !now.Before(exp) ||
		(!p.sessionsEndedAt.IsZero() && !iat.After(p.sessionsEndedAt)) {
		return nil, failure(InvalidSubjectToken)
	}
	if !audContains(j.claims["aud"], c.ID) && j.claims["azp"] != c.ID && j.claims["client_id"] != c.ID {
		return nil, failure(ClientNotInAudience)
	}
	// The issued token's audience is what the requested client scopes add; an audience parameter
	// must be among them. A requested scope must be the client's own, or a sign-in scope every client
	// has. resource is ignored, as Keycloak ignores it.
	var scopes, auds []string
	for _, s := range strings.Fields(form.Get("scope")) {
		aud, ok := c.ExchangeScopes[s]
		switch {
		case ok:
			scopes = append(scopes, s)
			if aud != "" { // "": the client scope without its Audience mapper
				auds = append(auds, aud)
			}
		case !slices.Contains(oidcScopes, s):
			return nil, failure(ScopeNotOnClient)
		}
	}
	if want := form.Get("audience"); want != "" {
		if !slices.Contains(auds, want) {
			f := AudienceNotAvailable
			f.Description += ": " + want
			return nil, &f
		}
		auds = []string{want}
	} else {
		auds = append(auds, "account")
	}
	m := p.baseClaims(p.issuerFor(""), "", now)
	m["aud"] = auds
	if len(auds) == 1 {
		m["aud"] = auds[0]
	}
	m["exp"] = exp.Unix() // never beyond the subject token (measured)
	m["sub"] = j.claims["sub"]
	m["azp"] = c.ID
	m["typ"] = "Bearer"
	m["scope"] = strings.Join(scopes, " ")
	m["jti"] = randomToken()[:22]
	return map[string]any{
		"access_token":      p.sign(m),
		"issued_token_type": TokenTypeAccessToken,
		"token_type":        "Bearer",
		"expires_in":        int(exp.Sub(now) / time.Second),
		"scope":             strings.Join(scopes, " "),
	}, nil
}

// auth0Exchange answers an On-Behalf-Of token exchange by Auth0 Custom API client c as measured (#747):
// the subject token must be a JWT of this IdP whose aud holds c's API; the audience an API c may get
// tokens for. The issued token is for the audience, with azp c and an act claim naming c and then the
// sign-in client, and lives the IdP's token lifetime; a requested scope c does not hold is dropped
// silently, and scope is answered only when it differs from the request. Its subject token check is
// tokenExchange's, with the API's audience in place of the session end. Caller holds p.mu.
func (p *IdP) auth0Exchange(form url.Values, c Client) (map[string]any, *Failure) {
	if !c.TokenExchange {
		return nil, failure(Auth0ExchangeOff)
	}
	if form.Get("subject_token_type") != TokenTypeAccessToken || form.Get("requested_token_type") != TokenTypeAccessToken {
		return nil, failure(Auth0TokenTypeMissing)
	}
	now := p.cfg.clock()
	j, err := parseJWS(form.Get("subject_token"))
	if err != nil {
		return nil, failure(Auth0OpaqueSubject)
	}
	exp, hasExp := numericDate(j.claims["exp"])
	if !p.signedHere(j) || j.claims["iss"] != p.issuerFor("") || !hasExp || !now.Before(exp) ||
		!audContains(j.claims["aud"], c.ResourceServer) {
		return nil, failure(Auth0InvalidSubject)
	}
	audience := form.Get("audience")
	granted, known := c.ExchangeAudiences[audience]
	switch {
	case !known:
		return nil, failure(Auth0UnknownAudience)
	case !granted:
		return nil, failure(Auth0NoClientGrant)
	}
	requested := strings.Fields(form.Get("scope"))
	var scopes []string
	for _, sc := range requested {
		if c.ExchangeScopes[sc] == audience {
			scopes = append(scopes, sc)
		}
	}
	m := p.baseClaims(p.issuerFor(""), audience, now)
	m["sub"] = j.claims["sub"]
	m["azp"] = c.ID
	m["act"] = map[string]any{"sub": c.ID, "act": map[string]any{"sub": j.claims["azp"]}}
	if len(scopes) > 0 {
		m["scope"] = strings.Join(scopes, " ")
	}
	m["jti"] = randomToken()[:22]
	resp := map[string]any{
		"access_token":      p.sign(m),
		"issued_token_type": TokenTypeAccessToken,
		"token_type":        "Bearer",
		"expires_in":        int(p.cfg.tokenLifetime / time.Second),
	}
	if !slices.Equal(scopes, requested) {
		resp["scope"] = strings.Join(scopes, " ")
	}
	return resp, nil
}
