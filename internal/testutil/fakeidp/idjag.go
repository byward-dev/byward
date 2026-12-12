package fakeidp

import (
	"net/url"
	"strings"
	"time"
)

// ID-JAG issuance (ADR-0034; draft-ietf-oauth-identity-assertion-authz-grant §4): an RFC 8693 token
// exchange of the user's ID token for an ID-JAG to another authorization server, as Janssen 2.7.1
// documents it (draft -04): the ID-JAG's iss is the IdP's, its sub the ID token's, signed RS256, for
// 300 s. Generic profile only.
const (
	TokenTypeIDJAG   = "urn:ietf:params:oauth:token-type:id-jag"   //nolint:gosec // G101: a token-type URN, not a credential
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token" //nolint:gosec // G101: a token-type URN, not a credential
	// TypIDJAG is the ID-JAG's JOSE header typ.
	TypIDJAG = "oauth-id-jag+jwt"
	// IDJAGLifetime is how long an issued ID-JAG lives (Janssen's 300 s).
	IDJAGLifetime = 300 * time.Second
)

// The fake's ID-JAG refusals; its own wording, as the IdPs that issue ID-JAGs were not measured.
var (
	// IDJAGNotEnabled: the client may not get ID-JAGs (Client.IDJAG is off).
	IDJAGNotEnabled = Failure{Error: "unauthorized_client", Description: "the client may not request ID-JAGs"}
	// IDJAGNeedsIDToken: the subject token is not declared an ID token.
	IDJAGNeedsIDToken = Failure{Error: "invalid_request", Description: "subject_token_type must be an ID token"}
	// IDJAGNeedsAudience: no audience (the resource authorization server's issuer).
	IDJAGNeedsAudience = Failure{Error: "invalid_request", Description: "audience is required"}
)

// issueIDJAG answers a token exchange for an ID-JAG by client c: the subject token must be an ID
// token of this IdP for c, unexpired; the ID-JAG names the audience, the client and the user, and
// carries resource and scope when they were requested, and the user's roles, groups and email
// claims from the ID token. Caller holds p.mu.
func (p *IdP) issueIDJAG(form url.Values, c Client) (map[string]any, *Failure) {
	switch {
	case !c.IDJAG:
		return nil, failure(IDJAGNotEnabled)
	case form.Get("subject_token_type") != TokenTypeIDToken:
		return nil, failure(IDJAGNeedsIDToken)
	case form.Get("audience") == "":
		return nil, failure(IDJAGNeedsAudience)
	}
	now := p.cfg.clock()
	j, err := parseJWS(form.Get("subject_token"))
	if err != nil {
		return nil, failure(InvalidSubjectToken)
	}
	exp, hasExp := numericDate(j.claims["exp"])
	if !p.signedHere(j) || j.claims["iss"] != p.issuerFor("") || !hasExp || !now.Before(exp) || !audContains(j.claims["aud"], c.ID) {
		return nil, failure(InvalidSubjectToken)
	}
	clientID := c.IDJAGClientID
	if clientID == "" {
		clientID = c.ID
	}
	m := map[string]any{
		"iss":       p.issuerFor(""),
		"sub":       j.claims["sub"],
		"aud":       form.Get("audience"),
		"client_id": clientID,
		"jti":       randomToken()[:22],
		"iat":       now.Unix(),
		"exp":       now.Add(IDJAGLifetime).Unix(),
	}
	if rs := form["resource"]; len(rs) == 1 {
		m["resource"] = rs[0]
	} else if len(rs) > 1 {
		m["resource"] = rs
	}
	if sc := form.Get("scope"); sc != "" {
		m["scope"] = strings.Join(strings.Fields(sc), " ")
	}
	for _, k := range []string{"roles", "groups", "email", "email_verified"} {
		if v, ok := j.claims[k]; ok {
			m[k] = v
		}
	}
	return map[string]any{
		"access_token":      p.signWithHeader("RS256", TypIDJAG, m),
		"issued_token_type": TokenTypeIDJAG,
		"token_type":        "N_A",
		"expires_in":        int(IDJAGLifetime / time.Second),
	}, nil
}
