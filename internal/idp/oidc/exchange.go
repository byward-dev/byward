package oidc

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
)

// RFC 8693 token exchange (ADR-0033): the grant, and the one token type byward sends and accepts.
const (
	GrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant-type URN, not a credential
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"   //nolint:gosec // G101: a token-type URN, not a credential
)

var _ downstream.Exchange = (*Provider)(nil).TokenExchange

// TokenExchange exchanges the user's stored IdP access token for a token for req's audience and
// scopes (RFC 8693, ADR-0033 §2), as the exchange client when one is configured, else as the sign-in
// client with its own client authentication. It never sends resource (Keycloak ignores it silently), the ID token, or the MCP client's token. An
// answer without a non-empty Bearer access token, with an issued_token_type other than an access
// token, or without a positive expires_in is refused (§3). An IdP refusal comes back as *idp.Error
// with a fixed operator hint for the preset and the OAuth code (§6); the IdP's error_description is
// never read. userKey is unused: the IdP knows the user from the subject token.
func (p *Provider) TokenExchange(ctx context.Context, _, idpToken string, req downstream.Request) (downstream.Token, error) {
	if idpToken == "" || req.Audience == "" {
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("oidc: a token exchange needs an IdP token and an audience")}
	}
	m, err := p.discover(ctx)
	if err != nil {
		return downstream.Token{}, err
	}
	form := url.Values{
		"grant_type":           {GrantTokenExchange},
		"subject_token":        {idpToken},
		"subject_token_type":   {tokenTypeAccessToken},
		"requested_token_type": {tokenTypeAccessToken},
		"audience":             {req.Audience},
	}
	if len(req.Scopes) > 0 {
		form.Set("scope", strings.Join(req.Scopes, " "))
	}
	clientID, auth := p.cfg.ClientID, p.cfg.ClientAuth
	if p.cfg.ExchangeClientID != "" {
		clientID, auth = p.cfg.ExchangeClientID, p.cfg.ExchangeClientAuth
	}
	tr, err := p.tokenAs(ctx, m, form, clientID, auth)
	if err != nil {
		var ie *idp.Error
		if errors.As(err, &ie) && ie.Status != 0 { // the IdP's answer, not a transport failure or the proxy's credential
			if ie.Alert == idp.AlertCredentialRejected {
				ie.Class = idp.Fatal              // the outcome is failed, with the credential alert; never unavailable
				if p.cfg.ExchangeClientID != "" { // over tokenAs's hint, which names the sign-in client's settings
					ie.OperatorHint = exchangeClientRejected + p.cfg.ExchangeSecretSetting + " holds its current secret"
					if info, ok := auth.(idp.AssertionInfo); ok {
						ie.OperatorHint = exchangeKeyRejected
						if ie.OAuth == "invalid_client" { // as tokenAs gives the assertion hint (#288)
							ie.OperatorHint = rejectedAssertionHint(info, p.preset, exchangeAssertion)
						}
					}
				}
			}
			if ie.OperatorHint == "" && ie.Class != idp.Unavailable {
				ie.OperatorHint = p.exchangeHint(ie, req.Audience)
			}
		}
		return downstream.Token{}, err
	}
	// Entra's OnBehalfOf checks its answer the same way (internal/idp/entra/obo.go), plus the type.
	if tr.AccessToken == "" || tr.ExpiresIn <= 0 || !strings.EqualFold(tr.TokenType, "Bearer") ||
		(tr.IssuedTokenType != "" && tr.IssuedTokenType != tokenTypeAccessToken) {
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("oidc: the token exchange returned no usable bearer access token with a lifetime")}
	}
	if tr.AccessToken == idpToken { // the user's own IdP token, which never goes to the upstream (invariant 1, #1321)
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("oidc: the token exchange returned the IdP token byward sent"),
			OperatorHint: "the IdP answered the token exchange with the user's own token instead of one for " + req.Audience + ": check that it supports RFC 8693 token exchange for that audience"}
	}
	return downstream.Token{AccessToken: tr.AccessToken, ExpiresAt: tr.Tokens(p.cfg.Now()).Expiry}, nil
}

// RefusesAudience reports whether err is the IdP refusing byward's client a token for the
// audience or scopes: 403 access_denied, invalid_target or invalid_scope (ADR-0033 §6), answered as
// consent_required. A 401 access_denied is Auth0 refusing the client's credential, and any answer
// with a 5xx is the IdP failing, not this.
func RefusesAudience(err error) bool {
	var ie *idp.Error
	if !errors.As(err, &ie) || ie.Alert != "" || ie.Status >= 500 {
		return false
	}
	return ie.OAuth == "access_denied" && ie.Status == 403 || ie.OAuth == "invalid_target" || ie.OAuth == "invalid_scope"
}

// exchangeClientRejected leads the fix when the IdP refuses the exchange client's secret, which
// TokenExchange ends with the secret's setting as given: the alert's own hint does not say which of
// byward's two clients it was.
const exchangeClientRejected = "the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID, and that "

// exchangeKeyRejected is exchangeClientRejected for an exchange client with a key, refused other than
// as invalid_client (whose fix is rejectedAssertionHint's): a grant it may not use, or a credential
// the IdP does not take from it.
const exchangeKeyRejected = "the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID, that the exchange client authenticates with private_key_jwt, and that the public half of the key in BYWARD_OBO_CLIENT_KEY_FILE is registered on it"

// exchangeHint is the operator's fix for a refused exchange: fixed text for the OAuth code and the
// preset, naming every cause, since the code alone cannot tell them apart and the description is
// never read.
func (p *Provider) exchangeHint(ie *idp.Error, audience string) string {
	setup := p.preset.ExchangeSetup
	if setup == "" {
		setup = "allow byward's client the token-exchange grant at the IdP, and let it get tokens for the audience in BYWARD_OBO_AUDIENCE with the scopes in BYWARD_OBO_SCOPES"
	}
	switch {
	case ie.Alert == idp.AlertCredentialRejected:
		return "" // the alert's own hint names the credential
	case RefusesAudience(ie):
		return "the IdP does not let byward's client get a token for " + audience + " (" + ie.OAuth + "): " + setup
	case ie.OAuth == "invalid_request":
		return "the IdP refused the token exchange (invalid_request); the causes it reports this way: " + setup +
			"; or the user's session at the IdP ended (a logout, a disabled user), and the client's next refresh signs them in again"
	}
	return "the IdP refused the token exchange (" + ie.ShownOAuth() + "): " + setup
}
