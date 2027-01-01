package entra

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
)

// grantJWTBearer is the On-Behalf-Of grant (RFC 7523 with Entra's requested_token_use).
const grantJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer" //nolint:gosec // G101: a grant-type URN, not a credential

// The Entra errors On-Behalf-Of turns into answers of their own (ADR-0017 §5).
const (
	CodeConsentRequired     = 65001 // the downstream API's permissions are not consented
	OAuthInteractionNeeded  = "interaction_required"
	downstreamOperatorHint  = "grant admin consent for the downstream API's permissions (the admin-consent URL is in this log record)"
	interactionOperatorHint = "Conditional Access requires interaction for the downstream API (claims challenge); passing it to the client's next sign-in is not supported yet"
)

// OnBehalfOf exchanges a user's IdP token, our access_as_user token (sent in the request's
// assertion parameter, ADR-0012 §3), for a token for the downstream API's scopes, at the user's own
// tenant (tid), so multi-tenant apps work too. An Entra error comes back as *idp.Error with its
// AADSTS Code and OAuth error: CodeConsentRequired and OAuthInteractionNeeded carry operator hints;
// the claims challenge is never kept. A refused client credential is Fatal, with
// idp.AlertCredentialRejected.
func (p *Provider) OnBehalfOf(ctx context.Context, tid, idpToken string, scopes []string) (downstream.Token, error) {
	if !idp.IsGUID(tid) || idpToken == "" || len(scopes) == 0 {
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("entra: On-Behalf-Of needs a tenant GUID, an IdP token and scopes")}
	}
	if err := p.Ready(ctx); err != nil {
		return downstream.Token{}, err
	}
	tr, err := p.tokenAt(ctx, tid, url.Values{
		"grant_type":          {grantJWTBearer},
		"requested_token_use": {"on_behalf_of"},
		"assertion":           {idpToken},
		"scope":               {strings.Join(scopes, " ")},
	})
	if err != nil {
		var ie *idp.Error
		if errors.As(err, &ie) {
			// A refused credential is unavailable on sign-in and refresh, so that it never signs
			// everyone out (ADR-0012 §6); a downstream token signs no one out, so here it is failed,
			// with the credential alert, as in oidc.TokenExchange (internal/idp/oidc/exchange.go).
			if ie.Status != 0 && ie.Alert == idp.AlertCredentialRejected {
				ie.Class = idp.Fatal
			}
			switch {
			case ie.Code == CodeConsentRequired:
				ie.OperatorHint = "AADSTS65001: " + downstreamOperatorHint
			case ie.OAuth == OAuthInteractionNeeded:
				ie.OperatorHint = interactionOperatorHint
			}
		}
		return downstream.Token{}, err
	}
	if tr.AccessToken == "" || tr.ExpiresIn <= 0 || !strings.EqualFold(tr.TokenType, "Bearer") {
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("entra: On-Behalf-Of returned no usable bearer token")}
	}
	if tr.AccessToken == idpToken { // as oidc.TokenExchange refuses it (internal/idp/oidc/exchange.go)
		return downstream.Token{}, &idp.Error{Class: idp.Fatal, Err: errors.New("entra: On-Behalf-Of returned the IdP token byward sent")}
	}
	return downstream.Token{AccessToken: tr.AccessToken, ExpiresAt: tr.Tokens(p.cfg.Now()).Expiry}, nil
}

// Exchange is OnBehalfOf as a downstream.Exchange: it takes the user key (tid:oid) and splits the
// user's tenant out of it itself (ADR-0033 §7). Entra addresses the downstream API by its scopes, so
// the request's audience is unused (config refuses one with Entra). A key that is not tid:oid has no
// tenant GUID and is refused as OnBehalfOf refuses it.
func (p *Provider) Exchange(ctx context.Context, userKey, idpToken string, req downstream.Request) (downstream.Token, error) {
	tid, _, _ := SplitUserKey(userKey)
	return p.OnBehalfOf(ctx, tid, idpToken, req.Scopes)
}

var _ downstream.Exchange = (*Provider)(nil).Exchange

// AdminConsentURL is where an administrator of tenant tid grants our app the downstream scopes
// (Microsoft identity platform admin consent, v2). The redirect is our registered callback.
func (p *Provider) AdminConsentURL(tid string, scopes []string) string {
	q := url.Values{
		"client_id":    {p.cfg.ClientID},
		"scope":        {strings.Join(scopes, " ")},
		"redirect_uri": {p.cfg.RedirectURL},
	}
	return tenantURL(tid, "/v2.0/adminconsent") + "?" + q.Encode()
}
