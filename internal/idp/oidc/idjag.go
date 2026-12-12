package oidc

import (
	"context"
	"errors"

	"github.com/byward-dev/byward/internal/idp"
)

// TypIDJAG is the JOSE header typ of an ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant-06
// §3.1, ADR-0034 §1): a JWT of any other kind the IdP signs, such as an ID token, is refused.
const TypIDJAG = "oauth-id-jag+jwt"

// IDJAGIssuer is the issuer whose ID-JAGs the broker redeems (ADR-0034 §2): the configured issuer,
// or the one the preset derives from it (Okta's org authorization server). It is derived from
// config, never set to an arbitrary URL (invariant 3).
func (p *Provider) IDJAGIssuer() string {
	if p.preset.IDJAGIssuer != nil {
		if iss := p.preset.IDJAGIssuer(p.cfg.Issuer); iss != "" {
			return iss
		}
	}
	return p.cfg.Issuer
}

// IDJAG checks an ID-JAG's typ, signature and issuer, with the keys of the ID-JAG issuer's discovery
// document (ADR-0034 §1, §2), and maps its claims to the user as an ID token's are (§5). The claims
// only the broker can judge (aud, exp, jti, client_id, resource and the rest, §3) are left to it, in
// the Identity's Claims. An error is an *idp.Error: Unavailable when the keys cannot be fetched for
// now, else Fatal.
func (p *Provider) IDJAG(ctx context.Context, raw string) (idp.Identity, error) {
	issuer := p.IDJAGIssuer()
	keys, err := p.idjagKeySet(ctx, issuer)
	if err != nil {
		return idp.Identity{}, err
	}
	claims, err := idp.VerifyTypedSignature(ctx, raw, keys, idTokenAlgs, TypIDJAG)
	if err != nil {
		return idp.Identity{}, idp.TokenCheckError(err, "")
	}
	if iss, _ := claims["iss"].(string); iss != issuer {
		// Not quoted: the value is the client's to choose, within a token the IdP's keys signed.
		return idp.Identity{}, &idp.Error{Class: idp.Fatal, Err: errors.New("oidc: the ID-JAG's iss is not the ID-JAG issuer")}
	}
	return p.identityOf(claims, issuer, "ID-JAG")
}

// idjagKeySet is the ID-JAG issuer's key set: the configured issuer's, or one of its own, from its
// own discovery document, whose issuer must be exactly the ID-JAG issuer.
func (p *Provider) idjagKeySet(ctx context.Context, issuer string) (*idp.KeySet, error) {
	if issuer == p.cfg.Issuer {
		if _, err := p.discover(ctx); err != nil {
			return nil, err
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.keys, nil
	}
	p.mu.Lock()
	k := p.idjagKeys
	p.mu.Unlock()
	if k != nil {
		return k, nil
	}
	m, err := p.fetchMetadata(ctx, issuer)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idjagKeys == nil {
		p.idjagKeys = idp.NewKeySet(p.fetch, m.JWKSURI, p.cfg.Now)
	}
	return p.idjagKeys, nil
}
