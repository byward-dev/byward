package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/byward-dev/byward/internal/doctor"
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

// VerifyIDJAG checks an ID-JAG (ADR-0034 §1-§3): typ, signature with the keys of the ID-JAG
// issuer's discovery document, iss, aud exactly audience (the broker's issuer), exp at most
// idp.IDJAGMaxAhead ahead, iat (if present) not in the future, jti, sub and client_id present, no cnf or
// authorization_details. It maps the claims to the user as an ID token's are (§5) and returns the
// rest for the broker to judge. An error is an *idp.Error: Unavailable when the keys cannot be
// fetched for now, else Fatal.
func (p *Provider) VerifyIDJAG(ctx context.Context, raw, audience string) (idp.Identity, idp.IDJAG, error) {
	issuer := p.IDJAGIssuer()
	keys, err := p.idjagKeySet(ctx, issuer)
	if err != nil {
		return idp.Identity{}, idp.IDJAG{}, err
	}
	claims, err := idp.VerifyTypedSignature(ctx, raw, keys, idTokenAlgs, TypIDJAG)
	if err != nil {
		return idp.Identity{}, idp.IDJAG{}, idp.TokenCheckError(err, "")
	}
	j, err := idjagOf(claims, issuer, audience, p.cfg.Now())
	if err != nil {
		return idp.Identity{}, idp.IDJAG{}, &idp.Error{Class: idp.Fatal, Err: err}
	}
	id, err := p.identityOf(claims, issuer, "ID-JAG")
	if err != nil {
		return idp.Identity{}, idp.IDJAG{}, err
	}
	return id, j, nil
}

// idjagOf checks the claims of a signature-verified ID-JAG (ADR-0034 §3, §4). No error quotes a
// value: it is the client's to choose, within a token the IdP's keys signed.
func idjagOf(c map[string]any, issuer, audience string, now time.Time) (idp.IDJAG, error) {
	if idp.StringClaim(c, "iss") != issuer {
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG's iss is not the ID-JAG issuer")
	}
	if !idp.OnlyAudience(c["aud"], audience) {
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG's aud is not this proxy only")
	}
	exp, err := idp.CheckTimes(c, now, idp.TimeRules{MaxAhead: idp.IDJAGMaxAhead})
	if err != nil {
		return idp.IDJAG{}, fmt.Errorf("oidc: the ID-JAG %w", err)
	}
	j := idp.IDJAG{Issuer: issuer, ID: idp.StringClaim(c, "jti"), ClientID: idp.StringClaim(c, "client_id"), Scope: idp.StringClaim(c, "scope"), Expiry: exp}
	_, scopeIsString := c["scope"].(string)
	switch {
	case j.ID == "" || len(j.ID) > idp.MaxJTILen:
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG's jti is missing or too long")
	case idp.StringClaim(c, "sub") == "":
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG has no sub")
	case j.ClientID == "":
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG has no client_id")
	case c["cnf"] != nil:
		// A sender-constrained ID-JAG: byward has no DPoP or mTLS binding to verify it with (D8).
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG has cnf, a binding this proxy cannot verify")
	case c["scope"] != nil && !scopeIsString:
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG's scope is not a space-separated string")
	case c["authorization_details"] != nil:
		return idp.IDJAG{}, errors.New("oidc: the ID-JAG has authorization_details, which this proxy does not implement")
	}
	if j.Resources, err = resourceClaim(c["resource"]); err != nil {
		return idp.IDJAG{}, err
	}
	return j, nil
}

// resourceClaim is the resource claim: absent, a URL, or a non-empty array of URLs (RFC 8707).
func resourceClaim(v any) ([]string, error) {
	switch r := v.(type) {
	case nil:
		return nil, nil
	case string:
		if r != "" {
			return []string{r}, nil
		}
	case []any:
		out := make([]string, 0, len(r))
		for _, e := range r {
			s, _ := e.(string)
			if s == "" {
				return nil, errors.New("oidc: the ID-JAG's resource array holds a value that is not a URL")
			}
			out = append(out, s)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, errors.New("oidc: the ID-JAG's resource is not a URL or an array of them")
}

// DiagnoseIDJAG is doctor's check of ID-JAG redemption (ADR-0034 §2): the ID-JAG issuer's discovery
// document names it exactly, and its key set has a signing key. The message names the issuer by
// which it is (with the okta preset it is derived from BYWARD_OIDC_ISSUER); a failure adds the
// fetch's error, which may quote its URL, as doctor's discovery check does.
func (p *Provider) DiagnoseIDJAG(ctx context.Context) doctor.Result {
	check := doctor.CheckIDJAGIssuer
	which, fix := "the configured issuer", "check that the proxy's host reaches the IdP"
	if p.IDJAGIssuer() != p.cfg.Issuer {
		which = "the org authorization server, the origin of BYWARD_OIDC_ISSUER"
		fix += "; on an Okta custom domain the org authorization server's issuer may not be that origin, which byward does not support yet (ADR-0034 §2)"
	}
	m, err := p.fetchMetadata(ctx, p.IDJAGIssuer())
	if err != nil {
		return check.Result(doctor.Fail, "ID-JAGs are redeemed from "+which+", whose discovery failed: "+err.Error(), fix)
	}
	set, err := idp.FetchJWKS(ctx, p.fetch, m.JWKSURI)
	switch {
	case errors.Is(err, idp.ErrX5CNeedsSHA1):
		return check.Result(doctor.Fail, "the key set of "+which+" cannot be read: "+err.Error(), "set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)")
	case errors.Is(err, idp.ErrNotAKeySet):
		return check.Result(doctor.Fail, "the key set of "+which+" is not a JWK Set: "+err.Error(), fix)
	case err != nil:
		return check.Result(doctor.Fail, "cannot fetch the signing keys of "+which+": "+err.Error(), fix)
	}
	n := idp.SigningKeys(set)
	if n == 0 {
		return check.Result(doctor.Fail, "the key set of "+which+" has no signing key", fix)
	}
	return check.Result(doctor.Pass, fmt.Sprintf("ID-JAGs are redeemed from %s: its discovery matches and its key set has %d signing key(s)", which, n), "")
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
