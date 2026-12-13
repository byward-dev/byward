package fakeidp

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func idjagForm(idToken string, extra url.Values) url.Values {
	form := url.Values{"grant_type": {GrantTokenExchange}, "subject_token": {idToken}, "subject_token_type": {TokenTypeIDToken},
		"requested_token_type": {TokenTypeIDJAG}, "audience": {"https://byward.example"}}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// The fake exchanges a client's own ID token for an ID-JAG to the audience (ADR-0034): typed
// oauth-id-jag+jwt, issued by the IdP for the ID token's user, naming the client, the audience, a
// fresh jti and a 300 s lifetime, with resource and scope only when asked. Each refusal is its own.
func TestTheFakeExchangesAnIDTokenForAnIDJAG(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f *fixture)
		form  func(f *fixture, idToken, access string) url.Values
		want  *Failure // nil for success
	}{
		{"success", nil, func(_ *fixture, id, _ string) url.Values { return idjagForm(id, nil) }, nil},
		{"the client may not get ID-JAGs", func(f *fixture) { f.idp.ChangeClient(f.client.ID, func(c *Client) { c.IDJAG = false }) },
			func(_ *fixture, id, _ string) url.Values { return idjagForm(id, nil) }, &IDJAGNotEnabled},
		{"an access token as the subject", nil, func(_ *fixture, _, access string) url.Values {
			return idjagForm(access, url.Values{"subject_token_type": {TokenTypeAccessToken}})
		}, &IDJAGNeedsIDToken},
		{"no audience", nil, func(_ *fixture, id, _ string) url.Values { return idjagForm(id, url.Values{"audience": {""}}) }, &IDJAGNeedsAudience},
		{"an expired ID token", nil, func(f *fixture, id, _ string) url.Values {
			return idjagForm(f.remint(t, id, func(c map[string]any) { c["exp"] = c["iat"] }), nil)
		}, &InvalidSubjectToken},
		{"another client's ID token", nil, func(f *fixture, id, _ string) url.Values {
			return idjagForm(f.remint(t, id, func(c map[string]any) { c["aud"] = "other-client" }), nil)
		}, &InvalidSubjectToken},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := newClock()
			f := newFixture(t, Generic, WithClock(clock.Now))
			f.client.IDJAG = true
			f.idp.Set(WithClient(f.client))
			login := f.login(t)
			clock.Advance(10 * time.Second)
			if c.setup != nil {
				c.setup(f)
			}
			r := f.token(t, c.form(f, login.str("id_token"), login.str("access_token")))
			if c.want != nil {
				if r.status != http.StatusBadRequest || r.str("error") != c.want.Error || r.str("error_description") != c.want.Description || r.str("access_token") != "" {
					t.Fatalf("answer %d %v, want 400 %s %q", r.status, r.body, c.want.Error, c.want.Description)
				}
				return
			}
			wantStatus(t, r, http.StatusOK)
			if r.str("issued_token_type") != TokenTypeIDJAG || r.str("token_type") != "N_A" || r.body["expires_in"] != float64(300) {
				t.Fatalf("answer %v: want an ID-JAG of token_type N_A for 300 s", r.body)
			}
			header, claims := f.verified(t, r.str("access_token"))
			if header["typ"] != TypIDJAG {
				t.Errorf("typ %v, want %s", header["typ"], TypIDJAG)
			}
			_, id := f.verified(t, login.str("id_token"))
			wantClaim(t, claims, "iss", f.idp.Issuer())
			wantClaim(t, claims, "sub", id["sub"])
			wantClaim(t, claims, "aud", "https://byward.example")
			wantClaim(t, claims, "client_id", f.client.ID)
			wantClaim(t, claims, "exp", float64(clock.Now().Add(IDJAGLifetime).Unix()))
			if claims["jti"] == "" || claims["jti"] == nil || claims["resource"] != nil || claims["scope"] != nil {
				t.Errorf("claims %v: want a jti, and no resource or scope when none was asked", claims)
			}
		})
	}
}

// The ID-JAG carries the resource and scope the client asked for, and names the client ID it is
// configured to have at the resource's authorization server.
func TestAnIDJAGCarriesTheResourceScopeAndClientIDAskedFor(t *testing.T) {
	f := newFixture(t, Generic)
	f.client.IDJAG = true
	f.client.IDJAGClientID = "mcp-client"
	f.idp.Set(WithClient(f.client))
	r := f.token(t, idjagForm(f.login(t).str("id_token"), url.Values{"resource": {"https://byward.example/mcp"}, "scope": {"mcp  read"}}))
	wantStatus(t, r, http.StatusOK)
	_, claims := f.verified(t, r.str("access_token"))
	wantClaim(t, claims, "resource", "https://byward.example/mcp")
	wantClaim(t, claims, "scope", "mcp read")
	wantClaim(t, claims, "client_id", "mcp-client")
}
