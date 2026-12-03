package fakeidp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// exchangeFixture is a generic fake whose client may exchange tokens for downstream-api through the
// client scope downstream-api, as #430's spike configured Keycloak.
func exchangeFixture(t *testing.T, opts ...Option) *fixture {
	t.Helper()
	f := newFixture(t, Generic, opts...)
	f.client.TokenExchange = true
	f.client.ExchangeScopes = map[string]string{"downstream-api": "downstream-api"}
	f.idp.Set(WithClient(f.client))
	return f
}

// remint is token's claims, verified, edited, and signed again with the IdP's key: one subject-token
// check fails, every other passes.
func (f *fixture) remint(t *testing.T, token string, edit func(claims map[string]any)) string {
	t.Helper()
	_, claims := f.verified(t, token)
	edit(claims)
	return f.idp.Mint(claims)
}

func exchangeForm(subject string, extra url.Values) url.Values {
	form := url.Values{"grant_type": {GrantTokenExchange}, "subject_token": {subject}, "subject_token_type": {TokenTypeAccessToken},
		"requested_token_type": {TokenTypeAccessToken}, "audience": {"downstream-api"}, "scope": {"downstream-api"}}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// The token-exchange endpoint answers as Keycloak 26.8.2 was measured to (#430's spike rows): the
// success's token is for the audience alone, issued to the client, and never outlives the subject
// token; each refusal is the measured status, error and description.
func TestTokenExchangeAnswersAsKeycloakWasMeasured(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f *fixture)
		form  func(f *fixture, subject, idToken string) url.Values
		want  *Failure // nil for success
	}{
		{"success", nil, func(_ *fixture, s, _ string) url.Values { return exchangeForm(s, nil) }, nil},
		{"resource is ignored", nil, func(_ *fixture, s, _ string) url.Values {
			return exchangeForm(s, url.Values{"resource": {"https://api.example/"}})
		}, nil},
		{"the switch is off", func(f *fixture) { f.client.TokenExchange = false; f.idp.Set(WithClient(f.client)) },
			func(_ *fixture, s, _ string) url.Values { return exchangeForm(s, nil) }, &ExchangeNotEnabled},
		{"the audience is not available without its client scope", nil, func(_ *fixture, s, _ string) url.Values {
			return exchangeForm(s, url.Values{"scope": {"profile"}})
		}, &Failure{Error: "invalid_request", Description: "Requested audience not available: downstream-api"}},
		{"the client scope without its Audience mapper", func(f *fixture) {
			f.idp.ChangeClient(f.client.ID, func(c *Client) { c.ExchangeScopes = map[string]string{"downstream-api": ""} })
		}, func(_ *fixture, s, _ string) url.Values { return exchangeForm(s, nil) },
			&Failure{Error: "invalid_request", Description: "Requested audience not available: downstream-api"}},
		{"a client scope not on the client", func(f *fixture) { f.idp.ChangeClient(f.client.ID, func(c *Client) { c.ExchangeScopes = nil }) },
			func(_ *fixture, s, _ string) url.Values { return exchangeForm(s, nil) }, &ScopeNotOnClient},
		{"another client exchanges the user's token", func(f *fixture) {
			f.idp.Set(WithClient(Client{ID: "downstream-api", Secrets: []string{testSecret}, TokenExchange: true,
				ExchangeScopes: map[string]string{"downstream-api": "downstream-api"}}))
		}, func(_ *fixture, s, _ string) url.Values {
			return exchangeForm(s, url.Values{"client_id": {"downstream-api"}})
		}, &ClientNotInAudience},
		{"an ID token as the subject", nil, func(_ *fixture, _, id string) url.Values {
			return exchangeForm(id, url.Values{"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"}})
		}, &SubjectNotAnAccessToken},
		{"a refresh token requested", nil, func(_ *fixture, s, _ string) url.Values {
			return exchangeForm(s, url.Values{"requested_token_type": {"urn:ietf:params:oauth:token-type:refresh_token"}})
		}, &RequestedTypeUnsupported},
		{"a wrong secret", nil, func(_ *fixture, s, _ string) url.Values {
			return exchangeForm(s, url.Values{"client_secret": {"wrong"}})
		}, &ExchangeInvalidClient},
		{"a garbage subject token", nil, func(_ *fixture, _, _ string) url.Values { return exchangeForm("not-a-token", nil) }, &InvalidSubjectToken},
		{"an expired subject token", nil, func(f *fixture, s, _ string) url.Values {
			return exchangeForm(f.remint(t, s, func(c map[string]any) { c["exp"] = c["iat"] }), nil)
		}, &InvalidSubjectToken},
		{"another issuer's subject token", nil, func(f *fixture, s, _ string) url.Values {
			return exchangeForm(f.remint(t, s, func(c map[string]any) { c["iss"] = "https://other.example/realms/byward" }), nil)
		}, &InvalidSubjectToken},
		{"a subject token with another token's signature", nil, func(_ *fixture, s, id string) url.Values {
			return exchangeForm(s[:strings.LastIndex(s, ".")]+id[strings.LastIndex(id, "."):], nil)
		}, &InvalidSubjectToken},
		{"the user's session ended", func(f *fixture) { f.idp.EndSessions() },
			func(_ *fixture, s, _ string) url.Values { return exchangeForm(s, nil) }, &InvalidSubjectToken},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := newClock()
			f := exchangeFixture(t, WithClock(clock.Now), WithTokenLifetime(5*time.Minute))
			login := f.login(t)
			clock.Advance(70 * time.Second)
			if c.setup != nil {
				c.setup(f)
			}
			r := f.token(t, c.form(f, login.str("access_token"), login.str("id_token")))
			if c.want != nil {
				status := c.want.Status
				if status == 0 {
					status = http.StatusBadRequest
				}
				if r.status != status || r.str("error") != c.want.Error || r.str("error_description") != c.want.Description || r.str("access_token") != "" {
					t.Fatalf("answer %d %v, want %d %s %q", r.status, r.body, status, c.want.Error, c.want.Description)
				}
				return
			}
			wantStatus(t, r, http.StatusOK)
			if r.str("issued_token_type") != TokenTypeAccessToken || r.str("token_type") != "Bearer" || r.body["expires_in"] != float64(230) || r.body["refresh_token"] != nil {
				t.Fatalf("answer %v: want an access token of type Bearer, expires_in 230 (the subject's remaining life) and no refresh token", r.body)
			}
			_, claims := f.verified(t, r.str("access_token"))
			_, subject := f.verified(t, login.str("access_token"))
			wantClaim(t, claims, "aud", "downstream-api")
			wantClaim(t, claims, "azp", f.client.ID)
			wantClaim(t, claims, "sub", subject["sub"])
			wantClaim(t, claims, "exp", subject["exp"])
		})
	}
}

// The fake records each exchange's form, for tests that assert the exact request, and advertises the
// grant in discovery unless told not to, as the Okta custom authorization server does not.
func TestTokenExchangeIsRecordedAndAdvertised(t *testing.T) {
	f := exchangeFixture(t)
	form := exchangeForm(f.login(t).str("access_token"), nil)
	f.token(t, form)
	got := f.idp.Exchanges()
	if len(got) != 1 || got[0].Get("audience") != "downstream-api" || got[0].Get("subject_token") != form.Get("subject_token") {
		t.Fatalf("recorded %v, want the one exchange as sent", got)
	}
	got[0].Set("audience", "changed")
	if f.idp.Exchanges()[0].Get("audience") != "downstream-api" {
		t.Fatal("Exchanges returns the fake's own record, not a copy")
	}
	for _, unadvertised := range []bool{false, true} {
		f.idp.Set(WithTokenExchangeUnadvertised(unadvertised))
		var doc struct {
			Grants []string `json:"grant_types_supported"`
		}
		res, err := http.Get(f.idp.URL() + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewDecoder(res.Body).Decode(&doc)
		_ = res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		listed := false
		for _, g := range doc.Grants {
			listed = listed || g == GrantTokenExchange
		}
		if listed == unadvertised {
			t.Errorf("unadvertised %v: grant_types_supported %v", unadvertised, doc.Grants)
		}
	}
}
