package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// downstreamAPI is the audience and client scope #430's spike configured in Keycloak.
var downstreamAPI = downstream.Request{Audience: "downstream-api", Scopes: []string{"downstream-api"}}

// bywardAPI is byward's own Auth0 API: the sign-in's audience, whose Custom API client exchanges.
const bywardAPI = "https://byward.example.com/api"

// exchangeEnv is newEnv (or newKeyEnv's client, with ca) for preset at an issuer of its form, whose
// client has the exchange switch on and the client scope that adds downstream-api. For auth0 it is
// Auth0's shape (#747): the sign-in asks for bywardAPI, and a Custom API client of it, with the
// On-Behalf-Of switch on and a grant to downstream-api, is the exchange client.
func exchangeEnv(t *testing.T, preset string, ca idp.ClientAuth, cert *fakeidp.Certificate) *env {
	t.Helper()
	var e *env
	if ca == nil {
		e = newEnv(t, Config{})
	} else {
		e = newKeyEnv(t, ca, cert)
	}
	path := "/realms/byward" // the keycloak preset's issuer form
	switch preset {
	case "okta":
		path = "/oauth2/default"
	case "auth0":
		path = "/" // Auth0's issuer ends in a slash
	}
	e.fake.Set(fakeidp.WithIssuer(e.fake.URL() + path))
	e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) {
		c.TokenExchange, c.ExchangeScopes = true, map[string]string{"downstream-api": "downstream-api"}
	})
	cfg := e.p.cfg
	cfg.Preset, cfg.Issuer = preset, e.fake.Issuer()
	if preset == "auth0" {
		e.exchange = fakeidp.Client{ID: "exchange-client", Secrets: []string{"exchange-secret"}, ResourceServer: bywardAPI, TokenExchange: true,
			ExchangeAudiences: map[string]bool{"downstream-api": true}, ExchangeScopes: map[string]string{"downstream-api": "downstream-api"}}
		e.fake.Set(fakeidp.WithClient(e.exchange))
		cfg.Audience, cfg.ExchangeClientID, cfg.ExchangeClientAuth = bywardAPI, e.exchange.ID, idp.ClientSecret("exchange-secret")
		cfg.ExchangeSecretSetting = "BYWARD_OBO_CLIENT_SECRET" // as given by its variable (ADR-0036 §2)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.p = p
	return e
}

// withExchangeKey moves e's exchange client (exchangeEnv's auth0) from its secret to private_key_jwt
// with a new key, RS256 as measured on Auth0 (#775), and returns the key: the IdP no longer takes the
// secret.
func withExchangeKey(t *testing.T, e *env) *fakeidp.Certificate {
	t.Helper()
	cert := fakeidp.NewCertificate(t)
	e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.Secrets, c.Certificates = nil, []*fakeidp.Certificate{cert} })
	auth, err := idp.PrivateKeyJWTWithAlg(cert.Key, nil, cert.ThumbprintSHA256(), "RS256")
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.p.cfg
	cfg.ExchangeClientAuth = auth
	if e.p, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	return cert
}

// signedInAccessToken signs a user in and returns the stored IdP access token and the ID token.
func signedInAccessToken(t *testing.T, e *env) (access, id string) {
	t.Helper()
	_, tokens, err := e.p.Callback(context.Background(), signIn(t, e, login), login)
	if err != nil {
		t.Fatal(err)
	}
	return tokens.AccessToken, tokens.IDToken
}

// ADR-0033 §2: the request is RFC 8693 with the stored IdP access token as the subject, the
// audience and the scopes (space-separated), authenticated as the exchange client when one is set, else as the
// sign-in client with its own method; never resource,
// the ID token or anything else. The answer's token expires after its expires_in.
func TestTokenExchangeSendsTheStoredAccessTokenForTheAudience(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	key, err := idp.PrivateKeyJWT(cert.Key, nil, cert.ThumbprintSHA256())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name        string
		preset      string
		ca          idp.ClientAuth
		exchangeKey bool     // the exchange client signs with its own key (withExchangeKey)
		auth        []string // the client authentication fields, besides client_id
	}{
		{"client secret", "keycloak", nil, false, []string{"client_secret"}},
		{"private_key_jwt", "keycloak", key, false, []string{"client_assertion", "client_assertion_type"}},
		{"Auth0's exchange client, with its own secret", "auth0", nil, false, []string{"client_secret"}},
		{"Auth0's exchange client, with its own key, under a sign-in secret", "auth0", nil, true, []string{"client_assertion", "client_assertion_type"}},
		{"Auth0's exchange client, with its own key, under a sign-in key", "auth0", key, true, []string{"client_assertion", "client_assertion_type"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := exchangeEnv(t, c.preset, c.ca, cert)
			if c.exchangeKey {
				withExchangeKey(t, e) // the fake takes the exchange only with an assertion this key signed, for the exchange client
			}
			client, clientSecret := e.client.ID, secret // the sign-in client's, unless an exchange client is configured
			if e.exchange.ID != "" {
				client, clientSecret = e.exchange.ID, "exchange-secret"
			}
			access, id := signedInAccessToken(t, e)
			req := downstream.Request{Audience: "downstream-api", Scopes: []string{"downstream-api", "profile"}}
			tok, err := e.p.TokenExchange(context.Background(), "user-key", access, req)
			if err != nil {
				t.Fatal(err)
			}
			if tok.AccessToken == "" || tok.AccessToken == access || !tok.ExpiresAt.After(now()) {
				t.Fatalf("token %+v: want a new access token that expires after now", tok)
			}
			got := e.fake.Exchanges()
			if len(got) != 1 {
				t.Fatalf("%d exchanges, want 1", len(got))
			}
			form := got[0]
			want := map[string]string{"grant_type": GrantTokenExchange, "subject_token": access, "subject_token_type": tokenTypeAccessToken,
				"requested_token_type": tokenTypeAccessToken, "audience": "downstream-api", "scope": "downstream-api profile", "client_id": client}
			for k, v := range want {
				if form.Get(k) != v || len(form[k]) != 1 {
					t.Errorf("%s = %q, want %q", k, form[k], v)
				}
			}
			keys := slices.Sorted(func(yield func(string) bool) {
				for k := range form {
					if !yield(k) {
						return
					}
				}
			})
			wantKeys := append(slices.Sorted(func(yield func(string) bool) {
				for k := range want {
					if !yield(k) {
						return
					}
				}
			}), c.auth...)
			slices.Sort(wantKeys)
			if !slices.Equal(keys, wantKeys) {
				t.Errorf("the request's fields are %v, want exactly %v (no resource)", keys, wantKeys)
			}
			if strings.Contains(form.Encode(), id) {
				t.Error("the ID token was sent")
			}
			if slices.Equal(c.auth, []string{"client_secret"}) && form.Get("client_secret") != clientSecret {
				t.Error("the exchange was not authenticated with the exchanging client's own secret")
			}
		})
	}
}

// ADR-0033 §6: each IdP answer is mapped onto the downstream outcomes by its HTTP class and OAuth
// code. 403 access_denied, invalid_target and invalid_scope refuse the audience (consent_required);
// a refused client credential is failed with the credential alert, never unavailable; an IdP that is
// down is unavailable; anything else is failed with a fixed hint for the preset and the code. The
// IdP's error_description never reaches the error, its hint or its log attributes.
func TestTokenExchangeRefusalsAreMappedAndNamedWithoutTheIdPsDescription(t *testing.T) {
	const keycloakSwitch = "turn on Standard token exchange"
	for _, c := range []struct {
		name    string
		preset  string
		setup   func(e *env)
		class   idp.Class
		refuses bool      // RefusesAudience
		alert   idp.Alert // "" for none
		hint    string    // in the operator hint, "" for none at all
	}{
		{"the switch is off", "keycloak", func(e *env) { e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.TokenExchange = false }) },
			idp.Fatal, false, "", keycloakSwitch},
		{"the client scope has no Audience mapper", "keycloak", func(e *env) {
			e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.ExchangeScopes = map[string]string{"downstream-api": ""} })
		}, idp.Fatal, false, "", "the user's session at the IdP ended"},
		{"the client scope is not on the client", "keycloak", func(e *env) { e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.ExchangeScopes = nil }) },
			idp.Fatal, true, "", "does not let byward's client get a token for downstream-api (invalid_scope)"},
		{"the session ended", "", func(e *env) { e.fake.EndSessions() }, idp.Fatal, false, "", "the token-exchange grant"},
		{"the client is not in the token's audience", "keycloak", func(e *env) { e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.ClientNotInAudience)) },
			idp.Fatal, true, "", "does not let byward's client get a token for downstream-api (access_denied): on byward's client, " + keycloakSwitch},
		{"invalid_target", "okta", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "invalid_target", Description: "user alice@contoso.example may not"}))
		}, idp.Fatal, true, "", "access policy rule"},
		{"invalid_scope", "", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "invalid_scope"}))
		}, idp.Fatal, true, "", "allow byward's client the token-exchange grant"},
		{"a wrong secret", "keycloak", func(e *env) {
			e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.Secrets = []string{"other"} })
		},
			idp.Fatal, false, idp.AlertCredentialRejected, ""},
		{"Auth0's 401 access_denied is the credential", "", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusUnauthorized, Error: "access_denied"}))
		}, idp.Fatal, false, idp.AlertCredentialRejected, ""},
		{"the IdP is unavailable", "keycloak", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.TemporarilyUnavailable))
		},
			idp.Unavailable, false, "", ""},
		{"rate limited", "keycloak", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusTooManyRequests, Error: "slow_down"}))
		}, idp.Unavailable, false, "", ""},
		{"invalid_client, 401", "keycloak", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusUnauthorized, Error: "invalid_client"}))
		}, idp.Fatal, false, idp.AlertCredentialRejected, ""},
		{"invalid_client, 400: Keycloak's answer to a wrong key", "keycloak", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "invalid_client"}))
		}, idp.Fatal, false, idp.AlertCredentialRejected, ""},
		{"access_denied, 400, is not a refused audience", "", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "access_denied"}))
		}, idp.Fatal, false, "", "the IdP refused the token exchange (access_denied): allow byward's client"},
		{"an error value that is no OAuth code", "", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "canary-key"}))
		}, idp.Fatal, false, "", "(not shown: no OAuth error code)"},
		{"invalid_scope with a 5xx is the IdP down", "", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusInternalServerError, Error: "invalid_scope"}))
		}, idp.Unavailable, false, "", ""},
		// Auth0's measured answers (#747), with its exchange client.
		{"Auth0: the exchange client's On-Behalf-Of switch is off", "auth0", func(e *env) {
			e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.TokenExchange = false })
		}, idp.Fatal, false, "", "turn on On-Behalf-Of Token Exchange"},
		{"Auth0: no client grant to an API that requires one", "auth0", func(e *env) {
			e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.ExchangeAudiences = map[string]bool{"downstream-api": false} })
		}, idp.Fatal, false, "", "grant the exchange client user-delegated access with the scopes in BYWARD_OBO_SCOPES; " +
			"turn on Allow Skipping User Consent for Verifiable First-Party Clients on that API; and check that BYWARD_OBO_AUDIENCE is the identifier"},
		{"Auth0: an unknown audience", "auth0", func(e *env) {
			e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.ExchangeAudiences = nil })
		}, idp.Fatal, true, "", "does not let byward's client get a token for downstream-api (invalid_target): on the exchange client (BYWARD_OBO_CLIENT_ID"},
		{"Auth0: the exchange client's secret is wrong", "auth0", func(e *env) {
			e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.Secrets = []string{"other"} })
		}, idp.Fatal, false, idp.AlertCredentialRejected, "the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID"},
		{"Auth0: rate limited, as 429 access_denied", "auth0", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Auth0RateLimited))
		}, idp.Unavailable, false, "", ""},
		{"invalid_grant", "keycloak", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Error: "invalid_grant", Description: "secret-ish text"}))
		}, idp.SignInAgain, false, "", "the IdP refused the token exchange (invalid_grant): on byward's client, " + keycloakSwitch},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := exchangeEnv(t, c.preset, nil, nil)
			access, _ := signedInAccessToken(t, e)
			c.setup(e)
			tok, err := e.p.TokenExchange(context.Background(), "user-key", access, downstreamAPI)
			var ie *idp.Error
			if !errors.As(err, &ie) || tok.AccessToken != "" {
				t.Fatalf("err %v, token %v; want an *idp.Error and no token", err, tok.AccessToken != "")
			}
			if ie.Class != c.class || RefusesAudience(err) != c.refuses || ie.Alert != c.alert {
				t.Fatalf("class %v, refuses the audience %v, alert %q; want %v, %v, %q (%v)", ie.Class, RefusesAudience(err), ie.Alert, c.class, c.refuses, c.alert, err)
			}
			if c.hint == "" && ie.OperatorHint != "" || !strings.Contains(ie.OperatorHint, c.hint) {
				t.Errorf("operator hint %q, want it to contain %q", ie.OperatorHint, c.hint)
			}
			if ie.Description != "" {
				for _, shown := range append([]string{ie.Error(), ie.OperatorHint, ie.Fix()}, attrStrings(ie.LogAttrs())...) {
					if strings.Contains(shown, ie.Description) {
						t.Errorf("the IdP's description %q is in %q", ie.Description, shown)
					}
				}
			}
		})
	}
}

func attrStrings(attrs []any) []string {
	var out []string
	for _, a := range attrs {
		if s, ok := a.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ADR-0033 §3: an answer without a usable access token of a known lifetime is refused and never
// returned: an empty access_token, a token_type other than Bearer, an issued_token_type other than an
// access token, or a missing or non-positive expires_in. A Bearer of any case and an answer without
// issued_token_type are accepted.
func TestTokenExchangeRefusesAnAnswerWithoutAUsableToken(t *testing.T) {
	for _, c := range []struct {
		name, body string
		ok         bool
	}{
		{"a usable answer", `{"access_token":"t","token_type":"Bearer","issued_token_type":"` + tokenTypeAccessToken + `","expires_in":300}`, true},
		{"bearer in lower case, no issued_token_type", `{"access_token":"t","token_type":"bearer","expires_in":300}`, true},
		{"an empty access token", `{"access_token":"","id_token":"x","token_type":"Bearer","expires_in":300}`, false},
		{"a DPoP token", `{"access_token":"t","token_type":"DPoP","expires_in":300}`, false},
		{"a refresh token issued", `{"access_token":"t","token_type":"Bearer","issued_token_type":"urn:ietf:params:oauth:token-type:refresh_token","expires_in":300}`, false},
		{"an ID token issued", `{"access_token":"t","token_type":"Bearer","issued_token_type":"urn:ietf:params:oauth:token-type:id_token","expires_in":300}`, false},
		{"no expires_in", `{"access_token":"t","token_type":"Bearer"}`, false},
		{"expires_in 0", `{"access_token":"t","token_type":"Bearer","expires_in":0}`, false},
		{"the IdP token byward sent (#1321)", `{"access_token":"idp-token","token_type":"Bearer","expires_in":300}`, false},
		{"a negative expires_in", `{"access_token":"t","token_type":"Bearer","expires_in":-5}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			e.ready(t)
			e.p.fetch.Client = &http.Client{Transport: answering{http.StatusOK, c.body}}
			tok, err := e.p.TokenExchange(context.Background(), "user-key", "idp-token", downstreamAPI)
			if c.ok {
				if err != nil || tok.AccessToken != "t" || !tok.ExpiresAt.Equal(now().Add(300*time.Second)) {
					t.Fatalf("token %+v, %v; want t expiring in 300 s", tok, err)
				}
				return
			}
			if idp.ClassOf(err) != idp.Fatal || err == nil || tok != (downstream.Token{}) {
				t.Fatalf("token %+v, %v; want a Fatal refusal and no token", tok, err)
			}
			if ie := (*idp.Error)(nil); strings.Contains(c.body, "idp-token") && (!errors.As(err, &ie) || !strings.Contains(ie.OperatorHint, "instead of one for downstream-api")) {
				t.Fatalf("%v; want a hint that names the audience", err)
			}
		})
	}
}

// A request without an IdP token or an audience is refused before anything is sent.
func TestTokenExchangeNeedsAnIdPTokenAndAnAudience(t *testing.T) {
	e := newEnv(t, Config{})
	e.ready(t)
	e.p.fetch.Client = &http.Client{Transport: sendsNothing{t}}
	for _, c := range []struct {
		token string
		req   downstream.Request
	}{{"", downstreamAPI}, {"idp-token", downstream.Request{Scopes: []string{"s"}}}} {
		if _, err := e.p.TokenExchange(context.Background(), "k", c.token, c.req); idp.ClassOf(err) != idp.Fatal || err == nil {
			t.Errorf("token %q, request %+v: %v, want a Fatal refusal", c.token, c.req, err)
		}
	}
}

// A transport failure is unavailable, as on every IdP call.
func TestTokenExchangeTransportFailureIsUnavailable(t *testing.T) {
	e := newEnv(t, Config{})
	e.ready(t)
	e.p.fetch.Client = &http.Client{Transport: refused{}}
	if _, err := e.p.TokenExchange(context.Background(), "k", "idp-token", downstreamAPI); idp.ClassOf(err) != idp.Unavailable {
		t.Fatalf("err %v, want unavailable", err)
	}
}

// sendsNothing fails the test on any request: the adapter must refuse before it sends.
type sendsNothing struct{ t *testing.T }

func (s sendsNothing) RoundTrip(r *http.Request) (*http.Response, error) {
	s.t.Errorf("%s %s was sent", r.Method, r.URL.Path)
	return nil, errors.New("sendsNothing: no request may be sent")
}

// A refused credential on an exchange is failed with the credential alert, and its fix names the
// credential that authenticated the exchange: the sign-in client's key, not the exchange's setup hint;
// with a key-signed sign-in client, an exchange client's secret, not the key; and an exchange client's
// own key by its own settings and key ID, never the sign-in key's or a secret's (#775).
func TestTokenExchangeNamesTheRefusedCredential(t *testing.T) {
	for _, c := range []struct {
		name, preset string
		refuse       func(e *env)
		oauth        string
		hint, not    string
		exchangeKey  bool // the exchange client signs with its own key (withExchangeKey)
	}{
		{"the sign-in client's key", "keycloak", func(e *env) {
			other := fakeidp.NewCertificate(t)
			e.fake.ChangeClient(e.client.ID, func(c *fakeidp.Client) { c.Certificates = []*fakeidp.Certificate{other} })
		}, "invalid_client", "private_key_jwt client assertion", "token exchange", false},
		{"the exchange client's secret, as invalid_client", "auth0", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusUnauthorized, Error: "invalid_client"}))
		}, "invalid_client", "the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID, and that BYWARD_OBO_CLIENT_SECRET holds its current secret", "private_key_jwt", false},
		// Auth0 answers an assertion whose key it does not know 401 invalid_client (measured, #775).
		{"the exchange client's key, not registered", "auth0", func(e *env) {
			other := fakeidp.NewCertificate(t)
			e.fake.ChangeClient(e.exchange.ID, func(c *fakeidp.Client) { c.Certificates = []*fakeidp.Certificate{other} })
		}, "invalid_client", "the IdP refused the exchange client (BYWARD_OBO_CLIENT_ID) or its private_key_jwt client assertion, signed with RS256 by the key in BYWARD_OBO_CLIENT_KEY_FILE (key ID %s)",
			"the proxy's client ID", true},
		{"the exchange client's key, refused as a client not allowed the grant", "auth0", func(e *env) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.Failure{Status: http.StatusBadRequest, Error: "unauthorized_client"}))
		}, "unauthorized_client", "the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID, that the exchange client authenticates with private_key_jwt, " +
			"and that the public half of the key in BYWARD_OBO_CLIENT_KEY_FILE is registered on it", "SECRET_FILE", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cert := fakeidp.NewCertificate(t)
			key, err := idp.PrivateKeyJWT(cert.Key, nil, cert.ThumbprintSHA256())
			if err != nil {
				t.Fatal(err)
			}
			e := exchangeEnv(t, c.preset, key, cert)
			hint := c.hint
			if c.exchangeKey {
				if k := withExchangeKey(t, e); strings.Contains(hint, "%s") {
					hint = fmt.Sprintf(hint, k.ThumbprintSHA256()) // the exchange key's own ID
				}
			}
			access, _ := signedInAccessToken(t, e)
			c.refuse(e)
			_, err = e.p.TokenExchange(context.Background(), "user-key", access, downstreamAPI)
			var ie *idp.Error
			if !errors.As(err, &ie) || ie.Class != idp.Fatal || ie.Alert != idp.AlertCredentialRejected || ie.OAuth != c.oauth {
				t.Fatalf("err %v, want a Fatal %s with the credential alert", err, c.oauth)
			}
			if !strings.Contains(ie.OperatorHint, hint) || strings.Contains(ie.OperatorHint, c.not) {
				t.Errorf("operator hint %q, want it to contain %q and not %q", ie.OperatorHint, hint, c.not)
			}
		})
	}
}
