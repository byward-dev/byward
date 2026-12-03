package entra

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

var graphUserRead = []string{"https://graph.microsoft.com/User.Read"}

// signedInIdPToken signs a user in and returns their tenant and access_as_user token, the IdP
// token On-Behalf-Of presents (ADR-0012 §3).
func signedInIdPToken(t *testing.T, e *env) (tid, idpToken string) {
	t.Helper()
	id, tokens, err := callback(t, e)
	if err != nil {
		t.Fatal(err)
	}
	tid, _, _ = SplitUserKey(id.Subject)
	return tid, tokens.AccessToken
}

// ADR-0017 §2: the stored access_as_user token is exchanged at the user's tenant for a token for
// the downstream scopes.
func TestOnBehalfOfReturnsADownstreamToken(t *testing.T) {
	e := newEnv(t, Config{})
	tid, idpToken := signedInIdPToken(t, e)
	tok, err := e.p.OnBehalfOf(context.Background(), tid, idpToken, graphUserRead)
	if err != nil {
		t.Fatal(err)
	}
	if want := now().Add(time.Hour); tok.AccessToken == "" || tok.AccessToken == idpToken || !tok.ExpiresAt.Equal(want) {
		t.Fatalf("downstream token expiring %v: want a new token expiring at %v (now + the IdP's expires_in)", tok.ExpiresAt, want)
	}
}

// ADR-0033 §7: as a downstream.Exchange, On-Behalf-Of takes the user key and splits the tenant out
// of it and asks that tenant (the fake refuses any other tenant); a key that is not tid:oid is
// refused before anything is sent.
func TestExchangeSplitsTheTenantOutOfTheUserKey(t *testing.T) {
	e := newEnv(t, Config{}, fakeidp.WithUnknownTenantsRefused(true))
	id, tokens, err := callback(t, e)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.p.Exchange(context.Background(), id.Subject, tokens.AccessToken, downstream.Request{Scopes: graphUserRead})
	if err != nil || tok.AccessToken == "" || tok.AccessToken == tokens.AccessToken {
		t.Fatalf("Exchange for %s: %v, token %v; want a new downstream token", id.Subject, err, tok.AccessToken != "")
	}
	for _, key := range []string{"", "no-colon", "not-a-guid:oid"} {
		if tok, err := e.p.Exchange(context.Background(), key, tokens.AccessToken, downstream.Request{Scopes: graphUserRead}); idp.ClassOf(err) != idp.Fatal || err == nil || tok.AccessToken != "" {
			t.Errorf("Exchange for user key %q: %v; want a Fatal refusal and no token", key, err)
		}
	}
}

// ADR-0017 §5: the errors that get answers of their own keep their AADSTS code or OAuth error,
// carry an operator hint, and never carry the claims challenge.
func TestOnBehalfOfErrorsKeepTheirCodeAndHint(t *testing.T) {
	cases := []struct {
		name    string
		failure *fakeidp.Failure
		code    int
		oauth   string
		hint    string
	}{
		{"consent missing", &fakeidp.ConsentRequired, CodeConsentRequired, "invalid_grant", "admin consent"},
		{"Conditional Access", &fakeidp.InteractionRequired, 50079, OAuthInteractionNeeded, "Conditional Access"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, Config{})
			tid, idpToken := signedInIdPToken(t, e)
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, c.failure))
			_, err := e.p.OnBehalfOf(context.Background(), tid, idpToken, graphUserRead)
			var ie *idp.Error
			if !errors.As(err, &ie) {
				t.Fatalf("err = %v, want *idp.Error", err)
			}
			if ie.Code != c.code || ie.OAuth != c.oauth || !strings.Contains(ie.OperatorHint, c.hint) {
				t.Fatalf("code %d oauth %q hint %q, want %d %q with %q", ie.Code, ie.OAuth, ie.OperatorHint, c.code, c.oauth, c.hint)
			}
			if c.failure.Claims != "" && strings.Contains(err.Error()+ie.Description+ie.OperatorHint, "polids") {
				t.Fatal("the claims challenge reached the error")
			}
		})
	}
}

// #755: Entra refusing the proxy's own credential is unavailable on sign-in and refresh (ADR-0012
// §6: it must never sign everyone out), but failed on On-Behalf-Of, as the oidc token exchange
// answers it; every operation raises the credential alert. An outage stays unavailable everywhere.
func TestARejectedCredentialIsFailedOnlyOnBehalfOf(t *testing.T) {
	credential := map[string]idp.Class{"sign-in": idp.Unavailable, "refresh": idp.Unavailable, "On-Behalf-Of": idp.Fatal}
	for name, c := range map[string]struct {
		failure *fakeidp.Failure
		want    map[string]idp.Class
		alert   idp.Alert
	}{
		"7000215 wrong secret":      {&fakeidp.InvalidClientSecret, credential, idp.AlertCredentialRejected},
		"7000222 expired secret":    {&fakeidp.ExpiredClientSecret, credential, idp.AlertCredentialRejected},
		"invalid_client with a 503": {&fakeidp.Failure{Status: http.StatusServiceUnavailable, Error: "invalid_client", Code: 7000215}, credential, idp.AlertCredentialRejected},
		// unauthorized_client is the credential alert whatever its status (classify); a 5xx keeps it
		// unavailable on sign-in and refresh, and On-Behalf-Of now answers it failed (#755).
		"unauthorized_client with a 503": {&fakeidp.Failure{Status: http.StatusServiceUnavailable, Error: "unauthorized_client"}, credential, idp.AlertCredentialRejected},
		"an outage": {&fakeidp.TemporarilyUnavailable,
			map[string]idp.Class{"sign-in": idp.Unavailable, "refresh": idp.Unavailable, "On-Behalf-Of": idp.Unavailable}, ""},
	} {
		for op, grant := range map[string]string{"sign-in": fakeidp.GrantAuthorizationCode, "refresh": fakeidp.GrantRefreshToken, "On-Behalf-Of": fakeidp.GrantJWTBearer} {
			t.Run(name+", "+op, func(t *testing.T) {
				e := newEnv(t, Config{})
				var err error
				if op == "sign-in" {
					e.fake.Set(fakeidp.FailToken(grant, c.failure))
					_, _, err = callback(t, e)
				} else {
					id, tokens, cbErr := callback(t, e)
					if cbErr != nil {
						t.Fatal(cbErr)
					}
					e.fake.Set(fakeidp.FailToken(grant, c.failure))
					if op == "refresh" {
						_, _, err = e.p.Refresh(context.Background(), tokens.RefreshToken)
					} else {
						_, err = e.p.Exchange(context.Background(), id.Subject, tokens.AccessToken, downstream.Request{Scopes: graphUserRead})
					}
				}
				var ie *idp.Error
				if !errors.As(err, &ie) {
					t.Fatalf("err = %v, want *idp.Error", err)
				}
				if ie.Class != c.want[op] || ie.Alert != c.alert {
					t.Errorf("class %v alert %q, want %v %q", ie.Class, ie.Alert, c.want[op], c.alert)
				}
			})
		}
	}
}

// A token that is not our own access_as_user token is refused by Entra (AADSTS50013), and a bad
// tenant is refused before any request.
func TestOnBehalfOfRefusesWrongInput(t *testing.T) {
	e := newEnv(t, Config{})
	tid, _ := signedInIdPToken(t, e)
	foreign := e.fake.Mint(map[string]any{"aud": "https://graph.microsoft.com", "tid": tid, "oid": fakeidp.NewGUID(), "iss": issuerFor(tid), "ver": "2.0"})
	_, err := e.p.OnBehalfOf(context.Background(), tid, foreign, graphUserRead)
	if ie := (*idp.Error)(nil); !errors.As(err, &ie) || ie.Code != 50013 {
		t.Fatalf("a foreign IdP token: %v, want AADSTS50013", err)
	}
	for name, args := range map[string]struct {
		tid, idpToken string
		scopes        []string
	}{
		"tenant not a GUID": {"contoso.example", "x", graphUserRead},
		"no IdP token":      {tid, "", graphUserRead},
		"no scopes":         {tid, "x", nil},
	} {
		if _, err := e.p.OnBehalfOf(context.Background(), args.tid, args.idpToken, args.scopes); err == nil || idp.ClassOf(err) != idp.Fatal {
			t.Errorf("%s: %v, want a fatal error", name, err)
		}
	}
}

// oboAnswer answers the On-Behalf-Of grant with body and passes every other request to next.
type oboAnswer struct {
	next http.RoundTripper
	body string
}

func (a oboAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		if f, _ := url.ParseQuery(string(b)); f.Get("grant_type") == grantJWTBearer {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(a.body)), Request: r}, nil
		}
	}
	return a.next.RoundTrip(r)
}

// A success answer without a usable bearer token is an error, never a token to cache and send.
func TestOnBehalfOfRefusesAnAnswerWithoutABearerToken(t *testing.T) {
	for name, body := range map[string]string{
		"no access token":   `{"token_type":"Bearer","expires_in":3600}`,
		"no lifetime":       `{"access_token":"t","token_type":"Bearer","expires_in":0}`,
		"not a bearer type": `{"access_token":"t","token_type":"pop","expires_in":3600}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Config{})
			tid, idpToken := signedInIdPToken(t, e)
			c := *e.p.fetch.Client
			c.Transport = oboAnswer{next: c.Transport, body: body}
			e.p.fetch.Client = &c
			if tok, err := e.p.OnBehalfOf(context.Background(), tid, idpToken, graphUserRead); err == nil || idp.ClassOf(err) != idp.Fatal || tok.AccessToken != "" {
				t.Fatalf("token set %v, err %v; want a fatal error and no token", tok.AccessToken != "", err)
			}
		})
	}
}

// The admin-consent URL of the Microsoft identity platform (v2), for the user's tenant.
func TestAdminConsentURLForTheUsersTenant(t *testing.T) {
	e := newEnv(t, Config{})
	tid := fakeidp.NewGUID()
	u, err := url.Parse(e.p.AdminConsentURL(tid, []string{"https://graph.microsoft.com/User.Read", "https://graph.microsoft.com/Mail.Read"}))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := u.Scheme+"://"+u.Host+u.Path, Authority+"/"+tid+"/v2.0/adminconsent"; got != want {
		t.Errorf("endpoint %s, want %s", got, want)
	}
	q := u.Query()
	for k, want := range map[string]string{"client_id": e.client.ID, "redirect_uri": redirect,
		"scope": "https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Read"} {
		if got := q.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

// The admin-consent URL is the one Entra URL built from a tenant the caller passes and this package
// does not check is a GUID, so it shows the rule every endpoint follows (tenantURL): the tenant is
// path-escaped, so it can never change the host or the path the proxy sends the browser to
// (AGENTS.md: named IdP endpoints are derived from config). A GUID and organizations are unchanged.
func TestATenantCanOnlyNameATenantInTheAdminConsentURL(t *testing.T) {
	e := newEnv(t, Config{})
	const guid = "00000000-0000-0000-0000-000000000001"
	for tenant, want := range map[string]string{
		guid:            Authority + "/" + guid + "/v2.0/adminconsent",
		Organizations:   Authority + "/organizations/v2.0/adminconsent",
		"x/../common?a": Authority + "/x%2F..%2Fcommon%3Fa/v2.0/adminconsent",
		"@evil.example": Authority + "/@evil.example/v2.0/adminconsent",
	} {
		// The raw string, not url.Parse's decoded Path, which would hide the escape.
		if got, _, _ := strings.Cut(e.p.AdminConsentURL(tenant, []string{"https://graph.microsoft.com/User.Read"}), "?"); got != want {
			t.Errorf("AdminConsentURL(%q) = %q, want %q", tenant, got, want)
		}
	}
}
