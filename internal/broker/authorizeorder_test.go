package broker

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// authorizeRedirectErrors are the refusals /authorize redirects back to the client with an OAuth
// error once its client ID and redirect URI are verified (TestAuthorizeErrors): each check of the
// request, by the query that trips it, with the resources the broker must serve for it to trip.
// A new row here also needs its audit reason in TestEveryAuthorizationRefusalIsAuditedByItsReason.
var authorizeRedirectErrors = []struct {
	name    string
	serving func(*testing.T, *Config) // nil: the default resource alone
	query   url.Values
	code    string
}{
	{"a response type other than code", nil, url.Values{"response_type": {"token"}}, "unsupported_response_type"},
	{"no PKCE challenge", nil, url.Values{"code_challenge": nil}, "invalid_request"},
	{"a PKCE challenge that is no S256 hash", nil, url.Values{"code_challenge": {"short"}}, "invalid_request"},
	{"the plain PKCE method", nil, url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
	{"a state over 512 bytes", nil, url.Values{"state": {strings.Repeat("s", maxState+1)}}, "invalid_request"},
	{"a state with an invisible character", nil, url.Values{"state": {"bad\x01state"}}, "invalid_request"},
	{"prompt sent twice", nil, url.Values{"prompt": {"none", "consent"}}, "invalid_request"},
	{"prompt=none with another prompt value", nil, url.Values{"prompt": {"none consent"}}, "invalid_request"},
	{"a resource this server does not serve", nil, url.Values{"resource": {foreignResourceID}}, "invalid_target"},
	{"two distinct resources", nil, url.Values{"resource": {resourceID, foreignResourceID}}, "invalid_target"},
	{"no resource and a scope of none, with no default resource", servingTwoWithoutADefault, url.Values{"scope": {"offline_access"}}, "invalid_target"},
	{"no resource and a scope of several, with no default resource", servingTwoWithoutADefault, url.Values{"scope": {"mcp files"}}, "invalid_target"},
	{"an unsupported scope", nil, url.Values{"scope": {"admin"}}, "invalid_scope"},
	{"a login too large for its cookie", servingALongResourceURL, url.Values{"resource": {longResourceURL}}, "invalid_request"},
	{"prompt=none with no hint cookie", rememberingConsent, url.Values{"prompt": {"none"}}, "login_required"},
	{"prompt=none from a client asked every time", rememberingConsent, url.Values{"prompt": {"none"}, "client_id": {unverifiedID}}, "consent_required"},
}

// rememberingConsent lets prompt=none reach its silent refusals.
func rememberingConsent(t *testing.T, c *Config) { withRemember(t, nil)(c) }

// longResourceURL is a resource whose URL alone makes a login too large for its cookie, whichever
// client and redirect URI ask for it.
var longResourceURL = issuer + "/" + strings.Repeat("a", maxLoginJSON)

func servingALongResourceURL(t *testing.T, c *Config) {
	c.Resources = append(c.Resources, anotherResource(t, longResourceURL, "long"))
}

func servingTwoWithoutADefault(t *testing.T, c *Config) {
	c.Resources[0].Default = false
	c.Resources = append(c.Resources, anotherResource(t, "https://mcp.example.com/files", "files"))
}

// Every refusal /authorize redirects to the client waits for the client and its redirect URI to be
// verified: with an unknown client or an unregistered redirect URI, the same request gets the error
// page and no redirect, so none of these checks can make /authorize an open redirector
// (ADR-0009 §6, ADR-0013 §4). Each row first shows it trips its check: verified, it redirects back
// with its error.
func TestEveryAuthorizeRedirectErrorIsAnErrorPageUntilTheClientAndRedirectURIAreVerified(t *testing.T) {
	for _, tc := range authorizeRedirectErrors {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) {
				if tc.serving != nil {
					tc.serving(t, c)
				}
			})
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(tc.query).Encode(), nil, nil)
			loc, _ := url.Parse(res.Header.Get("Location"))
			if res.StatusCode != http.StatusFound || loc.Query().Get("error") != tc.code || loc.Query().Get("iss") != issuer || loc.Query().Get("state") != authorizeQuery(tc.query).Get("state") {
				t.Fatalf("verified: %d %s, want a redirect with %s, state and iss", res.StatusCode, loc, tc.code)
			}
			// As TestAnAuthorizationRequestWithTwoResourcesIsRefusedInEitherOrder does for one refusal.
			for name, override := range unverifiedAuthorize {
				t.Run(name, func(t *testing.T) {
					q := authorizeQuery(tc.query)
					for k, v := range override {
						q[k] = v
					}
					res := e.do(t, "GET", "/authorize?"+q.Encode(), nil, nil)
					if res.StatusCode != http.StatusBadRequest || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || res.Header.Get("Location") != "" {
						t.Fatalf("%d %q, Location %q; want the 400 error page and no redirect", res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("Location"))
					}
				})
			}
		})
	}
}
