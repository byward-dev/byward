package broker

import (
	"net/http"
	"net/url"
	"testing"
)

// otherResourceID is a resource this server does not serve.
const otherResourceID = "https://other.example/mcp"

// resourceOrders are the resource parameters of a request with two values: two distinct ones, in
// either order, are refused with invalid_target, since a token is for one resource alone and the
// order may not decide which (RFC 8707 §2, #1107); the same value twice names one resource, ours.
var resourceOrders = []struct {
	name    string
	values  []string
	refused bool
}{
	{"ours, then another", []string{resourceID, otherResourceID}, true},
	{"another, then ours", []string{otherResourceID, resourceID}, true},
	{"ours twice", []string{resourceID, resourceID}, false},
}

// At /authorize, two distinct resource parameters are redirected back as invalid_target, with state
// and iss, as the endpoint's other refusals once the client and redirect URI are verified; ours twice
// signs in.
func TestAnAuthorizationRequestWithTwoResourcesIsRefusedInEitherOrder(t *testing.T) {
	for _, tc := range resourceOrders {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			extra := url.Values{"resource": tc.values}
			if !tc.refused {
				if code := e.signIn(t, extra).Query().Get("code"); code == "" {
					t.Fatal("no code")
				}
				return
			}
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(extra).Encode(), nil, nil)
			loc, _ := url.Parse(res.Header.Get("Location"))
			if res.StatusCode != http.StatusFound || loc.Query().Get("error") != "invalid_target" || loc.Query().Get("state") != "client-state" || loc.Query().Get("iss") != issuer {
				t.Fatalf("%d %s, want a redirect with invalid_target, state and iss", res.StatusCode, loc)
			}
		})
	}
}

// At the code redemption, two distinct resource parameters are invalid_target before the code is
// spent, so the client may retry with one; ours twice redeems it.
func TestACodeRedemptionWithTwoResourcesIsRefusedInEitherOrder(t *testing.T) {
	for _, tc := range resourceOrders {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, nil).Query().Get("code")
			res, body := e.redeem(t, code, url.Values{"resource": tc.values})
			if !tc.refused {
				if res.StatusCode != http.StatusOK {
					t.Fatalf("got %d %v, want a token", res.StatusCode, body)
				}
				return
			}
			wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_target")
			if res, body := e.redeem(t, code, url.Values{"resource": {resourceID}}); res.StatusCode != http.StatusOK {
				t.Fatalf("the retry with one resource: %d %v, want a token: the refusal spent the code", res.StatusCode, body)
			}
		})
	}
}

// At the refresh grant, two distinct resource parameters are invalid_target, and the refresh token
// still works; ours twice refreshes it.
func TestARefreshWithTwoResourcesIsRefusedInEitherOrder(t *testing.T) {
	for _, tc := range resourceOrders {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rt := e.offline(t)["refresh_token"].(string)
			f := refreshForm(rt, clientID)
			f["resource"] = tc.values
			status, body := e.tokenAnswer(t, f)
			if !tc.refused {
				if status != http.StatusOK {
					t.Fatalf("got %d %v, want a token", status, body)
				}
				return
			}
			if status != http.StatusBadRequest || body["error"] != "invalid_target" {
				t.Fatalf("got %d %v, want 400 invalid_target", status, body)
			}
			if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
				t.Fatalf("the refresh without a resource: %d %v, want a token", res.StatusCode, body)
			}
		})
	}
}

// At an ID-JAG redemption, two distinct resource parameters are invalid_target before the ID-JAG is
// spent; ours twice redeems it.
func TestAnIDJAGRedemptionWithTwoResourcesIsRefusedInEitherOrder(t *testing.T) {
	for _, tc := range resourceOrders {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withIDJAGs(newIDJAGs()))
			status, body := e.tokenAnswer(t, redeemIDJAGForm(url.Values{"resource": tc.values}))
			if !tc.refused {
				if status != http.StatusOK {
					t.Fatalf("got %d %v, want a token", status, body)
				}
				return
			}
			if status != http.StatusBadRequest || body["error"] != "invalid_target" {
				t.Fatalf("got %d %v, want 400 invalid_target", status, body)
			}
			if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK {
				t.Fatalf("the redemption without a resource: %d %v, want a token: the refusal spent the ID-JAG", status, body)
			}
		})
	}
}
