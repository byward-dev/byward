package broker

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// foreignResourceID is a resource this server does not serve.
const foreignResourceID = "https://other.example/mcp"

// resourceOrders are the resource parameters of a request with two values: two distinct ones, in
// either order, are refused with invalid_target, since a token is for one resource alone and the
// order may not decide which (RFC 8707 §2, #1107); the same value twice names one resource, ours.
var resourceOrders = []struct {
	name    string
	values  []string
	refused bool
}{
	{"ours, then a foreign one", []string{resourceID, foreignResourceID}, true},
	{"a foreign one, then ours", []string{foreignResourceID, resourceID}, true},
	{"ours twice", []string{resourceID, resourceID}, false},
}

// At /authorize, two distinct resource parameters are redirected back as invalid_target, with state
// and iss, as the endpoint's other refusals once the client and redirect URI are verified; ours twice
// signs in. Before they are verified, an unknown client or an unregistered redirect URI gets the
// error page and no redirect, two resources or not.
func TestAnAuthorizationRequestWithTwoResourcesIsRefusedInEitherOrder(t *testing.T) {
	for _, tc := range resourceOrders {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			extra := url.Values{"resource": tc.values}
			for name, override := range unverifiedAuthorize {
				q := authorizeQuery(extra)
				for k, v := range override {
					q[k] = v
				}
				if res := e.do(t, "GET", "/authorize?"+q.Encode(), nil, nil); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
					t.Fatalf("%s: %d location=%q, want the error page and no redirect", name, res.StatusCode, res.Header.Get("Location"))
				}
			}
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
			before := len(e.idpOps)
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
			// Refused before the IdP is asked: an IdP with single-use refresh tokens would have spent the
			// grant's, and the user's next refresh would have to sign in again.
			if ops := e.idpOps[before:]; len(ops) != 0 {
				t.Fatalf("the refused refresh called the IdP: %v", ops)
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

// resourceParam takes one value, sent once or more, and refuses two distinct ones wherever they sit.
func TestResourceParam(t *testing.T) {
	for _, tc := range []struct {
		name    string
		values  []string
		want    string
		refused bool
	}{
		{"none", nil, "", false},
		{"one empty", []string{""}, "", false},
		{"two empty", []string{"", ""}, "", false},
		{"ours", []string{resourceID}, resourceID, false},
		{"ours three times", []string{resourceID, resourceID, resourceID}, resourceID, false},
		{"a foreign one twice", []string{foreignResourceID, foreignResourceID}, foreignResourceID, false},
		{"ours, then a foreign one", []string{resourceID, foreignResourceID}, "", true},
		{"a foreign one, then ours", []string{foreignResourceID, resourceID}, "", true},
		{"a foreign one third", []string{resourceID, resourceID, foreignResourceID}, "", true},
		{"empty, then ours", []string{"", resourceID}, "", true},
		{"ours, then empty", []string{resourceID, ""}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			param, desc, ok := resourceParam(url.Values{"resource": tc.values})
			if ok == tc.refused || param != tc.want {
				t.Fatalf("resourceParam(%q) = %q, %q, %v; want %q, refused %v", tc.values, param, desc, ok, tc.want, tc.refused)
			}
			if tc.refused && desc != "this server issues a token for one resource at a time: send one resource parameter" {
				t.Fatalf("resourceParam(%q) description %q", tc.values, desc)
			}
		})
	}
}

// The request's resource parameter is read in resourceParam alone, so no endpoint or later grant reads
// its first value only (#1107): the literal "resource" appears in no other function of the package.
func TestOnlyResourceParamReadsTheParameter(t *testing.T) {
	fset := token.NewFileSet()
	readers := 0
	for _, path := range gosource.Package(t, ".") {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			name := "package level"
			if fn, ok := d.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && lit.Value == `"resource"` {
					if name != "resourceParam" {
						t.Errorf("%s: %s reads the resource parameter; call resourceParam", fset.Position(lit.Pos()), name)
					} else {
						readers++
					}
				}
				return true
			})
		}
	}
	if readers != 1 {
		t.Errorf("resourceParam reads the resource parameter %d times, want 1", readers)
	}
}
