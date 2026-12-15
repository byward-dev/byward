package broker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/token"
)

// opened returns the claims sealed in an access token response.
func (e *env) opened(t *testing.T, body map[string]any) token.Claims {
	t.Helper()
	c, err := e.sealer.Open(token.Access, body["access_token"].(string))
	if err != nil {
		t.Fatalf("access token does not open: %v (%v)", err, body)
	}
	return c
}

func withAssert(a resource.Asserted) func(*Config) {
	return func(c *Config) { c.Resources[0].Assert = a }
}

// The access token carries the client and exactly the identity claims the operator opted in to;
// the user's other attributes stay out (ADR-0016 §1, ADR-0021 §4).
func TestAccessTokensCarryTheClientAndOnlyTheOptedInClaims(t *testing.T) {
	user := fakeidp.User{Roles: []string{"byward.user"}, Groups: []string{fakeidp.NewGUID()}, Email: "alex@contoso.example", Name: "Alex"}
	cases := []struct {
		name                string
		assert              resource.Asserted
		wantRoles, wantGrps []string
		wantEmail, wantName string
	}{
		{name: "nothing opted in"},
		{name: "roles (the default)", assert: resource.Asserted{Roles: true}, wantRoles: user.Roles},
		// The user's email is unverified, as every Entra email is, so it is asserted only with the
		// opt-in to unverified ones.
		{name: "everything but the unverified email", assert: resource.Asserted{Roles: true, Groups: true, Email: true, Name: true},
			wantRoles: user.Roles, wantGrps: user.Groups, wantName: user.Name},
		{name: "everything and unverified emails", assert: resource.Asserted{Roles: true, Groups: true, Email: true, Name: true, UnverifiedEmail: true},
			wantRoles: user.Roles, wantGrps: user.Groups, wantEmail: user.Email, wantName: user.Name},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withAssert(tc.assert))
			e.fake.Set(fakeidp.WithUser(user))
			c := e.opened(t, e.offline(t))
			if c.ClientID != clientID || !reflect.DeepEqual(c.Roles, tc.wantRoles) || !reflect.DeepEqual(c.Groups, tc.wantGrps) ||
				c.Email != tc.wantEmail || c.EmailVerified || c.Name != tc.wantName {
				t.Fatalf("claims %+v", c)
			}
		})
	}
}

// Only an email the IdP vouches for is asserted, unless the operator opted in to unverified ones;
// EmailVerified then tells the two apart (ADR-0016, 2026-11-07 amendment). The last two rows are
// defensive: configuration never sets the opt-in without email, and no email means no verification
// for the plain identity header to send.
func TestAnEmailIsAssertedOnlyWhenTheIdPVerifiedItOrTheOperatorOptedIn(t *testing.T) {
	const email = "alex@contoso.example"
	verified, unverified := idp.Identity{Email: email, EmailVerified: true}, idp.Identity{Email: email}
	for _, tc := range []struct {
		name   string
		assert resource.Asserted
		id     idp.Identity
		want   assertedClaims
	}{
		{"a verified email", resource.Asserted{Email: true}, verified, assertedClaims{Email: email, EmailVerified: true}},
		{"an unverified email is left out", resource.Asserted{Email: true}, unverified, assertedClaims{}},
		{"an unverified email with the opt-in", resource.Asserted{Email: true, UnverifiedEmail: true}, unverified, assertedClaims{Email: email}},
		{"a verified email with the opt-in", resource.Asserted{Email: true, UnverifiedEmail: true}, verified, assertedClaims{Email: email, EmailVerified: true}},
		{"the opt-in alone asserts no email", resource.Asserted{UnverifiedEmail: true}, verified, assertedClaims{}},
		{"verified but no address", resource.Asserted{Email: true}, idp.Identity{EmailVerified: true}, assertedClaims{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := claimsOf(&Resource{Assert: tc.assert}, tc.id); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("claims %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Every refresh asks the IdP again, so the claims are at most one access-token lifetime old.
func TestRefreshAssertsTheRolesTheIdPReturnsNow(t *testing.T) {
	e := newEnv(t, withAssert(resource.Asserted{Roles: true}))
	e.fake.Set(fakeidp.WithUser(fakeidp.User{Roles: []string{"byward.user"}}))
	body := e.offline(t)
	u := e.fake.User() // the same user, whose roles changed at the IdP
	u.Roles = []string{"byward.user", "byward.admin"}
	e.fake.Set(fakeidp.WithUser(u))
	res, body := e.refresh(t, body["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("refresh: %d %v", res.StatusCode, body)
	}
	if c := e.opened(t, body); !reflect.DeepEqual(c.Roles, []string{"byward.user", "byward.admin"}) {
		t.Fatalf("roles after refresh %v", c.Roles)
	}
}

// A grant sealed before the claims were kept (the IdP tokens alone) still redeems and refreshes;
// its first access token carries no claims, and every refresh after it does.
func TestAGrantSealedWithoutClaimsStillWorks(t *testing.T) {
	e := newEnv(t, withAssert(resource.Asserted{Roles: true}))
	e.fake.Set(fakeidp.WithUser(fakeidp.User{Roles: []string{"byward.user"}}))
	e.resealBlob(t, func(plain []byte) []byte {
		s, err := unmarshalSecrets(plain)
		if err != nil {
			t.Fatal(err)
		}
		legacy, _ := json.Marshal(s.Tokens) //nolint:gosec // G117: re-sealed, as the broker sealed it before
		return legacy
	})
	body := e.offline(t)
	if c := e.opened(t, body); c.Roles != nil || c.ClientID != clientID {
		t.Fatalf("first token of a legacy grant %+v", c)
	}
	res, body := e.refresh(t, body["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK || !reflect.DeepEqual(e.opened(t, body).Roles, []string{"byward.user"}) {
		t.Fatalf("refresh of a legacy grant: %d %v", res.StatusCode, body)
	}
}

// Too many groups for a token: the sign-in still works and the assertion carries no groups, as
// with Entra's groups overage; the operator sees why.
func TestGroupsThatDoNotFitAreLeftOutWithAWarning(t *testing.T) {
	e := newEnv(t, withAssert(resource.Asserted{Roles: true, Groups: true}))
	var groups []string // within Entra's 200-group limit, but too long for a token
	for i := range 200 {
		groups = append(groups, fmt.Sprintf("%03d-%s", i, strings.Repeat("g", 96)))
	}
	e.fake.Set(fakeidp.WithUser(fakeidp.User{Roles: []string{"byward.user"}, Groups: groups}))
	c := e.opened(t, e.offline(t))
	if c.Groups != nil || !reflect.DeepEqual(c.Roles, []string{"byward.user"}) {
		t.Fatalf("claims %+v", c)
	}
	if logs := e.logs.String(); !strings.Contains(logs, "the user's groups do not fit in an access token") || !strings.Contains(logs, `"groups":200,"setting":"BYWARD_ASSERTION_CLAIMS"`) {
		t.Fatalf("no warning naming 200 groups in %s", logs)
	}
}

// Groups the IdP left out (Entra overage) are never asserted as an incomplete list, even when it
// still sent some.
func TestGroupsOverageAssertsNoGroups(t *testing.T) {
	c := claimsOf(&Resource{Assert: resource.Asserted{Roles: true, Groups: true}}, idp.Identity{Roles: []string{"r"}, Groups: []string{"g"}, GroupsUnavailable: true})
	if c.Groups != nil || !reflect.DeepEqual(c.Roles, []string{"r"}) {
		t.Fatalf("claims %+v", c)
	}
}

// An access token carries the roles and groups a caller set of the resource's tool permissions names,
// beside what its upstreams' assertions opt in to, and no other (ADR-0036 §11: the intersection), in
// the IdP's order; overage carries no group, so a rule by group denies.
func TestATokenCarriesTheRolesAndGroupsItsCallerSetsName(t *testing.T) {
	keep := func(c resource.Claims) resource.Claims { // a caller set of role "admin" and group "g2"
		var k resource.Claims
		for _, r := range c.Roles {
			if r == "admin" {
				k.Roles = append(k.Roles, r)
			}
		}
		for _, g := range c.Groups {
			if g == "g2" {
				k.Groups = append(k.Groups, g)
			}
		}
		return k
	}
	user := idp.Identity{Roles: []string{"reader", "admin"}, Groups: []string{"g1", "g2", "g3"}, Email: "a@b.example", EmailVerified: true}
	overage := user
	overage.GroupsUnavailable = true
	for _, tc := range []struct {
		name   string
		assert resource.Asserted
		keep   func(resource.Claims) resource.Claims
		id     idp.Identity
		want   assertedClaims
	}{
		{"no tool permissions: what the assertions opt in to", resource.Asserted{Roles: true}, nil, user, assertedClaims{Roles: []string{"reader", "admin"}}},
		{"nothing opted in: the caller sets' values only", resource.Asserted{}, keep, user, assertedClaims{Roles: []string{"admin"}, Groups: []string{"g2"}}},
		{"roles opted in: every role, and the sets' groups", resource.Asserted{Roles: true}, keep, user, assertedClaims{Roles: []string{"reader", "admin"}, Groups: []string{"g2"}}},
		{"groups opted in: every group, and the sets' roles", resource.Asserted{Groups: true, Email: true}, keep, user,
			assertedClaims{Roles: []string{"admin"}, Groups: []string{"g1", "g2", "g3"}, Email: "a@b.example", EmailVerified: true}},
		{"overage: no group at all", resource.Asserted{}, keep, overage, assertedClaims{Roles: []string{"admin"}}},
		{"a user in no set", resource.Asserted{}, keep, idp.Identity{Roles: []string{"reader"}, Groups: []string{"g1"}}, assertedClaims{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := claimsOf(&Resource{Assert: tc.assert, CallerClaims: tc.keep}, tc.id); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("claims %+v, want %+v", got, tc.want)
			}
		})
	}
}

// resealBlob makes every new grant's sealed IdP-token blob hold rewrite(plain) instead, as an
// older or newer proxy, or a damaged store, would have left it.
func (e *env) resealBlob(t *testing.T, rewrite func(plain []byte) []byte) {
	e.st.OnCreateGrant(func(g *store.Grant) {
		plain, err := e.idpBox.Open(string(g.IdPTokens))
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := e.idpBox.Seal(rewrite(plain), e.now.Add(DefaultGrantLifetime))
		if err != nil {
			t.Fatal(err)
		}
		g.IdPTokens = []byte(sealed)
	})
}

// A grant whose IdP-token blob this proxy cannot read (written by a newer version before a
// rollback, or damaged) issues no token: the client gets a server error, never a token without
// the user's claims.
func TestAGrantWithAnUnreadableBlobIssuesNoToken(t *testing.T) {
	for name, plain := range map[string]string{"a newer layout": `{"v":2,"t":{}}`, "not JSON": "x"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withAssert(resource.Asserted{Roles: true}))
			e.resealBlob(t, func([]byte) []byte { return []byte(plain) })
			code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
			res, body := e.redeem(t, code, nil)
			if res.StatusCode != http.StatusInternalServerError || body["error"] != "server_error" || body["access_token"] != nil {
				t.Fatalf("redeem: %d %v", res.StatusCode, body)
			}
		})
	}
}
