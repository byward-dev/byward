package broker

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/token"
)

// A sign-in begun for a resource the broker no longer serves (a resources file changed, or another
// replica serves other resources) is refused when it comes back: at the consent page shown again
// and at the IdP's callback. It is never finished for another resource (ADR-0035 §4).
func TestASignInForAResourceNoLongerServedIsRefused(t *testing.T) {
	files := anotherResource(t, "https://mcp.example.com/files", "files")
	for _, tc := range []struct {
		name   string
		cookie bool // a login cookie the callback reads; else the consent page is answered too soon
	}{
		{"at the callback", true},
		{"at the consent page shown again", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.Resources = append(c.Resources, files) })
			extra := url.Values{"resource": {files.URL.String()}, "scope": {"files"}}
			var res *http.Response
			if tc.cookie {
				c, cb := e.startLogin(t, extra)
				e.start(t, e.cfgServingOnlyTheDefault())
				res = e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
			} else {
				p := e.showConsent(t, extra)
				e.start(t, e.cfgServingOnlyTheDefault())
				res = e.answer(t, p, "allow", nil) // too soon: the page is shown again
			}
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "no longer serves") {
				t.Fatalf("%d, want 400 and the stale-resource page: %.300s", res.StatusCode, body)
			}
			if n := len(e.st.GrantIDs()); n != 0 {
				t.Errorf("%d grants, want none", n)
			}
			refused := false
			for _, ev := range e.auditEvents(t, "authorization_refused") {
				refused = refused || ev["reason"] == "invalid_target"
			}
			if !refused {
				t.Error("no authorization_refused audit record with the reason invalid_target")
			}
		})
	}
}

// cfgServingOnlyTheDefault is the broker's Config with every resource but the default dropped.
func (e *env) cfgServingOnlyTheDefault() Config {
	cfg := e.cfg
	cfg.Resources = nil
	for _, r := range e.cfg.Resources {
		if r.Default {
			cfg.Resources = append(cfg.Resources, r)
		}
	}
	return cfg
}

// A token for a resource other than the first is sealed for that resource even when the user's
// groups do not fit and it is sealed again without them (invariant 6): it opens with its own
// resource's sealer only.
func TestATokenSealedAgainWithoutGroupsIsStillForItsOwnResource(t *testing.T) {
	files := anotherResource(t, "https://mcp.example.com/files", "files")
	files.Assert = resource.Asserted{Roles: true, Groups: true}
	e := newEnv(t, func(c *Config) { c.Resources = append(c.Resources, files) })
	var groups []string // too long for a token, as TestGroupsThatDoNotFitAreLeftOutWithAWarning
	for i := range 200 {
		groups = append(groups, fmt.Sprintf("%03d-%s", i, strings.Repeat("g", 96)))
	}
	e.fake.Set(fakeidp.WithUser(fakeidp.User{Roles: []string{"byward.user"}, Groups: groups}))
	code := e.signIn(t, url.Values{"resource": {files.URL.String()}, "scope": {"files"}}).Query().Get("code")
	res, body := e.redeem(t, code, nil)
	access, _ := body["access_token"].(string)
	if res.StatusCode != http.StatusOK || access == "" {
		t.Fatalf("redeem: %d %v", res.StatusCode, body["error"])
	}
	c, err := files.Sealer.Open(token.Access, access)
	if err != nil || c.Groups != nil {
		t.Fatalf("the files resource's sealer: %v, groups %d; want it to open, with no groups", err, len(c.Groups))
	}
	if _, err := e.sealer.Open(token.Access, access); err == nil {
		t.Error("the default resource's sealer opens a token for the files resource")
	}
}

// anotherResource is a resource besides newEnv's default, at rawURL with scope, sealed with its own
// key ring.
func anotherResource(t *testing.T, rawURL, scope string) Resource {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	ring, _ := keyRing(t)
	sealer, err := token.NewSealer(ring, u.String())
	if err != nil {
		t.Fatal(err)
	}
	return Resource{URL: u, Scope: scope, Sealer: sealer}
}

// A client refused at lookup that presents a code of a resource other than the first still ends the
// grant behind it (as TestARefusedClientsCodeEndsItsGrantAndNeverRedeems for the default resource):
// the code is opened by its own resource's sealer.
func TestARefusedClientsCodeOfAnotherResourceEndsItsGrant(t *testing.T) {
	for name, newRefusable := range refusals {
		t.Run(name, func(t *testing.T) {
			c := newRefusable(t)
			files := anotherResource(t, "https://mcp.example.com/files", "files")
			cfg := c.e.cfg
			cfg.Resources = append(slices.Clone(cfg.Resources), files)
			c.e.start(t, cfg)
			code := c.e.signIn(t, url.Values{"client_id": {c.d.ClientID}, "redirect_uri": {c.d.Redirect}, "resource": {files.URL.String()}, "scope": {"files offline_access"}}).Query().Get("code")
			grantID := c.onlyGrant(t)
			c.refuse()
			res, body := c.redeem(t, code)
			wantInvalidClient(t, "redeeming while refused", res, body)
			c.wantOneRevocation(t, grantID)
		})
	}
}
