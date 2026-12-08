package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// signInStatus signs in for the resource res as the fake IdP's current user and returns the
// callback's status and, on a redirect, the code: 403 when the access gate refuses the user.
func (e *severalEnv) signInStatus(res string) (int, string) {
	e.t.Helper()
	page := e.authorize(url.Values{"resource": {res}}, nil)
	body := readAll(e.t, page)
	if page.StatusCode != http.StatusOK {
		e.t.Fatalf("authorize for %s: %d, want the consent page: %.300s", res, page.StatusCode, body)
	}
	back := e.b.viaIdP(e.fake, e.b.allow(page, body))
	loc, _ := url.Parse(back.Header.Get("Location"))
	if back.StatusCode != http.StatusFound {
		return back.StatusCode, ""
	}
	return back.StatusCode, loc.Query().Get("code")
}

// withRoles makes the fake IdP's user, the same user, hold exactly roles from the next sign-in or
// refresh on.
func withRoles(fake *fakeidp.IdP, roles ...string) {
	u := fake.User()
	u.Roles = roles
	fake.Set(fakeidp.WithUser(u))
}

// A resource's gate rules narrow the proxy's gate for that resource only (ADR-0035 §6, invariant
// 25): with the proxy's role MCP.User and B's own role MCP.Admin, a user with MCP.User alone gets A
// but not B, at sign-in and again at refresh once the role is taken away; one with MCP.Admin alone
// gets neither, since B's rules never widen the proxy's; one with both gets both.
func TestAResourcesGateRulesNarrowTheProxysGateForThatResourceOnly(t *testing.T) {
	e := severalServerWith(t, severalOptions{env: []string{"BYWARD_GATE_ROLES=MCP.User"},
		keys: map[string]map[string]any{"b": {"gate-roles": []string{"MCP.Admin"}}}})

	withRoles(e.fake, "MCP.User")
	status, code := e.signInStatus(resourceA)
	if status != http.StatusFound || code == "" {
		t.Fatalf("A for a user who passes the proxy's gate: %d, want a code", status)
	}
	accessA, refreshA := e.redeem(code, "")
	if got := e.call(resourceA, accessA).Code; got != http.StatusOK {
		t.Fatalf("A's token at A: %d", got)
	}
	if status, _ := e.signInStatus(resourceB); status != http.StatusForbidden {
		t.Errorf("B for a user who passes the proxy's gate but not B's rules: %d, want 403", status)
	}

	withRoles(e.fake, "MCP.Admin")
	for _, res := range []string{resourceA, resourceB} {
		if status, _ := e.signInStatus(res); status != http.StatusForbidden {
			t.Errorf("%s for a user with B's role but not the proxy's: %d, want 403: a resource's rules never widen the gate", res, status)
		}
	}

	withRoles(e.fake, "MCP.User", "MCP.Admin")
	status, code = e.signInStatus(resourceB)
	if status != http.StatusFound || code == "" {
		t.Fatalf("B for a user with both roles: %d, want a code", status)
	}
	accessB, refreshB := e.redeem(code, "")
	if got := e.call(resourceB, accessB).Code; got != http.StatusOK {
		t.Fatalf("B's token at B: %d", got)
	}

	// The role B needs is taken away: B's grant ends at its next refresh, A's goes on.
	withRoles(e.fake, "MCP.User")
	if status, body := postRefresh(t, e.srv, refreshB); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refreshing B's grant without B's role: %d %v, want invalid_grant", status, body)
	}
	status, body := postRefresh(t, e.srv, refreshA)
	if access, _ := body["access_token"].(string); status != http.StatusOK || e.call(resourceA, access).Code != http.StatusOK {
		t.Errorf("refreshing A's grant with the proxy's role: %d %v, want a token that opens A", status, body["error"])
	}
}

// A resource that gives no gate rules adds none: the proxy's gate alone decides there, so a user it
// refuses is refused at that resource too, and one it admits is admitted (ADR-0035 §6).
func TestAResourceWithoutGateRulesKeepsTheProxysGate(t *testing.T) {
	e := severalServerWith(t, severalOptions{env: []string{"BYWARD_GATE_ROLES=MCP.User"},
		keys: map[string]map[string]any{"b": {"gate-roles": []string{"MCP.Admin"}}}})
	withRoles(e.fake)
	if status, _ := e.signInStatus(resourceA); status != http.StatusForbidden {
		t.Errorf("A, which gives no rules, for a user the proxy's gate refuses: %d, want 403", status)
	}
	withRoles(e.fake, "MCP.User")
	if status, code := e.signInStatus(resourceA); status != http.StatusFound || code == "" {
		t.Errorf("A for a user the proxy's gate admits: %d, want a code", status)
	}
}

// A resource's rule list the IdP cannot use stops the start, named by the resource and its key as
// the resources file's other refusals are, never by the proxy's own setting.
func TestAResourcesGateRuleTheIdPCannotUseIsRefusedByItsKey(t *testing.T) {
	for name, tc := range map[string]struct {
		key  string
		val  []string
		want string
	}{
		"an email domain with Entra": {"gate-email-domains", []string{"example.com"},
			"BYWARD_RESOURCES_FILE: resource b: gate-email-domains: not with Entra"},
		"a hosted domain with Entra": {"gate-hosted-domains", []string{"example.com"},
			"BYWARD_RESOURCES_FILE: resource b: gate-hosted-domains: only with Google"},
		"a tenant list without the configured tenant": {"gate-tenants", []string{"00000000-0000-0000-0000-0000000000ff"},
			"BYWARD_RESOURCES_FILE: resource b: gate-tenants: the configured tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "resources.json")
			raw, _ := json.Marshal(map[string]any{"resources": []map[string]any{
				{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"},
				{"name": "b", "path": "/b", "upstream-url": "http://b:9000/mcp", tc.key: tc.val},
			}})
			if err := os.WriteFile(file, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := loadResourcesFile(t, authEnv(t), file)
			_, err := New(context.Background(), cfg, discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "BYWARD_GATE_") {
				t.Fatalf("got %v, want %q naming the resource's key only", err, tc.want)
			}
		})
	}
}
