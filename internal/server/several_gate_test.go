package server

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// signInStatus signs in for the resource res as the fake IdP's current user and returns the
// callback's status and, on a redirect, the code: 403 when the access gate refuses the user.
func (e *severalEnv) signInStatus(res string) (int, string) {
	e.t.Helper()
	back := e.b.callback(e.fake, url.Values{"resource": {res}})
	loc, _ := url.Parse(back.Header.Get("Location"))
	if back.StatusCode != http.StatusFound {
		return back.StatusCode, ""
	}
	return back.StatusCode, loc.Query().Get("code")
}

// resourcesAB writes a resources file of two HTTP resources, a at /a with no gate rules and b at
// /b giving key as val, and returns its path.
func resourcesAB(t *testing.T, key string, val any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"resources": []map[string]any{
		{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"},
		{"name": "b", "path": "/b", "upstream-url": "http://b:9000/mcp", key: val},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
}

// withRoles makes the fake IdP's user, the same user, hold exactly roles from the next sign-in or
// refresh on. The broker's tests do the same (internal/broker/assert_test.go); a third
// caller makes it a fakeidp option.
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
		t.Errorf("refreshing B's grant without B's role: %d %v, want invalid_grant", status, body["error"])
	}
	status, body := postRefresh(t, e.srv, refreshA)
	if access, _ := body["access_token"].(string); status != http.StatusOK || e.call(resourceA, access).Code != http.StatusOK {
		t.Errorf("refreshing A's grant with the proxy's role: %d %v, want a token that opens A", status, body["error"])
	}

	// Each denial is audited at the resource whose gate refused (ADR-0035 §9): B's sign-in, then A's
	// and B's for the user with B's role only, then B's refresh.
	var denied []any
	for _, r := range auditRecords(t, e.logs.String(), audit.AccessDenied) {
		denied = append(denied, r["resource"])
	}
	if want := []any{"b", "a", "b", "b"}; !slices.Equal(denied, want) {
		t.Errorf("access_denied records name the resources %v, want %v", denied, want)
	}
}

// Servers grouped by team (docs/examples/shapes/5-groups-by-team.jsonc): two gateway resources, each
// for one role, beside a direct one without a gate. A user with finance's role alone gets a token for
// finance, whose tools are finance's upstreams' only; engineering refuses the sign-in with byward's
// page, and finance refuses one with engineering's role alone. The handbook admits a user without any
// role. No token opens at another of the resources, and a refused request reaches no upstream
// (invariants 6, 21, 25).
func TestAGatewayResourcePerTeamServesOnlyUsersWithItsRole(t *testing.T) {
	ups := map[string]*fakeupstream.Server{}
	upstream := func(name string) map[string]any {
		up := fakeupstream.New()
		up.Handler = gatewayUpstream(&atomic.Bool{}, name) // one tool, named after it
		t.Cleanup(up.Close)
		ups[name] = up
		return map[string]any{"name": name, "upstream-url": up.URL + "/mcp"}
	}
	handbook := upstream("handbook")
	maps.Copy(handbook, map[string]any{"path": "/mcp/handbook", "scope": "handbook"})
	e := severalServerWith(t, severalOptions{top: map[string]any{"resources": []any{
		map[string]any{"name": "engineering", "path": "/mcp/engineering", "scope": "engineering", "gate-roles": []string{"Engineering.User"},
			"upstreams": []any{upstream("tickets"), upstream("builds")}},
		map[string]any{"name": "finance", "path": "/mcp/finance", "scope": "finance", "gate-roles": []string{"Finance.User"},
			"upstreams": []any{upstream("invoices"), upstream("budgets")}},
		handbook,
	}}})
	const engineeringURL, financeURL, handbookURL = severalPublic + "/mcp/engineering", severalPublic + "/mcp/finance", severalPublic + "/mcp/handbook"
	withRoles(e.fake, "Finance.User")

	refused := e.b.callback(e.fake, url.Values{"resource": {engineeringURL}})
	if body := answerbody.Read(t, refused); refused.StatusCode != http.StatusForbidden || !strings.Contains(html.UnescapeString(body), "You don't have access to this server.") {
		t.Errorf("signing in to engineering with finance's role: %d %.300s, want 403 and byward's page", refused.StatusCode, body)
	}
	denied := auditRecords(t, e.logs.String(), audit.AccessDenied)
	if len(denied) != 1 || denied[0]["resource"] != "engineering" || denied[0]["reason"] != "role" {
		t.Errorf("access_denied records %v, want one, for engineering's role", denied)
	}

	finance, _ := e.tokenFor(financeURL)
	if got := readAnswer(t, e.modernAt(financeURL, finance, "tools/list", nil, nil)).toolNames(); !slices.Equal(got, []string{"invoices_invoices", "budgets_budgets"}) {
		t.Errorf("finance's tools %v, want its own two upstreams' only", got)
	}
	if call := readAnswer(t, e.modernAt(financeURL, finance, "tools/call", nil, map[string]any{"name": "budgets_budgets", "arguments": map[string]any{}})); call.Error != nil || len(call.Result.Content) != 1 {
		t.Errorf("calling budgets_budgets: %+v, want an answer", call)
	}
	if b, i := len(methodRequests(ups["budgets"], "tools/call")), len(methodRequests(ups["invoices"], "tools/call")); b != 1 || i != 0 {
		t.Errorf("budgets_budgets reached budgets %d times and invoices %d times, want budgets once", b, i)
	}
	withRoles(e.fake)
	open, _ := e.tokenFor(handbookURL)
	if got := readAnswer(t, e.modernAt(handbookURL, open, "tools/list", nil, nil)).toolNames(); !slices.Equal(got, []string{"handbook"}) {
		t.Errorf("the handbook's tools for a user without a role: %v, want its own", got)
	}

	withRoles(e.fake, "Engineering.User")
	if status, _ := e.signInStatus(financeURL); status != http.StatusForbidden {
		t.Errorf("signing in to finance with engineering's role: %d, want 403", status)
	}
	engineering, _ := e.tokenFor(engineeringURL)
	if got := readAnswer(t, e.modernAt(engineeringURL, engineering, "tools/list", nil, nil)).toolNames(); !slices.Equal(got, []string{"tickets_tickets", "builds_builds"}) {
		t.Errorf("engineering's tools %v, want its own two upstreams' only", got)
	}

	reached := func() (n int) {
		for _, up := range ups {
			n += len(up.Requests())
		}
		return n
	}
	for _, tc := range []struct{ name, token, at string }{
		{"engineering's token at finance", engineering, financeURL},
		{"engineering's token at the handbook", engineering, handbookURL},
		{"finance's token at engineering", finance, engineeringURL},
		{"finance's token at the handbook", finance, handbookURL},
		{"the handbook's token at finance", open, financeURL},
		{"the handbook's token at engineering", open, engineeringURL},
	} {
		before := reached()
		w := e.modernAt(tc.at, tc.token, "tools/list", nil, nil)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") {
			t.Errorf("%s: %d %q, want 401 invalid_token", tc.name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if reached() != before {
			t.Errorf("%s reached an upstream", tc.name)
		}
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
			cfg := loadResourcesFile(t, authEnv(t), resourcesAB(t, tc.key, tc.val))
			_, err := New(context.Background(), cfg, discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "BYWARD_GATE_") {
				t.Fatalf("got %v, want %q naming the resource's key only", err, tc.want)
			}
		})
	}
}

// Each of a resource's rule lists reaches its gate and narrows it (ADR-0035 §6, invariant 25): a user
// who fails only that rule is refused at the resource that gives it, by that rule, and admitted at the
// resource that gives none, with the gates the proxy wires for the IdP the rule is for and its open
// proxy gate.
func TestEachOfAResourcesRuleListsNarrowsItsGate(t *testing.T) {
	const other = "00000000-0000-0000-0000-0000000000ff"
	entra := func(t *testing.T) []string { return authEnv(t) }
	google := func(t *testing.T) []string { return oidcEnv(t, "google", "https://accounts.google.com", "c", "s3cret") }
	generic := func(t *testing.T) []string { return oidcEnv(t, "oidc", "https://idp.example.com", "c", "s3cret") }
	for key, tc := range map[string]struct {
		env  func(*testing.T) []string
		list []string
		user idp.Identity // fails only key's rule
		rule string
	}{
		"gate-tenants": {entra, []string{fixtureTenant},
			idp.Identity{Subject: "u", Claims: map[string]any{"tid": other}}, gate.RuleTenant},
		"gate-roles": {entra, []string{"MCP.Admin"},
			idp.Identity{Subject: "u", Claims: map[string]any{"tid": fixtureTenant}, Roles: []string{"MCP.User"}}, gate.RuleRole},
		"gate-groups": {entra, []string{"00000000-0000-0000-0000-0000000000aa"},
			idp.Identity{Subject: "u", Claims: map[string]any{"tid": fixtureTenant}, Groups: []string{other}}, gate.RuleGroup},
		"gate-email-domains": {generic, []string{"example.com"},
			idp.Identity{Subject: "u", Email: "u@example.org", EmailVerified: true}, gate.RuleEmailDomain},
		"gate-hosted-domains": {google, []string{"example.com"},
			idp.Identity{Subject: "u", Claims: map[string]any{"hd": "example.org"}}, gate.RuleHostedDomain},
	} {
		t.Run(key, func(t *testing.T) {
			cfg := loadResourcesFile(t, tc.env(t), resourcesAB(t, key, tc.list))
			parts, err := loadAuthParts(cfg, http.DefaultClient)
			if err != nil {
				t.Fatal(err)
			}
			gates := parts.gates
			var d *gate.Denied
			if err := gates[severalPublic+"/b"].Allow(context.Background(), tc.user); !errors.As(err, &d) || d.Rule != tc.rule {
				t.Errorf("at b, which gives %s: %v, want denied by the %s rule", key, err, tc.rule)
			}
			if err := gates[severalPublic+"/a"].Allow(context.Background(), tc.user); err != nil {
				t.Errorf("at a, which gives no rules: %v, want admitted by the open proxy gate", err)
			}
		})
	}
}

// An empty proxy gate warns, at startup and in doctor, once for each resource it is the whole gate
// of, by name: not for a resource whose own rules narrow it (ADR-0035 §6, #881). gate-allow-empty
// still acknowledges an empty gate, for each resource it applies to.
func TestAnEmptyGateWarnsForEachResourceWithoutRulesOfItsOwn(t *testing.T) {
	roles := map[string]any{"gate-roles": []string{"MCP.User"}}
	for _, tc := range []struct {
		name string
		o    severalOptions
		want []string // each warning's start, in order
	}{
		{"every resource gated", severalOptions{keys: map[string]map[string]any{"a": roles, "b": roles}}, nil},
		{"one resource gated", severalOptions{keys: map[string]map[string]any{"a": roles}},
			[]string{"access gate is empty at resource b: all users of tenant "}},
		{"the proxy's gate set", severalOptions{env: []string{"BYWARD_GATE_ROLES=MCP.User"}}, nil},
		{"allowed explicitly", severalOptions{exchange: true}, // oidcEnv sets gate-allow-empty
			[]string{"access gate is empty at resource a and allowed explicitly", "access gate is empty at resource b and allowed explicitly"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := severalServerWith(t, tc.o)
			var startup, doctored []string
			for _, m := range logsink.Records[struct{ Level, Msg string }](t, e.logs.String()) {
				if m.Level == "WARN" && strings.HasPrefix(m.Msg, "access gate is empty") {
					startup = append(startup, m.Msg)
				}
			}
			for _, c := range e.doctor(t).Checks {
				if c.Name == "configuration" && strings.HasPrefix(c.Message, "access gate is empty") {
					doctored = append(doctored, c.Message)
				}
			}
			for where, got := range map[string][]string{"startup": startup, "doctor": doctored} {
				if len(got) != len(tc.want) {
					t.Fatalf("%s warns %q, want %q", where, got, tc.want)
				}
				for i, w := range tc.want {
					if !strings.HasPrefix(got[i], w) {
						t.Errorf("%s warning %d: %q, want %q", where, i, got[i], w)
					}
				}
			}
		})
	}
}
