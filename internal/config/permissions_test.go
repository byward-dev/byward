package config

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/resource"
)

// user is a signed-in user with roles and groups, as permission's tests build one (permission_test.go).
func user(roles, groups []string) resource.Identity {
	return resource.Identity{PrincipalType: resource.PrincipalUser, Claims: resource.Claims{Roles: roles, Groups: groups}}
}

// permissionsFile is a gateway resource whose upstream a has rules over two caller sets and a
// toolset, beside an upstream b without rules; with an unused caller set.
func permissionsFile(callers, rulesOfA string) string {
	return `{"callers": ` + callers + `, "resources": [{"name": "g", "path": "/mcp", "upstreams": [
	  {"name": "a", "upstream-url": "http://a:9000/mcp"` + rulesOfA + `},
	  {"name": "b", "upstream-url": "http://b:9000/mcp"}]}]}`
}

const (
	okCallers = `{"admins": {"roles": ["Admin"]}, "staff": {"groups": ["00000000-0000-0000-0000-0000000000AB"]}, "spare": {"roles": ["X"]}}`
	okRules   = `, "toolsets": {"read": ["list", "get"]}, "tools": [{"callers": ["staff"], "toolsets": ["read"]}, {"callers": ["admins"], "allow": ["*"]}],
	  "prompts": [{"callers": ["admins"], "allow": ["summary"]}], "resources": [{"callers": ["admins", "staff"], "allow": ["file:///a"]}]`
)

// The file's caller sets and an upstream's toolsets and rules are read, and compiled into the
// resource's Rules, which decide as written; an upstream without rules keeps none, and a caller set
// no rule names is listed for its warning.
func TestAGatewayUpstreamsToolPermissionsAreReadAndCompiled(t *testing.T) {
	c, err := loadResources(t, permissionsFile(okCallers, okRules), nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &c.Resources[0]
	if g.Permissions.Empty() || len(g.Gateway[1].Permissions.Rules) != 0 {
		t.Fatalf("permissions %+v; b's %+v", g.Permissions, g.Gateway[1].Permissions)
	}
	a := g.Gateway[0].Permissions
	if !reflect.DeepEqual(a.Toolsets, map[string][]string{"read": {"list", "get"}}) {
		t.Fatalf("upstream a's toolsets %+v", a.Toolsets)
	}
	staff := user(nil, []string{"00000000-0000-0000-0000-0000000000ab"}) // Entra: a GUID in either case
	admin := user([]string{"Admin"}, nil)
	for _, d := range []struct {
		who       string
		id        resource.Identity
		k         permission.Kind
		name      string
		wantRule  string
		wantAllow bool
	}{ // each kind decided by its own rule list
		{"staff", staff, permission.Tools, "get", "a.tools[0]", true},
		{"staff", staff, permission.Tools, "delete", permission.Denied, false},
		{"admin", admin, permission.Prompts, "summary", "a.prompts[0]", true},
		{"staff", staff, permission.Prompts, "summary", permission.Denied, false},
		{"staff", staff, permission.Resources, "file:///a", "a.resources[0]", true},
		{"admin", admin, permission.Resources, "file:///b", permission.Denied, false},
	} {
		if rule, ok := g.Permissions.Decide(d.id, true, "a", d.k, d.name); rule != d.wantRule || ok != d.wantAllow {
			t.Errorf("%s, %s %s: %q %v, want %q %v", d.who, d.k, d.name, rule, ok, d.wantRule, d.wantAllow)
		}
	}
	if got := c.UnusedCallerSets(); !slices.Equal(got, []string{"spare"}) {
		t.Errorf("unused caller sets %v", got)
	}
}

// What tool permissions cannot decide, or would decide wider than written, refuses startup, by the
// place in the file (ADR-0036 §4, §24): an unknown kind or key, an empty set, rule, list or toolset,
// a dangling reference, a set mixing user and app kinds, a toolset outside a tools rule, an app set
// until #975, rules where gateway mode has none, and rules or callers without authentication.
func TestToolPermissionsThatCannotBeDecidedRefuseStartup(t *testing.T) {
	const at = "BYWARD_RESOURCES_FILE: resource g: upstream a: "
	for _, tc := range []struct {
		name, file, want string
	}{
		{"an unknown kind of caller", permissionsFile(`{"admins": {"role": ["Admin"]}}`, ""), "callers: admins: want keys it takes; got an unknown key"},
		{"an empty caller set", permissionsFile(`{"admins": {}}`, ""), "callers: admins: want roles, groups, app-roles or app-client-ids; got an empty set"},
		{"an empty list of a kind", permissionsFile(`{"admins": {"roles": []}}`, ""), "callers: admins: roles: want at least one value"},
		{"an empty value", permissionsFile(`{"admins": {"roles": [""]}}`, ""), "callers: admins: roles: want values that are not empty"},
		{"a group's display name with Entra", permissionsFile(`{"staff": {"groups": ["Engineering"]}}`, ""),
			"callers: staff: groups: want group object IDs, each a GUID such as 00000000-0000-0000-0000-000000000000; got entry 1 of 1 (11 characters, not shown): it is not a GUID"},
		{"a role Entra cannot hold", permissionsFile(`{"admins": {"roles": ["Admin", "Tools Admin"]}}`, ""), "callers: admins: roles: want app role values, each at most 120 letters, digits or ASCII punctuation (no space, \" or \\), not starting with .; got entry 2 of 2"},
		{"an empty caller set name", permissionsFile(`{"": {"roles": ["A"]}}`, ""), "callers: a caller set's name: want a name of 1 to 64 characters"},
		{"an empty toolset name", permissionsFile(okCallers, `, "toolsets": {"": ["x"]}, "tools": [{"callers": ["admins"], "allow": ["*"]}]`), at + "toolsets: a toolset's name: want a name"},
		{"no caller set at all", permissionsFile(`{}`, ""), "callers: want at least one caller set"},
		{"a caller set's name out of form", permissionsFile(`{"Admins": {"roles": ["A"]}}`, ""), "callers: a caller set's name"},
		{"user and app kinds in one set", permissionsFile(`{"mixed": {"roles": ["A"], "app-client-ids": ["00000000-0000-0000-0000-00000000000c"]}}`, ""), "callers: mixed: want user kinds (roles, groups) or app kinds"},
		{"a dangling caller set", permissionsFile(okCallers, `, "tools": [{"callers": ["nobody"], "allow": ["*"]}]`), at + "tools: rule 1 of 1: callers: want caller sets defined in BYWARD_RESOURCES_FILE: callers; got nobody"},
		{"a reference that is no name, shown by its length only", permissionsFile(okCallers, `, "tools": [{"callers": ["OPQ7CANARY.eyJzdWIiOiIxIn0.c2lnbmF0dXJlOPQ7CANARY"], "allow": ["*"]}]`),
			at + "tools: rule 1 of 1: callers: want a name of 1 to 64 characters a to z, 0 to 9 and single hyphens, none first or last, such as admins; got entry 1 of 1 (49 characters, not shown)"},
		{"a toolset reference with a newline, shown by its length only", permissionsFile(okCallers, `, "toolsets": {"read": ["x"]}, "tools": [{"callers": ["admins"], "toolsets": ["OPQ7CANARY\nBYWARD_X: OPQ7CANARY"]}]`),
			at + "tools: rule 1 of 1: toolsets: want a name of 1 to 64 characters a to z, 0 to 9 and single hyphens, none first or last, such as read-only; got entry 1 of 1 (31 characters, not shown)"},
		{"a dangling toolset", permissionsFile(okCallers, `, "tools": [{"callers": ["admins"], "toolsets": ["read"]}]`), at + "tools: rule 1 of 1: toolsets: want toolsets of upstream a; got read"},
		{"a toolset in a prompts rule", permissionsFile(okCallers, `, "toolsets": {"read": ["x"]}, "tools": [{"callers": ["admins"], "toolsets": ["read"]}], "prompts": [{"callers": ["admins"], "toolsets": ["read"]}]`),
			at + "prompts: rule 1 of 1: toolsets: want them only in a tools rule"},
		{"an empty rule list", permissionsFile(okCallers, `, "tools": []`), at + "tools: want at least one rule"},
		{"a rule without callers", permissionsFile(okCallers, `, "tools": [{"allow": ["*"]}]`), at + "tools: rule 1 of 1: want callers"},
		{"a rule that allows nothing", permissionsFile(okCallers, `, "tools": [{"callers": ["admins"]}]`), at + "tools: rule 1 of 1: want allow"},
		{"an unknown key in a rule", permissionsFile(okCallers, `, "tools": [{"callers": ["admins"], "allow": ["*"], "deny": ["x"]}]`), at + "tools: rule 1 of 1: want keys it takes; got an unknown key"},
		{"an empty toolset", permissionsFile(okCallers, `, "toolsets": {"read": []}, "tools": [{"callers": ["admins"], "allow": ["*"]}]`), at + "toolsets: read: want at least one value"},
		{"a wildcard in a toolset", permissionsFile(okCallers, `, "toolsets": {"all": ["*"]}, "tools": [{"callers": ["admins"], "allow": ["*"]}]`), at + "toolsets: all: want exact tool names"},
		{"toolsets without rules", permissionsFile(okCallers, `, "toolsets": {"read": ["x"]}`), at[:len(at)-2] + ": toolsets: want them used by a tools rule"},
		{"rules on the resource, not an upstream", `{"callers": ` + okCallers + `, "resources": [{"name": "g", "path": "/mcp", "tools": [{"callers": ["admins"], "allow": ["*"]}], "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp"}]}]}`,
			"resource g: tools is an upstream's key"},
		{"rules on a direct resource", `{"callers": ` + okCallers + `, "resources": [{"name": "d", "path": "/d", "upstream-url": "http://d:9000/mcp", "tools": [{"callers": ["admins"], "allow": ["*"]}]}]}`,
			"resource d: tools: tool permissions are for a resource in gateway mode"},
		{"rules without callers", `{"resources": [{"name": "g", "path": "/mcp", "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp", "tools": [{"callers": ["admins"], "allow": ["*"]}]}]}]}`,
			at + "tools: rule 1 of 1: callers: want caller sets defined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			// The reference rows' values, canaryText at each end, are shown by their length only, never even
			// in part (invariant 2): a piece of either end is a leak.
			if shown := strings.ToLower(err.Error()); strings.Contains(shown, strings.ToLower(canaryText[:4])) || strings.Contains(shown, strings.ToLower(canaryText[4:])) {
				t.Fatalf("got %v, which shows the value", err)
			}
		})
	}
}

// Each gateway resource decides by its own upstreams' rules: rules on one resource never close or open
// another's upstream of the same name, and a caller set a later resource names is not reported unused.
func TestEachGatewayResourceDecidesByItsOwnRules(t *testing.T) {
	c, err := loadResources(t, `{"callers": {"admins": {"roles": ["Admin"]}, "staff": {"roles": ["Staff"]}}, "resources": [
	  {"name": "g1", "path": "/one", "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp"}]},
	  {"name": "g2", "path": "/two", "upstreams": [{"name": "b", "upstream-url": "http://b:9000/mcp", "tools": [{"callers": ["admins"], "allow": ["x"]}]}]},
	  {"name": "g3", "path": "/three", "upstreams": [{"name": "b", "upstream-url": "http://b3:9000/mcp"},
	    {"name": "c", "upstream-url": "http://c:9000/mcp", "tools": [{"callers": ["staff"], "allow": ["x"]}]}]}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, admin := user([]string{"Other"}, nil), user([]string{"Admin"}, nil)
	for _, d := range []struct {
		resource  int
		upstream  string
		who       string
		id        resource.Identity
		wantAllow bool
	}{
		{0, "a", "other", other, true}, // no rules: ungoverned
		{1, "b", "other", other, false},
		{1, "b", "admin", admin, true},
		{2, "b", "other", other, true}, // g3's b has no rules of its own, whatever g2's b has
		{2, "c", "admin", admin, false},
	} {
		if _, ok := c.Resources[d.resource].Permissions.Decide(d.id, true, d.upstream, permission.Tools, "x"); ok != d.wantAllow {
			t.Errorf("%s at %s's %s: allowed %v, want %v", d.who, c.Resources[d.resource].Name, d.upstream, ok, d.wantAllow)
		}
	}
	if got := c.UnusedCallerSets(); len(got) != 0 {
		t.Errorf("unused caller sets %v; want none", got)
	}
}

// Without authentication no request carries claims, so callers and rules are refused, never compiled
// into rules that would match nobody or, dropped, expose every tool (ADR-0036 §4, T3).
func TestToolPermissionsAreRefusedWithoutAuthentication(t *testing.T) {
	noAuth := []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_PUBLIC_URL=http://127.0.0.1:8080", "BYWARD_LISTEN=127.0.0.1:8080", "BYWARD_RESOURCES_FILE=/etc/byward/resources.json"}
	for name, tc := range map[string]struct{ file, want string }{
		"callers": {permissionsFile(okCallers, ""), "BYWARD_RESOURCES_FILE: callers: tool permissions need authentication"},
		"rules alone": {`{"resources": [{"name": "g", "path": "/mcp", "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp", "tools": [{"callers": ["admins"], "allow": ["*"]}]}]}]}`,
			"BYWARD_RESOURCES_FILE: resource g: upstream a: tool permissions need authentication"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(nil, noAuth, filesOver(map[string]string{"/etc/byward/resources.json": tc.file}))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// Every caller kind config takes is read into the set, with either IdP, never accepted and dropped:
// kinds are ANDed, so a dropped one would widen the set (ADR-0036 §24 point 3).
func TestEveryCallerKindIsRead(t *testing.T) {
	const guid = "00000000-0000-0000-0000-0000000000a1" // a value every kind's check takes
	for k := range callerKinds {
		for _, entra := range []bool{false, true} {
			raw := `{"` + k + `": ["` + guid + `"]}`
			if k == "app-client-ids" { // they only narrow a set of app-roles (invariant 19)
				raw = `{"` + k + `": ["` + guid + `"], "app-roles": ["Builder"]}`
			}
			s, errs := callerSet("callers: s", json.RawMessage(raw), entra)
			n := 0
			for _, vals := range [][]string{s.Roles, s.Groups, s.AppRoles, s.AppClientIDs} {
				if slices.Equal(vals, []string{guid}) {
					n++
				}
			}
			if len(errs) != 0 || n != 1 {
				t.Errorf("%s (entra %v): %+v, %v; want it read into one kind", k, entra, s, errs)
			}
		}
	}
	if n := reflect.TypeFor[permission.CallerSet]().NumField(); n != len(callerKinds) {
		t.Errorf("CallerSet has %d kinds, config takes %d: read each new one in callerSet", n, len(callerKinds))
	}
}

// Every rule key config takes is read into the rule, never accepted and dropped: a dropped key could
// widen what the rule allows (ADR-0036 §24). TestEveryCallerKindIsRead does the same for caller kinds.
func TestEveryRuleKeyIsRead(t *testing.T) {
	for k := range ruleKeys {
		rule := map[string][]string{"callers": {"s"}, "allow": {"x"}}
		rule[k] = []string{"t"}
		raw, _ := json.Marshal([]any{rule})
		rules, errs := ruleList("tools", permission.Tools, json.RawMessage(raw))
		if len(errs) != 0 || len(rules) != 1 {
			t.Fatalf("%s: %v, %v", k, rules, errs)
		}
		got := map[string][]string{"callers": rules[0].Callers, "allow": rules[0].Allow, "toolsets": rules[0].Toolsets}[k]
		if !slices.Equal(got, []string{"t"}) {
			t.Errorf("%s read as %+v; want its value in the rule's own field", k, rules[0])
		}
	}
	if n := reflect.TypeFor[permission.Rule]().NumField(); n != len(ruleKeys) {
		t.Errorf("Rule has %d fields, config takes %d keys: read each new one in ruleList", n, len(ruleKeys))
	}
}

// With an IdP other than Entra, a caller set's roles and groups are names as the access gate takes
// them (any text, at most 256 bytes, no control character), and groups compare exactly: a group in
// another case is another group, so it is never allowed (ADR-0036 §24).
func TestOutsideEntraCallerSetsAreNamesComparedExactly(t *testing.T) {
	load := func(callers string) (*Config, error) {
		files := maps.Clone(oidcSecrets)
		files["/etc/byward/resources.json"] = permissionsFile(callers, `, "tools": [{"callers": ["staff"], "allow": ["*"]}]`)
		c, _, err := Load(nil, oidcBeside, filesOver(files))
		return c, err
	}
	c, err := load(`{"staff": {"groups": ["/eng/Platform", "Engineering"], "roles": ["Tools Admin"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	toolsAdmin := func(group string) resource.Identity { return user([]string{"Tools Admin"}, []string{group}) }
	for group, want := range map[string]bool{"/eng/Platform": true, "Engineering": true, "/eng/platform": false, "engineering": false} {
		if _, ok := c.Resources[0].Permissions.Decide(toolsAdmin(group), true, "a", permission.Tools, "x"); ok != want {
			t.Errorf("group %q: allowed %v, want %v", group, ok, want)
		}
	}
	for _, tc := range []struct{ kind, value, want string }{
		{"roles", `a\u0001b`, "callers: staff: roles: want role names, each at most 256 bytes without control or formatting characters"},
		{"groups", strings.Repeat("g", 257), "callers: staff: groups: want group names, each at most 256 bytes without control or formatting characters"},
	} {
		if _, err := load(`{"staff": {"` + tc.kind + `": ["` + tc.value + `"]}}`); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %q: %v, want %q", tc.kind, tc.value, err, tc.want)
		}
	}
}

// appsFile is permissionsFile's resource (a wider second copy): a gateway resource g whose gate gives gateAppCallers (a JSON value, or none when
// empty), with upstreams a, under rulesOfA, and b; and a direct resource d with directKeys.
func appsFile(callers, gateAppCallers, rulesOfA, directKeys string) string {
	gate := ""
	if gateAppCallers != "" {
		gate = `, "gate-app-callers": ` + gateAppCallers
	}
	return `{"callers": ` + callers + `, "resources": [{"name": "g", "path": "/mcp"` + gate + `, "upstreams": [
	  {"name": "a", "upstream-url": "http://a:9000/mcp"` + rulesOfA + `},
	  {"name": "b", "upstream-url": "http://b:9000/mcp"}]},
	  {"name": "d", "path": "/d", "upstream-url": "http://d:9000/mcp"` + directKeys + `}]}`
}

const okAppCallers = `{"admins": {"roles": ["Admin"]}, "ci": {"app-roles": ["Builder"], "app-client-ids": ["00000000-0000-0000-0000-0000000000C1"]}, "bots": {"app-roles": ["Robot"]}}`

// A gateway resource's gate names the app caller sets it admits, and a rule may name them too
// (ADR-0036 §7 as amended): the resource keeps the names, its rules decide for an app of the set,
// every other resource names none, and a set the gate alone names is not unused.
func TestAGatewayResourceAdmitsTheAppCallerSetsItsGateNames(t *testing.T) {
	c, err := loadResources(t, appsFile(okAppCallers, `["ci", "bots"]`, `, "tools": [{"callers": ["ci"], "allow": ["deploy"]}, {"callers": ["admins"], "allow": ["*"]}]`, ""), nil, "BYWARD_APP_TOKENS=entra")
	if err != nil {
		t.Fatal(err)
	}
	g, d := c.Resources[0], c.Resources[1]
	if !slices.Equal(g.AppCallers, []string{"ci", "bots"}) || d.AppCallers != nil {
		t.Fatalf("app callers: g %v, d %v; want [ci bots] and none", g.AppCallers, d.AppCallers)
	}
	ci := resource.Identity{Subject: "t:c", ClientID: "00000000-0000-0000-0000-0000000000c1", PrincipalType: resource.PrincipalClient, Claims: resource.Claims{Roles: []string{"Builder"}}}
	if rule, ok := g.Permissions.Decide(ci, true, "a", permission.Tools, "deploy"); !ok || rule != "a.tools[0]" {
		t.Errorf("ci's deploy: %q, %v; want a.tools[0]", rule, ok)
	}
	if _, ok := g.Permissions.Decide(ci, true, "a", permission.Tools, "drop"); ok {
		t.Error("ci may use a tool its rule does not name")
	}
	if got := c.UnusedCallerSets(); len(got) != 0 { // bots is named by the gate alone
		t.Errorf("unused caller sets %v, want none", got)
	}
}

// What a gateway resource's gate-app-callers names, and app-only tokens beside a resources file,
// refuse startup naming the key and the fix (ADR-0036 §7 as amended): every app set needs app-roles,
// named in the gate or not (invariant 19).
func TestAppCallerSetsThatCannotAdmitRefuseStartup(t *testing.T) {
	on := []string{"BYWARD_APP_TOKENS=entra"}
	const g = "BYWARD_RESOURCES_FILE: resource g: gate-app-callers: "
	for _, tc := range []struct {
		name, file string
		env        []string
		want       string
	}{
		{"a set of client IDs alone", appsFile(`{"ci": {"app-client-ids": ["00000000-0000-0000-0000-0000000000C1"]}, "bots": {"app-roles": ["Robot"]}}`, `["bots"]`, "", ""), on,
			"BYWARD_RESOURCES_FILE: callers: ci: want app-roles in a set of app-only callers; got only app-client-ids, which narrow a set and never make one: add the app role an admin assigns (ADR-0022 §4, invariant 19)"},
		{"a set that is not defined", appsFile(okAppCallers, `["robots"]`, "", ""), on, g + "want caller sets defined in callers; got robots, which is not"},
		{"a set of users", appsFile(okAppCallers, `["admins"]`, "", ""), on, g + "want sets of app-only callers (app-roles, app-client-ids); got admins, a set of users"},
		{"an empty list", appsFile(okAppCallers, `[]`, "", ""), on, g + "want at least one value"},
		{"not a list", appsFile(okAppCallers, `"ci"`, "", ""), on, g + "want an array of strings"},
		{"on a direct resource", appsFile(okAppCallers, `["ci"]`, "", `, "gate-app-callers": ["bots"]`), on,
			"BYWARD_RESOURCES_FILE: resource d: gate-app-callers: app-only callers are served by a resource in gateway mode (ADR-0036 §7); run it as a gateway resource with one upstream, or remove it"},
		{"with app-only tokens off", appsFile(okAppCallers, `["ci"]`, "", ""), nil, g + "app-only callers are off: set BYWARD_APP_TOKENS=entra, or remove gate-app-callers (ADR-0022)"},
		{"app-only tokens that no resource admits", appsFile(okAppCallers, "", "", ""), on,
			"BYWARD_APP_TOKENS=entra, but no resource in BYWARD_RESOURCES_FILE names app-only callers, so none could call: name a caller set with app-roles in a gateway resource's gate-app-callers, or set BYWARD_APP_TOKENS=off (ADR-0036 §7)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil, tc.env...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
