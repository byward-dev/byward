package config

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/resource"
)

// accessFiles are configurations whose effective access TestAccessIsExactlyWhatTheGateAndDecideAllow
// walks: rules over role and group sets with a toolset and "*", an upstream without rules, a set of
// both kinds (AND), the proxy's gate, a resource's own gate, a direct resource beside a gateway
// resource, app-only tokens in the flat settings (file ""), and beside a resources file app caller
// sets: named by two gates, by a rule of a set the gate names and of one it does not, with a client
// ID, and an upstream that needs On-Behalf-Of.
var accessFiles = map[string]struct {
	file string
	env  []string
}{
	"sets, a toolset, * and an open upstream, behind the gate's roles": {
		file: permissionsFile(okCallers, okRules),
		env:  []string{"BYWARD_GATE_ROLES=Admin,User"},
	},
	"a set of roles and groups, behind a resource's own gate": {
		file: `{"callers": {"both": {"roles": ["Admin"], "groups": ["00000000-0000-0000-0000-0000000000AB"]}, "ops": {"roles": ["Ops"]}},
		 "resources": [{"name": "g", "path": "/mcp", "gate-groups": ["00000000-0000-0000-0000-0000000000AB", "00000000-0000-0000-0000-0000000000CD"], "upstreams": [
		  {"name": "a", "upstream-url": "http://a:9000/mcp", "tools": [{"callers": ["both"], "allow": ["x"]}, {"callers": ["ops"], "allow": ["x", "y"]}]},
		  {"name": "b", "upstream-url": "http://b:9000/mcp", "prompts": [{"callers": ["ops"], "allow": ["*"]}]}]},
		  {"name": "d", "path": "/direct", "upstream-url": "http://d:9000/mcp"}]}`,
		env: []string{"BYWARD_GATE_ALLOW_EMPTY=true"},
	},
	"flat settings with app-only tokens": {
		env: []string{"BYWARD_GATE_ROLES=Admin,User", "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=Admin,Reader"},
	},
	"app caller sets at two gateway resources, beside a direct one": {
		file: `{"callers": {"ci": {"app-roles": ["Builder"], "app-client-ids": ["` + accessApp + `"]}, "bots": {"app-roles": ["Robot"]},
		  "extra": {"app-roles": ["Extra"]}, "ops": {"roles": ["Ops"]}},
		 "resources": [{"name": "g", "path": "/mcp", "gate-app-callers": ["ci", "bots"], "upstreams": [
		  {"name": "a", "upstream-url": "http://a:9000/mcp", "tools": [{"callers": ["bots"], "allow": ["x"]}, {"callers": ["extra", "ops"], "allow": ["x", "y"]}]},
		  {"name": "b", "upstream-url": "http://b:9000/mcp"},
		  {"name": "o", "upstream-url": "http://o:9000/mcp", "obo-scopes": ["https://graph.microsoft.com/User.Read"],
		   "tools": [{"callers": ["bots", "ops"], "allow": ["x"]}]}]},
		  {"name": "h", "path": "/h", "gate-app-callers": ["bots"], "gate-tenants": ["00000000-0000-0000-0000-000000000001"],
		   "upstreams": [{"name": "c", "upstream-url": "http://c:9000/mcp"}]},
		  {"name": "d", "path": "/direct", "upstream-url": "http://d:9000/mcp"}]}`,
		env: []string{"BYWARD_GATE_ALLOW_EMPTY=true", "BYWARD_APP_TOKENS=entra"},
	},
}

// accessApp is the client ID the app walk's ci set pins; the walk also tries another.
const accessApp = "aaaaaaaa-2222-3333-4444-bbbbbbbbbbbb"

// The effective access is exactly what the gate and the tool permissions allow (ADR-0036 §24 point
// 6): for every combination of the configured roles and groups, and one of neither, a user, and an
// app-only caller, reaches a name of a kind at an upstream when, and only when, some grant gives it
// to them. A grant wider than Decide would print access that is not there; one narrower would let
// --diff --no-new-access miss access that is.
func TestAccessIsExactlyWhatTheGateAndDecideAllow(t *testing.T) {
	for name, tc := range accessFiles {
		t.Run(name, func(t *testing.T) {
			c, err := loadAccess(t, tc.file, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			grants := c.Access()
			if len(grants) == 0 {
				t.Fatal("no grants")
			}
			roles, groups := configuredValues(c)
			for i := range c.Resources {
				r := &c.Resources[i]
				userGate := resourceGate(t, c, r)
				for _, R := range subsets(append(roles, "Other")) {
					for _, G := range subsets(append(groups, "00000000-0000-0000-0000-0000000000EE")) {
						id := idp.Identity{Roles: R, Groups: G, Claims: map[string]any{"tid": "00000000-0000-0000-0000-000000000001"}}
						admitted := userGate.Allow(context.Background(), id) == nil
						rid := resource.Identity{PrincipalType: resource.PrincipalUser, Claims: resource.Claims{Roles: R, Groups: G}}
						walkNames(t, c, r, grants, permission.PrincipalUser, R, G, admitted, rid)
					}
				}
				if c.AppTokens != "entra" {
					continue
				}
				appGate, appRoles := resourceAppGate(t, c, r)
				for _, R := range subsets(append(appRoles, "Other")) {
					for _, client := range []string{accessApp, "00000000-0000-0000-0000-00000000000c"} {
						admitted := appGate.Allow(idp.App{Tenant: "00000000-0000-0000-0000-000000000001", ClientID: client, Roles: R}) == nil
						rid := resource.Identity{PrincipalType: resource.PrincipalClient, ClientID: client, Claims: resource.Claims{Roles: R}}
						walkNames(t, c, r, grants, permission.PrincipalApp, R, nil, admitted, rid)
					}
				}
			}
		})
	}
}

// walkNames checks, for one caller, every name of every kind at each upstream of r, and a name no
// rule lists: the gate and Decide allow it exactly when a grant to principal with these claims does,
// and an app-only caller never at an upstream that needs On-Behalf-Of.
func walkNames(t *testing.T, c *Config, r *Resource, grants []permission.Grant, principal string, roles, groups []string, admitted bool, id resource.Identity) {
	t.Helper()
	ups := []string{""}
	usersOnly := map[string]bool{} // an app-only caller is never served there (the server's servesApps)
	if r.IsGateway() {
		ups = nil
		for _, u := range r.Gateway {
			ups = append(ups, u.Name)
			usersOnly[u.Name] = u.DownstreamTokens()
		}
	}
	for _, u := range ups {
		for _, k := range permission.Kinds {
			for _, n := range append(namesOf(r, u, k), "unlisted") {
				want := admitted && (principal != permission.PrincipalApp || !usersOnly[u])
				if want && u != "" {
					_, want = r.Permissions.Decide(id, true, u, k, n)
				}
				got := slices.ContainsFunc(grants, func(g permission.Grant) bool {
					return g.Resource == r.Name && g.Upstream == u && g.Kind == k && (g.Name == permission.Wildcard || g.Name == n) &&
						g.Principal == principal && metBy(g, roles, groups, id.ClientID, c.IdP == "entra")
				})
				if got != want {
					t.Errorf("resource %s, upstream %q, %s %q, %s with roles %v groups %v: a grant gives it %v, the gate and Decide %v",
						r.Name, u, k, n, principal, roles, groups, got, want)
				}
			}
		}
	}
}

// metBy reports whether a caller with these roles and groups meets g: for a user, as --as decides
// (Grant.MetBy), so the walk holds it to the gate and Decide too; for an app, its app roles and its
// client ID, and never a user's claim. The IdP's conditions, and tenants, are the ones the walk's caller signs in with; the
// gate's other lists are each walked by TestWideningAGateListOrChangingTheIdPAppIsNewAccess.
func metBy(g permission.Grant, roles, groups []string, clientID string, entra bool) bool {
	if g.Principal != permission.PrincipalApp {
		return g.MetBy(roles, groups, entra)
	}
	for _, cd := range g.Conditions {
		switch {
		case cd.Kind == permission.CondAppRoles && !slices.ContainsFunc(roles, func(v string) bool { return slices.Contains(cd.Values, v) }):
			return false
		case cd.Kind == permission.CondAppClientIDs && !slices.Contains(cd.Values, permission.Fold(cd.Kind, clientID, entra)):
			return false
		case cd.Kind != permission.CondIdP && cd.Kind != permission.CondTenants && cd.Kind != permission.CondAppRoles && cd.Kind != permission.CondAppClientIDs:
			return false // a user's claim, which no app has
		}
	}
	return true
}

// resourceAppGate is r's app gate as the server builds it: the flat settings' (wire_parts.go), or
// beside a resources file one of the caller sets r's gate-app-callers names, within the proxy's and
// r's tenants (wire_apptokens.go resourceAppValidator); and the app roles to walk: the flat ones,
// or every app role any caller set names, so a role only a rule's set gives is walked too.
func resourceAppGate(t *testing.T, c *Config, r *Resource) (*gate.AppGate, []string) {
	t.Helper()
	if c.ResourcesFile == "" {
		g, err := gate.NewApp(gate.AppRules{Roles: c.AppRoles, ClientIDs: c.AppClientIDs, Tenants: c.GateTenants})
		if err != nil {
			t.Fatal(err)
		}
		return g, slices.Clone(c.AppRoles)
	}
	var sets []gate.AppSet
	var roles []string
	for _, s := range c.Callers {
		roles = append(roles, s.AppRoles...)
	}
	for _, n := range r.AppCallers {
		sets = append(sets, gate.AppSet{Roles: c.Callers[n].AppRoles, ClientIDs: c.Callers[n].AppClientIDs})
	}
	g, err := gate.NewAppSets(sets, c.GateTenants, r.Gate.Tenants)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(roles)
	return g, slices.Compact(roles)
}

// resourceGate is r's user gate as the server builds it (wire_gate.go resourceGates): the proxy's,
// narrowed by r's own.
func resourceGate(t *testing.T, c *Config, r *Resource) *gate.Gate {
	t.Helper()
	o := gate.Options{IdP: gate.Entra, Tenant: c.EntraTenant, AllowEmpty: c.GateAllowEmpty}
	global, _, err := gate.New(gate.Rules{Tenants: c.GateTenants, Roles: c.GateRoles, Groups: c.GateGroups, EmailDomains: c.GateEmailDomains, HostedDomains: c.GateHostedDomains}, o)
	if err != nil {
		t.Fatal(err)
	}
	own, err := gate.NewResource(gate.Rules(r.Gate), o)
	if err != nil {
		t.Fatal(err)
	}
	return global.And(own)
}

// configuredValues are every role and group the configuration names, in its case.
func configuredValues(c *Config) (roles, groups []string) {
	roles = append(roles, c.GateRoles...)
	groups = append(groups, c.GateGroups...)
	for _, s := range c.Callers {
		roles = append(roles, s.Roles...)
		groups = append(groups, s.Groups...)
	}
	for i := range c.Resources {
		roles = append(roles, c.Resources[i].Gate.Roles...)
		groups = append(groups, c.Resources[i].Gate.Groups...)
	}
	slices.Sort(roles)
	slices.Sort(groups)
	return slices.Compact(roles), slices.Compact(groups)
}

// namesOf are the names upstream u's rules of kind k list, toolsets expanded; none for an upstream
// without rules or a direct resource.
func namesOf(r *Resource, u string, k permission.Kind) []string {
	var ns []string
	for _, up := range r.Gateway {
		if up.Name != u {
			continue
		}
		for _, rule := range up.Permissions.Rules[k] {
			ns = append(ns, rule.Allow...)
			for _, t := range rule.Toolsets {
				ns = append(ns, up.Permissions.Toolsets[t]...)
			}
		}
	}
	return slices.DeleteFunc(ns, func(n string) bool { return n == permission.Wildcard })
}

// subsets are every subset of vs, the empty one included.
func subsets(vs []string) [][]string {
	out := [][]string{nil}
	for _, v := range vs {
		for _, s := range slices.Clone(out) {
			out = append(out, append(slices.Clone(s), v))
		}
	}
	return out
}

// loadAccess loads file as the resources file, or with file "" the flat settings of one upstream.
func loadAccess(t *testing.T, file string, env []string) (*Config, error) {
	t.Helper()
	files := map[string]string{"/run/secrets/entra": "s\n"}
	if file != "" {
		return loadResources(t, file, files, env...)
	}
	flat := slices.DeleteFunc(slices.Clone(resourcesBase), func(v string) bool {
		return strings.HasPrefix(v, "BYWARD_RESOURCES_FILE=") || strings.HasPrefix(v, "BYWARD_PUBLIC_URL=")
	})
	flat = append(flat, "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://up:9000/mcp")
	c, _, err := Load(nil, append(flat, env...), filesOver(files))
	return c, err
}

// Every change to a configuration that lets someone reach more is new access, and one that lets
// nobody reach more is not (ADR-0036 §24 point 6): --diff --no-new-access compares Access, so each
// resources-file key that widens access is a row here, from a caller set to a toolset; the gate's
// lists and the IdP's app are TestWideningAGateListOrChangingTheIdPAppIsNewAccess's, and app caller
// keys TestWideningAppCallersIsNewAccess's.
func TestEveryWideningOfTheConfigurationIsNewAccess(t *testing.T) {
	gateRoles := "BYWARD_GATE_ROLES=Admin,User"
	baseline, err := loadAccess(t, permissionsFile(okCallers, okRules), []string{gateRoles})
	if err != nil {
		t.Fatal(err)
	}
	wider := strings.NewReplacer
	for name, tc := range map[string]struct {
		file  string
		env   []string
		isNew bool
	}{
		"the same configuration":                {permissionsFile(okCallers, okRules), []string{gateRoles}, false},
		"a role added to the gate":              {permissionsFile(okCallers, okRules), []string{"BYWARD_GATE_ROLES=Admin,User,Guest"}, true},
		"the gate emptied":                      {permissionsFile(okCallers, okRules), []string{"BYWARD_GATE_ALLOW_EMPTY=true"}, true},
		"another tenant":                        {permissionsFile(okCallers, okRules), []string{gateRoles, "BYWARD_ENTRA_TENANT=00000000-0000-0000-0000-000000000009"}, true},
		"a group added to a caller set":         {permissionsFile(wider(`0000000000AB"]`, `0000000000AB", "00000000-0000-0000-0000-0000000000CD"]`).Replace(okCallers), okRules), []string{gateRoles}, true},
		"a name added to a toolset":             {permissionsFile(okCallers, wider(`["list", "get"]`, `["list", "get", "put"]`).Replace(okRules)), []string{gateRoles}, true},
		"a prompt rule opened to *":             {permissionsFile(okCallers, wider(`"allow": ["summary"]`, `"allow": ["*"]`).Replace(okRules)), []string{gateRoles}, true},
		"a caller set added to a rule":          {permissionsFile(okCallers, wider(`"prompts": [{"callers": ["admins"]`, `"prompts": [{"callers": ["admins", "staff"]`).Replace(okRules)), []string{gateRoles}, true},
		"an upstream's rules removed":           {permissionsFile(okCallers, ""), []string{gateRoles}, true},
		"two upstreams' servers swapped":        {strings.NewReplacer("http://a:9000", "http://b:9000", "http://b:9000", "http://a:9000").Replace(permissionsFile(okCallers, okRules)), []string{gateRoles}, true},
		"the second upstream at another server": {strings.Replace(permissionsFile(okCallers, okRules), "http://b:9000", "http://c:9000", 1), []string{gateRoles}, true},
		"a name removed from a toolset":         {permissionsFile(okCallers, wider(`["list", "get"]`, `["list"]`).Replace(okRules)), []string{gateRoles}, false},
		"a role removed from the gate":          {permissionsFile(okCallers, okRules), []string{"BYWARD_GATE_ROLES=Admin"}, false},
		"a resource's own gate added":           {strings.Replace(permissionsFile(okCallers, okRules), `"path": "/mcp",`, `"path": "/mcp", "gate-roles": ["Admin"],`, 1), []string{gateRoles}, false},
		"a rule's * narrowed to a name":         {permissionsFile(okCallers, wider(`"allow": ["*"]`, `"allow": ["create"]`).Replace(okRules)), []string{gateRoles}, false},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := loadAccess(t, tc.file, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			added := permission.Added(baseline.Access(), c.Access())
			if got := len(added) > 0; got != tc.isNew {
				t.Errorf("new access %v, want %v: %+v", got, tc.isNew, added)
			}
		})
	}
}

// App-only callers beside a resources file are in the effective access too: a set a gate newly
// names, a set a rule newly names, a wider app rule or client ID list, or an upstream that stops
// needing On-Behalf-Of, lets apps reach more (ADR-0036 §7); a narrower one does not.
func TestWideningAppCallersIsNewAccess(t *testing.T) {
	apps := accessFiles["app caller sets at two gateway resources, beside a direct one"]
	baseline, err := loadAccess(t, apps.file, apps.env)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		from, to string
		isNew    bool
	}{
		"a set added to a gate's gate-app-callers":     {`"gate-app-callers": ["bots"],`, `"gate-app-callers": ["bots", "ci"],`, true},
		"On-Behalf-Of removed from an upstream":        {`, "obo-scopes": ["https://graph.microsoft.com/User.Read"]`, ``, true},
		"a set removed from a gate's gate-app-callers": {`"gate-app-callers": ["ci", "bots"],`, `"gate-app-callers": ["ci"],`, false},
		"a set the gate names added to a rule":         {`{"callers": ["bots"], "allow": ["x"]}`, `{"callers": ["bots", "ci"], "allow": ["x"]}`, true},
		"an app rule opened to *":                      {`{"callers": ["bots"], "allow": ["x"]}`, `{"callers": ["bots"], "allow": ["*"]}`, true},
		"a client ID removed from a set":               {`, "app-client-ids": ["` + accessApp + `"]`, ``, true},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(apps.file, tc.from) {
				t.Fatalf("the file has no %s", tc.from)
			}
			c, err := loadAccess(t, strings.Replace(apps.file, tc.from, tc.to, 1), apps.env)
			if err != nil {
				t.Fatal(err)
			}
			added := permission.Added(baseline.Access(), c.Access())
			if got := len(added) > 0; got != tc.isNew {
				t.Errorf("new access %v, want %v: %+v", got, tc.isNew, added)
			}
		})
	}
}

// Every gate list, and the IdP's app, is in the effective access, so --no-new-access catches a
// widening of any of them: a value added to the list (or the list emptied) lets more callers in, and a
// role read from another app registration or client is another role. Each runs with an IdP that takes
// the list.
func TestWideningAGateListOrChangingTheIdPAppIsNewAccess(t *testing.T) {
	// The IdPs as TestEachGateAndAppListEntryIsRefusedByItsOwnRule reads them.
	entra := readContext{env: base, files: baseFiles}
	apps := readContext{env: append(slices.Clone(base), "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=Reader"), files: baseFiles}
	oidc := readContext{env: oidcBase, files: oidcFiles}
	google := readContext{env: with("BYWARD_IDP=google")(without("BYWARD_IDP", "BYWARD_OIDC_ISSUER")(slices.Clone(oidcBase))), files: oidcFiles}
	stdio := readContext{env: without("BYWARD_UPSTREAM_URL")(slices.Clone(base)), files: baseFiles}
	const t1, t2 = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000009"
	const oboRead, oboWrite = "api://00000000-0000-0000-0000-000000000003/read", "api://00000000-0000-0000-0000-000000000003/write"
	for name, tc := range map[string]struct {
		idp readContext
		// from and to are settings, one per line.
		from, to string
		isNew    bool
		// names, when set, is the setting --diff names: in an added grant's IdP condition, or in a
		// removed one's when the setting was unset.
		names string
	}{
		// Entra signs users in at its one tenant, so the gate's tenants only ever narrow it.
		"a tenant added to the gate, beside the IdP's": {entra, "BYWARD_GATE_TENANTS=" + t1, "BYWARD_GATE_TENANTS=" + t1 + "," + t2, false, ""},
		"the gate's tenants emptied, from another":     {entra, "BYWARD_GATE_TENANTS=" + t2, "BYWARD_GATE_TENANTS=", true, ""},
		"a tenant removed from the gate":               {entra, "BYWARD_GATE_TENANTS=" + t1 + "," + t2, "BYWARD_GATE_TENANTS=" + t1, false, ""},
		"another Entra app registration":               {entra, "BYWARD_GATE_ROLES=Admin", "BYWARD_ENTRA_CLIENT_ID=" + t2, true, ""},
		"an email domain added to the gate":            {oidc, "BYWARD_GATE_EMAIL_DOMAINS=a.example", "BYWARD_GATE_EMAIL_DOMAINS=a.example,b.example", true, ""},
		"an email domain removed from the gate":        {oidc, "BYWARD_GATE_EMAIL_DOMAINS=a.example,b.example", "BYWARD_GATE_EMAIL_DOMAINS=a.example", false, ""},
		"another OIDC client":                          {oidc, "BYWARD_GATE_ROLES=Admin", "BYWARD_OIDC_CLIENT_ID=other", true, ""},
		"another OIDC issuer":                          {oidc, "BYWARD_GATE_ROLES=Admin", "BYWARD_OIDC_ISSUER=https://other.example.com/realms/acme", true, ""},
		"ID-JAG redemption turned on":                  {oidc, "BYWARD_GATE_ROLES=Admin", "BYWARD_ID_JAG=true", true, ""},
		"ID-JAG redemption turned off":                 {oidc, "BYWARD_ID_JAG=true", "BYWARD_ID_JAG=false", true, ""},
		// #1045: a subject claim re-keys every user; an audience changes the token byward exchanges.
		"the subject claim changed": {idp: oidc, from: "BYWARD_GATE_ROLES=Admin", to: "BYWARD_OIDC_SUBJECT_CLAIM=email", isNew: true, names: `oidc-subject-claim="email"`},
		"the subject claim back to sub": {idp: oidc, from: "BYWARD_OIDC_SUBJECT_CLAIM=email", to: "BYWARD_OIDC_SUBJECT_CLAIM=sub", isNew: true,
			names: `oidc-subject-claim="sub"`},
		// The subject claim's default is sub, so writing it out changes nothing.
		"the subject claim's default written out": {oidc, "BYWARD_GATE_ROLES=Admin", "BYWARD_OIDC_SUBJECT_CLAIM=sub", false, ""},
		"an audience set": {idp: oidc, from: "BYWARD_GATE_ROLES=Admin", to: "BYWARD_OIDC_AUDIENCE=https://api.a.example", isNew: true,
			names: `oidc-audience="https://api.a.example"`},
		"the audience changed": {idp: oidc, from: "BYWARD_OIDC_AUDIENCE=https://api.a.example", to: "BYWARD_OIDC_AUDIENCE=https://api.b.example", isNew: true,
			names: `oidc-audience="https://api.b.example"`},
		"the audience unset": {idp: oidc, from: "BYWARD_OIDC_AUDIENCE=https://api.a.example", to: "BYWARD_OIDC_AUDIENCE=", isNew: true,
			names: `oidc-audience="https://api.a.example"`},
		// A claim name may hold spaces, so each field is quoted: a crafted name never reads as
		// another field, and the change it hides is still new.
		"the audience unset, behind a crafted subject claim": {oidc, "BYWARD_OIDC_AUDIENCE=https://api.a.example",
			"BYWARD_OIDC_AUDIENCE=\nBYWARD_OIDC_SUBJECT_CLAIM=sub oidc-audience=https://api.a.example", true, ""},
		"another groups claim, behind a crafted roles claim": {oidc, "BYWARD_OIDC_ROLES_CLAIM=r groups=g\nBYWARD_OIDC_GROUPS_CLAIM=h",
			"BYWARD_OIDC_ROLES_CLAIM=r\nBYWARD_OIDC_GROUPS_CLAIM=g groups=h", true, ""},
		// A claim name may hold a quote too, so quoting must escape: "%s" would not.
		"another groups claim, behind a quote in the roles claim": {oidc, "BYWARD_OIDC_ROLES_CLAIM=r\" groups=\"g\nBYWARD_OIDC_GROUPS_CLAIM=h",
			"BYWARD_OIDC_ROLES_CLAIM=r\nBYWARD_OIDC_GROUPS_CLAIM=g\" groups=\"h", true, ""},
		"the upstream at another server": {entra, "BYWARD_GATE_ROLES=Admin", "BYWARD_UPSTREAM_URL=http://other:9000/mcp", true, ""},
		"another stdio program":          {stdio, `BYWARD_UPSTREAM_COMMAND=["/bin/a"]`, `BYWARD_UPSTREAM_COMMAND=["/bin/b"]`, true, ""},
		// A stdio command shows as its program and how many arguments, so other arguments are unseen.
		"the stdio program's arguments changed":  {stdio, `BYWARD_UPSTREAM_COMMAND=["/bin/a", "x"]`, `BYWARD_UPSTREAM_COMMAND=["/bin/a", "y"]`, false, ""},
		"roles read from another OIDC claim":     {oidc, "BYWARD_GATE_ROLES=Admin", "BYWARD_OIDC_ROLES_CLAIM=other_roles", true, ""},
		"groups read from another OIDC claim":    {oidc, "BYWARD_GATE_GROUPS=staff", "BYWARD_OIDC_GROUPS_CLAIM=other_groups", true, ""},
		"a group added to the gate":              {entra, "BYWARD_GATE_GROUPS=" + t1, "BYWARD_GATE_GROUPS=" + t1 + "," + t2, true, ""},
		"an app role added to the app gate":      {apps, "BYWARD_APP_ROLES=Reader", "BYWARD_APP_ROLES=Reader,Writer", true, ""},
		"a hosted domain added to the gate":      {google, "BYWARD_GATE_HOSTED_DOMAINS=a.example", "BYWARD_GATE_HOSTED_DOMAINS=a.example,b.example", true, ""},
		"an app client ID added to the gate":     {apps, "BYWARD_APP_CLIENT_IDS=" + t1, "BYWARD_APP_CLIENT_IDS=" + t1 + "," + t2, true, ""},
		"an app client ID removed from the gate": {apps, "BYWARD_APP_CLIENT_IDS=" + t1 + "," + t2, "BYWARD_APP_CLIENT_IDS=" + t1, false, ""},
		// #1059: the sign-in scopes, and what an upstream is sent, compare exactly but in any order.
		"a sign-in scope added": {idp: oidc, from: "BYWARD_OIDC_SCOPES=team", to: "BYWARD_OIDC_SCOPES=team,groups", isNew: true,
			names: `oidc-scopes="groups team"`},
		"a sign-in scope removed":                    {idp: oidc, from: "BYWARD_OIDC_SCOPES=team,groups", to: "BYWARD_OIDC_SCOPES=team", isNew: true, names: `oidc-scopes="team"`},
		"the sign-in scopes reordered":               {oidc, "BYWARD_OIDC_SCOPES=team,groups", "BYWARD_OIDC_SCOPES=groups,team", false, ""},
		"an Entra downstream token's scopes widened": {entra, "BYWARD_OBO_SCOPES=" + oboRead, "BYWARD_OBO_SCOPES=" + oboRead + " " + oboWrite, true, ""},
		"the exchange's scopes widened":              {oidc, "BYWARD_OBO_AUDIENCE=downstream\nBYWARD_OBO_SCOPES=read", "BYWARD_OBO_SCOPES=read write", true, ""},
		"the exchange's scopes reordered":            {oidc, "BYWARD_OBO_AUDIENCE=downstream\nBYWARD_OBO_SCOPES=read write", "BYWARD_OBO_SCOPES=write read", false, ""},
		"the assertion's claims reordered":           {entra, "BYWARD_ASSERTION_CLAIMS=roles,email", "BYWARD_ASSERTION_CLAIMS=email,roles", false, ""},
		// Narrowing what the upstream is sent fails closed too: an upstream may read a claim's absence.
		"a claim taken out of the assertion": {entra, "BYWARD_ASSERTION_CLAIMS=roles,email", "BYWARD_ASSERTION_CLAIMS=roles", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			from, to := strings.Split(tc.from, "\n"), strings.Split(tc.to, "\n")
			before, _, err := Load(nil, append(slices.Clone(tc.idp.env), from...), tc.idp.files)
			if err != nil {
				t.Fatal(err)
			}
			after, _, err := Load(nil, append(append(slices.Clone(tc.idp.env), from...), to...), tc.idp.files)
			if err != nil {
				t.Fatal(err)
			}
			added := permission.Added(before.Access(), after.Access())
			if got := len(added) > 0; got != tc.isNew {
				t.Errorf("new access %v, want %v: %+v", got, tc.isNew, added)
			}
			names := func(g permission.Grant) bool {
				return slices.ContainsFunc(g.Conditions, func(c permission.Condition) bool {
					return c.Kind == permission.CondIdP && slices.ContainsFunc(c.Values, func(v string) bool { return strings.Contains(v, tc.names) })
				})
			}
			if tc.names != "" && !slices.ContainsFunc(added, names) && !slices.ContainsFunc(permission.Removed(before.Access(), after.Access()), names) {
				t.Errorf("no added or removed grant's IdP condition names %q: %+v", tc.names, added)
			}
		})
	}
}

// A grant's target is the upstream as --print-config shows it, so a report kept as a CI baseline
// holds no credential the URL carries.
func TestAGrantsTargetHoldsNoCredentialOfTheUpstreamURL(t *testing.T) {
	const secret = "s3cr3t-value"
	c, _, err := Load(nil, append(slices.Clone(base), "BYWARD_UPSTREAM_URL=http://up:9000/mcp?key="+secret), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range c.Access() {
		if g.Target == "" || strings.Contains(g.Target, secret) {
			t.Fatalf("target %q", g.Target)
		}
	}
}
