package gate

import (
	"slices"
	"strings"
	"testing"
)

const groupA = "6f1c0b9e-1a2b-4c3d-8e9f-0a1b2c3d4e5f"

func entraSets(t *testing.T, sets map[string]CallerRules) *CallerSets {
	t.Helper()
	cs, err := NewCallerSets(sets, Options{IdP: Entra})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestACallerSetThatMixesKindsOrNamesNobodyRefusesStartup(t *testing.T) {
	for name, tc := range map[string]struct {
		set  CallerRules
		want string
	}{
		"user and app kinds":  {CallerRules{Roles: []string{"Finance.User"}, AppRoles: []string{"Reports.Read"}}, "split it into two caller sets"},
		"groups and app ids":  {CallerRules{Groups: []string{groupA}, AppClientIDs: []string{groupA}}, "split it into two caller sets"},
		"no kind":             {CallerRules{}, "names no caller"},
		"an empty kind":       {CallerRules{Roles: []string{}}, "roles: an empty list matches nobody"},
		"an empty app kind":   {CallerRules{AppRoles: []string{"R"}, AppClientIDs: []string{}}, "app-client-ids: an empty list"},
		"a group not a GUID":  {CallerRules{Groups: []string{"finance"}}, "groups: an entry is not a GUID"},
		"an app id not GUID":  {CallerRules{AppRoles: []string{"R"}, AppClientIDs: []string{"reports"}}, "app-client-ids: an entry is not a GUID"},
		"a control character": {CallerRules{Roles: []string{"a\nb"}}, "roles: an entry is not a valid name"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewCallerSets(map[string]CallerRules{"finance": tc.set}, Options{IdP: Entra})
			if err == nil || !strings.Contains(err.Error(), "caller set finance: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one naming the set and %q", err, tc.want)
			}
		})
	}
}

func TestARuleThatReferencesWhatIsNotDefinedOrAllowsNothingRefusesStartup(t *testing.T) {
	cs := entraSets(t, map[string]CallerRules{"users": {Roles: []string{"U"}}})
	for name, tc := range map[string]struct {
		rules UpstreamRules
		want  string
	}{
		"a dangling caller set": {UpstreamRules{Tools: []Rule{{Callers: []string{"admins"}, Allow: []string{"*"}}}}, "tools rule 1: callers: admins is not a caller set"},
		"a dangling toolset":    {UpstreamRules{Tools: []Rule{{Callers: []string{"users"}, Toolsets: []string{"read"}}}}, "toolsets: read is not a toolset"},
		"an empty toolset":      {UpstreamRules{Tools: []Rule{{Callers: []string{"users"}, Toolsets: []string{"read"}}}, Toolsets: map[string][]string{"read": {}}}, "toolset read: an empty toolset"},
		"no callers":            {UpstreamRules{Prompts: []Rule{{Allow: []string{"*"}}}}, "prompts rule 1: callers: name at least one"},
		"nothing allowed":       {UpstreamRules{Resources: []Rule{{Callers: []string{"users"}}}}, "resources rule 1: give allow or toolsets"},
		"a prompts toolset":     {UpstreamRules{Prompts: []Rule{{Callers: []string{"users"}, Toolsets: []string{"read"}}}, Toolsets: map[string][]string{"read": {"a"}}}, "only a tools rule may use toolsets"},
		"toolsets with no rule": {UpstreamRules{Toolsets: map[string][]string{"read": {"a"}}}, "no rule uses them"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cs.Permissions("weather", tc.rules)
			if err == nil || !strings.Contains(err.Error(), "upstream weather: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one naming the upstream and %q", err, tc.want)
			}
		})
	}
}

func TestACallerSetNoRuleUsesIsReportedForAWarning(t *testing.T) {
	cs := entraSets(t, map[string]CallerRules{"users": {Roles: []string{"U"}}, "admins": {Roles: []string{"A"}}, "bots": {AppRoles: []string{"B"}}})
	if _, err := cs.Permissions("weather", UpstreamRules{Tools: []Rule{{Callers: []string{"users"}, Allow: []string{"*"}}}}); err != nil {
		t.Fatal(err)
	}
	if got := cs.Unused(); !slices.Equal(got, []string{"admins", "bots"}) {
		t.Fatalf("Unused = %v, want [admins bots]", got)
	}
}

// The decision table of ADR-0036 §24 point 2, and the principal type checked first.
func TestACallerMayUseANameOnlyWhenARuleNamesAMatchingSetAndTheName(t *testing.T) {
	cs := entraSets(t, map[string]CallerRules{
		"finance":      {Roles: []string{"Finance.User", "Finance.Admin"}},
		"finance-team": {Roles: []string{"Finance.User"}, Groups: []string{groupA}},
		"reports-app":  {AppRoles: []string{"Finance.User"}},
	})
	p, err := cs.Permissions("ledger", UpstreamRules{
		Tools: []Rule{
			{Callers: []string{"finance"}, Allow: []string{"read_balance"}},
			{Callers: []string{"finance-team"}, Toolsets: []string{"write"}},
			{Callers: []string{"reports-app"}, Allow: []string{"*"}},
		},
		Toolsets: map[string][]string{"write": {"post_entry", "void_entry"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	user := Caller{Roles: []string{"Finance.User"}}
	member := Caller{Roles: []string{"Finance.User"}, Groups: []string{strings.ToUpper(groupA)}}
	app := Caller{App: true, Roles: []string{"Finance.User"}}
	for _, tc := range []struct {
		name   string
		caller Caller
		kind   Kind
		tool   string
		want   bool
	}{
		{"a role of the set (OR within a kind)", Caller{Roles: []string{"Finance.Admin"}}, Tools, "read_balance", true},
		{"a name no rule of its sets allows", user, Tools, "post_entry", false},
		{"both kinds of the set (AND across kinds), groups case-insensitive", member, Tools, "post_entry", true},
		{"the union across rules", member, Tools, "read_balance", true},
		{"one kind of two (AND)", Caller{Groups: []string{groupA}}, Tools, "post_entry", false},
		{"group overage: no groups in the token", user, Tools, "void_entry", false},
		{"a user's role never matches an app set", user, Tools, "anything", false},
		{"an app's role never matches a user set", app, Tools, "read_balance", true}, // through its own set's "*"
		{"an app's role never matches a user set, without its own rule", Caller{App: true, Roles: []string{"Finance.Admin"}}, Tools, "read_balance", false},
		{"deny by default: prompts have no rule", member, Prompts, "anything", false},
		{"deny by default: resources have no rule", app, Resources, "anything", false},
		{"no claims", Caller{}, Tools, "read_balance", false},
		{"names are exact", member, Tools, "Post_Entry", false},
	} {
		if got := p.Allows(tc.kind, tc.caller, tc.tool); got != tc.want {
			t.Errorf("%s: Allows(%s, %q) = %v, want %v", tc.name, tc.kind, tc.tool, got, tc.want)
		}
	}
}

func TestAnUpstreamWithNoRulesExposesEverythingToEveryone(t *testing.T) {
	cs := entraSets(t, map[string]CallerRules{"users": {Roles: []string{"U"}}})
	p, err := cs.Permissions("weather", UpstreamRules{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Caller{{}, {App: true}} {
		for _, k := range []Kind{Tools, Prompts, Resources} {
			if !p.Allows(k, c, "anything") {
				t.Errorf("Allows(%s) for %+v = false, want true with no rules (ADR-0036 §4)", k, c)
			}
		}
	}
}

func TestGroupsAreNamesOutsideEntra(t *testing.T) {
	cs, err := NewCallerSets(map[string]CallerRules{"eng": {Groups: []string{"Engineering"}}}, Options{IdP: Generic})
	if err != nil {
		t.Fatal(err)
	}
	p, err := cs.Permissions("x", UpstreamRules{Tools: []Rule{{Callers: []string{"eng"}, Allow: []string{"t"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allows(Tools, Caller{Groups: []string{"Engineering"}}, "t") || p.Allows(Tools, Caller{Groups: []string{"engineering"}}, "t") {
		t.Fatal("a generic IdP's group names compare exactly")
	}
}
