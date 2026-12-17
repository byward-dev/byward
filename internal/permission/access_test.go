package permission

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// grant is a user's grant of tool name at upstream a (http://a:9000/mcp) of resource g, under conds.
func grant(name string, conds ...Condition) Grant {
	return Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: name, Principal: PrincipalUser, Conditions: conds}
}

func cond(kind string, values ...string) Condition { return NewCondition(kind, "test", values, true) }

// A widened grant always counts as new, and a narrowed or equal one never does (ADR-0036 §24 point
// 6): --diff --no-new-access is a gate operators rely on, so every way a configuration can give more
// is a row, and Added must report it.
func TestAWidenedGrantIsAlwaysNewAndANarrowedOneNever(t *testing.T) {
	base := grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin"), cond(CondGroups, "G1", "G2"))
	for name, tc := range map[string]struct {
		baseline, current Grant
		isNew             bool
	}{
		"the same grant":                                 {base, base, false},
		"a role value added (OR wider)":                  {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin", "User"), cond(CondGroups, "G1", "G2")), true},
		"a kind dropped (AND wider)":                     {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin")), true},
		"every condition dropped":                        {base, grant("x"), true},
		"the IdP changed":                                {base, grant("x", cond(CondIdP, "oidc https://other"), cond(CondRoles, "Admin"), cond(CondGroups, "G1", "G2")), true},
		"another name":                                   {base, grant("y", base.Conditions...), true},
		"every name":                                     {base, grant(Wildcard, base.Conditions...), true},
		"another upstream":                               {base, Grant{Resource: "g", Upstream: "b", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalUser, Conditions: base.Conditions}, true},
		"another resource":                               {base, Grant{Resource: "h", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalUser, Conditions: base.Conditions}, true},
		"another kind":                                   {base, Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Prompts, Name: "x", Principal: PrincipalUser, Conditions: base.Conditions}, true},
		"to app-only callers":                            {base, Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalApp, Conditions: base.Conditions}, true},
		"to anyone, where every user had it":             {grant("x"), Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalAnyone}, true},
		"to anyone, authentication off":                  {base, Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalAnyone}, true},
		"an empty list where one was":                    {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin"), Condition{Kind: CondGroups}), true},
		"a group value removed (OR narrower)":            {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin"), cond(CondGroups, "G1")), false},
		"a kind added (AND narrower)":                    {base, grant("x", append(base.Conditions, cond(CondTenants, "T"))...), false},
		"one name where every one was":                   {grant(Wildcard, base.Conditions...), base, false},
		"a user where anyone was":                        {Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalAnyone}, base, false},
		"a group in another case, with Entra":            {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "Admin"), cond(CondGroups, "g1", "G2")), false},
		"a role in another case":                         {base, grant("x", cond(CondIdP, "entra"), cond(CondRoles, "admin"), cond(CondGroups, "G1", "G2")), true},
		"the upstream repointed at another server":       {base, Grant{Resource: "g", Upstream: "a", Target: "http://b:9000/mcp", Kind: Tools, Name: "x", Principal: PrincipalUser, Conditions: base.Conditions}, true},
		"a baseline from before targets, the same grant": {Grant{Resource: "g", Upstream: "a", Kind: Tools, Name: "x", Principal: PrincipalUser, Conditions: base.Conditions}, base, true},
		"no target on either side":                       {Grant{Resource: "g", Upstream: "a", Kind: Tools, Name: "x", Principal: PrincipalUser}, Grant{Resource: "g", Upstream: "a", Kind: Tools, Name: "x", Principal: PrincipalUser}, true},
	} {
		t.Run(name, func(t *testing.T) {
			added := Added([]Grant{tc.baseline}, []Grant{tc.current})
			if got := len(added) == 1; got != tc.isNew {
				t.Errorf("new = %v, want %v", got, tc.isNew)
			}
		})
	}
}

// Two grants that only together cover a new one leave it new: --no-new-access fails closed rather
// than reasoning over unions.
func TestAGrantCoveredOnlyByTwoTogetherIsNew(t *testing.T) {
	baseline := []Grant{grant("x", cond(CondRoles, "A")), grant("x", cond(CondRoles, "B"))}
	if added := Added(baseline, []Grant{grant("x", cond(CondRoles, "A", "B"))}); len(added) != 1 {
		t.Fatalf("added %v, want the grant to A or B", added)
	}
}

// A report of another version, with a key it does not have, or followed by more, is refused, and
// the refusal never quotes the file.
func TestABaselineReportIsReadStrictlyWithoutQuotingIt(t *testing.T) {
	for name, tc := range map[string]struct{ data, want string }{
		"another version":        {`{"version": 2, "access": []}`, "want a report of version 1; got version 2"},
		"no version":             {`{"access": []}`, "want a report of version 1; got version 0"},
		"a stray close after it": {`{"version": 1, "access": []} ]`, "got more after it"},
		"an unknown key":         {`{"version": 1, "access": [], "secret-xyz": 1}`, "a key it does not have"},
		"two reports":            {`{"version": 1, "access": []} {"version": 1, "access": []}`, "got more after it"},
		"not JSON":               {`secret-xyz`, "not valid JSON at byte"},
		"cut short":              {`{"version": 1, "access": [`, "unexpected end of input"},
		"a wrong-type name":      {`{"version": 1, "access": [{"name": 7}]}`, "wrong JSON type at byte"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadReport([]byte(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret-xyz") {
				t.Fatalf("got %v, want %q and no quote", err, tc.want)
			}
		})
	}
	if r, err := ReadReport([]byte(`{"version": 1, "access": [{"resource": "g", "kind": "tools", "name": "*", "principal": "user", "conditions": []}]}`)); err != nil || len(r.Access) != 1 {
		t.Fatalf("a good report: %v %v", r, err)
	}
}

// Covers compares every field of a grant that says where, what or to whom, and none of the others:
// a grant that differs from the baseline's in one such field is not covered, and one that differs
// only in another field is. A field added later must be set down here, so that --no-new-access
// cannot fail open on it.
func TestCoversReadsEveryFieldThatSaysWhereWhatOrToWhom(t *testing.T) {
	base := Grant{Resource: "g", Upstream: "a", Target: "http://a:9000/mcp", Sends: `assertion claims="roles"`, Kind: Tools, Name: "x", Principal: PrincipalUser,
		Conditions: []Condition{cond(CondRoles, "Admin")}, CallerSet: "s", Rule: "a.tools[0]", Toolset: "t"}
	other := func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "-other")
		case reflect.Slice:
			v.Set(reflect.Zero(v.Type()))
		}
	}
	grantFields := map[string]bool{"Resource": true, "Upstream": true, "Target": true, "Sends": true, "Kind": true, "Name": true, "Principal": true,
		"Conditions": true, "CallerSet": false, "Rule": false, "Toolset": false}
	condFields := map[string]bool{"Kind": true, "Values": true, "From": false}
	for typ, fields := range map[reflect.Type]map[string]bool{reflect.TypeFor[Grant](): grantFields, reflect.TypeFor[Condition](): condFields} {
		if typ.NumField() != len(fields) {
			t.Errorf("%s has %d fields; the list here has %d", typ.Name(), typ.NumField(), len(fields))
		}
		for i := range typ.NumField() {
			f := typ.Field(i).Name
			narrows, ok := fields[f]
			if !ok {
				t.Errorf("%s.%s: say whether it narrows a grant, and make Covers read it if so", typ.Name(), f)
				continue
			}
			n := base
			n.Conditions = slices.Clone(base.Conditions)
			if typ == reflect.TypeFor[Grant]() {
				other(reflect.ValueOf(&n).Elem().FieldByName(f))
			} else {
				other(reflect.ValueOf(&n.Conditions[0]).Elem().FieldByName(f))
			}
			if covered := Covers(base, n); covered == narrows {
				t.Errorf("%s.%s changed: covered %v, want %v", typ.Name(), f, covered, !narrows)
			}
		}
	}
}

// Access turns every user kind of a caller set into a condition of the grant, so a grant is never
// wider than Decide (matches reads them all); an app kind matches nobody until #975. A kind added
// later must be set down here, and ruleGrants must read it.
func TestEveryUserKindOfACallerSetIsAConditionOfItsGrants(t *testing.T) {
	kinds := map[string]string{"Roles": CondRoles, "Groups": CondGroups, "AppRoles": "", "AppClientIDs": ""}
	typ := reflect.TypeFor[CallerSet]()
	if typ.NumField() != len(kinds) {
		t.Errorf("CallerSet has %d fields; the list here has %d", typ.NumField(), len(kinds))
	}
	for i := range typ.NumField() {
		if _, ok := kinds[typ.Field(i).Name]; !ok {
			t.Errorf("CallerSet.%s: say which condition its grants carry, and make ruleGrants add it", typ.Field(i).Name)
		}
	}
}

// Every grant carries what its own upstream is sent, from a rule as from an upstream without rules,
// so that telling an upstream more is new access whichever way it is reached (#1059).
func TestEveryGrantCarriesWhatItsUpstreamIsSent(t *testing.T) {
	rules, err := New(Config{Callers: map[string]CallerSet{"s": {Roles: []string{"Admin"}}},
		Upstreams: map[string]Upstream{"a": {Rules: map[Kind][]Rule{Tools: {{Callers: []string{"s"}, Allow: []string{"x"}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	sends := map[string]string{"a": `assertion claims="roles"`, "b": `assertion claims="email"`}
	grants := Access([]Resource{{Name: "g", Upstreams: []string{"a", "b"}, Targets: map[string]string{"a": "http://a:9000/mcp", "b": "http://b:9000/mcp"},
		Sends: sends, Rules: rules, Callers: Callers{Users: true}}})
	ruled, open := 0, 0
	for _, g := range grants {
		if g.Sends != sends[g.Upstream] {
			t.Errorf("a grant of upstream %s (rule %q) sends %q, want %q", g.Upstream, g.Rule, g.Sends, sends[g.Upstream])
		}
		if g.Rule != "" {
			ruled++
		} else {
			open++
		}
	}
	if ruled == 0 || open == 0 {
		t.Fatalf("%d grants from rules and %d without: want both", ruled, open)
	}
}
