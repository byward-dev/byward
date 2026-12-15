package permission

import (
	"reflect"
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
// a field added later must be read by Covers, or set down here as one that says only why, so that
// --no-new-access cannot fail open on it.
func TestCoversReadsEveryFieldThatSaysWhereWhatOrToWhom(t *testing.T) {
	for typ, fields := range map[reflect.Type]map[string]bool{
		reflect.TypeFor[Grant](): {"Resource": true, "Upstream": true, "Target": true, "Kind": true, "Name": true, "Principal": true,
			"Conditions": true, "CallerSet": false, "Rule": false, "Toolset": false},
		reflect.TypeFor[Condition](): {"Kind": true, "Values": true, "From": false},
	} {
		for i := range typ.NumField() {
			if _, ok := fields[typ.Field(i).Name]; !ok {
				t.Errorf("%s.%s: Covers does not say whether it narrows a grant", typ.Name(), typ.Field(i).Name)
			}
		}
		if typ.NumField() != len(fields) {
			t.Errorf("%s has %d fields; the list here has %d", typ.Name(), typ.NumField(), len(fields))
		}
	}
}
