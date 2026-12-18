package permission

import (
	"reflect"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/resource"
)

// user is a signed-in user with roles and groups.
func user(roles, groups []string) resource.Identity {
	return resource.Identity{Subject: "tid:oid", PrincipalType: resource.PrincipalUser, Claims: resource.Claims{Roles: roles, Groups: groups}}
}

// pinnedApp is the one client ID the pinned app set admits.
const pinnedApp = "aaaaaaaa-2222-3333-4444-bbbbbbbbbbbb" // letters, so a case change shows

// app is an app-only caller with client ID clientID and app roles.
func app(clientID string, roles ...string) resource.Identity {
	return resource.Identity{Subject: "tid:" + clientID, ClientID: clientID, PrincipalType: resource.PrincipalClient, Claims: resource.Claims{Roles: roles}}
}

// sample is a resource with two upstreams under rules and one without: files allows staff its read
// toolset and admins everything, and its prompts and resources to admins only; mail allows staff
// one tool, and has no prompt or resource rule, so it hides them all. Apps of the app role Robot get
// files' resource; pinned, one client ID with Robot or Builder, also files' list tool.
func sample(t *testing.T, guids bool) *Rules {
	t.Helper()
	r, err := New(Config{
		Callers: map[string]CallerSet{
			"admins":  {Roles: []string{"Admin", "Owner"}},
			"staff":   {Groups: []string{"AB-CD"}},
			"leads":   {Roles: []string{"Lead"}, Groups: []string{"AB-CD"}},
			"apps":    {AppRoles: []string{"Robot"}},
			"pinned":  {AppRoles: []string{"Robot", "Builder"}, AppClientIDs: []string{pinnedApp}},
			"mixed":   {Roles: []string{"Mixer"}, AppRoles: []string{"Robot"}}, // config refuses it (callerSet); Decide must too
			"unnamed": {Roles: []string{"Unused"}},
		},
		Upstreams: map[string]Upstream{
			"files": {Toolsets: map[string][]string{"read": {"list", "get"}},
				Rules: map[Kind][]Rule{
					Tools:     {{Callers: []string{"staff"}, Toolsets: []string{"read"}}, {Callers: []string{"admins"}, Allow: []string{Wildcard}}, {Callers: []string{"leads"}, Allow: []string{"delete"}}, {Callers: []string{"pinned"}, Allow: []string{"list"}}, {Callers: []string{"mixed"}, Allow: []string{"mix"}}},
					Prompts:   {{Callers: []string{"admins"}, Allow: []string{"summary"}}},
					Resources: {{Callers: []string{"apps", "admins"}, Allow: []string{"file:///a"}}},
				}},
			"mail": {Rules: map[Kind][]Rule{Tools: {{Callers: []string{"staff"}, Allow: []string{"send"}}}}},
			"open": {},
		},
		GroupGUIDs: guids,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Deny by default once an upstream has any rule, for all three kinds together; AND across a set's
// kinds, OR within one, the union across rules and sets; an upstream without rules exposes all; no
// identity, or a set's kind left unmatched is denied; the principal type is checked first, so a user
// set never matches an app nor an app set a user (ADR-0036 §4, §7, §24).
func TestDecideAllowsOnlyWhatARuleNamesForTheCallersSet(t *testing.T) {
	r := sample(t, false)
	admin, staff := user([]string{"Admin"}, nil), user(nil, []string{"AB-CD"})
	lead, leadNoGroup := user([]string{"Lead"}, []string{"AB-CD"}), user([]string{"Lead"}, nil)
	for _, tc := range []struct {
		name     string
		id       resource.Identity
		have     bool
		upstream string
		k        Kind
		item     string
		rule     string
		ok       bool
	}{
		{"a toolset's tool, for its set", staff, true, "files", Tools, "get", "files.tools[0]", true},
		{"a tool outside the set's toolset", staff, true, "files", Tools, "delete", Denied, false},
		{"a wildcard rule", admin, true, "files", Tools, "delete", "files.tools[1]", true},
		{"the first of two rules that allow wins", user([]string{"Admin"}, []string{"AB-CD"}), true, "files", Tools, "list", "files.tools[0]", true},
		{"any one value of a kind", user([]string{"Owner"}, nil), true, "files", Tools, "delete", "files.tools[1]", true},
		{"both kinds of a set match", lead, true, "files", Tools, "delete", "files.tools[2]", true},
		{"one kind of a set unmatched", leadNoGroup, true, "files", Tools, "delete", Denied, false},
		{"a prompt by name", admin, true, "files", Prompts, "summary", "files.prompts[0]", true},
		{"a prompt no rule names", admin, true, "files", Prompts, "other", Denied, false},
		{"a resource's URI, by a rule's second set", admin, true, "files", Resources, "file:///a", "files.resources[0]", true},
		{"no rule list of a kind denies it", staff, true, "mail", Prompts, "any", Denied, false},
		{"a resource of an upstream with tools rules only", admin, true, "mail", Resources, "file:///a", Denied, false},
		{"an upstream without rules", staff, true, "open", Tools, "anything", "", true},
		{"an upstream not configured", staff, true, "other", Tools, "anything", "", true},
		{"names are exact and case-sensitive", staff, true, "files", Tools, "Get", Denied, false},
		{"no identity", resource.Identity{}, false, "files", Tools, "get", Denied, false},
		{"a user's claims without an identity", staff, false, "files", Tools, "get", Denied, false},
		{"an app set never matches a user", user([]string{"Robot"}, nil), true, "files", Resources, "file:///a", Denied, false},
		{"an app with a user's role", app(pinnedApp, "Admin"), true, "files", Tools, "get", Denied, false},
		{"an app set by its app role", app("99999999-2222-3333-4444-555555555555", "Robot"), true, "files", Resources, "file:///a", "files.resources[0]", true},
		{"an app without the set's app role", app(pinnedApp, "Reader"), true, "files", Resources, "file:///a", Denied, false},
		{"an app set's role and client ID", app(pinnedApp, "Builder"), true, "files", Tools, "list", "files.tools[3]", true},
		{"an app set's client ID in another case", app(strings.ToUpper(pinnedApp), "Builder"), true, "files", Tools, "list", "files.tools[3]", true},
		{"an app set's role from another client ID", app("99999999-2222-3333-4444-555555555555", "Builder"), true, "files", Tools, "list", Denied, false},
		{"an app set's client ID without its role", app(pinnedApp, "Reader"), true, "files", Tools, "list", Denied, false},
		{"a set mixing app kinds into user kinds never matches an app", app(pinnedApp, "Robot"), true, "files", Tools, "mix", Denied, false},
		{"a set mixing app kinds into user kinds never matches a user", user([]string{"Mixer"}, nil), true, "files", Tools, "mix", Denied, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, ok := r.Decide(tc.id, tc.have, tc.upstream, tc.k, tc.item)
			if rule != tc.rule || ok != tc.ok {
				t.Fatalf("Decide = %q, %v; want %q, %v", rule, ok, tc.rule, tc.ok)
			}
		})
	}
}

// Entra's group object IDs compare case-insensitively, as the access gate compares them; other
// IdPs' groups and every role compare exactly.
func TestGroupsCompareCaseInsensitivelyOnlyForEntra(t *testing.T) {
	lower := user(nil, []string{"ab-cd"})
	if _, ok := sample(t, true).Decide(lower, true, "files", Tools, "get"); !ok {
		t.Error("Entra: a group ID in another case is refused")
	}
	if _, ok := sample(t, false).Decide(lower, true, "files", Tools, "get"); ok {
		t.Error("another IdP: a group in another case is allowed")
	}
	if _, ok := sample(t, true).Decide(user([]string{"admin"}, nil), true, "files", Tools, "get"); ok {
		t.Error("a role in another case is allowed")
	}
	if got := sample(t, true).Keep(resource.Claims{Groups: []string{"ab-cd"}}); !reflect.DeepEqual(got.Groups, []string{"ab-cd"}) {
		t.Errorf("Entra: Keep dropped a group in another case: %v", got.Groups)
	}
}

// Every kind of a caller set narrows it: a set giving a kind the user lacks matches nobody, whatever
// the kind and beside a role the user has (for any kind but roles), since a kind left out of
// matches would widen the set and fail open; an app kind, too, so a set mixing kinds matches no user.
func TestEveryKindOfAUserSetMustMatch(t *testing.T) {
	fields := reflect.TypeFor[CallerSet]()
	for i := range fields.NumField() {
		f := fields.Field(i)
		t.Run(f.Name, func(t *testing.T) {
			s := CallerSet{Roles: []string{"r"}}
			reflect.ValueOf(&s).Elem().Field(i).Set(reflect.ValueOf([]string{"nobody"}))
			r, err := New(Config{Callers: map[string]CallerSet{"s": s}, Upstreams: map[string]Upstream{"u": {Rules: map[Kind][]Rule{Tools: {{Callers: []string{"s"}, Allow: []string{Wildcard}}}}}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := r.Decide(user([]string{"r"}, nil), true, "u", Tools, "x"); ok {
				t.Errorf("a set with %s the user lacks matches the user", f.Name)
			}
		})
	}
}

// Keep is the user's roles and groups that some caller set a rule names gives, in the user's order:
// never a set no rule names, nor any other claim.
func TestKeepIsTheIntersectionWithTheNamedCallerSets(t *testing.T) {
	c := resource.Claims{Roles: []string{"Unused", "Lead", "Reader", "Admin"}, Groups: []string{"X", "AB-CD"}, Email: "a@b.example", Name: "A"}
	want := resource.Claims{Roles: []string{"Lead", "Admin"}, Groups: []string{"AB-CD"}}
	if got := sample(t, false).Keep(c); !reflect.DeepEqual(got, want) {
		t.Fatalf("Keep = %+v, want %+v", got, want)
	}
	var none *Rules
	if got := none.Keep(c); !reflect.DeepEqual(got, resource.Claims{}) || !none.Empty() {
		t.Fatalf("nil rules keep %+v", got)
	}
	if rule, ok := none.Decide(user(nil, nil), true, "files", Tools, "get"); rule != "" || !ok {
		t.Fatalf("nil rules decide %q, %v", rule, ok)
	}
}

// New refuses to compile what it could not decide on, rather than drop it (never fail open).
func TestNewRefusesARuleItCannotDecide(t *testing.T) {
	sets := map[string]CallerSet{"a": {Roles: []string{"r"}}}
	for _, tc := range []struct {
		name string
		u    Upstream
		want string
	}{
		{"an undefined caller set", Upstream{Rules: map[Kind][]Rule{Tools: {{Callers: []string{"b"}, Allow: []string{"x"}}}}}, "no caller set b"},
		{"an undefined toolset", Upstream{Rules: map[Kind][]Rule{Tools: {{Callers: []string{"a"}, Toolsets: []string{"t"}}}}}, "no toolset t"},
		{"a toolset in a prompts rule", Upstream{Toolsets: map[string][]string{"t": {"x"}}, Rules: map[Kind][]Rule{Prompts: {{Callers: []string{"a"}, Toolsets: []string{"t"}}}}}, "no toolset t"},
		{"an unknown kind", Upstream{Rules: map[Kind][]Rule{"tool": {{Callers: []string{"a"}, Allow: []string{"x"}}}}}, `unknown kind "tool"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{Callers: sets, Upstreams: map[string]Upstream{"u": tc.u}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New: %v, want %q", err, tc.want)
			}
		})
	}
}

// Exact is each upstream's exactly allowed names by kind, sorted, its toolsets expanded and the
// wildcard left out; none where an upstream has no rule of the kind, or no rules (§24 point 6).
func TestExactIsEachUpstreamsExactlyAllowedNamesByKind(t *testing.T) {
	r := sample(t, false)
	for _, c := range []struct {
		upstream string
		kind     Kind
		want     []string
	}{
		{"files", Tools, []string{"delete", "get", "list", "mix"}}, // list twice (staff's toolset, pinned): once
		{"files", Prompts, []string{"summary"}},
		{"files", Resources, []string{"file:///a"}},
		{"mail", Tools, []string{"send"}},
		{"mail", Prompts, nil},
		{"open", Tools, nil},
		{"absent", Tools, nil},
	} {
		if got := r.Exact(c.upstream, c.kind); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Exact(%s, %s) = %q, want %q", c.upstream, c.kind, got, c.want)
		}
	}
	if got := (*Rules)(nil).Exact("files", Tools); got != nil {
		t.Errorf("nil rules: %q, want none", got)
	}
	twice, err := New(Config{Callers: map[string]CallerSet{"a": {Roles: []string{"R"}}}, Upstreams: map[string]Upstream{"u": {Rules: map[Kind][]Rule{
		Tools:   {{Callers: []string{"a"}, Allow: []string{"y", "x"}}, {Callers: []string{"a"}, Allow: []string{"x"}}},
		Prompts: {{Callers: []string{"a"}, Allow: []string{Wildcard}}},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := twice.Exact("u", Tools); !reflect.DeepEqual(got, []string{"x", "y"}) {
		t.Errorf("a name two rules allow: %q, want it once", got)
	}
	if got := twice.Exact("u", Prompts); got != nil {
		t.Errorf("a kind only the wildcard allows: %q, want none", got)
	}
}

// An upstream is reached by a caller some rule of any kind gives at least one name of it, or by
// every caller when it has no rules: from the rules alone, the same on every replica (ADR-0036 §23 as
// amended, the resource's instructions).
func TestReachesIsWhetherARuleGivesTheCallerAnyNameOfTheUpstream(t *testing.T) {
	r := sample(t, false)
	empty, err := New(Config{Callers: map[string]CallerSet{"staff": {Groups: []string{"AB-CD"}}},
		Upstreams: map[string]Upstream{"bare": {Toolsets: map[string][]string{"none": {}},
			Rules: map[Kind][]Rule{Tools: {{Callers: []string{"staff"}, Toolsets: []string{"none"}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	// readers are named only by a prompts rule of docs and a resources rule of drive: no tools rule
	// gives them a name, so only those kinds can reach them.
	kinds, err := New(Config{Callers: map[string]CallerSet{"staff": {Groups: []string{"AB-CD"}}, "readers": {Roles: []string{"Reader"}}},
		Upstreams: map[string]Upstream{
			"docs":  {Rules: map[Kind][]Rule{Tools: {{Callers: []string{"staff"}, Allow: []string{"x"}}}, Prompts: {{Callers: []string{"readers"}, Allow: []string{"p"}}}}},
			"drive": {Rules: map[Kind][]Rule{Tools: {{Callers: []string{"staff"}, Allow: []string{"x"}}}, Resources: {{Callers: []string{"readers"}, Allow: []string{"file:///a"}}}}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	reader := user([]string{"Reader"}, nil)
	admin, staff := user([]string{"Admin"}, nil), user(nil, []string{"AB-CD"})
	adminApp := resource.Identity{Subject: "app", PrincipalType: resource.PrincipalClient, Claims: resource.Claims{Roles: []string{"Admin"}}}
	for _, tc := range []struct {
		name     string
		r        *Rules
		id       resource.Identity
		have     bool
		upstream string
		want     bool
	}{
		{"a tools rule's set", r, staff, true, "files", true},
		{"a prompts rule's set only", kinds, reader, true, "docs", true},
		{"a resources rule's set only", kinds, reader, true, "drive", true},
		{"no rule names the set", r, admin, true, "mail", false},
		{"the set a rule names", r, staff, true, "mail", true},
		{"an upstream without rules", r, user(nil, nil), true, "open", true},
		{"an upstream with no permissions at all", r, user(nil, nil), true, "other", true},
		{"no identity, under rules", r, resource.Identity{}, false, "files", false},
		{"no identity, without rules", r, resource.Identity{}, false, "open", true},
		{"an app, under rules", r, adminApp, true, "files", false},
		{"an app set a rule names", r, app("c1", "Robot"), true, "files", true}, // files' resources rule names apps
		{"no rules anywhere", nil, user(nil, nil), true, "files", true},
		{"a rule that gives no name", empty, staff, true, "bare", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.Reaches(tc.id, tc.have, tc.upstream); got != tc.want {
				t.Errorf("Reaches = %v, want %v", got, tc.want)
			}
		})
	}
}
