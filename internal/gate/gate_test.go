package gate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/idp"
)

const (
	tenant = "aaaaaaaa-1111-4111-8111-111111111111"
	other  = "bbbbbbbb-2222-4222-8222-222222222222"
	group  = "cccccccc-3333-4333-8333-333333333333"
)

func entraOpts() Options { return Options{IdP: Entra, Tenant: tenant} }

func mustGate(t *testing.T, r Rules, o Options) *Gate {
	t.Helper()
	g, _, err := New(r, o)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func entraUser(mod func(*idp.Identity)) idp.Identity {
	id := idp.Identity{Subject: tenant + ":x", Claims: map[string]any{"tid": tenant}}
	if mod != nil {
		mod(&id)
	}
	return id
}

func TestGateAdmitsOnlyUsersMeetingEveryRuleAndNamesTheFailingRule(t *testing.T) {
	for name, tc := range map[string]struct {
		rules Rules
		opts  Options
		id    idp.Identity
		deny  string // "" = allowed
	}{
		"empty single-tenant gate":           {opts: entraOpts(), id: entraUser(nil)},
		"tenant allowed":                     {rules: Rules{Tenants: []string{tenant}}, opts: entraOpts(), id: entraUser(nil)},
		"configured tenant upper case":       {rules: Rules{Tenants: []string{tenant}}, opts: Options{IdP: Entra, Tenant: strings.ToUpper(tenant)}, id: entraUser(nil)},
		"hd upper case":                      {rules: Rules{HostedDomains: []string{"contoso.example"}}, opts: Options{IdP: Google}, id: idp.Identity{Claims: map[string]any{"hd": "Contoso.Example"}}},
		"tenant rule upper case":             {rules: Rules{Tenants: []string{strings.ToUpper(tenant)}}, opts: entraOpts(), id: entraUser(nil)},
		"group rule upper case":              {rules: Rules{Groups: []string{strings.ToUpper(group)}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Groups = []string{group} })},
		"email domain with hyphen and digit": {rules: Rules{EmailDomains: []string{"my-corp365.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@my-corp365.example", EmailVerified: true}},
		"tenant upper case claim":            {rules: Rules{Tenants: []string{tenant}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Claims["tid"] = strings.ToUpper(tenant) })},
		"tenant not allowed":                 {rules: Rules{Tenants: []string{other}}, opts: Options{IdP: Entra, Tenant: "organizations"}, id: entraUser(nil), deny: RuleTenant},
		"tenant claim missing":               {rules: Rules{Tenants: []string{tenant}}, opts: entraOpts(), id: idp.Identity{}, deny: RuleTenant},
		"role present":                       {rules: Rules{Roles: []string{"MCP.User", "MCP.Admin"}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Roles = []string{"MCP.Admin"} })},
		"role missing":                       {rules: Rules{Roles: []string{"MCP.User"}}, opts: entraOpts(), id: entraUser(nil), deny: RuleRole},
		"role is case-sensitive":             {rules: Rules{Roles: []string{"MCP.User"}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Roles = []string{"mcp.user"} }), deny: RuleRole},
		"group present":                      {rules: Rules{Groups: []string{group}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Groups = []string{strings.ToUpper(group)} })},
		"group missing":                      {rules: Rules{Groups: []string{group}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Groups = []string{other} }), deny: RuleGroup},
		"groups overage denies":              {rules: Rules{Groups: []string{group}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Groups = []string{group}; i.GroupsUnavailable = true }), deny: RuleGroupsUnavailable},
		"overage ignored w/o groups":         {rules: Rules{Roles: []string{"R"}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Roles = []string{"R"}; i.GroupsUnavailable = true })},
		"role and group both needed":         {rules: Rules{Roles: []string{"R"}, Groups: []string{group}}, opts: entraOpts(), id: entraUser(func(i *idp.Identity) { i.Roles = []string{"R"} }), deny: RuleGroup},
		"email domain verified":              {rules: Rules{EmailDomains: []string{"Contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@CONTOSO.example", EmailVerified: true}},
		"email domain unverified":            {rules: Rules{EmailDomains: []string{"contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@contoso.example"}, deny: RuleEmailDomain},
		"email subdomain":                    {rules: Rules{EmailDomains: []string{"contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@evil.contoso.example", EmailVerified: true}, deny: RuleEmailDomain},
		"email suffix trick":                 {rules: Rules{EmailDomains: []string{"contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@evilcontoso.example", EmailVerified: true}, deny: RuleEmailDomain},
		"email two at signs":                 {rules: Rules{EmailDomains: []string{"contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{Email: "a@contoso.example@evil.example", EmailVerified: true}, deny: RuleEmailDomain},
		"no email":                           {rules: Rules{EmailDomains: []string{"contoso.example"}}, opts: Options{IdP: Generic}, id: idp.Identity{EmailVerified: true}, deny: RuleEmailDomain},
		"hd matches":                         {rules: Rules{HostedDomains: []string{"contoso.example"}}, opts: Options{IdP: Google}, id: idp.Identity{Claims: map[string]any{"hd": "contoso.example"}}},
		"hd missing":                         {rules: Rules{HostedDomains: []string{"contoso.example"}}, opts: Options{IdP: Google}, id: idp.Identity{Claims: map[string]any{}}, deny: RuleHostedDomain},
		"hd other":                           {rules: Rules{HostedDomains: []string{"contoso.example"}}, opts: Options{IdP: Google}, id: idp.Identity{Claims: map[string]any{"hd": "evil.example"}}, deny: RuleHostedDomain},
		"generic group by name":              {rules: Rules{Groups: []string{"mcp-users"}}, opts: Options{IdP: Generic}, id: idp.Identity{Groups: []string{"mcp-users"}}},
		"generic group name exact":           {rules: Rules{Groups: []string{"mcp-users"}}, opts: Options{IdP: Generic}, id: idp.Identity{Groups: []string{"MCP-users"}}, deny: RuleGroup},
	} {
		t.Run(name, func(t *testing.T) {
			checkDecision(t, mustGate(t, tc.rules, tc.opts).Allow(context.Background(), tc.id), tc.deny)
		})
	}
}

func TestDenialNeverRevealsTheIdentity(t *testing.T) {
	g := mustGate(t, Rules{EmailDomains: []string{"contoso.example"}}, Options{IdP: Generic})
	err := g.Allow(context.Background(), idp.Identity{Email: "secret.person@evil.example", EmailVerified: true})
	if err == nil || strings.Contains(err.Error(), "secret.person") || strings.Contains(err.Error(), "evil") {
		t.Fatalf("err = %v", err)
	}
}

// An invalid gate is refused with the reason, and never with the entry it refused or the IdP it does
// not know: config refuses an entry first, by its place and length (#495), and this is the backstop.
func TestInvalidGateIsRefusedWithTheReason(t *testing.T) {
	for name, tc := range map[string]struct {
		rules Rules
		opts  Options
		want  string
	}{
		"tenant not a GUID":            {Rules{Tenants: []string{"contoso"}}, entraOpts(), "not a GUID"},
		"entra group not a GUID":       {Rules{Groups: []string{"mcp-users"}}, entraOpts(), "not a GUID"},
		"group with a non-hex letter":  {Rules{Groups: []string{"gggggggg-3333-4333-8333-333333333333"}}, entraOpts(), "not a GUID"},
		"tenant with a dash missing":   {Rules{Tenants: []string{"aaaaaaaa11111-4111-8111-111111111111"}}, entraOpts(), "not a GUID"},
		"entra email domains":          {Rules{EmailDomains: []string{"contoso.example"}}, entraOpts(), "not with Entra"},
		"entra hosted domains":         {Rules{HostedDomains: []string{"contoso.example"}}, entraOpts(), "only with Google"},
		"configured tenant excluded":   {Rules{Tenants: []string{other}}, entraOpts(), "nobody could sign in"},
		"tenants without entra":        {Rules{Tenants: []string{tenant}}, Options{IdP: Generic}, "only with Entra"},
		"multi-tenant without tenants": {Rules{Roles: []string{"R"}}, Options{IdP: Entra, Tenant: "organizations"}, "required with a multi-tenant"},
		"hd for generic":               {Rules{HostedDomains: []string{"contoso.example"}}, Options{IdP: Generic}, "only with Google"},
		"domain with @":                {Rules{EmailDomains: []string{"@contoso.example"}}, Options{IdP: Generic}, "not a domain"},
		"wildcard domain":              {Rules{EmailDomains: []string{"*.contoso.example"}}, Options{IdP: Generic}, "not a domain"},
		"leading hyphen":               {Rules{EmailDomains: []string{"-contoso.example"}}, Options{IdP: Generic}, "not a domain"},
		"empty label":                  {Rules{EmailDomains: []string{"a..example"}}, Options{IdP: Generic}, "not a domain"},
		"trailing dot":                 {Rules{EmailDomains: []string{"contoso.example."}}, Options{IdP: Generic}, "not a domain"},
		"trailing hyphen label":        {Rules{EmailDomains: []string{"contoso-.example"}}, Options{IdP: Generic}, "not a domain"},
		"domain over 253":              {Rules{EmailDomains: []string{strings.Repeat(strings.Repeat("a", 63)+".", 4) + "example"}}, Options{IdP: Generic}, "not a domain"},
		"role over 256":                {Rules{Roles: []string{strings.Repeat("a", 257)}}, entraOpts(), "not a valid name"},
		"label over 63":                {Rules{EmailDomains: []string{strings.Repeat("a", 64) + ".example"}}, Options{IdP: Generic}, "not a domain"},
		"google wildcard hd":           {Rules{HostedDomains: []string{"*.contoso.example"}}, Options{IdP: Google}, "not a domain"},
		"bare TLD":                     {Rules{EmailDomains: []string{"example"}}, Options{IdP: Generic}, "not a domain"},
		"empty role":                   {Rules{Roles: []string{""}}, entraOpts(), "not a valid name"},
		"control char role":            {Rules{Roles: []string{"a\nb"}}, entraOpts(), "not a valid name"},
		"unknown IdP":                  {Rules{Roles: []string{"r"}}, Options{IdP: "okta"}, "unknown IdP"},
		"empty multi-tenant":           {Rules{}, Options{IdP: Entra, Tenant: "organizations"}, "required with a multi-tenant"},
		"empty google":                 {Rules{}, Options{IdP: Google}, FieldAllowEmpty + ": the gate is empty"},
		"empty generic":                {Rules{}, Options{IdP: Generic}, FieldAllowEmpty + ": the gate is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := New(tc.rules, tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			r := tc.rules
			for _, e := range slices.Concat(r.Tenants, r.Roles, r.Groups, r.EmailDomains, r.HostedDomains, []string{tc.opts.IdP}) {
				if len(e) >= 4 && e != Entra && e != Google && e != Generic && strings.Contains(err.Error(), e) {
					t.Errorf("err = %v, shows %q, which the rules or options gave", err, e)
				}
			}
		})
	}
}

// An empty proxy gate warns who can sign in, once for each resource it is the whole gate of: with a
// resources file, a resource that adds rules of its own is narrowed and gets no warning (ADR-0035 §6).
func TestOnlyAnEmptyGateWarnsWhoCanSignIn(t *testing.T) {
	narrowed, open := Resource{Name: "a", Narrowed: true}, Resource{Name: "b"}
	for name, tc := range map[string]struct {
		rules Rules
		opts  Options
		want  []string // each warning, in order; none for nil
	}{
		"single-tenant Entra":            {opts: entraOpts(), want: []string{"access gate is empty: all users of tenant " + tenant + " can sign in, guests too"}},
		"google with allow-empty":        {opts: Options{IdP: Google, AllowEmpty: true}, want: []string{"access gate is empty and allowed explicitly: anyone who can sign in at the IdP can use the proxy"}},
		"single-tenant with allow-empty": {opts: Options{IdP: Entra, Tenant: tenant, AllowEmpty: true}, want: []string{"all users of tenant " + tenant}},
		"non-empty gate":                 {rules: Rules{Roles: []string{"R"}}, opts: entraOpts()},
		"every resource narrowed":        {opts: Options{IdP: Entra, Tenant: tenant, Resources: []Resource{narrowed, narrowed}}},
		"one resource open": {opts: Options{IdP: Entra, Tenant: tenant, Resources: []Resource{narrowed, open, {Name: "c"}}},
			want: []string{"access gate is empty at resource b: all users of tenant " + tenant, "access gate is empty at resource c: all users of tenant " + tenant}},
		"google, one resource open, allow-empty": {opts: Options{IdP: Google, AllowEmpty: true, Resources: []Resource{narrowed, open}},
			want: []string{"access gate is empty at resource b and allowed explicitly: anyone who can sign in at the IdP can use it"}},
		"google, every resource narrowed, allow-empty": {opts: Options{IdP: Google, AllowEmpty: true, Resources: []Resource{narrowed}}},
		"a proxy gate with resources":                  {rules: Rules{Roles: []string{"R"}}, opts: Options{IdP: Entra, Tenant: tenant, Resources: []Resource{open}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, warnings, err := New(tc.rules, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(warnings) != len(tc.want) {
				t.Fatalf("warnings %q, want %q", warnings, tc.want)
			}
			for i, w := range tc.want {
				if !strings.Contains(warnings[i], w) {
					t.Errorf("warning %d: %q, want %q", i, warnings[i], w)
				}
			}
		})
	}
}

// A Google or generic OIDC IdP refuses an empty gate without allow-empty only where it is the whole
// gate: the flat settings, or the resources that add no rules of their own, which the refusal names.
func TestAnEmptyGateIsRefusedOnlyWhereItIsTheWholeGate(t *testing.T) {
	narrowed := Resource{Name: "a", Narrowed: true}
	for name, tc := range map[string]struct {
		resources []Resource
		refusal   string // "" = starts
	}{
		"flat settings":           {refusal: "allow empty: the gate is empty for a Google or generic OIDC IdP"},
		"every resource narrowed": {resources: []Resource{narrowed, {Name: "c", Narrowed: true}}},
		"some resources open":     {resources: []Resource{narrowed, {Name: "b"}, {Name: "c"}}, refusal: "the gate is empty at resource b, resource c for a Google"},
	} {
		t.Run(name, func(t *testing.T) {
			g, _, err := New(Rules{}, Options{IdP: Generic, Resources: tc.resources})
			if tc.refusal == "" {
				if err != nil || g == nil {
					t.Fatalf("New: %v, want a gate", err)
				}
				return
			}
			var fe *FieldError
			if !errors.As(err, &fe) || fe.Field != FieldAllowEmpty || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("New: %v, want a refusal by %s with %q", err, FieldAllowEmpty, tc.refusal)
			}
		})
	}
}

// checkDecision asserts that err allows (deny == "") or is a denial by the rule deny.
func checkDecision(t *testing.T, err error, deny string) {
	t.Helper()
	if deny == "" {
		if err != nil {
			t.Fatalf("denied: %v", err)
		}
		return
	}
	var d *Denied
	if !errors.As(err, &d) || d.Rule != deny || d.DeniedRule() != deny {
		t.Fatalf("err = %v, want denial by %s", err, deny)
	}
}

func TestInvalidRulesNameTheirList(t *testing.T) {
	_, _, err := New(Rules{Tenants: []string{"x"}, Groups: []string{"y"}, EmailDomains: []string{"contoso.example"}}, entraOpts())
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("err = %v, want joined field errors", err)
	}
	var fields []string
	for _, e := range joined.Unwrap() {
		var fe *FieldError
		if errors.As(e, &fe) {
			fields = append(fields, fe.Field)
		}
	}
	if strings.Join(fields, ",") != FieldTenants+","+FieldGroups+","+FieldEmailDomains {
		t.Fatalf("fields = %v (err %v)", fields, err)
	}
}

// A resource's gate (ADR-0035 §6) narrows the proxy's: a user must pass both, the proxy's first, so a
// refusal names the proxy's rule when both refuse. An empty resource gate is none, and the proxy's
// gate is not changed by And.
func TestAResourcesGateNarrowsTheProxysAndNeverWidensIt(t *testing.T) {
	global := mustGate(t, Rules{Roles: []string{"MCP.User"}}, entraOpts())
	own, err := NewResource(Rules{Roles: []string{"MCP.Admin"}}, entraOpts())
	if err != nil {
		t.Fatal(err)
	}
	both := global.And(own)
	for name, tc := range map[string]struct {
		roles []string
		want  string // the denied rule, "" for admitted
	}{
		"both roles":          {[]string{"MCP.User", "MCP.Admin"}, ""},
		"the proxy's only":    {[]string{"MCP.User"}, RuleRole},
		"the resource's only": {[]string{"MCP.Admin"}, RuleRole},
		"neither":             {nil, RuleRole},
	} {
		t.Run(name, func(t *testing.T) {
			err := both.Allow(context.Background(), entraUser(func(id *idp.Identity) { id.Roles = tc.roles }))
			var d *Denied
			if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &d) || d.Rule != tc.want) {
				t.Fatalf("got %v, want denied by %q (none when empty)", err, tc.want)
			}
		})
	}
	if err := global.Allow(context.Background(), entraUser(func(id *idp.Identity) { id.Roles = []string{"MCP.User"} })); err != nil {
		t.Errorf("And changed the proxy's gate: %v", err)
	}
	if empty, err := NewResource(Rules{}, entraOpts()); empty != nil || err != nil || global.And(empty) != global {
		t.Errorf("an empty resource gate: %v, %v; want none, and And to keep the proxy's gate", empty, err)
	}
	// A rule kind the proxy's gate does not use narrows too: a resource's tenant rule refuses another
	// tenant the proxy's empty gate admits.
	open := mustGate(t, Rules{}, entraOpts())
	tenants, err := NewResource(Rules{Tenants: []string{tenant}}, entraOpts())
	if err != nil {
		t.Fatal(err)
	}
	var d *Denied
	if err := open.And(tenants).Allow(context.Background(), entraUser(func(id *idp.Identity) { id.Claims["tid"] = other })); !errors.As(err, &d) || d.Rule != RuleTenant {
		t.Errorf("another tenant at a resource naming one: %v, want denied by the tenant rule", err)
	}
	// The proxy's gate decides first: a user failing both is denied by the proxy's rule.
	if err := global.And(tenants).Allow(context.Background(), entraUser(func(id *idp.Identity) { id.Claims["tid"] = other; id.Roles = nil })); !errors.As(err, &d) || d.Rule != RuleRole {
		t.Errorf("a user failing the proxy's role and the resource's tenant: %v, want denied by the role rule", err)
	}
	// A gate narrowed twice keeps both narrowings.
	twice := both.And(tenants)
	for name, tc := range map[string]struct {
		mod  func(*idp.Identity)
		rule string
	}{
		"without the resource's role": {func(id *idp.Identity) { id.Roles = []string{"MCP.User"} }, RuleRole},
		"from another tenant":         {func(id *idp.Identity) { id.Roles = []string{"MCP.User", "MCP.Admin"}; id.Claims["tid"] = other }, RuleTenant},
	} {
		if err := twice.Allow(context.Background(), entraUser(tc.mod)); !errors.As(err, &d) || d.Rule != tc.rule {
			t.Errorf("narrowed twice, a user %s: %v, want denied by the %s rule", name, err, tc.rule)
		}
	}
	if err := twice.Allow(context.Background(), entraUser(func(id *idp.Identity) { id.Roles = []string{"MCP.User", "MCP.Admin"} })); err != nil {
		t.Errorf("narrowed twice, a user passing all three: %v, want admitted", err)
	}
}

// A multi-tenant app's gate with no tenants and another invalid list is refused for both, so the
// operator fixes them in one go.
func TestAMultiTenantGateWithoutTenantsNamesEveryOtherFaultToo(t *testing.T) {
	_, _, err := New(Rules{Roles: []string{""}}, Options{IdP: Entra, Tenant: "organizations"})
	if err == nil || !strings.Contains(err.Error(), "required with a multi-tenant") || !strings.Contains(err.Error(), "not a valid name") {
		t.Fatalf("got %v, want both the tenants and the role refused", err)
	}
}

// A resource's rules are checked for the IdP as the proxy's are, but need no opt-in when empty and
// no tenants with a multi-tenant app: the proxy's gate has those.
func TestAResourcesRulesAreCheckedForTheIdP(t *testing.T) {
	for name, tc := range map[string]struct {
		r    Rules
		o    Options
		want string // "" for accepted
	}{
		"email domains with Entra":   {Rules{EmailDomains: []string{"example.com"}}, entraOpts(), FieldEmailDomains},
		"hosted domains with Entra":  {Rules{HostedDomains: []string{"example.com"}}, entraOpts(), FieldHostedDomains},
		"another tenant only":        {Rules{Tenants: []string{other}}, entraOpts(), FieldTenants},
		"tenants with Google":        {Rules{Tenants: []string{tenant}}, Options{IdP: Google}, FieldTenants},
		"roles, multi-tenant Entra":  {Rules{Roles: []string{"MCP.Admin"}}, Options{IdP: Entra, Tenant: organizations}, ""},
		"empty, generic, no opt-in":  {Rules{}, Options{IdP: Generic}, ""},
		"hosted domains with Google": {Rules{HostedDomains: []string{"example.com"}}, Options{IdP: Google}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewResource(tc.r, tc.o)
			var fe *FieldError
			if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &fe) || fe.Field != tc.want) {
				t.Fatalf("got %v, want a refusal of %q (none when empty)", err, tc.want)
			}
		})
	}
}

// A claim's domain, in lower case, is two or more labels of letters, digits and hyphens, no hyphen
// at either end, each at most 63 characters and at most 253 in all: no @, wildcard, underscore,
// capital or empty label.
func TestValidDomainTakesHostNamesOfTwoOrMoreLabels(t *testing.T) {
	for d, want := range map[string]bool{
		"example.com":                        true,
		"a.b.c.example":                      true,
		"xn--bcher-kva.example":              true,
		"a-b.example":                        true,
		strings.Repeat("a", 63) + ".example": true,
		strings.Repeat("a.", 126) + "a":      true, // 253 characters
		strings.Repeat("a.", 126) + "ab":     false,
		strings.Repeat("a", 64) + ".example": false,
		"EXAMPLE.com":                        false, // config lowers the case first
		"example":                            false,
		".example.com":                       false,
		"example.com.":                       false,
		"a..b":                               false,
		"-a.example":                         false,
		"a-.example":                         false,
		"*.example.com":                      false,
		"a_b.example":                        false,
		"user@example.com":                   false,
		"":                                   false,
	} {
		if got := ValidDomain(d); got != want {
			t.Errorf("ValidDomain(%q) = %v, want %v", d, got, want)
		}
	}
}
