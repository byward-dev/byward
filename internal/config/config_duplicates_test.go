package config

import (
	"slices"
	"strings"
	"testing"
)

// Every setting that takes several entries warns once of two entries with one key, by their places and
// the setting as given, never by value: two written alike, and two its check folds to one; entries
// with distinct keys warn nothing (#1104). The walk goes over the registry, so a new multi-entry
// setting fails here until it has a row, and its row shows that it warns: by its duplicates
// (checkDuplicates refuses a setting without them at init). The rows' environments follow the
// list-of-none walk's (parsers_test.go); here every row is also visited, so the walk never passes
// for a setting that left the lists.
func TestEveryMultiEntrySettingWarnsOfTwoEntriesWithOneKey(t *testing.T) {
	const a1, a2, b1 = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-0000000000a2", "00000000-0000-0000-0000-0000000000b1"
	oidc, google, cimd, apps := slices.Clone(oidcBase), googleEnv(), append(slices.Clone(base), "BYWARD_CIMD=true"), append(slices.Clone(base), "BYWARD_APP_TOKENS=entra")
	rows := map[string]struct {
		env            []string
		files          readFileFunc
		same, distinct string // two entries with one key, as the setting's check folds it; two with two
	}{
		"upstream-strip-headers": {base, baseFiles, "X-Base-Url,x_base_url", "X-Base-Url,X-Base-Path"},
		"stdio-isolation-paths":  {stdioBase(stdioCommand, "BYWARD_STDIO_ISOLATION=on"), baseFiles, "/opt/a,/opt/a:rw", "/opt/a,/opt/b:rw"},
		"allowed-origins":        {base, baseFiles, "https://a.example,https://A.example", "https://a.example,https://b.example"},
		"allowed-hosts":          {base, baseFiles, "a.example,A.example", "a.example,b.example"},
		"trusted-proxies":        {base, baseFiles, "10.0.0.1,10.0.0.1/32", "10.0.0.1,10.0.0.0/8"},
		"oauth-rate-limits":      {base, baseFiles, "token=5, token =6", "token=5,authorize=6"},
		"audit-mcp-methods":      {base, baseFiles, "tools/call,tools/call", "tools/call,Tools/call"},
		"oidc-scopes":            {oidc, oidcFiles, "offline_access,offline_access", "offline_access,Offline_access"},
		"assertion-claims":       {base, baseFiles, "roles,ROLES", "roles,groups"},
		"gate-tenants":           {base, baseFiles, a1 + "," + strings.ToUpper(a1), a1 + "," + a2},
		"gate-roles":             {base, baseFiles, "Admin,Admin", "Admin,admin"},
		"gate-groups":            {base, baseFiles, b1 + "," + strings.ToUpper(b1), a1 + "," + b1},
		"gate-email-domains":     {oidc, oidcFiles, "example.com,EXAMPLE.com", "example.com,example.org"},
		"gate-hosted-domains":    {google, oidcFiles, "example.com,EXAMPLE.com", "example.com,example.org"},
		"client-denylist":        {base, baseFiles, "deny.example,DENY.example", "deny.example,other.example"},
		"cimd-trusted-hosts":     {cimd, baseFiles, "a.example,A.example", "a.example,b.example"},
		"cimd-allowed-hosts":     {cimd, baseFiles, "a.example,A.example", "a.example,b.example"},
		"app-roles":              {apps, baseFiles, "Read,Read", "Read,read"},
		"app-client-ids":         {append(slices.Clone(apps), "BYWARD_APP_ROLES=Read"), baseFiles, a1 + "," + strings.ToUpper(a1), a1 + "," + a2},
		"obo-scopes":             {base, baseFiles, "https://graph.microsoft.com/User.Read https://graph.microsoft.com/User.Read", "https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Read"},
	}
	visited := 0
	for _, s := range registry {
		sep, multi := jsonListSeparator(s)
		if !multi {
			continue
		}
		visited++
		t.Run(s.Name, func(t *testing.T) {
			row, ok := rows[s.Name]
			if !ok {
				t.Fatalf("%s takes several entries: add a row with two entries of one key and two of two", s.Name)
			}
			first, _, _ := strings.Cut(row.distinct, sep)
			for _, tc := range []struct {
				value string
				warns bool
			}{{first + sep + first, true}, {row.same, true}, {row.distinct, false}} {
				c, _, err := Load(nil, append(slices.Clone(row.env), s.Env()+"="+tc.value), row.files)
				if err != nil {
					t.Fatalf("%s=%s: %v", s.Env(), tc.value, err)
				}
				var got []ListWarning
				for _, w := range append(slices.Clone(c.ListWarnings), c.DenylistWarnings(strings.ToLower)...) {
					if w.Setting == s.Env() {
						got = append(got, w)
					}
				}
				// What an entry is, and what its key folds, are each list's own; the walk pins the rest.
				warned := len(got) == 1 && strings.HasPrefix(got[0].Message, "entries 1 and 2 of 2 name the same ") && got[0].Fix == "remove one of them"
				if warned != tc.warns || len(got) > 1 {
					t.Errorf("%s=%s warns %+v; want one warning that entries 1 and 2 of 2 name the same one: %v", s.Env(), tc.value, got, tc.warns)
				}
			}
		})
	}
	if visited != len(rows) {
		t.Errorf("the walk visited %d multi-entry settings, but there are %d rows: a setting with a row no longer takes several entries", visited, len(rows))
	}
}

// A setting that takes several entries cannot leave out what two of them are the same by, and one that
// takes one value cannot state it: either stops the program at init (#1104).
func TestAMultiEntrySettingWithoutDuplicatesStopsTheProgram(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    Setting
		want string
	}{
		{"a list without duplicates", Setting{Name: "x", shape: listShape}, "config: setting x takes several entries, so it must say what two of them are the same by (duplicates, #1104)"},
		{"a single value with duplicates", Setting{Name: "x", shape: asGivenShape, duplicates: exactly("x")}, "config: setting x takes one value, so it takes no duplicates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if got := recover(); got != tc.want {
					t.Errorf("panic %v, want %q", got, tc.want)
				}
			}()
			checkDuplicates([]Setting{tc.s})
		})
	}
}

// A duplicate warns once for each place it is given, named as the operator gave it (#1104): a flag; a
// direct resource's key, a gateway resource's own and a gateway upstream's in a resources file. The
// proxy's own setting, which every resource's settings hold too, warns once.
func TestADuplicateWarnsOnceWhereItIsGivenNamedAsGiven(t *testing.T) {
	const strip, groups = "entries 1 and 2 of 2 name the same header once folded (case, _ read as -)", "entries 1 and 2 of 2 name the same group once folded (the case of a group object ID)"
	t.Run("by flag", func(t *testing.T) {
		c, err := load(t, []string{"--oauth-rate-limits=token=5,token=6"})
		if err != nil {
			t.Fatal(err)
		}
		want := []ListWarning{{"--oauth-rate-limits", "entries 1 and 2 of 2 name the same endpoint", "remove one of them"}}
		if !slices.Equal(c.ListWarnings, want) {
			t.Errorf("warnings %+v\nwant %+v", c.ListWarnings, want)
		}
	})
	t.Run("in a resources file", func(t *testing.T) {
		c, err := loadResources(t, `{"resources": [
		  {"name": "d", "path": "/direct", "upstream-url": "http://d:9000/mcp", "upstream-strip-headers": ["X-Base-Url", "x_base_url"]},
		  {"name": "g", "path": "/mcp", "gate-groups": ["00000000-0000-0000-0000-0000000000ab", "00000000-0000-0000-0000-0000000000AB"], "upstreams": [
		    {"name": "a", "upstream-url": "http://a:9000/mcp", "upstream-strip-headers": ["X-Tenant", "x-tenant"]},
		    {"name": "b", "upstream-url": "http://b:9000/mcp"}]}]}`, nil, "BYWARD_OAUTH_RATE_LIMITS=token=5,token=6")
		if err != nil {
			t.Fatal(err)
		}
		want := []ListWarning{
			{"BYWARD_OAUTH_RATE_LIMITS", "entries 1 and 2 of 2 name the same endpoint", "remove one of them"},
			{"BYWARD_RESOURCES_FILE: resource d: upstream-strip-headers", strip, "remove one of them"},
			{"BYWARD_RESOURCES_FILE: resource g: gate-groups", groups, "remove one of them"},
			{"BYWARD_RESOURCES_FILE: resource g: upstream a: upstream-strip-headers", strip, "remove one of them"},
		}
		if !slices.Equal(c.ListWarnings, want) {
			t.Errorf("warnings %+v\nwant %+v", c.ListWarnings, want)
		}
	})
}

// A trusted-proxies entry that trusts every client of its address family is accepted, with a warning
// that names it by its place and the range parseProxies read, and what it gives away: the address a
// client is rate-limited by, and the remote_ip logged and audited (#1104). A narrower range, however
// wide, warns nothing.
func TestATrustAllProxyRangeWarnsWithoutBeingRefused(t *testing.T) {
	const gives = "which trusts the X-Forwarded-For of every %s client: any such client chooses the address it is rate-limited by and the remote_ip that is logged and audited"
	warn := func(at, prefix, family string) ListWarning {
		return ListWarning{"BYWARD_TRUSTED_PROXIES", at + " is " + prefix + ", " + strings.Replace(gives, "%s", family, 1), "list only your reverse proxies' addresses or ranges"}
	}
	for _, tc := range []struct {
		value string
		want  []ListWarning
	}{
		{"0.0.0.0/0", []ListWarning{warn("entry 1 of 1", "0.0.0.0/0", "IPv4")}},
		{"::/0", []ListWarning{warn("entry 1 of 1", "::/0", "IPv6")}},
		{"::ffff:0.0.0.0/96", []ListWarning{warn("entry 1 of 1", "0.0.0.0/0", "IPv4")}},
		{"10.0.0.0/8,1.2.3.4/0", []ListWarning{warn("entry 2 of 2", "0.0.0.0/0", "IPv4")}},
		{"0.0.0.0/1,128.0.0.0/1,::/1", nil},
	} {
		t.Run(tc.value, func(t *testing.T) {
			c, err := load(t, nil, "BYWARD_TRUSTED_PROXIES="+tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.ListWarnings, tc.want) {
				t.Errorf("warnings %+v\nwant %+v", c.ListWarnings, tc.want)
			}
		})
	}
}
