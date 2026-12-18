package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// gatewayFile is a resources file with one gateway resource of two HTTP upstreams, each with its own
// URL, credential, assertion header and claims, beside a direct resource.
const gatewayFile = `{"resources": [
  {"name": "tools", "path": "/mcp", "scope": "tools", "resource-name": "Tools", "gate-roles": ["Tools.User"],
   "upstreams": [
     {"name": "weather", "upstream-url": "http://weather:9000/mcp", "upstream-credential-file": "weather.key",
      "upstream-credential-header": "X-Api-Key", "assertion-header": "X-Weather-Identity", "assertion-claims": ["roles"]},
     {"name": "files-2", "upstream-url": "http://files:9000/mcp", "assertion-claims": ["email"]}
   ]},
  {"name": "mail", "path": "/mail", "upstream-url": "http://mail:9000/mcp"}
]}`

func TestAGatewayResourceReadsEachUpstreamWithItsOwnKeysAndTheResourceOnce(t *testing.T) {
	c, err := loadResources(t, gatewayFile, map[string]string{"/etc/byward/weather.key": "k3y\n"})
	if err != nil {
		t.Fatal(err)
	}
	g := &c.Resources[0]
	if !g.IsGateway() || c.Resources[1].IsGateway() || g.Scope != "tools" || g.ResourceName != "Tools" || !slices.Equal(g.Gate.Roles, []string{"Tools.User"}) {
		t.Fatalf("gateway %v, direct %v, scope %q, name %q, gate %v", g.IsGateway(), c.Resources[1].IsGateway(), g.Scope, g.ResourceName, g.Gate.Roles)
	}
	var got []string
	for r, u := range c.Upstreams() {
		got = append(got, r.Name+"/"+u.Label()+"/"+u.URL.Host+"/"+u.AssertionHeader+"/"+strings.Join(u.AssertionClaims, ",")+"/"+u.Credential)
	}
	want := []string{
		"tools/resource tools, upstream weather/weather:9000/X-Weather-Identity/roles/k3y",
		"tools/resource tools, upstream files-2/files:9000/Authorization/email/",
		"mail/resource mail/mail:9000/Authorization/roles/",
	}
	if !slices.Equal(got, want) {
		t.Errorf("upstreams =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Each upstream's settings are named as the file gives them, by the resource and the upstream.
	if got := c.ValuesOfUpstream(&g.Gateway[0]).Named("assertion-header"); got != "BYWARD_RESOURCES_FILE: resource tools: upstream weather: assertion-header" {
		t.Errorf("named %q", got)
	}
	if got := c.ValuesOfUpstream(&g.Gateway[1]).Named("assertion-header"); got != "BYWARD_RESOURCES_FILE: resource tools: upstream files-2: assertion-header" {
		t.Errorf("a default named %q", got)
	}
	if files := c.SecretFiles(); !slices.ContainsFunc(files, func(f SecretFile) bool {
		return f.Path == "/etc/byward/weather.key" && f.From == "BYWARD_RESOURCES_FILE: resource tools: upstream weather: upstream-credential-file"
	}) {
		t.Errorf("secret files %+v", files)
	}
}

// A gateway resource's key is read at its level only (#955): a resource's key on an upstream, or an
// upstream's key on the resource, is refused, never read as the other's. The walk covers every key.
func TestEveryKeyGivenAtTheOtherLevelOfAGatewayResourceIsRefused(t *testing.T) {
	for _, s := range registry {
		if !s.resourceKey() {
			continue
		}
		key := s.ResourceKey()
		t.Run(key, func(t *testing.T) {
			var file, res string
			if s.level() == levelResource {
				file = fmt.Sprintf(`{"resources": [{"name": "g", "path": "/g", "upstreams": [{"name": "a", "upstream-url": "http://a/mcp", %q: "x"}]}]}`, key)
				res = "is the resource's key, not an upstream's"
			} else {
				file = fmt.Sprintf(`{"resources": [{"name": "g", "path": "/g", %q: "x", "upstreams": [{"name": "a", "upstream-url": "http://a/mcp"}]}]}`, key)
				res = "is an upstream's key"
			}
			_, err := loadResources(t, file, nil)
			if err == nil || !strings.Contains(err.Error(), key+" "+res) {
				t.Errorf("%s at the other level (%s): %v", key, s.level(), err)
			}
		})
	}
}

// --print-config and the startup lines show every key of a gateway resource once where it is given:
// a resource's on the resource, and an upstream's on each upstream, so an operator can check what
// each upstream gets (ADR-0036 §1). A walk: a key added at either level is shown at it.
func TestEveryKeyOfAGatewayResourceIsShownOnceAtItsLevel(t *testing.T) {
	cfg, err := loadResources(t, `{"resources": [{"name": "g", "path": "/g", "upstreams": [{"name": "a", "upstream-url": "http://a/mcp"}, {"name": "b", "upstream-url": "http://b/mcp"}]}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	shown := map[string]int{}
	for _, s := range cfg.Shown() {
		shown[s.Name]++
	}
	prefix := cfg.Values.NameAsGiven("resources-file") + ": resource g: "
	for _, s := range registry {
		if !s.resourceKey() {
			continue
		}
		wants := []string{prefix + s.ResourceKey()}
		if s.level() == levelUpstream {
			wants = []string{prefix + "upstream a: " + s.ResourceKey(), prefix + "upstream b: " + s.ResourceKey()}
		}
		for _, want := range wants {
			if shown[want] != 1 {
				t.Errorf("%s (%s) is shown %d times as %q, want once", s.ResourceKey(), s.level(), shown[want], want)
			}
		}
		for name := range shown {
			if strings.HasSuffix(name, ": "+s.ResourceKey()) && !slices.Contains(wants, name) {
				t.Errorf("%s is shown at the wrong level, as %q", s.ResourceKey(), name)
			}
		}
	}
}

func TestAGatewayResourceRefusesWhatItCannotServe(t *testing.T) {
	up := func(name string) string {
		return fmt.Sprintf(`{"name": %q, "upstream-url": "http://%s/mcp"}`, name, name)
	}
	gateway := func(ups ...string) string {
		return `{"resources": [{"name": "g", "path": "/g", "upstreams": [` + strings.Join(ups, ", ") + `]}]}`
	}
	many := make([]string, MaxGatewayUpstreams+1)
	for i := range many {
		many[i] = up(fmt.Sprintf("u%d", i))
	}
	long := strings.Repeat("a", maxUpstreamName+1)
	addOns := func(v string) string {
		return `{"resources": [{"name": "g", "path": "/g", "merged-addons": ` + v + `, "upstreams": [` + up("a") + `]}]}`
	}
	for _, tc := range []struct{ name, file, want string }{
		{"no upstreams", gateway(), "upstreams: want at least one upstream; got an empty array"},
		{"upstreams not an array", `{"resources": [{"name": "g", "path": "/g", "upstreams": {"a": 1}}]}`, "upstreams: want an array of upstreams; got an object"},
		{"too many upstreams", gateway(many...), fmt.Sprintf("upstreams: want at most %d upstreams; got %d", MaxGatewayUpstreams, MaxGatewayUpstreams+1)},
		{"an upstream that is no object", gateway(`"a"`), "upstream 1 of 1: want a JSON object"},
		{"a nameless upstream", gateway(`{"upstream-url": "http://a/mcp"}`), "upstream 1 of 1: name: want a name of 1 to 64 characters"},
		{"an empty name", gateway(up("")), "name: want a name of 1 to 64 characters"},
		{"an upper-case name", gateway(up("Weather")), "it has a character other than a to z, 0 to 9 and -"},
		{"an underscore, the tools' separator", gateway(up("a_b")), "it has a character other than a to z, 0 to 9 and -"},
		{"a plus, the resources' separator", gateway(up("a+b")), "it has a character other than a to z, 0 to 9 and -"},
		{"a leading hyphen", gateway(up("-a")), "it starts or ends with -"},
		{"a trailing hyphen", gateway(up("a-")), "it starts or ends with -"},
		{"two hyphens in a row", gateway(up("a--b")), "it has two hyphens in a row"},
		{"a name over 64 characters", gateway(up(long)), "it is 65 characters long"},
		{"two upstreams of one name", gateway(up("a"), up("a")), "upstream a: name: want a name no other upstream of the resource has; got a again"},
		{"an upstream with no upstream", gateway(`{"name": "a"}`), "upstream a"},
		{"an unknown key on an upstream", gateway(`{"name": "a", "upstream-url": "http://a/mcp", "upstream-urls": "x"}`), "upstream a: want keys it takes; got an unknown key"},
		{"the path on an upstream", gateway(`{"name": "a", "upstream-url": "http://a/mcp", "path": "/a"}`), "upstream a: path is the resource's key, not an upstream's"},
		{"the search view, not built", `{"resources": [{"name": "g", "path": "/g", "tools-view": "search", "upstreams": [` + up("a") + `]}]}`, "tools-view: the search view is not built yet"},
		{"an unknown view", `{"resources": [{"name": "g", "path": "/g", "tools-view": "flat", "upstreams": [` + up("a") + `]}]}`, "tools-view: want merged or search"},
		{"add-ons not an array", addOns(`"groups"`), `merged-addons: want an array of add-on names, such as ["groups"]; got a string`},
		{"add-ons null", addOns(`null`), "merged-addons: want an array of add-on names"},
		{"an add-on that is no string", addOns(`[1]`), "merged-addons: want an array of add-on names"},
		{"an unknown add-on", addOns(`["search"]`), `merged-addons: want "groups", the one add-on built (ADR-0036 §23)`},
		{"an add-on named twice", addOns(`["groups", "groups"]`), "merged-addons: want each add-on once; got groups again"},
		{"add-ons on a direct resource", `{"resources": [{"name": "d", "path": "/d", "upstream-url": "http://d/mcp", "merged-addons": ["groups"]}]}`,
			"resource d: merged-addons is a key of a resource in gateway mode (ADR-0036 §1)"},
		{"a view on a direct resource", `{"resources": [{"name": "d", "path": "/d", "upstream-url": "http://d/mcp", "tools-view": "merged"}]}`,
			"resource d: tools-view is a key of a resource in gateway mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// The limits themselves load: 32 upstreams, a 64-character name, single hyphens, the merged view.
	ok := many[:MaxGatewayUpstreams]
	ok[0] = up(long[:maxUpstreamName])
	ok[1] = up("a-b-1")
	file := `{"resources": [{"name": "g", "path": "/g", "tools-view": "merged", "upstreams": [` + strings.Join(ok, ", ") + `]}]}`
	if c, err := loadResources(t, file, nil); err != nil || len(c.Resources[0].Gateway) != MaxGatewayUpstreams {
		t.Errorf("at the limits: %v", err)
	}
	for v, want := range map[string][]string{`["groups"]`: {AddOnGroups}, `[]`: {}} { // the one add-on, and none
		if c, err := loadResources(t, addOns(v), nil); err != nil || !slices.Equal(c.Resources[0].AddOns, want) {
			t.Errorf("merged-addons %s: %v, err %v; want %q", v, c, err, want)
		}
	}
	if c, err := loadResources(t, gateway(up("a")), nil); err != nil || c.Resources[0].AddOns != nil {
		t.Errorf("no merged-addons: %v, err %v; want none", c, err)
	}
}

// An upstream's name is shown in refusals, logs and metrics, so a secret-shaped one is refused
// unshown, as a resource's is.
func TestASecretShapedUpstreamNameIsRefusedUnshown(t *testing.T) {
	name := "xoxb-1234567890-1234567890-abcde"
	raw, _ := json.Marshal(name)
	_, err := loadResources(t, `{"resources": [{"name": "g", "path": "/g", "upstreams": [{"name": `+string(raw)+`, "upstream-url": "http://a/mcp"}]}]}`, nil)
	if err == nil || strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "it looks like a Slack token") {
		t.Errorf("err = %v", err)
	}
}

// Without authentication a gateway resource refuses a key that needs it, at either level, as a
// direct resource does.
func TestAGatewayResourceRefusesAuthenticationKeysWithoutAuthentication(t *testing.T) {
	noAuth := []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_PUBLIC_URL=http://127.0.0.1:8080", "BYWARD_LISTEN=127.0.0.1:8080", "BYWARD_RESOURCES_FILE=/etc/byward/resources.json"}
	read := func(file string) readFileFunc {
		return filesOver(map[string]string{"/etc/byward/resources.json": file})
	}
	for _, tc := range []struct{ name, file, want string }{
		{"an upstream's", `{"resources": [{"name": "g", "path": "/g", "upstreams": [{"name": "a", "upstream-url": "http://a/mcp", "assertion-header": "X-Id"}]}]}`,
			"BYWARD_INSECURE_NO_AUTH cannot be combined with BYWARD_RESOURCES_FILE: resource g: upstream a: assertion-header"},
		{"the resource's", `{"resources": [{"name": "g", "path": "/g", "gate-roles": ["MCP.User"], "upstreams": [{"name": "a", "upstream-url": "http://a/mcp"}]}]}`,
			"BYWARD_INSECURE_NO_AUTH cannot be combined with BYWARD_RESOURCES_FILE: resource g: gate-roles"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Load(nil, noAuth, read(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	if _, _, err := Load(nil, noAuth, read(`{"resources": [{"name": "g", "path": "/g", "upstreams": [{"name": "a", "upstream-url": "http://a/mcp"}]}]}`)); err != nil {
		t.Errorf("a gateway resource without authentication keys: %v", err)
	}
}

// A gateway resource serves stdio upstreams beside HTTP ones (ADR-0036 §14). Its process cap is the
// resource's key, read once for all its upstreams, never an upstream's; it needs a stdio upstream to
// cap; and a user's list holds a process of each stdio upstream, so they may outnumber neither the
// per-user cap nor the resource's.
func TestAGatewayResourcesStdioUpstreams(t *testing.T) {
	stdio := func(name string) string {
		return fmt.Sprintf(`{"name": %q, "upstream-command": ["/bin/%s"]}`, name, name)
	}
	http := `{"name": "web", "upstream-url": "http://web/mcp"}`
	gateway := func(keys string, ups ...string) string {
		return `{"resources": [{"name": "g", "path": "/g", ` + keys + `"upstreams": [` + strings.Join(ups, ", ") + `]}]}`
	}
	for _, tc := range []struct {
		name, file string
		env        []string
		want       string
	}{
		{"the cap on an upstream", gateway("", `{"name": "a", "upstream-command": ["/bin/a"], "stdio-max-processes-per-resource": "2"}`), nil,
			"resource g: upstream a: stdio-max-processes-per-resource is the resource's key, not an upstream's: give it once, on the resource"},
		{"the cap with no stdio upstream", gateway(`"stdio-max-processes-per-resource": "2", `, http), nil,
			"resource g: stdio-max-processes-per-resource is set, but no upstream of the resource is stdio"},
		{"the cap above the proxy's", gateway(`"stdio-max-processes-per-resource": "5", `, stdio("a")), []string{"BYWARD_STDIO_MAX_PROCESSES=4"},
			"resource g: stdio-max-processes-per-resource (5) must not exceed BYWARD_STDIO_MAX_PROCESSES (4)"},
		{"the cap of 0", gateway(`"stdio-max-processes-per-resource": "0", `, stdio("a")), nil,
			"resource g: stdio-max-processes-per-resource: want a whole number from 1 to 10000; got 0"},
		{"more stdio upstreams than the user's cap", gateway("", stdio("a"), stdio("b"), stdio("c"), http), []string{"BYWARD_STDIO_MAX_PROCESSES_PER_USER=2"},
			"resource g: 3 stdio upstreams, more than BYWARD_STDIO_MAX_PROCESSES_PER_USER (2)"},
		{"more stdio upstreams than the resource's cap", gateway(`"stdio-max-processes-per-resource": "1", `, stdio("a"), stdio("b"), http), nil,
			"resource g: 2 stdio upstreams, more than stdio-max-processes-per-resource (1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil, tc.env...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// At the limits it loads: as many stdio upstreams as the user's cap and the resource's, which equals
	// the proxy's, beside an HTTP one that the resource's stdio cap is not refused for, the cap on the
	// resource and on no upstream, and an upstream's own stdio key on that upstream only.
	a := `{"name": "a", "upstream-command": ["/bin/a"], "stdio-request-timeout": "7s"}`
	c, err := loadResources(t, gateway(`"stdio-max-processes-per-resource": "2", `, a, http, stdio("b")), nil,
		"BYWARD_STDIO_MAX_PROCESSES_PER_USER=2", "BYWARD_STDIO_MAX_PROCESSES=2")
	if err != nil {
		t.Fatal(err)
	}
	r := c.Resources[0]
	if r.StdioMaxProcessesPerResource != 2 || len(r.Gateway) != 3 {
		t.Fatalf("the resource's cap = %d with %d upstreams, want 2 and 3", r.StdioMaxProcessesPerResource, len(r.Gateway))
	}
	for _, want := range []struct {
		name    string
		command []string
		timeout time.Duration
	}{{"a", []string{"/bin/a"}, 7 * time.Second}, {"web", nil, 0}, {"b", []string{"/bin/b"}, 5 * time.Minute}} { // b keeps the default
		u := r.Gateway[slices.IndexFunc(r.Gateway, func(u Upstream) bool { return u.Name == want.name })]
		if !slices.Equal(u.Command, want.command) || u.StdioRequestTimeout != want.timeout {
			t.Errorf("upstream %s's command = %v, request timeout %v; want %v and %v", want.name, u.Command, u.StdioRequestTimeout, want.command, want.timeout)
		}
	}
}
