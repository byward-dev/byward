package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/byward-dev/byward/internal/registration"
)

// resourcesBase is base with a resources file in place of the flat endpoint and upstream: the public
// URL is the origin only (ADR-0035 §3).
var resourcesBase = []string{
	"BYWARD_PUBLIC_URL=https://mcp.example.com",
	"BYWARD_RESOURCES_FILE=/etc/byward/resources.json",
	"BYWARD_ENTRA_TENANT=00000000-0000-0000-0000-0000000000a1",
	"BYWARD_ENTRA_CLIENT_ID=00000000-0000-0000-0000-0000000000a2",
	"BYWARD_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra",
}

// twoResources is a resources file with an HTTP resource whose credential file is relative to the
// file's directory, and a stdio resource whose env file is absolute.
const twoResources = `{"resources": [
  {"name": "graph", "path": "/graph/mcp", "upstream-url": "http://graph:9000/mcp", "upstream-credential-file": "graph.key",
   "upstream-credential-header": "X-Api-Key", "upstream-strip-headers": ["X-Tenant", "X-Base-Url"], "scope": "graph",
   "resource-name": "Graph", "scope-description": "Read your mail", "resource-documentation": "https://docs.example.com/graph",
   "assertion-unverified-email": true, "assertion-header": "X-Byward-Identity", "assertion-claims": ["roles", "groups"],
   "identity-headers": true, "obo-scopes": ["https://graph.microsoft.com/User.Read", "https://graph.microsoft.com/Mail.Read"]},
  {"name": "tools", "path": "/tools", "upstream-command": ["/usr/bin/tool", "--token", "abc"], "upstream-env-file": "/run/secrets/tools.env",
   "stdio-request-timeout": "2m", "stdio-isolation": "on", "stdio-isolation-paths": ["/opt/tool", "/dev/shm:rw"]}
]}`

// oidcBeside is oidcBase's IdP beside a resources file: the public URL and the resources file come
// first, then a gate and the IdP's settings. oidcExchange adds a token exchange client, and
// oidcSecrets holds its secret and the IdP's.
var (
	oidcBeside = append([]string{"BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE=/etc/byward/resources.json", "BYWARD_GATE_ROLES=r"},
		without("BYWARD_PUBLIC_URL", "BYWARD_UPSTREAM_URL")(slices.Clone(oidcBase))...)
	oidcExchange = []string{"BYWARD_OBO_CLIENT_ID=x", "BYWARD_OBO_CLIENT_SECRET_FILE=/run/secrets/obo"}
	oidcSecrets  = map[string]string{"/run/secrets/oidc": "s3cret", "/run/secrets/obo": "s3cret"}
)

// loadResources loads resourcesBase and env with the resources file holding file, beside the secret
// files base names and extra.
func loadResources(t *testing.T, file string, extra map[string]string, env ...string) (*Config, error) {
	t.Helper()
	files := maps.Clone(extra)
	if files == nil {
		files = map[string]string{}
	}
	files["/etc/byward/resources.json"] = file
	c, _, err := Load(nil, append(slices.Clone(resourcesBase), env...), filesOver(files))
	return c, err
}

var twoResourcesFiles = map[string]string{"/etc/byward/graph.key": "Bearer k3y\n", "/run/secrets/tools.env": "API_KEY=x\n"}

func TestAResourcesFileMakesOneResourcePerEntryEachWithItsOwnSettings(t *testing.T) {
	c, err := loadResources(t, twoResources, twoResourcesFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources) != 2 || c.ResourcesFile != "/etc/byward/resources.json" || c.DefaultResource != nil {
		t.Fatalf("resources = %d, file %q", len(c.Resources), c.ResourcesFile)
	}
	g, tools := c.Resources[0], c.Resources[1]
	if g.Name != "graph" || g.Path != "/graph/mcp" || g.Upstream.URL.String() != "http://graph:9000/mcp" || g.Upstream.Command != nil ||
		g.Upstream.Credential != "Bearer k3y" || g.Upstream.CredentialHeader != "X-Api-Key" || !slices.Equal(g.Upstream.StripHeaders, []string{"X-Tenant", "X-Base-Url"}) ||
		g.Scope != "graph" || g.ResourceName != "Graph" || g.Upstream.AssertionHeader != "X-Byward-Identity" ||
		!slices.Equal(g.Upstream.AssertionClaims, []string{"roles", "groups"}) || !g.Upstream.IdentityHeaders || len(g.Upstream.OBOScopes) != 2 || g.Upstream.HeaderTimeout != 5*time.Minute {
		t.Errorf("graph = %+v", g)
	}
	if tools.Name != "tools" || tools.Path != "/tools" || tools.Upstream.URL != nil || !slices.Equal(tools.Upstream.Command, []string{"/usr/bin/tool", "--token", "abc"}) ||
		tools.Upstream.Env["API_KEY"] != "x" || tools.Upstream.StdioRequestTimeout != 2*time.Minute || tools.Upstream.StdioIsolation != "on" || len(tools.Upstream.StdioIsolationPaths) != 2 ||
		tools.Scope != "mcp" || tools.Upstream.AssertionHeader != "Authorization" || len(tools.Upstream.OBOScopes) != 0 || tools.Upstream.Credential != "" {
		t.Errorf("tools = %+v (a key a resource leaves out takes the registry's default, never another resource's value)", tools)
	}
	want := []SecretFile{{From: "BYWARD_ENTRA_CLIENT_SECRET_FILE", Path: "/run/secrets/entra"},
		{From: "BYWARD_RESOURCES_FILE: resource graph: upstream-credential-file", Path: "/etc/byward/graph.key"},
		{From: "BYWARD_RESOURCES_FILE: resource tools: upstream-env-file", Path: "/run/secrets/tools.env"}}
	if got := c.SecretFiles(); !slices.Equal(got, want) {
		t.Errorf("SecretFiles() = %v, want %v: a relative secret file is read from the resources file's directory", got, want)
	}
	var shown []string
	for _, v := range g.settings {
		shown = append(shown, v.nameAsGiven()+"="+v.Display()+" ("+string(v.Source)+")")
	}
	for _, line := range []string{
		"BYWARD_RESOURCES_FILE: resource graph: upstream-url=http://graph:9000/mcp (resources-file)",
		"BYWARD_RESOURCES_FILE: resource graph: upstream-credential-file=<redacted> (file)",
		"BYWARD_RESOURCES_FILE: resource graph: upstream-header-timeout=5m (default)",
	} {
		if !slices.Contains(shown, line) {
			t.Errorf("graph's settings lack %q: %q", line, shown)
		}
	}
	for _, v := range g.settings {
		if !v.Setting.resourceKey() {
			t.Errorf("graph's settings hold %s, the proxy's own", v.Setting.Name)
		}
	}
}

func TestTheFlatSettingsMakeOneUnnamedResourceAtThePublicURLsPath(t *testing.T) {
	c, _, err := Load(nil, append(slices.Clone(base), "BYWARD_SCOPE=files", "BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/up", "BYWARD_ASSERTION_HEADER=X-Id"),
		filesOver(map[string]string{"/run/secrets/up": "k3y"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources) != 1 || c.ResourcesFile != "" || c.DefaultResource != &c.Resources[0] {
		t.Fatalf("resources = %+v", c.Resources)
	}
	r := c.Resources[0]
	if r.Name != "" || r.Path != "/mcp" || r.Upstream.URL.String() != "http://upstream:9000/mcp" || r.Scope != "files" || r.Upstream.Credential != "k3y" ||
		r.Upstream.AssertionHeader != "X-Id" || r.settings != nil || r.Upstream.secretFiles != nil || r.Upstream.values != nil || r.Upstream.Resource != "" || r.Upstream.Name != "" {
		t.Errorf("the flat settings' resource = %+v", r)
	}
	if got := c.SecretFiles(); len(got) != 2 {
		t.Errorf("SecretFiles() = %v, want the proxy's two, each once", got)
	}
}

func TestAResourcesFileIsRefusedNamingWhereAndWhy(t *testing.T) {
	const ok = `{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}`
	const noUpstreamQuery = "want a URL without a query or fragment, such as http://127.0.0.1:9000/mcp; got a query or fragment, not shown: remove it"
	file := func(entries ...string) string { return `{"resources": [` + strings.Join(entries, ",") + `]}` }
	cases := []struct {
		name, file string
		env        []string
		want       string
	}{
		// An upstream's key, a stdio one too, also goes on an upstream of a gateway resource; a resource's
		// key, stdio-max-processes-per-resource included, only on a resource (#1033, ADR-0036 §14).
		{"a flat upstream setting beside it", file(ok), []string{"BYWARD_UPSTREAM_URL=http://x:9000/mcp"},
			"BYWARD_UPSTREAM_URL is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key upstream-url of a resource in the file, or of an upstream in a gateway resource, and remove it here"},
		{"a flat identity setting beside it", file(ok), []string{"BYWARD_ASSERTION_HEADER=X-Identity"},
			"BYWARD_ASSERTION_HEADER is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key assertion-header of a resource in the file, or of an upstream in a gateway resource, and remove it here"},
		{"a flat downstream-token setting beside it", file(ok), []string{"BYWARD_OBO_SCOPES=api://x/.default"},
			"BYWARD_OBO_SCOPES is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key obo-scopes of a resource in the file, or of an upstream in a gateway resource, and remove it here"},
		{"a flat resource setting beside it", file(ok), []string{"BYWARD_SCOPE=files"},
			"BYWARD_SCOPE is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key scope of a resource in the file, and remove it here"},
		{"a flat stdio setting beside it", file(ok), []string{"BYWARD_UPSTREAM_COMMAND=/usr/bin/server"},
			"BYWARD_UPSTREAM_COMMAND is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key upstream-command of a resource in the file, or of an upstream in a gateway resource, and remove it here"},
		{"a flat resource process cap beside it", file(ok), []string{"BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE=4"},
			"BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key stdio-max-processes-per-resource of a resource in the file, and remove it here"},
		{"a flat secret beside it", file(ok), []string{"BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/entra"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself: give it as the key upstream-credential-file of a resource in the file, or of an upstream in a gateway resource"},
		{"a public URL with a path", file(ok), []string{"BYWARD_PUBLIC_URL=https://mcp.example.com/mcp"},
			"BYWARD_PUBLIC_URL: want the origin only, such as https://mcp.example.com, beside a resources file; got a path"},
		{"the flat app roles beside it", file(ok), []string{"BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=r"},
			"BYWARD_APP_ROLES is set, but with BYWARD_RESOURCES_FILE app-only callers are named per resource: move it into a caller set in callers (as app-roles), and name the set in a gateway resource's gate-app-callers (ADR-0036 §7)"},
		{"the flat app client IDs beside it", file(ok), []string{"BYWARD_APP_TOKENS=entra", "BYWARD_APP_CLIENT_IDS=00000000-0000-0000-0000-0000000000a3"},
			"BYWARD_APP_CLIENT_IDS is set, but with BYWARD_RESOURCES_FILE app-only callers are named per resource: move it into a caller set in callers (as app-client-ids)"},
		{"a relative file", file(ok), []string{"BYWARD_RESOURCES_FILE=resources.json"}, "BYWARD_RESOURCES_FILE: want an absolute path"},
		{"not JSON", `{"resources": [`, nil, "BYWARD_RESOURCES_FILE: want JSON, with comments and trailing commas allowed; got a file that does not parse at line 1, column 16"},
		{"an array at the top", `[]`, nil, "got a file where a value that is not a JSON object"},
		{"a key twice", `{"resources": [], "resources": []}`, nil, "got a file where an object that holds a key twice"},
		{"data after it", file(ok) + `{}`, nil, "got a file that does not parse at line 1, column "},
		{"an unknown top key", `{"resource": []}`, nil, "BYWARD_RESOURCES_FILE: want keys it takes; got an unknown key (8 characters, not shown) (did you mean resources?)"},
		{"no resources key", `{}`, nil, "got one without it"},
		{"resources not an array", `{"resources": {}}`, nil, "BYWARD_RESOURCES_FILE: resources: want an array of resources; got an object"},
		{"no resource", `{"resources": []}`, nil, "want at least one resource; got an empty array"},
		{"a resource not an object", file(`"a"`), nil, "BYWARD_RESOURCES_FILE: resource 1 of 1: want a JSON object; got a value that is not a JSON object"},
		{"no name", file(`{"path": "/a", "upstream-url": "http://a:9000/mcp"}`), nil, "BYWARD_RESOURCES_FILE: resource 1 of 1: name: want a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph; got none"},
		{"a name in upper case", file(`{"name": "Graph", "path": "/a"}`), nil, "resource 1 of 1: name: want a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph; got a value (5 characters, not shown): it has a character other than a to z, 0 to 9 and -"},
		{"a long name", file(`{"name": "` + strings.Repeat("a", 33) + `", "path": "/a"}`), nil, "it is 33 characters long"},
		{"an empty name", file(`{"name": "", "path": "/a"}`), nil, "resource 1 of 1: name: want a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph; got nothing"},
		{"a name that is a number", file(`{"name": 1, "path": "/a"}`), nil, "resource 1 of 1: name: want a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph; got a number"},
		{"a name twice", file(ok, `{"name": "a", "path": "/b", "upstream-url": "http://b:9000/mcp"}`), nil, "BYWARD_RESOURCES_FILE: resource a: name: want a name no other resource has; got a again"},
		{"a path twice", file(ok, `{"name": "b", "path": "/a", "upstream-url": "http://b:9000/mcp"}`), nil, "BYWARD_RESOURCES_FILE: resource b: path: want a path no other resource has; got /a again"},
		{"a name that looks like a secret", file(`{"name": "xoxb-1234567890-1234567890-abcde", "path": "/a"}`), nil,
			"resource 1 of 1: name: want a name of 1 to 32 characters a to z, 0 to 9 and -, such as graph; got a value (32 characters, not shown): it looks like a Slack token"},
		{"a path that looks like a secret", file(`{"name": "a", "path": "/ghp_` + strings.Repeat("Q7", 18) + `"}`), nil,
			"resource a: path: want an absolute path without a trailing slash, such as /graph/mcp; got a value (41 characters, not shown): it looks like a GitHub token"},
		{"an empty path", file(`{"name": "a", "path": ""}`), nil, "resource a: path: want an absolute path without a trailing slash, such as /graph/mcp; got nothing"},
		{"no path", file(`{"name": "a"}`), nil, "BYWARD_RESOURCES_FILE: resource a: path: want an absolute path without a trailing slash, such as /graph/mcp; got none"},
		{"a relative path", file(`{"name": "a", "path": "a"}`), nil, "resource a: path: want an absolute path without a trailing slash, such as /graph/mcp; got a value (1 character, not shown): it does not start with /"},
		{"the root", file(`{"name": "a", "path": "/"}`), nil, "it is /, the whole origin"},
		{"a trailing slash", file(`{"name": "a", "path": "/a/"}`), nil, "it ends in /"},
		{"an empty segment", file(`{"name": "a", "path": "/a//b"}`), nil, "it has an empty segment (//)"},
		{"a dot-dot segment", file(`{"name": "a", "path": "/a/../b"}`), nil, "it has a . or .. segment"},
		{"a dot segment", file(`{"name": "a", "path": "/a/./b"}`), nil, "it has a . or .. segment"},
		{"a pattern character", file(`{"name": "a", "path": "/a/{x}"}`), nil, "it has a character other than letters, digits, - . _ and ~"},
		{"a percent sign", file(`{"name": "a", "path": "/a%2Fb"}`), nil, "it has a character other than letters, digits, - . _ and ~"},
		{"a long path", file(`{"name": "a", "path": "/` + strings.Repeat("a", 256) + `"}`), nil, "it is 257 characters long, more than 256"},
		{"an unknown key", file(`{"name": "a", "path": "/a", "upstrem-url": "http://a:9000/mcp"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: want keys it takes; got an unknown key (11 characters, not shown) (did you mean upstream-url?)"},
		{"a secret given inline", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-credential": "Bearer x"}`), nil,
			"got an unknown key (19 characters, not shown) (secrets come from a file or a variable: did you mean upstream-credential-file or upstream-credential-env?)"},
		{"a proxy's own setting", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "listen": "127.0.0.1:1"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: want keys it takes; got an unknown key (6 characters, not shown)"},
		{"the gate's opt-in for an empty gate, the proxy's own", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "gate-allow-empty": true}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: gate-allow-empty is the proxy's own setting, not a resource's: a resource narrows the gate only with its rule lists (ADR-0035 §6), and one that gives none adds no rules; set BYWARD_GATE_ALLOW_EMPTY instead"},
		{"a gate rule entry refused, named by its key", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "gate-tenants": ["not-a-guid"]}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: gate-tenants: want tenant IDs"},
		{"a gate rule given as a string", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "gate-roles": "MCP.User"}`), nil,
			"resource a: gate-roles: want an array of strings"},
		{"an empty string", file(`{"name": "a", "path": "/a", "upstream-url": ""}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url: want a string; got a value (2 characters, not shown): it is an empty string"},
		{"null", file(`{"name": "a", "path": "/a", "upstream-url": null}`), nil, "resource a: upstream-url: want a string; got a value (4 characters, not shown): it is null"},
		{"a number", file(`{"name": "a", "path": "/a", "upstream-url": 9000}`), nil, "resource a: upstream-url: want a string; got a value (4 characters, not shown): it is a number"},
		{"a string for a boolean", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "identity-headers": "true"}`), nil,
			"resource a: identity-headers: want true or false; got a value (6 characters, not shown): it is a string"},
		{"a boolean for a string", file(`{"name": "a", "path": "/a", "upstream-url": true}`), nil, "resource a: upstream-url: want a string; got a value (4 characters, not shown): it is a boolean"},
		{"a string for a list", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-strip-headers": "X-A,X-B"}`), nil,
			`resource a: upstream-strip-headers: want an array of strings, none empty or holding "," or white space at either end; got a value (9 characters, not shown): it is a string`},
		{"a list entry with the separator", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-strip-headers": ["X-A", "X-B,X-C"]}`), nil,
			`resource a: upstream-strip-headers: want an array of strings, none empty or holding "," or white space at either end; got entry 2 of 2 (7 characters, not shown): it is empty, holds the separator or has white space at an end`},
		{"a scope with a space", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "obo-scopes": ["https://graph.microsoft.com/User.Read Mail.Read"]}`), nil,
			`resource a: obo-scopes: want an array of strings, none empty or holding " " or white space at either end; got entry 1 of 1`},
		{"an empty list", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "assertion-claims": []}`), nil, "resource a: assertion-claims: want an array of strings"},
		{"an array for a string", file(`{"name": "a", "path": "/a", "upstream-url": ["http://a:9000/mcp"]}`), nil, "resource a: upstream-url: want a string; got a value (21 characters, not shown): it is an array"},
		{"no upstream", file(`{"name": "a", "path": "/a"}`), nil, "BYWARD_RESOURCES_FILE: resource a: upstream-url is required (or BYWARD_RESOURCES_FILE: resource a: upstream-command)"},
		{"a bad URL, named by its key", file(`{"name": "a", "path": "/a", "upstream-url": "ftp://a/x?key=S3CRET"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url: want an absolute http(s) URL such as http://127.0.0.1:9000/mcp; got a value (20 characters, not shown)"},
		// A query or fragment, which the relay never sends (#1170): in a resource and in a gateway's upstream.
		{"a query in a resource's upstream URL", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp?read_only=true"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url: " + noUpstreamQuery},
		{"a fragment in a resource's upstream URL", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp#f"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url: " + noUpstreamQuery},
		{"a query and a fragment in a resource's upstream URL", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp?read_only=true#f"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url: " + noUpstreamQuery},
		{"a query in a gateway upstream's URL", file(`{"name": "g", "path": "/g", "upstreams": [{"name": "u", "upstream-url": "http://u:9000/mcp?read_only=true"}]}`), nil,
			"BYWARD_RESOURCES_FILE: resource g: upstream u: upstream-url: " + noUpstreamQuery},
		{"both upstreams", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-command": ["/bin/x"]}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-url and BYWARD_RESOURCES_FILE: resource a: upstream-command are both set: an upstream is either HTTP or stdio"},
		{"an HTTP key beside a stdio upstream, advised in the file's terms", file(`{"name": "a", "path": "/a", "upstream-command": ["/bin/x"], "upstream-credential-file": "/run/secrets/entra"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-credential-file is for an HTTP upstream; give a stdio upstream its credential with upstream-env-file"},
		{"an assertion key beside a stdio upstream", file(`{"name": "a", "path": "/a", "upstream-command": ["/bin/x"], "assertion-header": "X-Id"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: assertion-header is set, but the upstream is stdio: it applies only to an HTTP upstream (upstream-url); remove it"},
		{"a stdio key beside an HTTP upstream", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "stdio-isolation": "on"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: stdio-isolation is set, but the upstream is HTTP: it applies only to a stdio upstream (upstream-command); remove it"},
		{"a missing secret file, named by its key", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-credential-file": "nope"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-credential-file: want the path of a file holding the secret, such as /run/secrets/upstream-credential; got a value (16 characters, not shown): it cannot be read"},
		{"a secret's file not a string", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-credential-file": 1}`), nil,
			"resource a: upstream-credential-file: want the path of a file holding the secret, relative to the resources file's directory or absolute; got a value (1 character, not shown): it is a number"},
		{"a secret in a key that is not one", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "resource-name": "ghp_` + strings.Repeat("Q7", 18) + `"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: resource-name: want a value that is not a secret (give a secret only in a secret setting's file); got a value (40 characters, not shown): it looks like a GitHub token"},
		{"a secret in a resource's gate rule list", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "gate-roles": ["ghp_` + strings.Repeat("Q7", 18) + `"]}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: gate-roles: want a value that is not a secret (give a secret only in a secret setting's file); got a value (40 characters, not shown): it looks like a GitHub token"},
		{"a header clash in one resource", file(`{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "upstream-credential-file": "/run/secrets/entra", "upstream-credential-header": "x_api_key", "assertion-header": "X-Api-Key"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: upstream-credential-header and BYWARD_RESOURCES_FILE: resource a: assertion-header name the same header"},
		{"a stdio cap with no stdio resource", file(ok), []string{"BYWARD_STDIO_MAX_PROCESSES=4"},
			"BYWARD_STDIO_MAX_PROCESSES is set, but no resource in BYWARD_RESOURCES_FILE is stdio: it applies only to a stdio upstream; remove it"},
		{"a resource's process cap above the proxy's", file(`{"name": "a", "path": "/a", "upstream-command": ["/bin/x"], "stdio-max-processes-per-resource": "5"}`), []string{"BYWARD_STDIO_MAX_PROCESSES=4"},
			"BYWARD_RESOURCES_FILE: resource a: stdio-max-processes-per-resource (5) must not exceed BYWARD_STDIO_MAX_PROCESSES (4)"},
		{"a resource's process cap of 0", file(`{"name": "a", "path": "/a", "upstream-command": ["/bin/x"], "stdio-max-processes-per-resource": "0"}`), nil,
			"BYWARD_RESOURCES_FILE: resource a: stdio-max-processes-per-resource: want a whole number from 1 to 10000; got 0: it is out of range"},
		{"too many resources", file(slices.Repeat([]string{ok}, 101)...), nil, "BYWARD_RESOURCES_FILE: resources: want at most 100 resources; got 101"},
		{"a file too large", `{"resources": [` + strings.Repeat(" ", 1<<20) + `]}`, nil, "BYWARD_RESOURCES_FILE: want a file of at most 1048576 bytes; got 1048593 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil, tc.env...)
			if err == nil || !isConfigError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v\nwant a config error containing %q", err, tc.want)
			}
		})
	}
}

// A resource's path may not equal or sit under a path byward serves itself (ADR-0035 §3).
func TestAResourcesPathIsRefusedOnOrUnderAPathTheProxyServes(t *testing.T) {
	for _, r := range ReservedPaths {
		for _, p := range []string{r, r + "/x"} {
			t.Run(p, func(t *testing.T) {
				_, err := loadResources(t, `{"resources": [{"name": "a", "path": "`+p+`", "upstream-url": "http://a:9000/mcp"}]}`, nil)
				want := "BYWARD_RESOURCES_FILE: resource a: path: want an absolute path without a trailing slash, such as /graph/mcp; got " + p + ": byward serves " + r + " itself"
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("got %v, want %q", err, want)
				}
			})
		}
	}
	// A path that only starts like a reserved one is not under it.
	if _, err := loadResources(t, `{"resources": [{"name": "a", "path": "/tokens", "upstream-url": "http://a:9000/mcp"}]}`, nil); err != nil {
		t.Errorf("/tokens: %v", err)
	}
}

// Without a resources file nothing changes (ADR-0035 §10): the public URL still needs the MCP
// endpoint's path.
func TestWithoutAResourcesFileThePublicURLStillNeedsItsPath(t *testing.T) {
	_, err := load(t, nil, "BYWARD_PUBLIC_URL=https://mcp.example.com")
	if err == nil || !strings.Contains(err.Error(), "BYWARD_PUBLIC_URL: want the MCP endpoint's path without a trailing slash") {
		t.Fatalf("got %v", err)
	}
}

// The token exchange's client is the proxy's own; it is refused once when no resource exchanges a
// token, never once per resource.
func TestAnExchangeClientWithNoResourceExchangingIsRefusedOnce(t *testing.T) {
	read := func(file string) readFileFunc {
		files := maps.Clone(oidcSecrets)
		files["/etc/byward/resources.json"] = file
		return filesOver(files)
	}
	env := append(slices.Clone(oidcBeside), oidcExchange...)
	_, _, err := Load(nil, env, read(`{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}, {"name": "b", "path": "/b", "upstream-url": "http://b:9000/mcp"}]}`))
	const want = "BYWARD_OBO_CLIENT_ID is for the token exchange, which a resource's obo-audience turns on, and no resource in BYWARD_RESOURCES_FILE sets one"
	if err == nil || strings.Count(err.Error(), want) != 1 {
		t.Fatalf("got %v, want %q once", err, want)
	}
	if _, _, err := Load(nil, env, read(`{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "obo-audience": "api", "obo-scopes": ["api-scope"]}, {"name": "b", "path": "/b", "upstream-url": "http://b:9000/mcp"}]}`)); err != nil {
		t.Fatalf("with one resource exchanging: %v", err)
	}
}

// Every per-resource setting is a key of a resource, and its value there reaches the resource: for
// each key, a resource that gives it differs from one that does not. A key with no row here fails,
// so a new per-resource setting is walked too.
func TestEveryResourceKeysValueReachesItsResource(t *testing.T) {
	type obj = map[string]any
	http, stdio := obj{"upstream-url": "http://a:9000/mcp"}, obj{"upstream-command": []string{"/bin/x"}}
	https := obj{"upstream-url": "https://a:9443/mcp"}
	credential := obj{"upstream-credential-file": "/run/secrets/up", "assertion-header": "X-Id"}
	with := func(base obj, kv ...any) obj {
		o := obj{}
		for k, v := range base {
			o[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			o[kv[i].(string)] = kv[i+1]
		}
		return o
	}
	exchange := with(http, "obo-scopes", []string{"api-scope"})
	rows := map[string]struct {
		given, without obj
		oidc           bool // with an oidc IdP that exchanges tokens, not Entra
	}{
		"upstream-url":                     {with(http, "upstream-url", "http://b:9000/mcp"), http, false},
		"upstream-header-timeout":          {with(http, "upstream-header-timeout", "7s"), http, false},
		"upstream-credential-file":         {with(http, "upstream-credential-file", "/run/secrets/up", "assertion-header", "X-Id"), with(http, "assertion-header", "X-Id"), false},
		"upstream-credential-header":       {with(with(http, "upstream-credential-header", "X-Key"), mapPairs(credential)...), with(http, mapPairs(credential)...), false},
		"upstream-strip-headers":           {with(http, "upstream-strip-headers", []string{"X-A"}), http, false},
		"upstream-tls-client-cert-file":    {with(https, "upstream-tls-client-cert-file", "/run/secrets/client.pem"), https, false},
		"upstream-tls-ca-file":             {with(https, "upstream-tls-ca-file", "/etc/byward/upstream-ca.pem"), https, false},
		"upstream-command":                 {with(stdio, "upstream-command", []string{"/bin/y"}), stdio, false},
		"upstream-env-file":                {with(stdio, "upstream-env-file", "/run/secrets/env"), stdio, false},
		"stdio-max-processes-per-resource": {with(stdio, "stdio-max-processes-per-resource", "3"), stdio, false},
		"stdio-stream-idle-timeout":        {with(stdio, "stdio-stream-idle-timeout", "2m"), stdio, false},
		"stdio-request-timeout":            {with(stdio, "stdio-request-timeout", "9s"), stdio, false},
		"stdio-isolation":                  {with(stdio, "stdio-isolation", "on"), stdio, false},
		"stdio-isolation-paths":            {with(stdio, "stdio-isolation-paths", []string{"/opt/x"}), stdio, false},
		"stdio-isolation-file-metadata":    {with(stdio, "stdio-isolation-file-metadata", "allow"), stdio, false},
		"scope":                            {with(http, "scope", "files"), http, false},
		"scope-description":                {with(http, "scope-description", "Read your files"), http, false},
		"resource-name":                    {with(http, "resource-name", "Files"), http, false},
		"resource-documentation":           {with(http, "resource-documentation", "https://docs.example.com"), http, false},
		"assertion-header":                 {with(http, "assertion-header", "X-Id"), http, false},
		"assertion-claims":                 {with(http, "assertion-claims", []string{"groups"}), http, false},
		"assertion-unverified-email":       {with(http, "assertion-unverified-email", true), http, false},
		"identity-headers":                 {with(http, "identity-headers", true), http, false},
		"obo-scopes":                       {with(http, "obo-scopes", []string{"https://graph.microsoft.com/User.Read"}), http, false},
		"obo-audience":                     {with(exchange, "obo-audience", "api"), http, true},
		"obo-header":                       {with(http, "obo-header", "X-Down"), http, false},
		"obo-header-value":                 {with(http, "obo-header-value", "bare"), http, false},
		"gate-tenants":                     {with(http, "gate-tenants", []string{"00000000-0000-0000-0000-0000000000a1"}), http, false},
		"gate-roles":                       {with(http, "gate-roles", []string{"MCP.User"}), http, false},
		"gate-groups":                      {with(http, "gate-groups", []string{"00000000-0000-0000-0000-0000000000aa"}), http, false},
		"gate-email-domains":               {with(http, "gate-email-domains", []string{"example.com"}), http, false},
		"gate-hosted-domains":              {with(http, "gate-hosted-domains", []string{"example.com"}), http, false},
	}
	resource := func(t *testing.T, entry obj, withOIDC bool) Resource {
		t.Helper()
		file, err := json.Marshal(obj{"resources": []obj{with(entry, "name", "a", "path", "/a")}})
		if err != nil {
			t.Fatal(err)
		}
		read := filesOver(map[string]string{"/etc/byward/resources.json": string(file),
			"/run/secrets/up": "s3cret", "/run/secrets/oidc": "s3cret", "/run/secrets/env": "A=b", "/run/secrets/client.pem": "PEM"})
		env := resourcesBase
		if withOIDC {
			env = oidcBeside
		}
		c, _, err := Load(nil, env, read)
		if err != nil {
			t.Fatal(err)
		}
		r := c.Resources[0]
		r.settings, r.values, r.Upstream.secretFiles, r.Upstream.values = nil, nil, nil, nil
		return r
	}
	for key, s := range resourceSettings() {
		t.Run(key, func(t *testing.T) {
			row, ok := rows[key]
			if !ok {
				t.Fatalf("no row gives %s a value: add one", key)
			}
			given, without := resource(t, row.given, row.oidc), resource(t, row.without, row.oidc)
			if reflect.DeepEqual(given, without) {
				t.Errorf("a resource giving %s is the same as one without it: its value is dropped", key)
			}
			// The value lands at the key's level (#955): on the upstream, or on the resource itself.
			onUpstream := !reflect.DeepEqual(given.Upstream, without.Upstream)
			given.Upstream, without.Upstream = Upstream{}, Upstream{}
			onResource := !reflect.DeepEqual(given, without)
			if want := s.level() == levelUpstream; onUpstream != want || onResource == want {
				t.Errorf("%s is at the level %s, but its value changes the upstream: %t, the resource itself: %t", key, s.level(), onUpstream, onResource)
			}
		})
	}
	if len(rows) != len(resourceSettings()) {
		t.Errorf("%d rows, %d keys: remove the rows of keys that are gone", len(rows), len(resourceSettings()))
	}
}

// mapPairs is m as key, value pairs.
func mapPairs(m map[string]any) []any {
	var kv []any
	for k, v := range m {
		kv = append(kv, k, v)
	}
	return kv
}

// A per-resource setting of the proxy's own group, or one keyed as a resource's own name or path,
// stops the program at init, and so does a narrowed one that is not a gate rule list.
func TestAPerResourceSettingOutsideAResourcesGroupsPanics(t *testing.T) {
	cases := []struct {
		s    Setting
		want string
	}{
		{Setting{Name: "probe", Group: GroupIdP, PerResource: true}, "config: setting probe is in group IdP, which is the proxy's own: drop PerResource"},
		{Setting{Name: "path", Group: GroupEndpoint, PerResource: true, shape: pathShape}, "config: setting path has the resource key path, which is a resource's own"},
		{Setting{Name: "probe", Group: GroupIdP}, ""},
		{Setting{Name: "probe", Group: GroupIdentity, PerResource: true, shape: asGivenShape}, ""},
		{Setting{Name: "probe", Group: GroupGate, NarrowedPerResource: true, shape: listShape}, ""},
		{Setting{Name: "probe", Group: GroupGate, NarrowedPerResource: true, Bool: true, shape: asGivenShape}, "config: setting probe is NarrowedPerResource, which only the access gate's rule lists may be (ADR-0035 §6)"},
		{Setting{Name: "probe", Group: GroupIdP, NarrowedPerResource: true, shape: listShape}, "config: setting probe is NarrowedPerResource, which only the access gate's rule lists may be (ADR-0035 §6)"},
		{Setting{Name: "probe", Group: GroupGate, PerResource: true, NarrowedPerResource: true, shape: listShape}, "config: setting probe is NarrowedPerResource, which only the access gate's rule lists may be (ADR-0035 §6)"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			defer func() {
				if r := recover(); r != tc.want && (r != nil || tc.want != "") {
					t.Errorf("checkPerResource panicked with %#v, want %q (none when empty)", r, tc.want)
				}
			}()
			checkPerResource([]Setting{tc.s})
		})
	}
	checkPerResource(registry)
}

// A one-entry resources file is not the flat settings: its resource is named, and there is no
// default resource (ADR-0035 §11).
func TestAOneEntryResourcesFileHasNoDefaultResource(t *testing.T) {
	c, err := loadResources(t, `{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources) != 1 || c.DefaultResource != nil || c.Resources[0].Name != "a" {
		t.Errorf("resources %+v, default %v", c.Resources, c.DefaultResource)
	}
}

// The flat settings fill their one Resource, and only it: Config has no field of a Resource field's
// name (ADR-0035 §11), and each Resource field is set away from its zero value by the flat settings of
// an HTTP or a stdio upstream, or of an oidc exchange.
func TestTheFlatSettingsFillTheOneResourceAndNoConfigField(t *testing.T) {
	files := maps.Clone(oidcSecrets)
	files["/run/secrets/up"], files["/run/secrets/env"], files["/run/secrets/client.pem"] = "k3y", "A=b", "PEM"
	read := filesOver(files)
	http := append(slices.Clone(base), "BYWARD_UPSTREAM_HEADER_TIMEOUT=7s", "BYWARD_UPSTREAM_CREDENTIAL_FILE=/run/secrets/up",
		"BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Key", "BYWARD_UPSTREAM_STRIP_HEADERS=X-A", "BYWARD_SCOPE=files", "BYWARD_SCOPE_DESCRIPTION=Files",
		"BYWARD_RESOURCE_NAME=Files", "BYWARD_RESOURCE_DOCUMENTATION=https://docs.example.com", "BYWARD_ASSERTION_HEADER=X-Id",
		"BYWARD_ASSERTION_CLAIMS=roles,groups", "BYWARD_ASSERTION_UNVERIFIED_EMAIL=true", "BYWARD_IDENTITY_HEADERS=true",
		"BYWARD_OBO_SCOPES=api://x/.default", "BYWARD_OBO_HEADER=X-Down", "BYWARD_OBO_HEADER_VALUE=bare")
	stdio := slices.DeleteFunc(slices.Clone(base), func(e string) bool { return strings.HasPrefix(e, "BYWARD_UPSTREAM_URL=") })
	stdio = append(stdio, `BYWARD_UPSTREAM_COMMAND=["/bin/x","-v"]`, "BYWARD_UPSTREAM_ENV_FILE=/run/secrets/env", "BYWARD_STDIO_STREAM_IDLE_TIMEOUT=2m", "BYWARD_STDIO_MAX_PROCESSES_PER_RESOURCE=3",
		"BYWARD_STDIO_REQUEST_TIMEOUT=9s", "BYWARD_STDIO_ISOLATION=on", "BYWARD_STDIO_ISOLATION_PATHS=/opt/x")
	mtls := append(withHTTPS(slices.Clone(base)), "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=/run/secrets/client.pem",
		"BYWARD_UPSTREAM_TLS_CA_FILE=/etc/byward/upstream-ca.pem")
	exchange := append(slices.Clone(oidcBase), append(slices.Clone(oidcExchange), "BYWARD_GATE_ROLES=r", "BYWARD_OBO_AUDIENCE=api", "BYWARD_OBO_SCOPES=api-scope")...)
	// Gate is a resources file's only: the flat settings' gate is the proxy's (Config.Gate*), which
	// TestTheFlatSettingsLeaveTheResourcesGateEmpty pins.
	// An upstream's Name and Resource are the resources file's, and its values and secretFiles a
	// resource's of the file: the flat settings' Config.Values has those. Gateway mode is the
	// resources file's only (ADR-0036 §1), and so are tool permissions (§4), the app caller sets a
	// gate admits (§7 as amended) and add-ons (§22).
	own := map[string]bool{"Name": true, "Path": true, "settings": true, "secretFiles": true, "values": true, "Gate": true, "Resource": true, "Gateway": true, "Permissions": true, "AppCallers": true, "AddOns": true}
	set := map[string]bool{}
	for name, env := range map[string][]string{"http": http, "https with mTLS": mtls, "stdio": stdio, "an oidc exchange by audience": exchange} {
		t.Run(name, func(t *testing.T) {
			c, _, err := Load(nil, env, read)
			if err != nil {
				t.Fatal(err)
			}
			cv := reflect.ValueOf(*c)
			// A resource's fields, and its upstream's (Resource.Upstream groups them).
			for _, r := range []reflect.Value{reflect.ValueOf(*c.DefaultResource), reflect.ValueOf(c.DefaultResource.Upstream)} {
				for i := range r.NumField() {
					f := r.Type().Field(i)
					if own[f.Name] {
						continue
					}
					if cv.FieldByName(f.Name).IsValid() {
						t.Errorf("Config has a field %s, a resource's: it belongs on Resource only", f.Name)
					}
					set[f.Name] = set[f.Name] || !r.Field(i).IsZero()
				}
			}
		})
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[Resource](), reflect.TypeFor[Upstream]()} {
		for _, f := range reflect.VisibleFields(typ) {
			if !own[f.Name] && !set[f.Name] {
				t.Errorf("no case here sets %s.%s, so it is not compared away from its zero value: add one", typ.Name(), f.Name)
			}
		}
	}
}

// The proxy's own settings load the same beside a resources file as beside the flat settings: every
// Config field that is not a resource's is equal for a deployment given both ways, a stdio upstream
// with its caps and an exchange client, whose settings a resource's checks read (Config.resource).
// The exchange client authenticates with its secret, or with its key, key ID and algorithm.
func TestAOneEntryFileKeepsTheProxysOwnSettingsAsTheFlatSettingsDo(t *testing.T) {
	files := maps.Clone(oidcSecrets)
	files["/run/secrets/key.pem"] = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
	files["/etc/byward/resources.json"] = `{"resources": [{"name": "a", "path": "/mcp", "upstream-command": ["/bin/x"], "obo-audience": "api", "obo-scopes": ["api-scope"]}]}`
	read := filesOver(files)
	byKey := []string{"BYWARD_OBO_CLIENT_ID=x", "BYWARD_OBO_CLIENT_KEY_FILE=/run/secrets/key.pem", "BYWARD_OBO_CLIENT_KEY_ID=kid", "BYWARD_OBO_CLIENT_KEY_ALG=RS256"}
	for name, client := range map[string][]string{"by secret": oidcExchange, "by key": byKey} {
		t.Run(name, func(t *testing.T) {
			// The proxy's own settings: oidcBeside's without its public URL and resources file.
			proxy := append(slices.Clone(oidcBeside[2:]), append(slices.Clone(client), "BYWARD_STDIO_MAX_PROCESSES=7", "BYWARD_STDIO_MAX_PROCESSES_PER_USER=3")...)
			flat, _, err := Load(nil, append(slices.Clone(proxy), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["/bin/x"]`,
				"BYWARD_OBO_AUDIENCE=api", "BYWARD_OBO_SCOPES=api-scope"), read)
			if err != nil {
				t.Fatal(err)
			}
			file, _, err := Load(nil, append(slices.Clone(proxy), "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE=/etc/byward/resources.json"), read)
			if err != nil {
				t.Fatal(err)
			}
			kept := file.OBOClientSecret != ""
			if name == "by key" {
				kept = file.OBOClientKey != "" && file.OBOClientKeyID == "kid" && file.OBOClientKeyAlg == "RS256"
			}
			if !kept || file.StdioMaxProcesses != 7 {
				t.Errorf("beside the file: exchange client kept %v, stdio cap %d", kept, file.StdioMaxProcesses)
			}
			skip := map[string]bool{"Values": true, "PublicURL": true, "Resources": true, "ResourcesFile": true, "DefaultResource": true}
			for f := range reflect.TypeFor[Resource]().Fields() {
				skip[f.Name] = true
			}
			fv, cv := reflect.ValueOf(*flat), reflect.ValueOf(*file)
			for i := range fv.NumField() {
				f := fv.Type().Field(i)
				if !skip[f.Name] && f.IsExported() && !reflect.DeepEqual(fv.Field(i).Interface(), cv.Field(i).Interface()) {
					t.Errorf("Config.%s differs beside a resources file", f.Name) // values not shown: some are secrets
				}
			}
		})
	}
}

// A flat per-resource secret beside a resources file is refused as one, and its file is never read
// (#631): the refusal names the key to give in the file, whether or not the file exists.
func TestAFlatSecretBesideAResourcesFileIsRefusedUnread(t *testing.T) {
	_, err := loadResources(t, `{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`, nil, "BYWARD_UPSTREAM_CREDENTIAL_FILE=/nonexistent/cred")
	const want = "BYWARD_UPSTREAM_CREDENTIAL_FILE is set, but with BYWARD_RESOURCES_FILE each resource sets it for itself"
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("got %v, want only %q", err, want)
	}
}

// validateResourcesFile validates file, a resources file that may hold comments and trailing commas,
// against the generated schema an editor reads.
func validateResourcesFile(t *testing.T, file []byte) error {
	t.Helper()
	var s jsonschema.Schema
	if err := json.Unmarshal([]byte(resourcesSchema()), &s); err != nil {
		t.Fatal(err)
	}
	schema, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	std, err := registration.StandardizeJSON(file)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(std, &v); err != nil {
		t.Fatal(err)
	}
	return schema.Validate(v)
}

// The generated schema accepts what config accepts, as a JSON Schema validator reads it: every name,
// path and key value config reads, and every file config loads, at its limits too (a path of
// maxResourcePath characters, maxResources resources, a stdio resource, secret files), validates;
// a name or path config refuses for a character, a slash or its length does not. An editor checking
// a file against the schema never flags a file byward loads.
func TestTheResourcesSchemaAcceptsWhatConfigAccepts(t *testing.T) {
	validates := func(file string) error { return validateResourcesFile(t, []byte(file)) }
	fileOf := func(entry map[string]any) string {
		b, err := json.Marshal(map[string]any{"resources": []any{entry}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	longest := "/" + strings.Repeat("a", maxResourcePath-1)
	for _, tc := range []struct {
		key      string
		accepted []string
		refused  []string
	}{
		{"name", []string{"graph", "a-1", strings.Repeat("a", 32)}, []string{"Graph", "", strings.Repeat("a", 33), "a_b"}},
		{"path", []string{"/a", "/graph/mcp", "/A_b-c~", "/a.b", "/v1.2/mcp", longest}, []string{"/", "/a/", "/a b", "/é", "/a%2Fb", "/{x}", "a", longest + "a"}},
	} {
		read, entry := resourceName, func(v string) map[string]any { return map[string]any{"name": v, "path": "/a"} }
		if tc.key == "path" {
			read, entry = resourcePath, func(v string) map[string]any { return map[string]any{"name": "a", "path": v} }
		}
		for _, v := range tc.accepted {
			if _, err := read("", obj(tc.key, v)); err != nil {
				t.Fatalf("config refuses the %s %q: fix the test", tc.key, v)
			}
			if err := validates(fileOf(entry(v))); err != nil {
				t.Errorf("the schema refuses the %s %q, which config accepts: %v", tc.key, v, err)
			}
		}
		for _, v := range tc.refused {
			if _, err := read("", obj(tc.key, v)); err == nil {
				t.Fatalf("config accepts the %s %q: fix the test", tc.key, v)
			}
			if validates(fileOf(entry(v))) == nil {
				t.Errorf("the schema accepts the %s %q, which config refuses", tc.key, v)
			}
		}
	}
	for key, st := range resourceSettings() {
		reads := 0
		for _, v := range []string{`"x"`, `""`, `true`, `["x"]`, `[]`, `[""]`, `["x",""]`} {
			var err error
			if st.Secret() { // a secret's key is the path of its file, a string that is not empty
				var path string
				if json.Unmarshal([]byte(v), &path) != nil || path == "" {
					continue
				}
			} else if _, err = jsonForm(st, key, json.RawMessage(v)); err == nil && key == commandSetting {
				_, err = parseUpstreamCommand(Value{Setting: st, Given: NewOpaque(v)}, nil) // the program is checked after the form
			}
			if err != nil {
				continue
			}
			reads++
			if err := validates(fileOf(map[string]any{"name": "a", "path": "/a", key: json.RawMessage(v)})); err != nil {
				t.Errorf("%s: the schema refuses %s, which config reads: %v", key, v, err)
			}
		}
		if reads == 0 {
			t.Errorf("%s: config reads none of the samples: add one it reads", key)
		}
	}
	most := make([]string, maxResources)
	for i := range most {
		most[i] = fmt.Sprintf(`{"name": "r%d", "path": "/r%d", "upstream-url": "http://u/mcp"}`, i, i)
	}
	// A gateway resource's upstream names (ADR-0036 §23), as the schema and config read them.
	gatewayOf := func(name string) string {
		return fileOf(map[string]any{"name": "g", "path": "/g", "upstreams": []any{map[string]any{"name": name, "upstream-url": "http://u/mcp"}}})
	}
	for _, v := range []string{"a", "a-b", "a1-2b", strings.Repeat("a", maxUpstreamName)} {
		if _, err := loadResources(t, gatewayOf(v), nil); err != nil {
			t.Fatalf("config refuses the upstream name %q: fix the test", v)
		}
		if err := validates(gatewayOf(v)); err != nil {
			t.Errorf("the schema refuses the upstream name %q, which config accepts: %v", v, err)
		}
	}
	for _, v := range []string{"", "A", "a_b", "-a", "a-", "a--b", strings.Repeat("a", maxUpstreamName+1)} {
		if _, err := loadResources(t, gatewayOf(v), nil); err == nil {
			t.Fatalf("config accepts the upstream name %q: fix the test", v)
		}
		if validates(gatewayOf(v)) == nil {
			t.Errorf("the schema accepts the upstream name %q, which config refuses", v)
		}
	}
	files := maps.Clone(twoResourcesFiles)
	files["/etc/byward/weather.key"] = "k3y\n"
	for name, file := range map[string]string{"two resources, one stdio, with secret files": twoResources, "maxResources resources": `{"resources": [` + strings.Join(most, ", ") + `]}`,
		"a gateway resource beside a direct one": gatewayFile, "tool permissions": permissionsFile(okCallers, okRules)} {
		if _, err := loadResources(t, file, files); err != nil {
			t.Fatalf("%s: config refuses it: fix the test: %v", name, err)
		}
		if err := validates(file); err != nil {
			t.Errorf("%s: the schema refuses a file config loads: %v", name, err)
		}
	}
	// App caller sets (ADR-0036 §7): a gateway resource's gate-app-callers and app sets loads and
	// validates; a set of client IDs alone is refused by both.
	apps := appsFile(okAppCallers, `["ci", "bots"]`, `, "tools": [{"callers": ["ci"], "allow": ["deploy"]}]`, "")
	if _, err := loadResources(t, apps, nil, "BYWARD_APP_TOKENS=entra"); err != nil {
		t.Fatalf("app callers: config refuses it: fix the test: %v", err)
	}
	if err := validates(apps); err != nil {
		t.Errorf("app callers: the schema refuses a file config loads: %v", err)
	}
	idsOnly := appsFile(`{"ci": {"app-client-ids": ["00000000-0000-0000-0000-0000000000C1"]}, "bots": {"app-roles": ["Robot"]}}`, `["bots"]`, "", "")
	if _, err := loadResources(t, idsOnly, nil, "BYWARD_APP_TOKENS=entra"); err == nil {
		t.Fatal("config accepts a set of client IDs alone: fix the test")
	}
	if validates(idsOnly) == nil {
		t.Error("the schema accepts a set of client IDs alone, which config refuses")
	}
}

// obj is a resource entry holding key: value.
func obj(key, value string) map[string]json.RawMessage {
	raw, _ := json.Marshal(value) // strings always marshal
	return map[string]json.RawMessage{key: raw}
}

// Refusals beside a resources file that the table above cannot express: a command after --, a
// secret's file refused for the upstream mode, which is never opened (#631), and, without
// authentication, a resource's key that configures it, beside the relaxation a stdio resource adds.
func TestAResourcesFileIsRefusedForWhatComesWithIt(t *testing.T) {
	read := func(file string) readFileFunc {
		return filesOver(map[string]string{"/etc/byward/resources.json": file})
	}
	const httpFile = `{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`
	_, _, err := Load([]string{"--", "/bin/x"}, resourcesBase, read(httpFile))
	if want := "the command after -- is set, but with BYWARD_RESOURCES_FILE each resource sets its own upstream: give it as the key upstream-command"; err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "--upstream-command") {
		t.Errorf("a command after --: got %v, want only %q, not the flag it was not given by", err, want)
	}

	_, err = loadResources(t, `{"resources": [{"name": "a", "path": "/a", "upstream-command": ["/bin/x"], "upstream-credential-file": "/nonexistent/cred"}]}`, nil)
	if want := "resource a: upstream-credential-file is for an HTTP upstream"; err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("an HTTP secret beside a stdio upstream: got %v, want only %q, its file unopened", err, want)
	}

	noAuth := []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_PUBLIC_URL=http://127.0.0.1:8080", "BYWARD_LISTEN=127.0.0.1:8080", "BYWARD_RESOURCES_FILE=/etc/byward/resources.json"}
	_, _, err = Load(nil, noAuth, read(`{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "assertion-header": "X-Id"}]}`))
	if want := "BYWARD_RESOURCES_FILE: resource a: assertion-header"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("an authentication key without authentication: got %v, want a refusal naming %q", err, want)
	}
	_, _, err = Load(nil, noAuth, read(`{"resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", "gate-roles": ["MCP.User"]}]}`))
	if want := "BYWARD_INSECURE_NO_AUTH cannot be combined with BYWARD_RESOURCES_FILE: resource a: gate-roles"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("a gate rule without authentication: got %v, want a refusal naming %q", err, want)
	}
	c, _, err := Load(nil, noAuth, read(`{"resources": [{"name": "a", "path": "/a", "upstream-command": ["/bin/x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(c.Relaxations, func(r string) bool { return strings.HasPrefix(r, "stdio upstream without authentication") }) {
		t.Errorf("a stdio resource without authentication: relaxations %q, want the stdio one", c.Relaxations)
	}
}

// Each resource's settings are named as its keys in the file, through the Values it was read from
// (Config.ValuesOf), under Entra and under an oidc IdP exchanging tokens by audience.
func TestEachResourcesSettingsAreNamedAsItsKeys(t *testing.T) {
	entra, err := loadResources(t, twoResources, twoResourcesFiles)
	if err != nil {
		t.Fatal(err)
	}
	files := maps.Clone(oidcSecrets)
	files["/etc/byward/resources.json"] = `{"resources": [{"name": "exchange", "path": "/x", "upstream-url": "http://x:9000/mcp", "obo-audience": "api", "obo-scopes": ["api-scope"]}]}`
	oidc, _, err := Load(nil, append(slices.Clone(oidcBeside), oidcExchange...), filesOver(files))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Config{entra, oidc} {
		for i := range c.Resources {
			r := &c.Resources[i]
			if got := c.ValuesOf(r).Named("upstream-url"); got != "BYWARD_RESOURCES_FILE: resource "+r.Name+": upstream-url" {
				t.Errorf("resource %s names upstream-url %q", r.Name, got)
			}
		}
	}
	if !oidc.Resources[0].Upstream.DownstreamTokens() {
		t.Error("a resource with obo-audience exchanges no token")
	}
}

// A resource's gate rule lists fill its Gate, each its own and never the proxy's (ADR-0035 §2, §6):
// one resource narrows, another gives none and keeps an empty Gate; the proxy's gate is unchanged.
func TestAResourcesGateRulesFillItsGateAndLeaveTheProxysAsTheyAre(t *testing.T) {
	c, err := loadResources(t, `{"resources": [
		{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"},
		{"name": "b", "path": "/b", "upstream-url": "http://b:9000/mcp", "gate-roles": ["MCP.Admin", "MCP.Ops"], "gate-groups": ["00000000-0000-0000-0000-0000000000aa"]}
	]}`, nil, "BYWARD_GATE_ROLES=MCP.User")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Resources[0].Gate; !reflect.DeepEqual(got, GateRules{}) {
		t.Errorf("a resource with no gate keys has the rules %+v, want none (never the proxy's)", got)
	}
	want := GateRules{Roles: []string{"MCP.Admin", "MCP.Ops"}, Groups: []string{"00000000-0000-0000-0000-0000000000aa"}}
	if got := c.Resources[1].Gate; !reflect.DeepEqual(got, want) {
		t.Errorf("resource b's rules %+v, want %+v", got, want)
	}
	if !slices.Equal(c.GateRoles, []string{"MCP.User"}) || c.GateGroups != nil {
		t.Errorf("the proxy's gate: roles %q, groups %q, want only its own role MCP.User", c.GateRoles, c.GateGroups)
	}
	var shown []string
	for _, s := range c.Shown() {
		shown = append(shown, s.Name+"="+s.Value)
	}
	if !slices.Contains(shown, "BYWARD_RESOURCES_FILE: resource b: gate-roles=MCP.Admin,MCP.Ops") {
		t.Errorf("--print-config lacks resource b's gate-roles: %q", shown)
	}
}

// Without a resources file nothing changes: the flat gate settings are the proxy's gate, and the one
// resource they make adds no rules of its own (ADR-0035 §10).
func TestTheFlatSettingsLeaveTheResourcesGateEmpty(t *testing.T) {
	c, _, err := Load(nil, append(slices.Clone(base), "BYWARD_GATE_ROLES=MCP.User", "BYWARD_GATE_TENANTS=00000000-0000-0000-0000-0000000000a1"), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.DefaultResource.Gate, GateRules{}) {
		t.Errorf("the flat settings' resource has gate rules %+v, want none: the flat gate is the proxy's", c.DefaultResource.Gate)
	}
	if !slices.Equal(c.GateRoles, []string{"MCP.User"}) || len(c.GateTenants) != 1 {
		t.Errorf("the proxy's gate: roles %q, tenants %q", c.GateRoles, c.GateTenants)
	}
}

// A resources file may carry comments, trailing commas and a $schema key for an editor (ADR-0036 §9):
// it loads as the same file without them. A $schema that is not a string is refused, and an error in
// a commented file names the resource the strict reader would name.
func TestAResourcesFileTakesCommentsTrailingCommasAndASchema(t *testing.T) {
	const commented = `{
  "$schema": "https://byward.dev/resources-file.schema.json",
  // Why this resource exists: the graph team's tools.
  "resources": [
    {"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", /* the old one */},
  ],
}
`
	c, err := loadResources(t, commented, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Resources) != 1 || c.Resources[0].Name != "a" || c.Resources[0].Upstream.URL.String() != "http://a:9000/mcp" {
		t.Fatalf("resources = %+v", c.Resources)
	}
	for name, tc := range map[string]struct{ file, want string }{
		"a $schema that is not a string": {`{"$schema": 1, "resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`,
			"BYWARD_RESOURCES_FILE: $schema: want a string, the schema's URL; got a number"},
		"a $schema that is null": {`{"$schema": null, "resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`,
			"BYWARD_RESOURCES_FILE: $schema: want a string, the schema's URL; got null"},
		"an empty $schema": {`{"$schema": "", "resources": [{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp"}]}`,
			"BYWARD_RESOURCES_FILE: $schema: want a string, the schema's URL; got an empty string"},
		"an unknown key after a comment": {"{\n  // a\n  \"resources\": [{\"name\": \"a\", \"path\": \"/a\", \"upstream-url\": \"http://a:9000/mcp\", \"nope\": 1}]\n}",
			"BYWARD_RESOURCES_FILE: resource a: want keys it takes; got an unknown key (4 characters, not shown)"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadResources(t, tc.file, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v\nwant an error containing %q", err, tc.want)
			}
		})
	}
}
