package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The file `byward init resources` prints loads as startup loads it, as one gateway resource at /mcp
// over the upstreams given, in their order, and the schema an editor reads accepts it (ADR-0036 §9,
// §16).
func TestTheStartingResourcesFileLoadsAsOneGatewayAtMCP(t *testing.T) {
	for _, version := range []string{"v0.9.0", "(devel)"} {
		t.Run(version, func(t *testing.T) {
			file, err := InitResources("/mcp", []InitUpstream{{Name: "weather", URL: "http://weather:9000/mcp"}, {Name: "files-2", URL: "https://files.example.com/mcp"}}, version)
			if err != nil {
				t.Fatal(err)
			}
			c, err := loadResources(t, file, nil)
			if err != nil {
				t.Fatalf("the starting file does not load: %v\n%s", err, file)
			}
			var got []string
			for r, u := range c.Upstreams() {
				got = append(got, r.Name+" "+c.URL(r).Path+" "+u.Label()+" "+u.URL.String())
			}
			want := []string{
				"mcp /mcp resource mcp, upstream weather http://weather:9000/mcp",
				"mcp /mcp resource mcp, upstream files-2 https://files.example.com/mcp",
			}
			if len(c.Resources) != 1 || !c.Resources[0].IsGateway() || !slices.Equal(got, want) {
				t.Errorf("resources %d, gateway %v, upstreams\n%s\nwant\n%s", len(c.Resources), len(c.Resources) > 0 && c.Resources[0].IsGateway(), strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if err := validateResourcesFile(t, []byte(file)); err != nil {
				t.Errorf("the schema refuses the starting file: %v", err)
			}
		})
	}
}

// A gateway resource's most upstreams, 32, are all written, and the file loads.
func TestTheStartingFileTakesAsManyUpstreamsAsAGatewayResource(t *testing.T) {
	most := make([]InitUpstream, MaxGatewayUpstreams)
	for i := range most {
		most[i] = InitUpstream{Name: fmt.Sprintf("u%d", i), URL: "http://u/mcp"}
	}
	file, err := InitResources("/mcp", most, "v0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadResources(t, file, nil)
	if err != nil {
		t.Fatalf("the starting file does not load: %v", err)
	}
	if n := len(c.Resources[0].Upstreams()); n != 32 {
		t.Errorf("%d upstreams, want 32", n)
	}
}

// $schema names the schema at the build's own release tag, so the editor checks against what this
// byward reads; any other build gets main's, and the file says so.
func TestTheStartingFilesSchemaIsTheReleasesOwnOrMainsSaid(t *testing.T) {
	const at = "https://raw.githubusercontent.com/byward-dev/byward/%s/docs/reference/resources-file.schema.json"
	const said = "// This byward is not a release, so $schema is main's"
	for _, tc := range []struct{ version, ref string }{
		{"v0.9.0", "v0.9.0"},
		{"v1.12.3", "v1.12.3"},
		{"v0.9.0-rc.2", "v0.9.0-rc.2"},
		{"v10.0.0", "v10.0.0"},
		{"v0.9.10", "v0.9.10"},
		{"v0.10.0-rc.10", "v0.10.0-rc.10"},
		{"v0.9.0-rc12", "main"},
		{"(devel)", "main"},
		{"", "main"},
		{"unknown", "main"},
		{"v0.9.1-0.20261214101500-3fcf1412abcd", "main"}, // a pseudo-version
		{"v0.9.0+dirty", "main"},
		{"v0.9.0-beta", "main"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			file, err := InitResources("/mcp", []InitUpstream{{Name: "main", URL: "http://up:3001/mcp"}}, tc.version)
			if err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf(`"$schema": "`+at+`"`, tc.ref); !strings.Contains(file, want) {
				t.Errorf("want %s in\n%s", want, file)
			}
			if strings.Contains(file, said) != (tc.ref == "main") {
				t.Errorf("says it is not a release: %v, want %v", strings.Contains(file, said), tc.ref == "main")
			}
		})
	}
}

// A name or URL Load would refuse is refused before anything is printed, named as the operator gave
// it, and never shown: a URL is printed whole, so one holding a password or a secret's kind is never
// written.
func TestTheStartingFileRefusesWhatLoadRefusesWithoutShowingIt(t *testing.T) {
	many := make([]InitUpstream, MaxGatewayUpstreams+1)
	for i := range many {
		many[i] = InitUpstream{Name: fmt.Sprintf("u%d", i), URL: "http://u/mcp"}
	}
	const token = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	for _, tc := range []struct {
		name   string
		ups    []InitUpstream
		want   string
		hidden string
	}{
		{"no upstream", nil, "want 1 to 32 upstreams; got 0", ""},
		{"too many", many, "want 1 to 32 upstreams; got 33", ""},
		{"a name with an underscore", []InitUpstream{{Name: "we_ather", URL: "http://w/mcp"}}, "--upstream 1: name: want a name of 1 to 64", "we_ather"},
		{"an empty name", []InitUpstream{{Name: "", URL: "http://w/mcp"}}, "--upstream 1: name: want a name of 1 to 64", ""},
		{"a name given twice", []InitUpstream{{Name: "a", URL: "http://a/mcp"}, {Name: "a", URL: "http://b/mcp"}}, "--upstream 2: name: a is given twice", ""},
		{"a URL with a password", []InitUpstream{{Name: "a", URL: "http://u:hunter2@a/mcp"}}, "--upstream 1: url: want an absolute http(s) URL", "hunter2"},
		{"a URL that is not http", []InitUpstream{{Name: "a", URL: "ftp://a/mcp"}}, "--upstream 1: url: want an absolute http(s) URL", "ftp"},
		{"a URL holding a token", []InitUpstream{{Name: "a", URL: "http://a/mcp?t=" + token}}, "--upstream 1: url: want a value that is not a secret", token},
		{"the variable's URL", []InitUpstream{{Name: "main", URL: "http://u:hunter2@a/mcp", From: "BYWARD_UPSTREAM_URL"}}, "BYWARD_UPSTREAM_URL: want an absolute http(s) URL", "hunter2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := InitResources("/mcp", tc.ups, "v0.9.0")
			if err == nil {
				t.Fatalf("printed\n%s", file)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v\nwant %q", err, tc.want)
			}
			if tc.hidden != "" && strings.Contains(err.Error(), tc.hidden) {
				t.Errorf("the refusal shows %q: %v", tc.hidden, err)
			}
		})
	}
}

// The move from direct mode keeps the URL (ADR-0036 §16): the starting file's resource is served at
// exactly the URL the direct deployment served, its path's case and characters kept. A public URL
// whose path no resource can have is refused, naming the setting and why, never showing the path but
// for a path byward serves itself, since the URL could not stay: there is no silent /mcp.
func TestTheMoveFromDirectModeServesTheSameURL(t *testing.T) {
	for _, p := range []string{"/mcp", "/Tickets/MCP", "/a.b/c~d_e-f", "/v1.2/mcp"} {
		t.Run(p, func(t *testing.T) {
			public := "https://mcp.example.com" + p
			direct, _, err := Load(nil, append(slices.Clone(idpBase), "BYWARD_PUBLIC_URL="+public, "BYWARD_UPSTREAM_URL=http://up:3001/mcp"), baseFiles)
			if err != nil {
				t.Fatalf("the direct setup does not load: %v", err)
			}
			path, err := DirectPath(public)
			if err != nil {
				t.Fatal(err)
			}
			file, err := InitResources(path, []InitUpstream{{Name: "main", URL: "http://up:3001/mcp", From: "BYWARD_UPSTREAM_URL"}}, "v0.9.0")
			if err != nil {
				t.Fatal(err)
			}
			gateway, err := loadResources(t, file, nil)
			if err != nil {
				t.Fatalf("the starting file does not load: %v\n%s", err, file)
			}
			was, is := direct.URL(&direct.Resources[0]).String(), gateway.URL(&gateway.Resources[0]).String()
			if was != is || was != public {
				t.Errorf("direct mode served %s, the gateway resource %s; want both %s", was, is, public)
			}
		})
	}
	for name, tc := range map[string]struct{ public, hidden string }{
		"a trailing slash":     {"https://mcp.example.com/tickets/", "tickets"},
		"the whole origin":     {"https://mcp.example.com/", ""},
		"no path":              {"https://mcp.example.com", ""},
		"an encoded slash":     {"https://mcp.example.com/tick%2Fets", "tick"},
		"an encoded letter":    {"https://mcp.example.com/%41bc", "bc"},
		"a path byward serves": {"https://mcp.example.com/token", ""}, // byward's own path, named as such
		"none given":           {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			path, err := DirectPath(tc.public)
			if err == nil {
				t.Fatalf("kept %q", path)
			}
			if !strings.HasPrefix(err.Error(), "BYWARD_PUBLIC_URL") || (tc.hidden != "" && strings.Contains(err.Error(), tc.hidden)) {
				t.Errorf("got %v, want BYWARD_PUBLIC_URL named and %q not shown", err, tc.hidden)
			}
		})
	}
}
