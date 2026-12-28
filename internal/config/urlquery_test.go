package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// queryRules classifies every URL setting by what it does with a query and a fragment (#1170, #658):
// refused at start, or kept in the value the proxy uses. A URL setting that does neither drops them
// silently, as the upstream URL did: the operator's query never reached the upstream, and the client's
// went instead. ok is a value the setting takes, env the configuration it loads in, and used, for a
// setting that keeps them, the value the proxy uses.
var queryRules = map[string]struct {
	keeps bool
	ok    string
	env   []string
	used  func(*Config) string
}{
	"public-url":             {ok: "https://mcp.example.com/mcp", env: base},
	"upstream-url":           {ok: "http://upstream:9000/mcp", env: base},
	"resource-documentation": {keeps: true, ok: "https://docs.example.com/mcp", env: base, used: func(c *Config) string { return c.Resources[0].ResourceDocumentation }},
	"oidc-issuer":            {ok: "https://sso.example.com/realms/acme", env: oidcBase},
	"client-denylist":        {ok: "https://app.example/client.json", env: base},
}

// Every URL setting refuses a query and a fragment, or keeps them in the value the proxy uses: flat,
// and as a resources file's key for a per-resource setting. A new URL setting fails until it is in
// queryRules.
func TestEveryURLSettingRefusesOrKeepsAQueryAndAFragment(t *testing.T) {
	files := filesOver(map[string]string{"/run/secrets/entra": "s3cret", "/run/secrets/oidc": "s3cret"})
	var urls []string
	for _, s := range registry {
		if s.shape != urlShape && s.shape != urlListShape {
			continue
		}
		urls = append(urls, s.Name)
		rule, ok := queryRules[s.Name]
		if !ok {
			t.Errorf("%s is a URL setting missing from queryRules: refuse a query and a fragment at start, or keep them in the value the proxy uses, and classify it", s.Name)
			continue
		}
		// flat loads the setting given v in rule's configuration; inFile, as the key of the one resource
		// in a resources file.
		flat := func(v string) (*Config, error) {
			c, _, err := Load(nil, append(without(s.Env())(slices.Clone(rule.env)), s.Env()+"="+v), files)
			return c, err
		}
		inFile := func(v string) (*Config, error) {
			r := map[string]string{"name": "a", "path": "/a", "upstream-url": "http://a:9000/mcp", s.Name: v}
			b, err := json.Marshal(map[string]any{"resources": []any{r}})
			if err != nil {
				t.Fatal(err)
			}
			return loadResources(t, string(b), nil)
		}
		ways := map[string]func(string) (*Config, error){"flat": flat}
		if s.PerResource {
			ways["in a resources file"] = inFile
		}
		if s.Name == "upstream-url" {
			ways["in a gateway"] = func(v string) (*Config, error) {
				b, err := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "a", "path": "/a", "upstreams": []any{map[string]string{"name": "u", s.Name: v}}}}})
				if err != nil {
					t.Fatal(err)
				}
				return loadResources(t, string(b), nil)
			}
		}
		for way, loadAs := range ways {
			if _, err := loadAs(rule.ok); err != nil {
				t.Fatalf("%s %s: %s: %v, want it to load", s.Name, way, rule.ok, err)
			}
			for _, v := range []string{rule.ok + "?q=1", rule.ok + "#f", rule.ok + "?q=1#f", rule.ok + "?", rule.ok + "#"} {
				c, err := loadAs(v)
				switch {
				case !rule.keeps && (err == nil || !isConfigError(err) || !strings.Contains(err.Error(), "query")):
					t.Errorf("%s %s: %s: %v, want it refused for its query or fragment", s.Name, way, v, err)
				case rule.keeps && err != nil:
					t.Errorf("%s %s: %s: %v, want it to load", s.Name, way, v, err)
				case rule.keeps && rule.used(c) != v:
					t.Errorf("%s %s: the proxy uses %q, want %q whole", s.Name, way, rule.used(c), v)
				}
			}
		}
	}
	for name := range queryRules {
		if !slices.Contains(urls, name) {
			t.Errorf("queryRules has %s, which is not a URL setting", name)
		}
	}
}

// Beside a resources file the public URL is an origin, checked apart from an endpoint's URL.
func TestAPublicURLBesideAResourcesFileRefusesAQueryAndAFragment(t *testing.T) {
	const file, origin = `{"resources":[{"name":"a","path":"/a","upstream-url":"http://a:9000/mcp"}]}`, "https://mcp.example.com"
	if _, err := loadResources(t, file, nil, "BYWARD_PUBLIC_URL="+origin); err != nil {
		t.Fatalf("%s: %v, want it to load", origin, err)
	}
	for _, end := range []string{"?", "#", "?q=1", "#f"} {
		_, err := loadResources(t, file, nil, "BYWARD_PUBLIC_URL="+origin+end)
		if err == nil || !isConfigError(err) || !strings.Contains(err.Error(), "BYWARD_PUBLIC_URL: want a URL without a query or fragment") {
			t.Errorf("%s: %v, want it refused for its query or fragment", origin+end, err)
		}
	}
}
