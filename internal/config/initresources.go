package config

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/byward-dev/byward/internal/logging"
)

// InitUpstream is one upstream `byward init resources` writes: its name and its URL as given, and
// From, what gave the URL, such as BYWARD_UPSTREAM_URL; empty for the Nth --upstream.
type InitUpstream struct{ Name, URL, From string }

// releaseTag is a release's tag as `go build` records it in the main module's version, a release
// candidate's included. A development build's "(devel)" and a pseudo-version are not tags.
var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`)

// SchemaURL is the resources file's JSON Schema at version's own tag, so the file an editor checks
// against is the one this byward reads (ADR-0036 §9). A build that is no release gets main's, which
// can differ from it, and false.
func SchemaURL(version string) (string, bool) {
	const at = "https://raw.githubusercontent.com/byward-dev/byward/%s/docs/reference/resources-file.schema.json"
	if releaseTag.MatchString(version) {
		return fmt.Sprintf(at, version), true
	}
	return fmt.Sprintf(at, "main"), false
}

// DirectPath is the path a direct deployment at publicURL serves: the URL's own path as it is
// escaped on the wire, which `byward init resources` keeps so that the URL stays (ADR-0036 §16). A
// path no resource can have, such as / or one ending in /, is refused, since the URL could not stay;
// the refusal names the setting and why, and never shows the path, but for a path byward serves
// itself, which it names.
func DirectPath(publicURL string) (string, error) {
	u, err := ParsePublicURL(publicURL)
	if err != nil {
		return "", err
	}
	return resourcePath(lookup("public-url").Env(), map[string]json.RawMessage{"path": jsonString(u.EscapedPath())})
}

// InitResources is the starting resources file `byward init resources` prints (ADR-0036 §9, §16):
// one gateway resource at path over upstreams. Path, each name and each URL are checked as Load
// checks them, and a URL is printed whole, so one whose text holds a secret's kind is refused, never
// printed. It writes no secret, credential or scope: comments name the keys for them.
func InitResources(path string, upstreams []InitUpstream, version string) (string, error) {
	if _, err := resourcePath("path", map[string]json.RawMessage{"path": jsonString(path)}); err != nil {
		return "", err
	}
	if len(upstreams) == 0 || len(upstreams) > MaxGatewayUpstreams {
		return "", fmt.Errorf("want 1 to %d upstreams; got %d", MaxGatewayUpstreams, len(upstreams))
	}
	seen := map[string]bool{}
	var entries []string
	for i, u := range upstreams {
		label := fmt.Sprintf("--upstream %d", i+1)
		name, err := upstreamName(label, map[string]json.RawMessage{"name": jsonString(u.Name)})
		if err != nil {
			return "", err
		}
		if seen[name] {
			return "", fmt.Errorf("%s: name: %s is given twice; each upstream needs a name of its own", label, name)
		}
		seen[name] = true
		val := Value{Setting: lookup("upstream-url"), Given: NewOpaque(u.URL), From: cmp.Or(u.From, label+": url")}
		if _, err := parseUpstreamURL(val); err != nil {
			return "", err
		}
		if kind := logging.ShownSecretKind(u.URL); kind != "" { // printed whole, as init entra's (#641)
			return "", secretKindRefusal(val, u.URL, kind)
		}
		entry, _ := json.Marshal(struct {
			Name string `json:"name"`
			URL  string `json:"upstream-url"`
		}{name, u.URL}) // marshalled whole, so no value is quoted by hand
		entries = append(entries, "      "+string(entry)+",")
	}
	schema, release := SchemaURL(version)
	var b strings.Builder
	fmt.Fprintf(&b, "// A starting resources file for byward: one gateway resource at %s (ADR-0036).\n", path)
	fmt.Fprintf(&b, "// Serve it with %s set to the origin only, such as https://mcp.example.com,\n", lookup("public-url").Env())
	fmt.Fprintf(&b, "// and %s set to this file's absolute path. Each upstream takes the keys in\n", lookup("resources-file").Env())
	b.WriteString("// docs/reference/settings.md#resources-file, such as upstream-credential-env, the name of a\n")
	b.WriteString("// variable holding its credential; the resource takes scope, resource-name and gate-roles.\n")
	if !release {
		b.WriteString("// This byward is not a release, so $schema is main's, which can differ from what it reads.\n")
	}
	fmt.Fprintf(&b, "{\n  \"$schema\": %s,\n  \"resources\": [\n", jsonString(schema))
	fmt.Fprintf(&b, "    {\"name\": \"mcp\", \"path\": %s, \"upstreams\": [\n", jsonString(path))
	b.WriteString(strings.Join(entries, "\n") + "\n")
	b.WriteString("    ]},\n  ],\n}\n")
	return b.String(), nil
}

// jsonString is s as a JSON string. Encoding a string cannot fail.
func jsonString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}
