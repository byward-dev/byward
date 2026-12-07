package server

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/byward-dev/byward/internal/config"
)

// With a resources file, each resource's startup warnings are its own, named by the file, the
// resource and the key that causes them, never by a flat variable; a resource that does not cause
// one gets none (ADR-0035 §2).
func TestEachResourcesWarningsNameItsKey(t *testing.T) {
	orig := hostPtraceWarning
	t.Cleanup(func() { hostPtraceWarning = orig })
	hostPtraceWarning = func() *Warning { return &Warning{Message: "the host lets processes read each other"} }
	const quiet = `{"name":"b","path":"/b","upstream-url":"http://u/b","scope-description":"Read files"}`
	for _, tc := range []struct {
		name, resource, key string
		warnings            func(cfg *config.Config) []Warning
	}{
		{"a redundant strip", `"upstream-url":"http://u/a","upstream-strip-headers":["Authorization"]`, "upstream-strip-headers", viewsRedundantStrips},
		{"plain identity headers", `"upstream-url":"http://u/a","identity-headers":true`, "identity-headers", allResourceWarnings},
		{"an unverified email without email", `"upstream-url":"http://u/a","assertion-unverified-email":true`, "assertion-claims", allResourceWarnings},
		{"generic consent wording", `"upstream-url":"http://u/a"`, "scope-description", allResourceWarnings},
		{"stdio processes holding downstream tokens", `"upstream-command":["/bin/sh"],"stdio-isolation":"off","obo-scopes":["https://graph.microsoft.com/User.Read"]`, "obo-scopes", allResourceWarnings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			description := `,"scope-description":"Read files"`
			if tc.key == "scope-description" {
				description = ""
			}
			file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a",`+tc.resource+description+`},`+quiet+`]}`, 0o600)
			cfg, _, err := config.Load(nil, append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			want := "BYWARD_RESOURCES_FILE: resource a: " + tc.key
			var named []string
			for _, w := range tc.warnings(cfg) {
				named = append(named, w.Setting)
			}
			if !slices.Equal(named, []string{want}) {
				t.Errorf("warnings name %q, want only %q", named, want)
			}
		})
	}
}

// allResourceWarnings are resourceWarnings for each of cfg's resources, under Entra.
func allResourceWarnings(cfg *config.Config) []Warning {
	var w []Warning
	for _, v := range cfg.Views() {
		w = append(w, resourceWarnings(v, true)...)
	}
	return w
}
