package server

import (
	"path/filepath"
	"slices"
	"strings"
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
	startup := func(cfg *config.Config) []Warning { // the configuration's startup warnings that name a setting, through configWarnings
		parts, err := loadAuthParts(cfg, nil)
		if err != nil {
			return []Warning{{Setting: "loadAuthParts: " + err.Error()}}
		}
		w, err := configWarnings(cfg, parts)
		if err != nil {
			return []Warning{{Setting: "configWarnings: " + err.Error()}}
		}
		return slices.DeleteFunc(w, func(w Warning) bool { return w.Setting == "" })
	}
	oidc := func(t *testing.T) []string { return oidcEnv(t, "oidc", "https://idp.example.com", "byward", "s3cret") }
	for _, tc := range []struct {
		name, resource, key string
		warnings            func(cfg *config.Config) []Warning
		env                 func(t *testing.T) []string // nil for authEnv, under Entra
	}{
		{"a redundant strip", `"upstream-url":"http://u/a","upstream-strip-headers":["Authorization"]`, "upstream-strip-headers", startup, nil},
		{"plain identity headers", `"upstream-url":"http://u/a","identity-headers":true`, "identity-headers", allResourceWarnings, nil},
		{"an unverified email without email", `"upstream-url":"http://u/a","assertion-unverified-email":true`, "assertion-claims", allResourceWarnings, nil},
		{"unverified emails", `"upstream-url":"http://u/a","assertion-claims":["email"],"assertion-unverified-email":true`, "assertion-unverified-email", allResourceWarnings, nil},
		{"generic consent wording", `"upstream-url":"http://u/a"`, "scope-description", allResourceWarnings, nil},
		{"stdio processes holding downstream tokens", `"upstream-command":["/bin/sh"],"stdio-isolation":"off","obo-scopes":["https://graph.microsoft.com/User.Read"]`, "obo-scopes", allResourceWarnings, nil},
		{"stdio processes holding tokens for an audience", `"upstream-command":["/bin/sh"],"stdio-isolation":"off","obo-audience":"api"`, "obo-audience", allResourceWarnings, oidc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			description := `,"scope-description":"Read files"`
			if tc.key == "scope-description" {
				description = ""
			}
			file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a",`+tc.resource+description+`},`+quiet+`]}`, 0o600)
			env := authEnv
			if tc.env != nil {
				env = func(t testing.TB) []string { return tc.env(t.(*testing.T)) }
			}
			cfg := loadResourcesFile(t, env(t), file)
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
	for i := range cfg.Resources {
		w = append(w, resourceWarnings(cfg, &cfg.Resources[i], true)...)
	}
	return w
}

// check --offline runs each resource's upstream checks and warnings, not the proxy's flat settings'
// alone: a stdio resource after an HTTP one has its missing command refused, and its unisolated
// processes warned of, both named by its key.
func TestCheckOfflineChecksEachResourcesUpstream(t *testing.T) {
	const http = `{"name":"h","path":"/h","upstream-url":"http://u/h"}`
	missing := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[`+http+`,{"name":"a","path":"/a","upstream-command":["/nonexistent/x"],"stdio-isolation":"off"}]}`, 0o600)
	if _, err := checkOffline(loadResourcesFile(t, authEnv(t), missing)); err == nil || !strings.Contains(err.Error(), "BYWARD_RESOURCES_FILE: resource a: upstream-command") {
		t.Errorf("a missing command: got %v, want it refused naming resource a's upstream-command", err)
	}
	unisolated := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[`+http+`,{"name":"a","path":"/a","upstream-command":["/bin/sh"],"stdio-isolation":"off"}]}`, 0o600)
	warnings, err := checkOffline(loadResourcesFile(t, authEnv(t), unisolated))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warnings, func(w Warning) bool {
		return strings.Contains(w.Setting, "BYWARD_RESOURCES_FILE: resource a: stdio-isolation")
	}) {
		t.Errorf("warnings %v, want one for resource a's stdio-isolation", warnings)
	}
}
