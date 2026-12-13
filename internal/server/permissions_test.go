package server

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// SPIKE (#907): tool permissions end to end (ADR-0036 §§4, 11, 24).

// permittedGateway is a gateway at a whose weather upstream allows forecast to the forecasters caller
// set only, and whose files upstream has no rules.
func permittedGateway(t *testing.T) *severalEnv {
	t.Helper()
	return severalServerWith(t, severalOptions{gateway: modernWeather,
		keys:    map[string]map[string]any{"a": {"assertion-claims": []string{"roles"}}},
		callers: map[string]any{"forecasters": map[string]any{"roles": []string{"Weather.Read"}}},
		upstreamKeys: map[string]map[string]any{"weather": {
			"tools": []map[string]any{{"callers": []string{"forecasters"}, "allow": []string{"forecast"}}},
		}},
	})
}

func (s gatewaySession) toolNames() []string {
	s.e.t.Helper()
	var list struct{ Tools []struct{ Name string } }
	if err := json.Unmarshal(s.rpc("tools/list", struct{}{}).Result, &list); err != nil {
		s.e.t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	return names
}

// A caller set's role decides per request, from the proxy token's claims: the user with the role
// lists and calls weather_forecast; the user without it never sees it, and a call to it answers
// exactly as a tool that does not exist. The upstream with no rules serves both (§4).
func TestAToolARuleAllowsOnlyToACallerSetIsMissingForEveryoneElse(t *testing.T) {
	e := permittedGateway(t)
	e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: fakeidp.NewGUID(), Roles: []string{"Weather.Read"}}))
	reader := e.openGateway()
	e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: fakeidp.NewGUID(), Roles: []string{"Mail.Read"}}))
	other := e.openGateway()

	files := []string{"files_whoami", "files_elicit", "files_changetools"}
	if got, want := reader.toolNames(), append([]string{"weather_forecast"}, files...); !slices.Equal(got, want) {
		t.Errorf("the forecaster's tools/list: %v, want %v", got, want)
	}
	if got := other.toolNames(); !slices.Equal(got, files) {
		t.Errorf("the other user's tools/list: %v, want only the files upstream's %v", got, files)
	}
	if got := text(t, reader.rpc("tools/call", map[string]any{"name": "weather_forecast", "arguments": map[string]string{"city": "Utrecht"}}).Result); got != `weather {"city":"Utrecht"}` {
		t.Errorf("the forecaster's call: %q, want the upstream's answer", got)
	}
	refused := other.rpc("tools/call", map[string]any{"name": "weather_forecast", "arguments": map[string]string{}})
	missing := other.rpc("tools/call", map[string]any{"name": "weather_nothing", "arguments": map[string]string{}})
	if refused.Error == nil || missing.Error == nil || refused.Error.Code != -32602 || missing.Error.Code != -32602 ||
		strings.Replace(refused.Error.Message, "weather_forecast", "X", 1) != strings.Replace(missing.Error.Message, "weather_nothing", "X", 1) {
		t.Errorf("a refused call: %+v; a missing one: %+v; want both -32602 with the same message", refused.Error, missing.Error)
	}
}

// §24 points 3 and 4, and G3's open point: each refusal stops startup, naming where it is, and so
// does a rule without authentication, where no request has claims for it.
func TestAToolPermissionShapeThatCannotBeMeantRefusesStartup(t *testing.T) {
	rule := func(r map[string]any) map[string]map[string]any {
		return map[string]map[string]any{"weather": {"tools": []map[string]any{r}}}
	}
	users := map[string]any{"users": map[string]any{"roles": []string{"U"}}}
	for name, tc := range map[string]struct {
		callers   map[string]any
		upstreams map[string]map[string]any
		want      string
	}{
		"an unknown caller kind":    {map[string]any{"users": map[string]any{"tenants": []string{"x"}}}, nil, "callers: users: want keys it takes; got an unknown key"},
		"an unknown rule key":       {users, rule(map[string]any{"callers": []string{"users"}, "deny": []string{"x"}}), "tools: rule 1: want keys it takes; got an unknown key"},
		"an empty caller set":       {map[string]any{"users": map[string]any{}}, nil, "caller set users: it names no caller"},
		"an empty kind":             {map[string]any{"users": map[string]any{"roles": []string{}}}, nil, "roles: an empty list matches nobody"},
		"a mixed caller set":        {map[string]any{"users": map[string]any{"roles": []string{"U"}, "app-roles": []string{"A"}}}, nil, "split it into two caller sets"},
		"a dangling caller set":     {users, rule(map[string]any{"callers": []string{"admins"}, "allow": []string{"*"}}), "resource a: upstream weather: tools rule 1: callers: admins is not a caller set"},
		"a dangling toolset":        {users, rule(map[string]any{"callers": []string{"users"}, "toolsets": []string{"read"}}), "toolsets: read is not a toolset"},
		"a prefix wildcard":         {users, rule(map[string]any{"callers": []string{"users"}, "allow": []string{"get_*"}}), "allow: entry 1: want exact names"},
		"a rule key on a non-array": {users, map[string]map[string]any{"weather": {"tools": map[string]any{}}}, "tools: want an array of rules"},
	} {
		t.Run(name, func(t *testing.T) {
			err := gatewayStartup(t, tc.callers, tc.upstreams, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup: %v, want a refusal with %q", err, tc.want)
			}
		})
	}
	for name, tc := range map[string]struct {
		keys map[string]any
		want string
	}{
		"the search view": {map[string]any{"tools-view": "search"}, "tools-view: the search view is not built yet"},
		"another view":    {map[string]any{"tools-view": "grouped"}, "tools-view: want merged or search"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := gatewayStartup(t, nil, map[string]map[string]any{"$resource": tc.keys}, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup: %v, want a refusal with %q", err, tc.want)
			}
		})
	}
	t.Run("the merged view", func(t *testing.T) {
		if err := gatewayStartup(t, nil, map[string]map[string]any{"$resource": {"tools-view": "merged"}}, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the PostgreSQL store (§10)", func(t *testing.T) {
		dsn := filepath.Join(t.TempDir(), "dsn")
		if err := os.WriteFile(dsn, []byte("postgres://byward@db.example.com/byward"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := gatewayStartup(t, nil, nil, append(authEnv(t), "BYWARD_STORE_POSTGRES_DSN_FILE="+dsn))
		if err == nil || !strings.Contains(err.Error(), "gateway mode keeps state on one replica") {
			t.Fatalf("startup with the PostgreSQL store: %v, want a refusal", err)
		}
	})
	t.Run("without authentication", func(t *testing.T) {
		err := gatewayStartup(t, users, rule(map[string]any{"callers": []string{"users"}, "allow": []string{"*"}}), []string{"BYWARD_INSECURE_NO_AUTH=true"})
		if err == nil || !strings.Contains(err.Error(), "need authentication") {
			t.Fatalf("startup without authentication: %v, want a refusal: the rules would otherwise not apply", err)
		}
	})
}

// gatewayStartup is check --offline over a resources file with one gateway resource, a, whose one
// upstream, weather, takes upstreamKeys["weather"], beside callers (nil for none). env replaces the
// authentication settings when given. The error is the configuration's or the check's.
func gatewayStartup(t *testing.T, callers map[string]any, upstreamKeys map[string]map[string]any, env []string) error {
	t.Helper()
	weather := map[string]any{"name": "weather", "upstream-url": "https://weather.example.com/mcp"}
	maps.Copy(weather, upstreamKeys["weather"])
	res := map[string]any{"name": "a", "path": "/a", "upstreams": []map[string]any{weather}}
	maps.Copy(res, upstreamKeys["$resource"]) // the resource's own keys
	top := map[string]any{"resources": []map[string]any{res}}
	if callers != nil {
		top["callers"] = callers
	}
	raw, _ := json.Marshal(top)
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if env == nil {
		env = authEnv(t)
	}
	cfg, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
	if err != nil {
		return err
	}
	_, err = CheckOfflineReport(cfg)
	return err
}

// ADR-0036 §17: the Bundle A sitting's scenarios, written as resources files in the rule shape (§24),
// each pass check --offline with no warning about caller sets.
func TestTheBundleAScenariosLoadAsResourcesFiles(t *testing.T) {
	files, _ := filepath.Glob("testdata/adr-0036/*.json")
	if len(files) != 4 {
		t.Fatalf("scenario files: %v, want 4", files)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			report, err := checkScenario(t, f)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range report.Warnings {
				if strings.Contains(w.Message, "callers") {
					t.Errorf("warning: %s", w.Message)
				}
			}
		})
	}
}

// The mixed scenario decides as its file reads: readers get the read toolset of a, operators all of
// a, the night jobs (an app) the read toolset and no prompt, and everyone all of b, which has no rules.
func TestTheMixedBundleAScenarioDecidesAsItReads(t *testing.T) {
	cfg := scenarioConfig(t, "testdata/adr-0036/bundle-a-mixed.json")
	perms, _, err := toolPermissions(cfg, gate.Entra)
	if err != nil {
		t.Fatal(err)
	}
	a, b := perms[permissionKey("probes", "a")], perms[permissionKey("probes", "b")]
	reader := gate.Caller{Roles: []string{"Probe.Read"}}
	operator := gate.Caller{Roles: []string{"Probe.Operate"}}
	night := gate.Caller{App: true, Roles: []string{"Probe.Read"}}
	for _, tc := range []struct {
		name   string
		p      *gate.Permissions
		kind   gate.Kind
		caller gate.Caller
		tool   string
		want   bool
	}{
		{"a reader, a read tool", a, gate.Tools, reader, "whoami", true},
		{"a reader, another tool", a, gate.Tools, reader, "restart", false},
		{"an operator, any tool", a, gate.Tools, operator, "restart", true},
		{"the night jobs, a read tool", a, gate.Tools, night, "echo", true},
		{"the night jobs, another tool", a, gate.Tools, night, "restart", false},
		{"the night jobs, a prompt", a, gate.Prompts, night, "summary", false},
		{"a reader, a prompt", a, gate.Prompts, reader, "summary", true},
		{"anyone, a resource of a (no resources rule)", a, gate.Resources, operator, "file:///x", false},
		{"anyone, b", b, gate.Tools, gate.Caller{}, "anything", true},
	} {
		if got := tc.p.Allows(tc.kind, tc.caller, tc.tool); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func scenarioConfig(t *testing.T, file string) *config.Config {
	t.Helper()
	abs, _ := filepath.Abs(file)
	return loadResourcesFile(t, authEnv(t), abs)
}

func checkScenario(t *testing.T, file string) (OfflineReport, error) {
	t.Helper()
	return CheckOfflineReport(scenarioConfig(t, file))
}
