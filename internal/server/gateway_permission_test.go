package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/permission"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// readers is a group's object ID, as Entra sends it: the caller set below names it in lower case.
const readers = "6B3F1E2A-0C4D-4E5F-8A9B-1C2D3E4F5A6B"

// ada is the user the fake IdP signs in, in groups: one user, by a fixed object ID, whose groups a test
// may change at the IdP.
func ada(groups ...string) fakeidp.User {
	return fakeidp.User{OID: "8c1f6a2e-3b4d-4c5e-9f60-718293a4b5c6", Name: "Ada", Groups: groups}
}

// permissionOptions put upstream a's tool x behind caller set readers, by its group only, and leave b
// without rules; a also serves z, which no rule allows. Neither upstream opts into groups or roles.
func permissionOptions(groups ...string) severalOptions {
	return severalOptions{gateway: true,
		idp:  []fakeidp.Option{fakeidp.WithUser(ada(groups...))},
		top:  map[string]any{"callers": map[string]any{"readers": map[string]any{"groups": []string{strings.ToLower(readers)}}}},
		keys: map[string]map[string]any{"a": {"tools": []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"x"}}}}},
	}
}

// A caller set by group alone is honoured through a whole sign-in, though no upstream opts into
// groups: the broker seals the groups the caller sets name into the token (ADR-0036 §11), where the
// gateway decides; yet no upstream's assertion carries them (invariant 22). A caller in the group
// sees and calls x; z, which no rule allows, is missing from the list and refused as unknown, audited
// as refused (§15), and never served as a hidden name, which is the whole upstream's and read without
// a caller (#1004); a caller outside the group sees nothing of a; b, without rules, stays whole.
func TestACallerSetsGroupDecidesThroughASignInWithoutBeingAsserted(t *testing.T) {
	for _, c := range []struct {
		name   string
		groups []string
		tools  []string
	}{
		{"in the group", []string{readers, "other-group"}, []string{"a_x", "b_y"}},
		{"outside it", []string{"other-group"}, []string{"b_y"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := permissionOptions(c.groups...)
			opts.env = append(opts.env, internalListen)
			e := severalServerWith(t, opts)
			e.ups[resourceA].Handler = gatewayUpstream(e.down[resourceA], "x", "z", "has space")
			set := jwks(t, e.public, "mcp.example.com")
			access, _ := e.tokenFor(gatewayResource)
			if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, c.tools) {
				t.Fatalf("tools %v, want %v", got, c.tools)
			}
			if call := readAnswer(t, e.modern(access, "tools/call", "a_z")); call.Error == nil || call.Error.Code != -32602 {
				t.Errorf("a call to z, which no rule allows: %+v, want -32602", call)
			}
			for _, r := range methodRequests(e.ups[resourceA], "tools/call") {
				if strings.Contains(string(r.Body), `"z"`) {
					t.Error("the refused call reached its upstream")
				}
			}
			hidden := httptest.NewRecorder()
			e.internal.ServeHTTP(hidden, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/doctor/hidden-names", nil))
			if body := hidden.Body.String(); !strings.Contains(body, `"name":"has space"`) || strings.Contains(body, `"name":"z"`) {
				t.Errorf("hidden names %s: want has space, never the refused z", body)
			}
			x := readAnswer(t, e.modern(access, "tools/call", "a_x"))
			if allowed := slices.Contains(c.tools, "a_x"); allowed != (x.Error == nil && len(x.Result.Content) == 1) {
				t.Errorf("a call to x, allowed %v: %+v", allowed, x)
			}
			if allowed := slices.Contains(c.tools, "a_x"); allowed {
				last, _ := e.ups[resourceA].Last()
				raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
				claims := verified(t, set, raw, e.ups[resourceA].URL+"/mcp")
				if _, ok := claims["groups"]; ok || claims["name"] != "Ada" {
					t.Errorf("a's assertion %v: want its own claim name, never the caller set's groups", claims)
				}
			}

			var rules, reasons []string
			for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
				if r["mcp_method"] == "tools/call" {
					rule, _ := r["permission_rule"].(string)
					reason, _ := r["reason"].(string)
					rules, reasons = append(rules, r["mcp_tool"].(string)+" "+rule), append(reasons, reason)
					if r["upstream"] != "a" { // a refused call names its upstream too (ADR-0036 §15)
						t.Errorf("%s audited with upstream %v, want a", r["mcp_tool"], r["upstream"])
					}
				}
			}
			wantRules, wantReasons := []string{"z denied", "x a.tools[0]"}, []string{"refused_tool", ""}
			if !slices.Contains(c.tools, "a_x") {
				wantRules, wantReasons = []string{"z denied", "x denied"}, []string{"refused_tool", "refused_tool"}
			}
			if !slices.Equal(rules, wantRules) || !slices.Equal(reasons, wantReasons) {
				t.Errorf("audited %v %v, want %v %v", rules, reasons, wantRules, wantReasons)
			}
		})
	}
}

// A caller set no tool permission names changes nothing, and is warned of, by its name (ADR-0036
// §4); one a rule names is not.
func TestACallerSetNoRuleNamesIsWarnedOf(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"callers": map[string]any{"used": map[string]any{"roles": []string{"r"}}, "spare": map[string]any{"groups": []string{readers}}},
		"resources": []any{map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": []any{
			map[string]any{"name": "a", "upstream-url": "http://a.example/mcp", "tools": []any{map[string]any{"callers": []string{"used"}, "allow": []string{"*"}}}},
		}}},
	})
	w := gatewayWarnings(loadResourcesFile(t, authEnv(t), fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)))
	if len(w) != 1 || !strings.HasSuffix(w[0].Setting, ": callers: spare") || !strings.Contains(w[0].Message, "caller set spare is named by no tool permission") {
		t.Errorf("warnings %+v, want one, of spare", w)
	}
}

// The gateway's check decides each kind by the upstream's rule list of that kind, never another's,
// for the caller the request's token carries; a kind it does not know is denied, and a resource
// without rules has no check (ADR-0036 §4).
func TestTheGatewaysCheckDecidesEachKindByItsOwnRules(t *testing.T) {
	if permit(nil) != nil {
		t.Fatal("a resource without rules has a check")
	}
	allow := func(name string) []permission.Rule {
		return []permission.Rule{{Callers: []string{"s"}, Allow: []string{name}}}
	}
	rules, err := permission.New(permission.Config{Callers: map[string]permission.CallerSet{"s": {Roles: []string{"r"}}},
		Upstreams: map[string]permission.Upstream{"a": {Rules: map[permission.Kind][]permission.Rule{
			permission.Tools: allow("t"), permission.Prompts: allow("p"), permission.Resources: allow("file:///u")}}}})
	if err != nil {
		t.Fatal(err)
	}
	check := permit(rules)
	own := map[*gateway.Kind]string{gateway.Tools: "t", gateway.Prompts: "p", gateway.Resources: "file:///u", {}: ""}
	id := resource.Identity{Subject: "u", PrincipalType: resource.PrincipalUser, Claims: resource.Claims{Roles: []string{"r"}}}
	for k, mine := range own {
		for _, name := range []string{"t", "p", "file:///u"} {
			var rule string
			var ok bool
			h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { rule, ok = check(r, k, "a", name) })
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			r.Header.Set("Authorization", "Bearer t")
			resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}, identities{"t": id}, nil, h).ServeHTTP(httptest.NewRecorder(), r)
			if want := name == mine; ok != want || (ok && !strings.HasPrefix(rule, "a.")) || (!ok && rule != permission.Denied) {
				t.Errorf("kind %q, %s: %q %v, want allowed %v", k.Noun, name, rule, ok, want)
			}
		}
	}
}

// A change of a caller's groups at the IdP decides at their next refresh, which seals the caller
// sets' groups the IdP gives now (ADR-0036 §11): a user added to the group gains a's x, and one
// removed loses it, with no new sign-in.
func TestACallerSetsGroupChangeAppliesAtTheNextRefresh(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after []string
		want          []string
	}{
		{"added to the group", []string{"other-group"}, []string{readers}, []string{"a_x", "b_y"}},
		{"removed from it", []string{readers}, []string{"other-group"}, []string{"b_y"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, permissionOptions(c.before...))
			_, refresh := e.tokenFor(gatewayResource)
			e.fake.Set(fakeidp.WithUser(ada(c.after...)))
			status, body := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
			access, _ := body["access_token"].(string)
			if status != http.StatusOK || access == "" {
				t.Fatalf("refresh: %d %v", status, body)
			}
			if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, c.want) {
				t.Errorf("tools after the refresh %v, want %v", got, c.want)
			}
		})
	}
}
