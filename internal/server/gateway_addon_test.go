package server

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// optedIn sends method to the gateway resource as modernWith does, its client declaring the groups
// extension when groups is set; params are the method's own.
func (e *severalEnv) optedIn(bearer, method string, groups bool, params map[string]any) *httptest.ResponseRecorder {
	e.t.Helper()
	caps := map[string]any{}
	if groups {
		caps["extensions"] = map[string]any{gateway.GroupsExtension: map[string]any{}}
	}
	return e.modernWith(bearer, method, caps, params)
}

// result is an answer's result, decoded.
func result(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Result == nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	return out.Result
}

// A gateway resource with merged-addons ["groups"] declares the draft groups extension (a preview),
// and serves a client that opts in each upstream's tools in its own group, never also in tools/list;
// a client that does not opt in gets the flat list. Without the key, nothing of groups is served
// (ADR-0036 §22, §23 as amended).
func TestAGatewayResourceServesToolGroupsOnlyWhenConfiguredAndToAClientThatOptsIn(t *testing.T) {
	for _, served := range []bool{true, false} {
		opts := severalOptions{gateway: true}
		if served {
			opts.keys = map[string]map[string]any{"g": {"merged-addons": []string{"groups"}}}
		}
		e := severalServerWith(t, opts)
		access, _ := e.tokenFor(gatewayResource)
		caps, _ := result(t, e.optedIn(access, "server/discover", false, nil))["capabilities"].(map[string]any)
		if _, declared := caps["extensions"]; declared != served {
			t.Errorf("served %v: capabilities %v", served, caps)
		}
		if got := readAnswer(t, e.optedIn(access, "tools/list", false, nil)).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
			t.Errorf("served %v: a client that does not opt in lists %v, want the flat list", served, got)
		}
		top := readAnswer(t, e.optedIn(access, "tools/list", true, nil)).toolNames()
		if served != (len(top) == 0) {
			t.Errorf("served %v: a client that opts in lists %v", served, top)
		}
		groups := e.optedIn(access, "groups/list", true, nil)
		if !served {
			if !strings.Contains(groups.Body.String(), `"code":-32601`) {
				t.Errorf("groups/list without groups configured: %s, want method not found", groups.Body)
			}
			continue
		}
		var names []string
		for _, g := range result(t, groups)["groups"].([]any) {
			names = append(names, g.(map[string]any)["name"].(string))
		}
		if !slices.Equal(names, []string{"a", "b"}) {
			t.Errorf("groups %v, want a and b", names)
		}
		if got := readAnswer(t, e.optedIn(access, "groups/get", true, map[string]any{"name": "b"})).toolNames(); !slices.Equal(got, []string{"b_y"}) {
			t.Errorf("group b holds %v, want b_y", got)
		}
		if call := readAnswer(t, e.optedIn(access, "tools/call", true, map[string]any{"name": "a_x", "arguments": map[string]any{}})); call.Error != nil {
			t.Errorf("a scoped tool's call: %+v, want it served: a group is not a permission (§23)", call)
		}
	}
}

// A tool its rules refuse the caller is missing from its upstream's group, as from tools/list; and an
// upstream every tool of which they are refused is answered as a group that never existed, byte for
// byte: a group is discovery only (ADR-0036 §23 as amended, invariant 26).
func TestAGroupHoldsOnlyTheToolsTheCallersRulesAllow(t *testing.T) {
	for _, c := range []struct {
		name   string
		groups []string
		want   []string // nil: no such group
	}{
		{"in the caller set", []string{readers}, []string{"a_x"}},
		{"outside it", []string{"other-group"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := permissionOptions(c.groups...)
			opts.keys["g"] = map[string]any{"merged-addons": []string{"groups"}}
			e := severalServerWith(t, opts)
			e.ups[resourceA].Handler = gatewayUpstream(e.down[resourceA], "x", "z")
			access, _ := e.tokenFor(gatewayResource)
			got := e.optedIn(access, "groups/get", true, map[string]any{"name": "a"})
			if c.want == nil {
				unknown := e.optedIn(access, "groups/get", true, map[string]any{"name": "nope"})
				if got.Body.String() != unknown.Body.String() || !strings.Contains(got.Body.String(), `"code":-32002`) {
					t.Errorf("group a: %s, want it answered as the unknown group: %s", got.Body, unknown.Body)
				}
				return
			}
			if tools := readAnswer(t, got).toolNames(); !slices.Equal(tools, c.want) {
				t.Errorf("group a holds %v, want %v: z, which no rule allows, never", tools, c.want)
			}
		})
	}
}

// The resource's instructions name an upstream only for a caller a tool permission gives some name of
// it, decided from the rules at server/discover, before any list: a caller outside the caller set is
// never told of a, whose every tool is refused to them; one inside is (ADR-0036 §23 as amended).
func TestInstructionsNameAnUpstreamOnlyToACallerItsRulesGiveSomething(t *testing.T) {
	for _, c := range []struct {
		name   string
		groups []string
		want   string
	}{
		{"in the caller set", []string{readers}, "Its upstreams: a, b."},
		{"outside it", []string{"other-group"}, "Its upstreams: b."},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, permissionOptions(c.groups...))
			access, _ := e.tokenFor(gatewayResource)
			got, _ := result(t, e.optedIn(access, "server/discover", false, nil))["instructions"].(string)
			if !strings.HasSuffix(got, c.want) {
				t.Errorf("instructions %q, want them to end %q", got, c.want)
			}
			if n := len(methodRequests(e.ups[resourceA], "tools/list")); n != 0 {
				t.Errorf("a got %d lists: instructions read the rules, never a list", n)
			}
		})
	}
}

// A tool whose prefixed name is over 64 characters stays listed, and is warned of and audited once as
// tool_name_long, its name shown as a hidden tool's is, a secret-shaped one redacted; one of 64 is
// not (ADR-0036 §23 as amended).
func TestALongToolNameIsWarnedOfAndAuditedOnceAndStaysListed(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	at64, over := strings.Repeat("x", 62), strings.Repeat("y", 63)
	token := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8" // a GitHub token's shape, 40 characters
	secret := token + "_" + strings.Repeat("q", 30)              // over 64 prefixed
	e.ups[resourceA].Handler = gatewayUpstream(e.down[resourceA], at64, over, secret)
	access, _ := e.tokenFor(gatewayResource)
	for range 2 {
		got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames()
		if !slices.Equal(got, []string{"a_" + at64, "a_" + over, "a_" + secret, "b_y"}) {
			t.Fatalf("tools %v", got)
		}
	}
	records := auditRecords(t, e.logs.String(), audit.ToolNameLong)
	var tools []string
	for _, r := range records {
		tools = append(tools, r["mcp_tool"].(string))
		if r["resource"] != "g" || r["upstream"] != "a" || r["outcome"] != audit.Success {
			t.Errorf("tool_name_long record %v", r)
		}
	}
	if len(records) != 2 || !slices.Contains(tools, over) {
		t.Errorf("tool_name_long records for %v, want one each for the two long names", tools)
	}
	warned := 0
	for _, r := range logsink.Records[map[string]any](t, e.logs.String()) {
		if msg, _ := r["msg"].(string); strings.HasPrefix(msg, "a tool's prefixed name is over 64 characters") {
			warned++
		}
	}
	if warned != 2 {
		t.Errorf("%d warnings, want one per long name", warned)
	}
	if strings.Contains(e.logs.String(), token) {
		t.Error("a secret-shaped tool name reached the log")
	}
}
