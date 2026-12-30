package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// testAddOn is the trivial add-on §22 asks for, to prove the seam: test/tools answers every listed
// tool it is handed, and it scopes upstream a's, for a request that opts into its extension.
type testAddOn struct{}

func (testAddOn) Methods() []string    { return []string{"test/tools"} }
func (testAddOn) Extension() string    { return "com.example/test-tools" }
func (testAddOn) Scoped(t Listed) bool { return t.Upstream == "a" }
func (testAddOn) Serve(_ string, _ map[string]json.RawMessage, listed []Listed) (json.RawMessage, *mcpmessage.Fault) {
	tools := []json.RawMessage{}
	for _, t := range listed {
		if t.Upstream == "a" {
			tools = append(tools, t.Def)
		}
	}
	return answer.Encode(map[string]any{"resultType": "complete", "tools": tools}), nil
}

// optedIn is a request's _meta whose client declares the extensions exts, each with {} as settings.
func optedIn(exts ...string) string {
	e := map[string]any{}
	for _, x := range exts {
		e[x] = map[string]any{}
	}
	b, _ := json.Marshal(e)
	return `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":` + string(b) + `}}`
}

// toolDefs are the tool definitions of a result, each as its raw JSON, compacted.
func toolDefs(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	var out struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Error != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	var defs []string
	for _, d := range out.Result.Tools {
		var b bytes.Buffer
		_ = json.Compact(&b, d)
		defs = append(defs, b.String())
	}
	return defs
}

// groupNames are the names groups/list answers.
func groupNames(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	var out struct {
		Result struct {
			Groups []struct{ Name, Description string } `json:"groups"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	var names []string
	for _, g := range out.Result.Groups {
		names = append(names, g.Name)
	}
	return names
}

// addOnGateway is a gateway over a (tools x and y, y refused to alice), b (tool z, left out after one
// good list) and c (tool w), with the groups add-on and the test add-on. Alice has listed once, so b's
// last good list resolves her calls.
func addOnGateway(t *testing.T) (*Gateway, resource.Identity) {
	t.Helper()
	a, b, c := &fakeUpstream{name: "a", tools: []string{"x", "y"}}, &fakeUpstream{name: "b", tools: []string{"z"}}, &fakeUpstream{name: "c", tools: []string{"w"}}
	g, _ := newGateway(t, time.Now, a, b, c)
	p := &permits{allowed: map[string][]string{"alice": {"tool x"}}}
	g.c.Permit, g.c.Refused = p.permit, p.refuse
	g.c.AddOns = []AddOn{Groups{}, testAddOn{}}
	alice := caller("alice")
	postID(g, alice, "tools/list", "") // b's last good list
	b.setDown(true)
	return g, alice
}

// Every add-on's output is a subset of the caller's flat tools/list, with identical definitions: never
// a refused tool, and never a left-out upstream's last good list, which only resolves calls (ADR-0036
// §22 as amended).
func TestEveryAddOnsOutputIsASubsetOfTheCallersListWithIdenticalDefinitions(t *testing.T) {
	g, alice := addOnGateway(t)
	flat := toolDefs(t, postID(g, alice, "tools/list", ""))
	if want := []string{`{"description":"a's x","inputSchema":{"type":"object"},"name":"a_x"}`, `{"description":"c's w","inputSchema":{"type":"object"},"name":"c_w"}`}; !slices.Equal(flat, want) {
		t.Fatalf("the flat list %v, want %v", flat, want)
	}
	for _, c := range []struct{ method, params string }{
		{"test/tools", ""},
		{"groups/get", `"name":"a"`},
		{"groups/get", `"name":"b"`},
		{"groups/get", `"name":"c"`},
	} {
		w := postID(g, alice, c.method, c.params)
		if strings.Contains(w.Body.String(), `"error"`) {
			continue // no tools to compare: groups/get of b, whose tool is not listed
		}
		for _, d := range toolDefs(t, w) {
			if !slices.Contains(flat, d) {
				t.Errorf("%s %s answers %s, which tools/list does not hold byte for byte", c.method, c.params, d)
			}
		}
	}
	for _, c := range []struct{ method, params string }{{"groups/list", ""}, {"groups/get", `"name":"a"`}, {"groups/get", `"name":"b"`}, {"test/tools", ""}} {
		if body := postID(g, alice, c.method, c.params).Body.String(); strings.Contains(body, "a_y") || strings.Contains(body, "b_z") || strings.Contains(body, `"name":"b"`) {
			t.Errorf("%s %s shows a refused or left-out tool: %s", c.method, c.params, body)
		}
	}
}

// For a request that opts into an add-on's extension, the tools it scopes leave tools/list for its
// own methods, and the two together are the flat list exactly, each tool once (the groups draft's
// placement rule; ADR-0036 §22 as amended).
func TestScopedAndTopLevelToolsTogetherAreExactlyTheFlatList(t *testing.T) {
	g, alice := addOnGateway(t)
	flat := toolDefs(t, postID(g, alice, "tools/list", ""))
	for _, c := range []struct {
		name   string
		exts   []string
		scoped func() []string
	}{
		{"groups", []string{GroupsExtension}, func() []string {
			var out []string
			for _, name := range groupNames(t, postMeta(g, alice, optedIn(GroupsExtension), "groups/list", "")) {
				out = append(out, toolDefs(t, postMeta(g, alice, optedIn(GroupsExtension), "groups/get", `"name":"`+name+`"`))...)
			}
			return out
		}},
		{"the test add-on, a's tools only", []string{"com.example/test-tools"}, func() []string {
			return toolDefs(t, postMeta(g, alice, optedIn("com.example/test-tools"), "test/tools", ""))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			top := toolDefs(t, postMeta(g, alice, optedIn(c.exts...), "tools/list", ""))
			scoped := c.scoped()
			for _, d := range top {
				if slices.Contains(scoped, d) {
					t.Errorf("%s is both top-level and scoped", d)
				}
			}
			if got := append(slices.Clone(top), scoped...); !sameElements(got, flat) {
				t.Errorf("top-level %v and scoped %v, want together exactly %v", top, scoped, flat)
			}
			if len(scoped) == 0 {
				t.Error("nothing scoped: the case proves nothing")
			}
		})
	}
}

func sameElements(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// Tools leave tools/list only for a request whose client declares the groups extension, with an
// object as its settings, and only while the resource serves groups; every other request gets the
// flat list (the draft: decided per request, flat by default), and prompts and resources never leave
// theirs. Extensions another reader could read otherwise are refused, as an ambiguous version is (§4).
func TestToolsAreScopedOnlyForARequestThatOptsIntoAnAddOnTheResourceServes(t *testing.T) {
	g, alice := addOnGateway(t)
	plain, _ := addOnGateway(t)
	plain.c.AddOns = nil
	caps := func(extensions string) string {
		return `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{` + extensions + `}}`
	}
	flat := []string{"a_x", "c_w"}
	for _, c := range []struct {
		name string
		g    *Gateway
		meta string
		want []string // nil: refused 400
	}{
		{"no client capabilities", g, meta, flat},
		{"no extensions", g, caps(""), flat},
		{"the groups extension", g, optedIn(GroupsExtension), []string{}},
		{"another extension only", g, optedIn("com.example/other"), flat},
		{"the groups extension as null", g, caps(`"extensions":{"io.modelcontextprotocol/groups":null}`), flat},
		{"the groups extension as true", g, caps(`"extensions":{"io.modelcontextprotocol/groups":true}`), flat},
		{"extensions not an object", g, caps(`"extensions":["io.modelcontextprotocol/groups"]`), flat},
		{"the groups extension, groups not served", plain, optedIn(GroupsExtension), flat},
		{"extensions given twice", g, caps(`"extensions":{},"extensions":{"io.modelcontextprotocol/groups":{}}`), nil},
		{"extensions in another case beside them", g, caps(`"Extensions":{"io.modelcontextprotocol/groups":{}},"extensions":{}`), nil},
		{"the groups key in another case beside it", g, caps(`"extensions":{"io.modelcontextprotocol/groups":{},"io.modelcontextprotocol/Groups":null}`), nil},
		{"a second add-on's key in another case beside it", g, caps(`"extensions":{"com.example/test-tools":{},"com.example/Test-Tools":null}`), nil},
		{"the groups key given twice", g, caps(`"extensions":{"io.modelcontextprotocol/groups":{},"io.modelcontextprotocol/groups":null}`), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := postMeta(c.g, alice, c.meta, "tools/list", "")
			if c.want == nil {
				wantAmbiguous(t, w, "7")
				return
			}
			if got := listedRaw(t, Tools, w); strings.Join(got, ",") != strings.Join(c.want, ",") { // an empty list and none alike
				t.Errorf("tools %v, want %v", got, c.want)
			}
		})
	}
	// one upstream: the instances told apart here are kinds; addOnGateway's two upstreams tell groups apart.
	withAll, _ := newGateway(t, time.Now, &fakeUpstream{name: "d", tools: []string{"x"}, prompts: []string{"p"}, uris: []string{"file:///r"}})
	withAll.c.AddOns = []AddOn{Groups{}}
	for _, k := range []*Kind{Prompts, Resources} { // groups hold tools only: prompts and resources stay listed
		if got := listedRaw(t, k, postMeta(withAll, alice, optedIn(GroupsExtension), k.list, "")); len(got) != 1 {
			t.Errorf("%s of a request that opts into groups: %v, want its one item", k.list, got)
		}
	}
}

// groups/list names each upstream that has a tool the caller may see, in the upstreams' order, and
// groups/get answers its tools; an upstream every tool of which the caller is refused, one left out,
// and one that does not exist are each answered alike, byte for byte: -32002, as the draft asks for an
// unknown group. A group is discovery only, and reveals nothing (invariant 26).
func TestAGroupNoToolOfWhichTheCallerSeesAnswersAsOneThatNeverExisted(t *testing.T) {
	g, alice := addOnGateway(t)
	bob := caller("bob") // allowed nothing of a
	postID(g, bob, "tools/list", "")
	if got := groupNames(t, postID(g, alice, "groups/list", "")); !slices.Equal(got, []string{"a", "c"}) {
		t.Errorf("alice's groups %v, want a and c", got)
	}
	if got := groupNames(t, postID(g, bob, "groups/list", "")); !slices.Equal(got, []string{"c"}) {
		t.Errorf("bob's groups %v, want c", got)
	}
	never := postID(g, bob, "groups/get", `"name":"nope"`)
	if !strings.Contains(never.Body.String(), `"code":-32002`) {
		t.Fatalf("an unknown group: %d %s, want -32002", never.Code, never.Body)
	}
	for _, c := range []struct {
		name string
		id   resource.Identity
	}{{"a, all refused", bob}, {"b, left out", bob}, {"b, left out", alice}} {
		w := postID(g, c.id, "groups/get", `"name":"`+c.name[:1]+`"`)
		if w.Code != never.Code || !bytes.Equal(w.Body.Bytes(), never.Body.Bytes()) {
			t.Errorf("%s for %s: %d %s, want as an unknown group %s", c.name, c.id.Subject, w.Code, w.Body, never.Body)
		}
	}
}

// groups/list and groups/get answer as the draft shapes them: one page, private and uncached, each
// group with its name and a description; a cursor and a missing name are refused as invalid params.
func TestGroupsAnswerAsTheDraftShapesThem(t *testing.T) {
	g, alice := addOnGateway(t)
	for _, c := range []struct{ name, method, params, want string }{
		{"the list", "groups/list", "", `{"jsonrpc":"2.0","id":7,"result":{"cacheScope":"private","groups":[` +
			`{"description":"The tools of the upstream a, each named a_<tool>.","name":"a"},{"description":"The tools of the upstream c, each named c_<tool>.","name":"c"}],"resultType":"complete","ttlMs":0}}`},
		{"a group", "groups/get", `"name":"c"`, `{"jsonrpc":"2.0","id":7,"result":{"cacheScope":"private","resultType":"complete","tools":[{"description":"c's w","inputSchema":{"type":"object"},"name":"c_w"}],"ttlMs":0}}`},
		{"a cursor", "groups/list", `"cursor":"1"`, `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params: unknown cursor"}}`},
		{"a null cursor", "groups/list", `"cursor":null`, ""},
		{"no name", "groups/get", "", `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params: a group name is required"}}`},
		{"a name that is no string", "groups/get", `"name":7`, `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params: a group name is required"}}`},
		{"an unknown name", "groups/get", `"name":"nope"`, `{"jsonrpc":"2.0","id":7,"error":{"code":-32002,"message":"Group not found"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := postID(g, alice, c.method, c.params)
			if c.want == "" {
				c.want = postID(g, alice, c.method, "").Body.String()
			}
			if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || !equalJSON(decoded(t, w), decodedString(t, c.want)) {
				t.Errorf("%d %s, want %s", w.Code, got, c.want)
			}
		})
	}
	g.c.AddOns = nil
	if w := postID(g, alice, "groups/list", ""); !strings.Contains(w.Body.String(), `"code":-32601`) {
		t.Errorf("groups/list without the add-on: %s, want method not found", w.Body)
	}
	// one upstream: how many groups one upstream's tools make; addOnGateway's two upstreams tell groups apart.
	several, _ := newGateway(t, time.Now, &fakeUpstream{name: "d", tools: []string{"x", "y"}})
	several.c.AddOns = []AddOn{Groups{}}
	if got := groupNames(t, postID(several, alice, "groups/list", "")); !slices.Equal(got, []string{"d"}) {
		t.Errorf("an upstream of two listed tools is the groups %v, want one group d", got)
	}
}

func decodedString(t *testing.T, s string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// server/discover declares an add-on's extension only while the resource serves it, and a 2025-11-25
// client, whose version has no extensions, is told of none and always served the flat list, whatever
// its requests carry.
func TestOnlyA2026ClientOfAResourceServingGroupsIsToldOfThem(t *testing.T) {
	g, _ := addOnGateway(t)
	extensionsOf := func(g *Gateway) any {
		_, out := post(g, "server/discover", "", time.Time{})
		res, _ := out["result"].(map[string]any)
		caps, _ := res["capabilities"].(map[string]any)
		return caps["extensions"]
	}
	if got, want := extensionsOf(g), map[string]any{GroupsExtension: map[string]any{}, "com.example/test-tools": map[string]any{}}; !equalJSON(got, want) {
		t.Errorf("extensions %v, want %v", got, want)
	}
	g.c.AddOns = nil
	if got := extensionsOf(g); got != nil {
		t.Errorf("extensions without add-ons: %v, want none", got)
	}

	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	lg, _ := legacyGateway(t, legacyRing(t), time.Now, a)
	lg.c.AddOns = []AddOn{Groups{}}
	w := legacyPost(lg, "alice", "", initializeBody)
	if strings.Contains(w.Body.String(), "extensions") {
		t.Errorf("a 2025-11-25 initialize declares extensions: %s", w.Body)
	}
	sid := w.Header().Get("Mcp-Session-Id")
	list := legacyPost(lg, "alice", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/groups":{}}}}}}`)
	if !strings.Contains(list.Body.String(), `"a_x"`) {
		t.Errorf("a 2025-11-25 client's list: %s, want the flat list", list.Body)
	}
}

// A tool some caller may see whose prefixed name is over 64 characters, a tool group's name limit, is
// warned of once per upstream and tool, however many callers and lists hold it, and stays listed; one
// of 64 is not, nor one every caller is refused, which reveals nothing, nor a prompt (ADR-0036 §23 as
// amended).
func TestANameOverTheGroupLimitIsWarnedOfOnceAndStaysListed(t *testing.T) {
	at64, over, refused := strings.Repeat("x", 62), strings.Repeat("y", 63), strings.Repeat("z", 63) // a_ and 62 is 64
	a := &fakeUpstream{name: "a", tools: []string{at64, over, refused}}
	b := &fakeUpstream{name: "b", tools: []string{over}, prompts: []string{strings.Repeat("p", 63)}} // the same long tool, and a long prompt, which is never warned of
	g, _ := newGateway(t, time.Now, a, b)
	p := &permits{allowed: map[string][]string{"alice": {"tool " + at64, "tool " + over}, "bob": {"tool " + over}}}
	g.c.Permit, g.c.Refused = p.permit, p.refuse
	var warned []string
	g.c.LongName = func(upstream, tool string) { warned = append(warned, upstream+"/"+tool) }
	for _, who := range []string{"alice", "bob", "alice"} {
		if got := listedRaw(t, Tools, postID(g, caller(who), "tools/list", "")); !slices.Contains(got, "a_"+over) {
			t.Fatalf("%s's list %v lacks the long name", who, got)
		}
		postID(g, caller(who), "prompts/list", "")
	}
	if want := []string{"a/" + over, "b/" + over}; !sameElements(warned, want) {
		t.Errorf("warned of %v, want %v", warned, want)
	}
}

// The resource's instructions name how names are prefixed, and the upstreams the caller may see
// anything of, as Reaches decides from the tool permissions, never a list: before any list, and the
// same at server/discover and a 2025-11-25 initialize; never an upstream that does not serve the
// caller (§7). The discover answer is private, never cached for another caller (ADR-0036 §23 as
// amended, invariant 26).
func TestInstructionsNameOnlyTheUpstreamsTheCallerReaches(t *testing.T) {
	a, b := &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}}
	g, _ := legacyGateway(t, legacyRing(t), time.Now, a, b)
	g.c.Reaches = func(r *http.Request, upstream string) bool {
		id, _ := resource.IdentityFrom(r.Context())
		return upstream == "b" || id.Subject == "alice"
	}
	const lead = "This server gathers the tools, prompts and resources of several MCP servers, its upstreams: a tool or prompt is named <upstream>_<name>, a resource <upstream>+<uri>."
	for who, want := range map[string]string{"alice": lead + " Its upstreams: a, b.", "bob": lead + " Its upstreams: b."} {
		_, out := postAs(g, resource.PrincipalUser, who, "server/discover", "", time.Time{})
		res, _ := out["result"].(map[string]any)
		if res["instructions"] != want {
			t.Errorf("%s's discover instructions %q, want %q", who, res["instructions"], want)
		}
		if res["cacheScope"] != "private" || res["ttlMs"] != float64(0) { // the caller's own: no cache may serve it to another
			t.Errorf("%s's discover answer is cached as %v for %v ms, want private for 0", who, res["cacheScope"], res["ttlMs"])
		}
		init := decoded(t, legacyPost(g, who, "", initializeBody))
		res, _ = init["result"].(map[string]any)
		if res["instructions"] != want {
			t.Errorf("%s's initialize instructions %q, want %q", who, res["instructions"], want)
		}
	}
	if n := countCalls(a, "tools/list") + countCalls(b, "tools/list"); n != 0 {
		t.Errorf("the upstreams got %d lists: instructions never list", n)
	}
	g.c.Reaches, g.c.Serves = nil, func(_ *http.Request, upstream string) bool { return upstream != "a" } // a needs On-Behalf-Of, say, and the caller is an app (§7)
	if _, out := post(g, "server/discover", "", time.Time{}); out["result"].(map[string]any)["instructions"] != lead+" Its upstreams: b." {
		t.Errorf("an upstream that never serves the caller is named: %q", out["result"].(map[string]any)["instructions"])
	}
	g.c.Reaches, g.c.Serves = func(*http.Request, string) bool { return false }, nil
	_, out := post(g, "server/discover", "", time.Time{})
	if res, _ := out["result"].(map[string]any); res["instructions"] != lead {
		t.Errorf("no upstream reached: %q, want the lead alone", res["instructions"])
	}
}
