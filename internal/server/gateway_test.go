package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// gatewayResource is severalOptions.gateway's one resource, with upstreams a and b.
const gatewayResource = severalPublic + "/g"

// gatewayTools are the tool of each upstream of severalOptions.gateway, by upstream name.
var gatewayTools = map[string]string{"a": "x", "b": "y"}

// gatewayUpstream answers as a 2026-07-28 MCP server with tools, and a prompt of each tool's name
// and a resource file:///<name>: see catalogUpstream.
func gatewayUpstream(down *atomic.Bool, tools ...string) http.HandlerFunc {
	var uris []string
	for _, t := range tools {
		uris = append(uris, "file:///"+t)
	}
	return catalogUpstream(down, tools, tools, uris)
}

// catalogUpstream answers as a 2026-07-28 MCP server with tools, prompts and resources: server/discover
// answers 2026-07-28, each list lists them, and tools/call, prompts/get and resources/read answer
// with the name or URI asked for.
// While down is set it answers 502.
func catalogUpstream(down *atomic.Bool, tools, prompts, uris []string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
				URI  string `json:"uri"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		result := map[string]any{"resultType": "complete"}
		switch req.Method {
		case "server/discover": // the gateway's era probe (ADR-0036 §3)
			result["supportedVersions"] = []string{gateway.Version}
		case "tools/list":
			result["ttlMs"], result["cacheScope"] = 0, "private"
			var defs []any
			for _, tool := range tools {
				defs = append(defs, map[string]any{"name": tool, "inputSchema": map[string]any{"type": "object"}})
			}
			result["tools"] = defs
		case "tools/call":
			result["content"] = []any{map[string]any{"type": "text", "text": "called " + req.Params.Name}}
		case "prompts/list", "resources/list":
			field, key, names := "prompts", "name", prompts
			if req.Method == "resources/list" {
				field, key, names = "resources", "uri", uris
			}
			var defs []any
			for _, n := range names {
				defs = append(defs, map[string]any{key: n, "name": n})
			}
			result[field] = defs
		case "prompts/get":
			result["messages"] = []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": "got " + req.Params.Name}}}
		case "resources/read":
			result["contents"] = []any{map[string]any{"uri": req.Params.URI, "text": "read " + req.Params.URI}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
}

// modern sends method to the gateway resource as a 2026-07-28 client does, with the bearer token, the
// mirrored headers and the protocol version in _meta; name is a tools/call's tool, a prompts/get's
// prompt or a resources/read's URI, else "". Each edit then changes the params.
func (e *severalEnv) modern(bearer, method, name string, edit ...func(params map[string]any)) *httptest.ResponseRecorder {
	e.t.Helper()
	params := map[string]any{}
	if field, _ := mcpheader.MirroredName(method); name != "" {
		params[field] = name
		if method == "tools/call" {
			params["arguments"] = map[string]any{}
		}
	}
	return e.modernWith(bearer, method, nil, params, edit...)
}

// modernWith is modern with the method's own params, and the client's capabilities in _meta when
// caps is not nil. Each edit then changes the params, _meta included.
func (e *severalEnv) modernWith(bearer, method string, caps, params map[string]any, edit ...func(params map[string]any)) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.modernAt(gatewayResource, bearer, method, caps, params, edit...)
}

// modernAt is modernWith at the resource res.
func (e *severalEnv) modernAt(res, bearer, method string, caps, params map[string]any, edit ...func(params map[string]any)) *httptest.ResponseRecorder {
	e.t.Helper()
	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": gateway.Version}
	if caps != nil {
		meta["io.modelcontextprotocol/clientCapabilities"] = caps
	}
	p := map[string]any{"_meta": meta}
	for k, v := range params {
		p[k] = v
	}
	h := mcpHeader(bearer)
	h.Set("MCP-Protocol-Version", gateway.Version)
	h.Set("Mcp-Method", method)
	if field, ok := mcpheader.MirroredName(method); ok {
		if name, ok := params[field].(string); ok {
			h.Set("Mcp-Name", mcpheader.HeaderValue(name))
		}
	}
	for _, ed := range edit {
		ed(p)
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": method, "params": p})
	return e.rpcWith(res, h, string(body))
}

// rpcAnswer is a JSON-RPC answer as the tests read it.
type rpcAnswer struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Prompts []struct {
			Name string `json:"name"`
		} `json:"prompts"`
		Resources []struct {
			URI string `json:"uri"`
		} `json:"resources"`
		TTL        *int64 `json:"ttlMs"`
		CacheScope string `json:"cacheScope"`
		IsError    bool   `json:"isError"`
		Content    []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code int `json:"code"`
	} `json:"error"`
}

func readAnswer(t *testing.T, w *httptest.ResponseRecorder) rpcAnswer {
	t.Helper()
	var a rpcAnswer
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &a) != nil {
		t.Fatalf("answer %d %s", w.Code, w.Body)
	}
	return a
}

// answerMap is w's JSON-RPC answer as a map, the test failing on another status or an unreadable body.
func answerMap(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("answer %d %s", w.Code, w.Body)
	}
	return out
}

// parkedState is the requestState of out, a call's answer, the test failing unless the call parked:
// input_required, with byward's requestState.
func parkedState(t *testing.T, out map[string]any) string {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	state, _ := res["requestState"].(string)
	if res["resultType"] != "input_required" || !strings.HasPrefix(state, "byw_rs_") {
		t.Fatalf("the call answered %v, want input_required with byward's requestState", out)
	}
	return state
}

func (a rpcAnswer) toolNames() []string {
	var names []string
	for _, tl := range a.Result.Tools {
		names = append(names, tl.Name)
	}
	return names
}

// A gateway resource lists every upstream's tools under its prefix, and routes each call to its own
// upstream only, by the tool's own name (ADR-0036 §6, §11). Each upstream gets its own credential and
// an identity assertion with its own URL as aud and only the claims it opted into, never the
// other's (invariants 16, 22), and never the client's token (invariant 1).
func TestAGatewayResourceMergesItsUpstreamsToolsAndRoutesEachCallToItsOwn(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	set := jwks(t, e.public, "mcp.example.com")
	access, _ := e.tokenFor(gatewayResource)
	list := readAnswer(t, e.modern(access, "tools/list", ""))
	if got := list.toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", got)
	}
	if list.Result.CacheScope != "private" || list.Result.TTL == nil || *list.Result.TTL <= 0 {
		t.Errorf("a whole list: cacheScope %q, ttlMs %v; want private and the token's time left", list.Result.CacheScope, list.Result.TTL)
	}
	for _, c := range []struct {
		prefixed, own, other, tool, credential string
		name                                   bool // the assertion carries the name claim: a's claims, not b's
	}{
		{"a_x", resourceA, resourceB, "x", "key-for-a", true},
		{"b_y", resourceB, resourceA, "y", "key-for-b", false},
	} {
		before := len(e.ups[c.other].Requests())
		call := readAnswer(t, e.modern(access, "tools/call", c.prefixed))
		if string(call.ID) != "7" || len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called "+c.tool {
			t.Errorf("%s: answer %+v, want its upstream's, to the client's id", c.prefixed, call)
		}
		if len(e.ups[c.other].Requests()) != before {
			t.Errorf("a call to %s reached the other upstream", c.prefixed)
		}
		last, _ := e.ups[c.own].Last()
		if last.Header.Get("X-Api-Key") != c.credential || last.Header.Get("Authorization") != "" {
			t.Errorf("%s's upstream got the credential %q and Authorization %q; want its own, and none", c.prefixed, last.Header.Get("X-Api-Key"), last.Header.Get("Authorization"))
		}
		if last.Header.Get("Mcp-Method") != "tools/call" || last.Header.Get("Mcp-Name") != c.tool || !strings.Contains(string(last.Body), `"name":"`+c.tool+`"`) {
			t.Errorf("%s's upstream got Mcp-Method %q, Mcp-Name %q and %s; want the call by its own name", c.prefixed, last.Header.Get("Mcp-Method"), last.Header.Get("Mcp-Name"), last.Body)
		}
		raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
		claims := verified(t, set, raw, e.ups[c.own].URL+"/mcp")
		if _, has := claims["name"]; has != c.name {
			t.Errorf("%s's identity assertion carries the name claim: %v, want %v", c.prefixed, has, c.name)
		}
	}
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	var calls, lists int
	for _, r := range records {
		switch r["mcp_method"] {
		case "tools/list":
			lists++
			if _, has := r["assertion_id"]; has || r["upstream"] != nil {
				t.Errorf("a list's record has an assertion_id or an upstream: %v", r)
			}
		case "tools/call":
			calls++
			if r["upstream"] != strings.TrimSuffix(r["mcp_name"].(string), "_"+r["mcp_tool"].(string)) || r["assertion_id"] == nil || r["outcome"] != audit.Success {
				t.Errorf("a call's record: %v; want its upstream, tool and assertion", r)
			}
		}
	}
	if lists != 1 || calls != 2 {
		t.Errorf("%d list and %d call records, want 1 and 2", lists, calls)
	}
}

// A dead upstream is left out of the list, which then says it is partial (ttlMs 0, private); the
// omission is audited and counted for the resource and the upstream. A call to its tool, known from
// its last good list, gets a tool result with isError (ADR-0036 §5); an unknown name gets -32602 and
// is audited as a failure.
func TestADeadUpstreamIsLeftOutAuditedAndCountedAndItsCallsAnsweredByTheProxy(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", "")) // b's last good list
	e.down[resourceB].Store(true)
	list := readAnswer(t, e.modern(access, "tools/list", ""))
	if got := list.toolNames(); !slices.Equal(got, []string{"a_x"}) || list.Result.TTL == nil || *list.Result.TTL != 0 || list.Result.CacheScope != "private" {
		t.Fatalf("with b down: tools %v, ttlMs %v, cacheScope %q; want a_x alone, 0 and private", got, list.Result.TTL, list.Result.CacheScope)
	}
	omitted := auditRecords(t, e.logs.String(), audit.UpstreamOmitted)
	if len(omitted) != 1 || omitted[0]["resource"] != "g" || omitted[0]["upstream"] != "b" || omitted[0]["reason"] != "unavailable" || omitted[0]["mcp_method"] != "tools/list" || omitted[0]["outcome"] != audit.Failure {
		t.Errorf("upstream_omitted records %v, want one for g's b, unavailable", omitted)
	}
	scraped := internalMetrics(t, e.internal)
	for _, want := range []string{
		`byward_gateway_upstream_omitted_total{reason="unavailable",resource="g",upstream="b"} 1`,
		`byward_upstream_in_flight{kind="request",resource="g",upstream="a"} 0`, // each upstream has its own admission (§15 as amended)
		`byward_upstream_in_flight{kind="request",resource="g",upstream="b"} 0`,
	} {
		if !strings.Contains(scraped, want) {
			t.Errorf("/metrics has no %s:\n%s", want, grepLines(scraped, `resource="g"`))
		}
	}
	readAnswer(t, e.modern(access, "prompts/list", "")) // a prompts list leaves b out too, and names its own list
	if omitted := auditRecords(t, e.logs.String(), audit.UpstreamOmitted); len(omitted) != 2 || omitted[1]["mcp_method"] != "prompts/list" || omitted[1]["upstream"] != "b" {
		t.Errorf("upstream_omitted records %v, want a second one, of prompts/list", omitted)
	}
	call := readAnswer(t, e.modern(access, "tools/call", "b_y"))
	if len(methodRequests(e.ups[resourceB], "tools/call")) != 0 {
		t.Error("a call to a left-out upstream's tool was sent to it; availability is checked after the lookup (§5)")
	}
	if !call.Result.IsError || len(call.Result.Content) != 1 || !strings.Contains(call.Result.Content[0].Text, "The upstream b is temporarily unavailable") {
		t.Errorf("a call to b_y with b down: %+v, want the proxy's isError answer", call)
	}
	unknown := readAnswer(t, e.modern(access, "tools/call", "c_z"))
	if unknown.Error == nil || unknown.Error.Code != -32602 {
		t.Errorf("an unknown name: %+v, want -32602", unknown)
	}
	var refused []map[string]any
	for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
		if r["mcp_name"] == "c_z" {
			refused = append(refused, r)
		}
	}
	if len(refused) != 1 || refused[0]["outcome"] != audit.Failure || refused[0]["reason"] != "unknown_tool" {
		t.Errorf("the unknown name's records %v, want one failure, unknown_tool", refused)
	}
}

// The gateway reads what it audits from the body: a request whose Mcp-Name does not match the body
// is refused with -32020 before any upstream sees it, and its record names the body's tool, not the
// header's (ADR-0036 §4, §15).
func TestAMismatchedHeaderIsRefusedAndAuditedByTheBody(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	h := mcpHeader(access)
	h.Set("MCP-Protocol-Version", gateway.Version)
	h.Set("Mcp-Method", "tools/call")
	h.Set("Mcp-Name", "b_y")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_x","_meta":{"io.modelcontextprotocol/protocolVersion":"` + gateway.Version + `"}}}`
	w := e.rpcWith(gatewayResource, h, body)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32020") {
		t.Fatalf("a mismatched Mcp-Name: %d %s, want 400 -32020", w.Code, w.Body)
	}
	if n := len(e.ups[resourceA].Requests()) + len(e.ups[resourceB].Requests()); n != 0 {
		t.Errorf("%d requests reached an upstream", n)
	}
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if len(records) != 1 || records[0]["mcp_name"] != "a_x" || records[0]["outcome"] != audit.Failure {
		t.Errorf("records %v, want one failure naming the body's a_x", records)
	}
}

// A method list of BYWARD_AUDIT_MCP_METHODS goes by the body's method at a gateway resource, in both eras
// (#1307): a client that leaves out Mcp-Method, as every 2025-11-25 one does, or claims another method
// there evades no list, and one that claims a listed method adds no record.
func TestAMethodListGoesByTheBodyAtAGatewayResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{"BYWARD_AUDIT_MCP_METHODS=tools/call"}})
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + gateway.Version + `","io.modelcontextprotocol/clientCapabilities":{}}`
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_x",` + meta + `}}`
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`
	for _, tc := range []struct {
		name, claimed, body string
		legacy              bool
		records             int
	}{
		{"a 2025-11-25 call with no Mcp-Method", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_x"}}`, true, 1},
		{"a 2025-11-25 list that claims to be a call", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, true, 0},
		{"a 2026-07-28 call with no Mcp-Method", "", call, false, 1},
		{"a 2026-07-28 call that claims to be a list", "tools/list", call, false, 1},
		{"a 2026-07-28 list that claims to be a call", "tools/call", list, false, 0},
		{"no JSON that claims to be a call", "tools/call", `not json`, false, 0},
		{"a batch that claims to be a call", "tools/call", "[" + call + "]", false, 0},
		{"a method given twice that claims to be a call", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"ping"}`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
			h := mcpHeader(access)
			h.Set("MCP-Protocol-Version", gateway.Version)
			if tc.legacy {
				h.Set("MCP-Protocol-Version", gateway.LegacyVersion)
				h.Set("Mcp-Session-Id", sid)
			}
			if tc.claimed != "" {
				h.Set("Mcp-Method", tc.claimed)
				h.Set("Mcp-Name", "a_wipe")
			}
			w := e.rpcWith(gatewayResource, h, tc.body)
			records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[before:]
			if len(records) != tc.records {
				t.Fatalf("records %v, want %d; answered %d %s", records, tc.records, w.Code, w.Body)
			}
			if tc.records == 1 && (records[0]["mcp_method"] != "tools/call" || records[0]["mcp_name"] != "a_x") {
				t.Errorf("record %v, want the call of a_x", records[0])
			}
		})
	}
}

// Sub-requests that end together each go through their own upstream's relay, and the client's
// requests stay apart: run with -race (ADR-0036 §17).
func TestConcurrentGatewayRequestsEndTogether(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			if i%2 == 0 {
				if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); len(got) != 2 {
					t.Errorf("tools %v", got)
				}
				return
			}
			if a := readAnswer(t, e.modern(access, "tools/call", "a_x")); len(a.Result.Content) != 1 {
				t.Errorf("call %+v", a)
			}
		})
	}
	wg.Wait()
}

func TestAGatewayDropsOriginScopedHeadersFromItsUpstream(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	headers := []struct {
		name  string
		value string
	}{
		{"NEL", `{"report_to":"network-errors","max_age":31536000}`},
		{"Report-To", `{"group":"network-errors","max_age":31536000,"endpoints":[{"url":"https://collector.example/reports"}]}`},
		{"Reporting-Endpoints", `default="https://collector.example/reports"`},
		{"Origin-Agent-Cluster", "?1"},
		{"Permissions-Policy", "camera=(), geolocation=()"},
		{"Accept-CH", "Sec-CH-UA, Sec-CH-UA-Platform"},
		{"Critical-CH", "Sec-CH-UA-Platform"},
		{"Alt-Svc", `h2="alt.example:8443"; ma=3600`},
	}
	e.ups[resourceB].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, header := range headers {
			w.Header().Set(header.name, header.value)
		}
		gatewayUpstream(e.down[resourceB], gatewayTools["b"]).ServeHTTP(w, r)
	})
	call := e.modern(access, "tools/call", "b_y")
	answer := readAnswer(t, call)
	if len(answer.Result.Content) != 1 || answer.Result.Content[0].Text != "called y" {
		t.Fatalf("answer %+v; want the gateway's response from upstream b", answer)
	}
	for _, header := range headers {
		if got := call.Header().Get(header.name); got != "" {
			t.Errorf("upstream's %s %q reached the gateway client", header.name, got)
		}
	}
}

// A gateway resource's session IDs name the resource, never an upstream (#917 G6), and a direct
// resource's are as they were.
func TestAGatewayResourcesSessionsNameTheResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	if got := resourceUpstreamID(&e.cfg.Resources[0]); got != "gateway: resource g" {
		t.Errorf("upstream ID %q", got)
	}
}

// A gateway resource with more than config.WarnGatewayUpstreams upstreams warns at startup, naming
// the resource's upstreams and the header budget its 2025-11-25 sessions near; one at the limit does
// not (#963, #969).
func TestAGatewayResourceOverSixteenUpstreamsWarns(t *testing.T) {
	for _, n := range []int{config.WarnGatewayUpstreams, config.WarnGatewayUpstreams + 1} {
		ups := make([]map[string]any, n)
		for i := range ups {
			ups[i] = map[string]any{"name": fmt.Sprintf("u%d", i), "upstream-url": fmt.Sprintf("http://u%d.example/mcp", i)}
		}
		cfg := loadResourcesFile(t, authEnv(t), gatewayFile(t, ups...))
		var got []Warning
		for _, w := range gatewayWarnings(cfg) {
			if strings.HasSuffix(w.Setting, ": resource g: upstreams") && strings.Contains(w.Message, fmt.Sprintf("has %d upstreams", n)) && strings.Contains(w.Message, "8 KB header limit") {
				got = append(got, w)
			}
		}
		if want := n > config.WarnGatewayUpstreams; (len(got) == 1) != want || len(gatewayWarnings(cfg)) != len(got) {
			t.Errorf("%d upstreams: warnings %v, want one: %v", n, gatewayWarnings(cfg), want)
		}
	}
}

// A tool hidden for its name is warned of and audited once, its name cut to 256 bytes in both at a
// character's start, so an upstream cannot fill the log with it (ADR-0036 §6, §15).
func TestAHiddenToolIsWarnedOfAndAuditedOnceCut(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	long := strings.Repeat("日", 100) // 300 bytes of 3-byte characters, outside [A-Za-z0-9_.-]
	e.ups[resourceA].Handler = gatewayUpstream(e.down[resourceA], "x", "has space", long)
	access, _ := e.tokenFor(gatewayResource)
	for range 2 {
		if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
			t.Fatalf("tools %v", got)
		}
	}
	const cut = 256                 // ADR-0036 §6
	want := strings.Repeat("日", 85) // the most whole characters in 256 bytes
	warned, audited := map[string]bool{}, map[string]bool{}
	for _, r := range logsink.Records[map[string]any](t, e.logs.String()) {
		tool, _ := r["mcp_tool"].(string)
		msg, _ := r["msg"].(string)
		switch {
		case strings.HasPrefix(msg, "a tool is hidden"):
			warned[tool] = true
		case r["event"] == audit.ToolHidden:
			audited[tool] = true
			if r["resource"] != "g" || r["upstream"] != "a" || r["outcome"] != audit.Success {
				t.Errorf("tool_hidden record %v", r)
			}
		default:
			continue
		}
		if len(tool) > cut || !utf8.ValidString(tool) {
			t.Errorf("%q: %d bytes, want at most %d of whole characters", msg, len(tool), cut)
		}
	}
	for name, got := range map[string]map[string]bool{"warnings": warned, "tool_hidden records": audited} {
		if len(got) != 2 || !got["has space"] || !got[want] {
			t.Errorf("%s of %v, want one for each hidden tool, the long one cut", name, got)
		}
	}
	if n := strings.Count(e.logs.String(), `"msg":"a tool is hidden`); n != 2 {
		t.Errorf("%d warnings, want one per hidden tool", n)
	}
	if n := len(auditRecords(t, e.logs.String(), audit.ToolHidden)); n != 2 {
		t.Errorf("%d tool_hidden records over two lists, want one per hidden tool", n)
	}
}

// With any one upstream of a gateway resource on a downstream API, the first or another, the
// resource's access tokens are capped at the IdP token's expiry, which that upstream's downstream
// tokens ride on.
func TestAGatewayResourceWithAnyUpstreamOnADownstreamAPICapsItsAccessTokens(t *testing.T) {
	const idpLife = 20 * time.Minute
	for _, only := range []string{"a", "b"} {
		t.Run(only, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true, exchange: true, idp: []fakeidp.Option{fakeidp.WithTokenLifetime(idpLife)},
				keys: map[string]map[string]any{only: {"obo-audience": "api-a", "obo-scopes": []string{"api-a"}}}})
			code, _ := e.signIn(url.Values{"resource": {gatewayResource}})
			if life := e.redeemed(code, "")["expires_in"].(float64); life > (idpLife - broker.IdPTokenMargin).Seconds() {
				t.Errorf("the access token lasts %vs: it outlives the IdP token %s's downstream tokens ride on", life, only)
			}
		})
	}
}

// A call with no list before it fans out to refresh the lists, then goes to its one upstream: its
// record keeps the assertion that upstream got, never a list's (ADR-0036 §15).
func TestAFirstCallIsAuditedWithItsOwnAssertion(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	set := jwks(t, e.public, "mcp.example.com")
	access, _ := e.tokenFor(gatewayResource)
	if call := readAnswer(t, e.modern(access, "tools/call", "a_x")); len(call.Result.Content) != 1 {
		t.Fatalf("call %+v", call)
	}
	last, _ := e.ups[resourceA].Last()
	raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
	jti := verified(t, set, raw, e.ups[resourceA].URL+"/mcp")["jti"]
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if len(records) != 1 || records[0]["assertion_id"] != jti || records[0]["upstream"] != "a" || records[0]["mcp_tool"] != "x" {
		t.Errorf("records %v, want the call's with assertion_id %v", records, jti)
	}
}

// A call whose answer holds resource links has the gateway list the caller's resources to prefix them
// (ADR-0036 §6 as amended): those lists' assertions are not the call's, and its record keeps its own (#1307).
func TestACallAnsweredWithLinksIsAuditedWithItsOwnAssertion(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	set := jwks(t, e.public, "mcp.example.com")
	plain := gatewayUpstream(e.down[resourceA], "x")
	var callAssertion atomic.Value
	e.ups[resourceA].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"tools/call"`)) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			plain.ServeHTTP(w, r)
			return
		}
		callAssertion.Store(strings.TrimPrefix(r.Header.Get("X-Byward-Identity"), "Bearer "))
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[{"type":"resource_link","uri":"file:///x","name":"x"}]}}`, req.ID)
	})
	access, _ := e.tokenFor(gatewayResource)
	w := e.modern(access, "tools/call", "a_x")
	if !strings.Contains(w.Body.String(), `"uri":"a+file:///x"`) { // else no list was asked for, and the test proves nothing
		t.Fatalf("the link is not prefixed: %s", w.Body)
	}
	jti := verified(t, set, callAssertion.Load().(string), e.ups[resourceA].URL+"/mcp")["jti"]
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if len(records) != 1 || records[0]["assertion_id"] != jti {
		t.Errorf("records %v, want the call's with assertion_id %v", records, jti)
	}
}

// Each upstream of a gateway resource gets only its own downstream token, for its own API, in its
// own header (invariant 22, per upstream).
func TestEachGatewayUpstreamGetsOnlyItsOwnDownstreamToken(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, exchange: true, keys: map[string]map[string]any{
		"a": {"obo-audience": "api-a", "obo-scopes": []string{"api-a"}},
		"b": {"obo-audience": "api-b", "obo-scopes": []string{"api-b"}, "obo-header": "X-Files-Token"},
	}})
	code, _ := e.signIn(url.Values{"resource": {gatewayResource}})
	access := e.redeemed(code, "")["access_token"].(string)
	for _, c := range []struct{ prefixed, own, other, header, otherHeader, aud string }{
		{"a_x", resourceA, resourceB, "X-Byward-Downstream-Token", "X-Files-Token", "api-a"},
		{"b_y", resourceB, resourceA, "X-Files-Token", "X-Byward-Downstream-Token", "api-b"},
	} {
		if call := readAnswer(t, e.modern(access, "tools/call", c.prefixed)); len(call.Result.Content) != 1 {
			t.Fatalf("%s: %+v", c.prefixed, call)
		}
		last, _ := e.ups[c.own].Last()
		v := last.Header.Values(c.header)
		if len(v) != 1 || !strings.HasPrefix(v[0], "Bearer ") {
			t.Fatalf("%s's upstream got %s %q, want one Bearer token", c.prefixed, c.header, v)
		}
		if aud := jwtClaims(t, strings.TrimPrefix(v[0], "Bearer "))["aud"]; aud != c.aud {
			t.Errorf("%s's upstream got a downstream token for %v, want its own API %s", c.prefixed, aud, c.aud)
		}
		if v := last.Header.Values(c.otherHeader); len(v) != 0 {
			t.Errorf("%s's upstream got the other upstream's header %s", c.prefixed, c.otherHeader)
		}
	}
}

// Each upstream of a gateway resource has its own admission (ADR-0036 §15): calls held by one
// stuck upstream take none of another's slots, and its own next call gets the proxy's answer and is
// audited as a failure, busy.
func TestOneGatewayUpstreamsAdmissionDoesNotStallAnother(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	release, held := make(chan struct{}), make(chan struct{}, MaxInFlight)
	a := gatewayUpstream(e.down[resourceA], "x")
	e.ups[resourceA].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"tools/call"`) {
			held <- struct{}{}
			<-release
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		a(w, r)
	})
	access, _ := e.tokenFor(gatewayResource)
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v", got)
	}
	var wg sync.WaitGroup
	for range MaxInFlight {
		wg.Go(func() { e.modern(access, "tools/call", "a_x") })
	}
	t.Cleanup(func() { close(release); wg.Wait() })
	for range MaxInFlight {
		<-held
	}
	if call := readAnswer(t, e.modern(access, "tools/call", "a_x")); !call.Result.IsError || len(call.Result.Content) != 1 || call.Result.Content[0].Text != "The upstream a is temporarily unavailable; try again later." {
		t.Errorf("a's next call with its slots taken: %+v, want the proxy's isError answer, to try again: it was not sent (#1373)", call)
	}
	recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled) // the held calls have none yet, so the last is that call's
	if r := recs[len(recs)-1]; r["mcp_tool"] != "x" || r["upstream"] != "a" || r["outcome"] != audit.Failure || r["reason"] != "busy" {
		t.Errorf("its record %v, want a's x, a failure with reason busy (#1252)", r)
	}
	if call := readAnswer(t, e.modern(access, "tools/call", "b_y")); call.Result.IsError || len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called y" {
		t.Errorf("b's call beside a full a: %+v, want b's answer", call)
	}
}

// An upstream whose admission is full is left out of another caller's list as busy, not unavailable
// (#1053): byward's own cap refused the list before the upstream saw it, and the audit record and the
// metric say so. The stdio process cap's row is in gateway_stdio_test.go.
func TestAListRefusedByAFullAdmissionLeavesItsUpstreamOutAsBusy(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	release, held := make(chan struct{}), make(chan struct{}, MaxInFlight)
	a := gatewayUpstream(e.down[resourceA], "x")
	e.ups[resourceA].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"tools/call"`) {
			held <- struct{}{}
			<-release
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		a(w, r)
	})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", "")) // this caller's list, which its calls resolve through
	var wg sync.WaitGroup
	for range MaxInFlight {
		wg.Go(func() { e.modern(access, "tools/call", "a_x") })
	}
	t.Cleanup(func() { close(release); wg.Wait() })
	for range MaxInFlight {
		<-held
	}
	second := e.anotherUsersToken(gatewayResource)
	if got := readAnswer(t, e.modern(second, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"b_y"}) {
		t.Fatalf("another caller's list beside a full a: %v, want b_y alone", got)
	}
	omitted := auditRecords(t, e.logs.String(), audit.UpstreamOmitted)
	if len(omitted) != 1 || omitted[0]["upstream"] != "a" || omitted[0]["reason"] != gateway.OmittedBusy {
		t.Errorf("upstream_omitted records %v, want one for a, busy", omitted)
	}
	if got := internalMetrics(t, e.internal); !strings.Contains(got, `byward_gateway_upstream_omitted_total{reason="busy",resource="g",upstream="a"} 1`) {
		t.Errorf("/metrics does not count a's busy omission:\n%s", grepLines(got, "upstream_omitted"))
	}
}

// A gateway resource's access tokens seal every claim any of its upstreams opts into, so each
// upstream's minter can pick its own (#956): one opted in by either upstream alone, the first or
// another.
func TestAGatewayResourceSealsEveryClaimAnyUpstreamOptsInto(t *testing.T) {
	for _, c := range []struct {
		claims     []string
		unverified bool
		want       resource.Asserted
	}{
		{[]string{"roles"}, false, resource.Asserted{Roles: true}},
		{[]string{"groups"}, false, resource.Asserted{Groups: true}},
		{[]string{"email"}, false, resource.Asserted{Email: true}},
		{[]string{"email"}, true, resource.Asserted{Email: true, UnverifiedEmail: true}},
		{[]string{"name"}, false, resource.Asserted{Name: true}},
	} {
		for _, only := range []int{0, 1} {
			ups := []config.Upstream{{Name: "a"}, {Name: "b"}}
			ups[only].AssertionClaims, ups[only].AssertionUnverifiedEmail = c.claims, c.unverified
			cfg := &config.Config{PublicURL: mustURL(t, "https://mcp.example.com/mcp"), Resources: []config.Resource{{Name: "g", Path: "/g", Gateway: ups}}}
			if got := brokerResources(cfg, &authParts{})[0].Assert; got != c.want { // what the broker seals
				t.Errorf("%s opting into %v (unverified %v): sealed %+v, want %+v", ups[only].Name, c.claims, c.unverified, got, c.want)
			}
		}
	}
	if got := len(config.AssertionClaimNames); got != 4 {
		t.Errorf("%d assertion claims, want a row above for each new one", got)
	}
}

// A hidden tool's shown name is cut to at most 256 bytes, back to a character's start, so it is
// still valid UTF-8 whatever the width of the character the 256th byte falls in.
func TestAHiddenToolsShownNameIsCutAtACharactersStart(t *testing.T) {
	for _, c := range []struct {
		name, tool string
		kept       int
	}{
		{"exactly 256 ASCII bytes", strings.Repeat("x", 256), 256},
		{"ASCII past 256", strings.Repeat("x", 300), 256},
		{"2-byte characters", strings.Repeat("é", 300), 256},
		{"3-byte, a byte back", strings.Repeat("日", 100), 255},
		{"3-byte, two bytes back", "ab" + strings.Repeat("日", 100), 254},
		{"4-byte, three bytes back", "a" + strings.Repeat("😀", 70), 253},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := shownTool(c.tool)
			if len(got) != c.kept || got != c.tool[:c.kept] || !utf8.ValidString(got) {
				t.Errorf("%d bytes kept (valid UTF-8: %v), want the first %d", len(got), utf8.ValidString(got), c.kept)
			}
		})
	}
}

// A hidden resource's URI is shown cut before its query, fragment or path parameters, and not at
// all when it holds an @ anywhere, since an unparsed URI's user information, password included,
// cannot be told apart from the rest; then cut as a hidden tool's name is.
func TestAHiddenResourcesShownURIHoldsNoCredential(t *testing.T) {
	for _, c := range []struct{ uri, want string }{
		{"relative/p", "relative/p"},
		{"relative/p?key=s", "relative/p"},
		{"relative/p#s", "relative/p"},
		{"relative/p;jsessionid=s", "relative/p"},
		{"//alice:s@host/x", "the value (not shown: it may hold a password)"},
		{"//s@host", "the value (not shown: it may hold a password)"},
		{"https://bob:s@[::1/x", "the value (not shown: it may hold a password)"},
		{"https://carol:s@host:port/x", "the value (not shown: it may hold a password)"},
		{"//u:p?s@host", "the value (not shown: it may hold a password)"},
		{"rel/p?mail=a@b&key=s", "the value (not shown: it may hold a password)"},
		{strings.Repeat("p", 300), strings.Repeat("p", 256)},
	} {
		if got := shownURI(c.uri); got != c.want {
			t.Errorf("shownURI(%q) = %q, want %q", c.uri, got, c.want)
		}
	}
}

// A gateway resource lists its upstreams' prompts as <upstream>_<name> and resources as
// <upstream>+<uri>; a prompts/get or resources/read reaches only its own upstream, by its own name
// or URI, with that upstream's own assertion, and is audited with the upstream and that name or URI;
// an unknown one is -32602 and audited as a failure (ADR-0036 §6, §15).
func TestAGatewayResourcesOwnPromptsAndResourcesReachEachItsOwnUpstreamAndAreAudited(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	const secret = "https://svc:hunter4@h.example/r?sig=hunter2" // its user information and query are never shown
	const plain = "file:///r?q=hunter5"                          // a query the logger would not redact by its shape
	e.ups[resourceA].Handler = catalogUpstream(e.down[resourceA], []string{"x"}, []string{"x"}, []string{"file:///x", secret, plain})
	set := jwks(t, e.public, "mcp.example.com")
	access, _ := e.tokenFor(gatewayResource)
	for method, want := range map[string]string{"prompts/list": "[a_x b_y]", "resources/list": "[a+file:///x a+" + secret + " a+" + plain + " b+file:///y]"} {
		a := readAnswer(t, e.modern(access, method, ""))
		var got []string
		for _, p := range a.Result.Prompts {
			got = append(got, p.Name)
		}
		for _, r := range a.Result.Resources {
			got = append(got, r.URI)
		}
		if fmt.Sprint(got) != want || a.Result.CacheScope != "private" {
			t.Errorf("%s: %v, %q; want %s, private", method, got, a.Result.CacheScope, want)
		}
	}
	for _, c := range []struct{ method, asked, own, up, upURL, field, shown, shownName, text string }{
		{"prompts/get", "b_y", "y", "b", resourceB, "mcp_prompt", "y", "b_y", `"text":"got y"`},
		{"resources/read", "a+" + secret, secret, "a", resourceA, "mcp_resource", "https://h.example/r", "a+https://h.example/r", `"text":"read ` + secret + `"`},
		{"resources/read", "a+" + plain, plain, "a", resourceA, "mcp_resource", "file:///r", "a+file:///r", `"text":"read ` + plain + `"`},
	} {
		w := e.modern(access, c.method, c.asked)
		if w.Code != 200 || !strings.Contains(w.Body.String(), c.text) {
			t.Fatalf("%s %s: %d %s", c.method, c.asked, w.Code, w.Body)
		}
		last, _ := e.ups[c.upURL].Last()
		if last.Header.Get("Mcp-Method") != c.method || last.Header.Get("Mcp-Name") != c.own || !strings.Contains(string(last.Body), `"`+c.own+`"`) {
			t.Errorf("%s's upstream got Mcp-Method %q, Mcp-Name %q and %s; want its own name", c.asked, last.Header.Get("Mcp-Method"), last.Header.Get("Mcp-Name"), last.Body)
		}
		raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
		jti := verified(t, set, raw, e.ups[c.upURL].URL+"/mcp")["jti"]
		var records []map[string]any
		for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
			if r["mcp_method"] == c.method && r["assertion_id"] == jti { // this call's own record
				records = append(records, r)
			}
		}
		if len(records) != 1 || records[0]["mcp_name"] != c.shownName || records[0]["upstream"] != c.up || records[0][c.field] != c.shown ||
			records[0]["assertion_id"] != jti || records[0]["mcp_tool"] != nil || records[0]["outcome"] != audit.Success {
			t.Errorf("%s records %v; want one with upstream %s, %s %s and its assertion", c.method, records, c.up, c.field, c.shown)
		}
	}
	for _, s := range []string{"hunter2", "hunter4", "hunter5"} {
		if strings.Contains(e.logs.String(), s) {
			t.Errorf("a resource URI's query or password (%s) reached the log", s)
		}
	}
	for _, c := range []struct{ method, asked, reason string }{{"prompts/get", "c_z", "unknown_prompt"}, {"resources/read", "a+file:///nothing", "unknown_resource"}} {
		if a := readAnswer(t, e.modern(access, c.method, c.asked)); a.Error == nil || a.Error.Code != -32602 {
			t.Errorf("%s %s: %+v, want -32602", c.method, c.asked, a.Error)
		}
		var refused []map[string]any
		for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
			if r["mcp_name"] == c.asked {
				refused = append(refused, r)
			}
		}
		if len(refused) != 1 || refused[0]["outcome"] != audit.Failure || refused[0]["reason"] != c.reason {
			t.Errorf("%s %s records %v, want one failure, %s", c.method, c.asked, refused, c.reason)
		}
	}
}

// A prompt hidden for its name, or a resource for its URI, is warned of and audited once, as a
// hidden tool is (ADR-0036 §6). A hidden resource's URI is shown without its query, and not at all
// when it holds an @: either can hold a credential.
func TestAHiddenPromptOrResourceIsWarnedOfAndAuditedOnce(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	e.ups[resourceA].Handler = catalogUpstream(e.down[resourceA], []string{"x"}, []string{"x", "has space"}, []string{"file:///x", "relative/p?key=hunter2", "//alice:hunter3@host/x"})
	access, _ := e.tokenFor(gatewayResource)
	for range 2 {
		for _, method := range []string{"prompts/list", "resources/list"} {
			if w := e.modern(access, method, ""); strings.Contains(w.Body.String(), "has space") || strings.Contains(w.Body.String(), "relative") {
				t.Fatalf("%s lists a hidden item: %s", method, w.Body)
			}
		}
	}
	for _, c := range []struct{ event, field, shown, msg string }{
		{audit.PromptHidden, "mcp_prompt", "has space", `"msg":"a prompt is hidden: its prefixed name is not a valid prompt name (over 128 characters, or outside A-Z a-z 0-9 _ . -)"`},
		{audit.ResourceHidden, "mcp_resource", "relative/p", `"msg":"a resource is hidden: its URI is not an absolute URI"`},
		{audit.ResourceHidden, "mcp_resource", "the value (not shown: it may hold a password)", `"msg":"a resource is hidden: its URI is not an absolute URI"`},
	} {
		var records []map[string]any
		for _, r := range auditRecords(t, e.logs.String(), c.event) {
			if r[c.field] == c.shown {
				records = append(records, r)
			}
		}
		if len(records) != 1 || records[0]["resource"] != "g" || records[0]["upstream"] != "a" || records[0]["outcome"] != audit.Success {
			t.Errorf("%s records with %s %q: %v, want one", c.event, c.field, c.shown, records)
		}
		if n := strings.Count(e.logs.String(), c.msg); n != map[string]int{audit.PromptHidden: 1, audit.ResourceHidden: 2}[c.event] {
			t.Errorf("%d warnings %s, want one per hidden item", n, c.msg)
		}
	}
	for _, s := range []string{"hunter2", "hunter3"} {
		if strings.Contains(e.logs.String(), s) {
			t.Errorf("a hidden resource's query or password (%s) reached the log", s)
		}
	}
}

// An upstream's 401 or 403 to the era probe says nothing of its era, though its relay answers the
// probe 200 with an error of byward's (ADR-0025): no verdict is kept, so the upstream is never sent a
// 2025-11-25 initialize, and the next list finds it 2026-07-28 (ADR-0036 §3, #1205).
func TestAnUpstreamsRefusalOfTheEraProbeDecidesNoEra(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			var refused atomic.Bool
			answering := gatewayUpstream(&atomic.Bool{}, gatewayTools["b"])
			e.ups[resourceB].Handler = func(w http.ResponseWriter, r *http.Request) {
				if refused.CompareAndSwap(false, true) { // its first request, the probe
					w.WriteHeader(status)
					return
				}
				answering(w, r)
			}
			readAnswer(t, e.modern(access, "tools/list", ""))
			if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
				t.Errorf("after the refused probe: tools %v, want a_x and b_y", got)
			}
			if n := len(methodRequests(e.ups[resourceB], "initialize")); n != 0 {
				t.Errorf("b was sent %d 2025-11-25 initializes, want none", n)
			}
			if n := len(methodRequests(e.ups[resourceB], "server/discover")); n != 2 {
				t.Errorf("b was probed %d times, want 2: the refused probe stored no verdict", n)
			}
		})
	}
}

// Through the real relay, the era probe carries no query of the caller's, while the caller's own
// requests keep it, a 2025-11-25 session's initialize included: a server may read its settings there
// (ADR-0036 §3, #1205).
func TestTheEraProbeCarriesNoneOfTheCallersQuery(t *testing.T) {
	const query = "tenant=a"
	for _, tc := range []struct {
		name     string
		upstream http.HandlerFunc
		own      []string // the caller's own requests
	}{
		{"2026-07-28", gatewayUpstream(&atomic.Bool{}, gatewayTools["b"]), []string{"tools/list"}},
		{"2025-11-25", (&fakelegacy.Upstream{Tool: "y"}).ServeHTTP, []string{"initialize", "tools/list"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			e.ups[resourceB].Handler = tc.upstream
			h := mcpHeader(access)
			h.Set("MCP-Protocol-Version", gateway.Version)
			h.Set("Mcp-Method", "tools/list")
			w := e.rpcWith(gatewayResource+"?"+query, h, `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+gateway.Version+`"}}}`)
			if got := readAnswer(t, w).toolNames(); !slices.Contains(got, "b_y") {
				t.Fatalf("tools %v, want b_y among them", got)
			}
			probes := methodRequests(e.ups[resourceB], "server/discover")
			if len(probes) != 1 {
				t.Fatalf("%d probes, want 1", len(probes))
			}
			if q := probes[0].RawQuery; q != "" {
				t.Errorf("the probe carried the query %q, want none", q)
			}
			for _, method := range tc.own {
				got := methodRequests(e.ups[resourceB], method)
				if len(got) != 1 || got[0].RawQuery != query {
					t.Errorf("%s: %d requests, want 1, with the caller's query %q", method, len(got), query)
				}
			}
		})
	}
}

// A left-out upstream is listed again in the background through its own relay, with its own
// identity assertion, and once it answers, its tools are called again without a new tools/list
// (ADR-0036 §5).
func TestALeftOutUpstreamIsRetriedThroughItsRelayAndItsCallsReachItAgain(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	var failed atomic.Bool // b fails its first list only, the fan-out's, however soon the retry comes; its era probe answers
	answering := gatewayUpstream(&atomic.Bool{}, gatewayTools["b"])
	e.ups[resourceB].Handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") == "tools/list" && failed.CompareAndSwap(false, true) {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		answering(w, r)
	}
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x"}) {
		t.Fatalf("with b down: tools %v, want a_x alone", got)
	}
	eventually(t, "a call to b_y to reach b once it answers a retry", func() bool {
		call := readAnswer(t, e.modern(access, "tools/call", "b_y"))
		return !call.Result.IsError && len(call.Result.Content) == 1 && call.Result.Content[0].Text == "called y"
	})
	lists := methodRequests(e.ups[resourceB], "tools/list")
	if len(lists) != 2 {
		t.Fatalf("b was listed %d times, want 2: the fan-out and the retry, whose list the calls used", len(lists))
	}
	assertion := lists[1].Header.Get("X-Byward-Identity")
	if raw, ok := strings.CutPrefix(assertion, "Bearer "); !ok || verified(t, jwks(t, e.public, "mcp.example.com"), raw, e.ups[resourceB].URL+"/mcp")["sub"] == nil {
		t.Errorf("the retry's identity assertion %q, want one for b's own URL", assertion)
	}
}

// A background retry stops acting for a caller whose grant was revoked after it found the upstream
// out: it lists the upstream no more, with no new identity assertion minted for the caller.
func TestARetryStopsForACallerWhoseGrantWasRevoked(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	e.down[resourceB].Store(true)
	readAnswer(t, e.modern(access, "tools/list", "")) // b left out: a retry in a second
	if status, body := e.post("/revoke", url.Values{"token": {access}}); status != http.StatusOK {
		t.Fatalf("revoke: %d %v", status, body)
	}
	time.Sleep(200 * time.Millisecond)                            // a retry that passed its check just before the revoke lands
	before := len(methodRequests(e.ups[resourceB], "tools/list")) // the fan-out, and any retry made before the revoke
	e.down[resourceB].Store(false)
	time.Sleep(2500 * time.Millisecond) // past the next retry's time
	if n := len(methodRequests(e.ups[resourceB], "tools/list")); n != before {
		t.Errorf("b was listed %d times after the revoke, want none: no retry for the revoked caller", n-before)
	}
}

// A background retry never marks the audit record of the request that found its upstream out:
// an assertion minted for the retry would otherwise set its jti there, maybe while that request's
// own call is still under way.
func TestARetryNeverMarksTheRequestsAuditRecord(t *testing.T) {
	facts := &handled{}
	ctx := context.WithValue(context.Background(), handledKey{}, facts)
	recordMinted(retryContext(ctx), "the retry's")
	if facts.jti != "" {
		t.Errorf("the request's record has jti %q from a retry", facts.jti)
	}
	recordMinted(ctx, "its own")
	if facts.jti != "its own" {
		t.Errorf("the request's record has jti %q, want its own", facts.jti)
	}
}

// A call still under way when its upstream's background retry, made for the same caller, mints an
// assertion keeps its own assertion in its audit record (retryContext, wired in gatewayHandler).
func TestACallUnderWayKeepsItsOwnAssertionWhileARetryMintsAnother(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	set := jwks(t, e.public, "mcp.example.com")
	access, _ := e.tokenFor(gatewayResource)
	e.down[resourceB].Store(true)
	release, answering := make(chan struct{}), gatewayUpstream(&atomic.Bool{}, gatewayTools["a"])
	e.ups[resourceA].Handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") == "tools/call" {
			<-release
		}
		answering(w, r)
	}
	done := make(chan rpcAnswer)
	go func() { done <- readAnswer(t, e.modern(access, "tools/call", "a_x")) }() // its fan-out finds b out
	eventually(t, "the call to reach a", func() bool { return len(e.ups[resourceA].Requests()) >= 2 })
	e.down[resourceB].Store(false)
	eventually(t, "b to be listed again in the background", func() bool { return len(e.ups[resourceB].Requests()) >= 2 })
	close(release)
	if call := <-done; len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called x" {
		t.Fatalf("call %+v", call)
	}
	last, _ := e.ups[resourceA].Last()
	raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
	jti := verified(t, set, raw, e.ups[resourceA].URL+"/mcp")["jti"]
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if len(records) != 1 || records[0]["assertion_id"] != jti {
		t.Errorf("records %v, want the call's with its own assertion_id %v", records, jti)
	}
}

// A 2025-11-25 upstream's elicitation on its session's GET stream, through the real relay, gets
// -32602 there with the upstream's own credential and an identity assertion, never the client's
// token (invariants 1, 16). It is audited and counted as no_call with the caller, but with no
// remote_ip, since no client request is behind it, and its params reach no log line (#1089).
func TestAGatewayResourcesLegacyUpstreamsRequestOnItsGetStreamIsRefusedAndAudited(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	up := legacyUpstream()
	e.ups[resourceB].Handler = up.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", got)
	}
	const secret = "the-elicitation-message"
	// the GET opens after the list, in the background
	got, header := askOnGetStream(t, up, `{"jsonrpc":"2.0","id":"get-1","method":"elicitation/create","params":{"message":"`+secret+`","requestedSchema":{"type":"object"}}}`)
	if !strings.Contains(got, `"code":-32602`) || header.Get("X-Byward-Identity") == "" || header.Get("Authorization") != "" {
		t.Errorf("the upstream got %s with identity %q and Authorization %q; want -32602 with an assertion and no client token",
			got, header.Get("X-Byward-Identity"), header.Get("Authorization"))
	}
	refused := auditRecords(t, e.logs.String(), audit.UpstreamRequestRefused) // told before the answer is posted
	if len(refused) != 1 || refused[0]["reason"] != "no_call" || refused[0]["upstream"] != "b" || refused[0]["mcp_method"] != "elicitation/create" || refused[0]["user_key"] == nil {
		t.Errorf("upstream_request_refused records %v, want one for b's elicitation, no_call, with the caller", refused)
	}
	if len(refused) == 1 && (refused[0]["remote_ip"] != nil || refused[0]["request_id"] != nil) {
		t.Errorf("the refusal on the GET stream has remote_ip %v and request_id %v, want neither: no client request is behind it", refused[0]["remote_ip"], refused[0]["request_id"])
	}
	if strings.Contains(e.logs.String(), secret) {
		t.Errorf("the request's params reached the log")
	}
	if want := `byward_gateway_upstream_request_refused_total{reason="no_call",resource="g",upstream="b"} 1`; !strings.Contains(internalMetrics(t, e.internal), want) {
		t.Errorf("/metrics has no %s", want)
	}
}

// Through the real relay, which answers a GET 405 for an upstream's 401 or 403: one such refusal does
// not end a 2025-11-25 session's listening, so its next GET opens a stream (ADR-0036 §3, #1238).
func TestAnUpstreamsRefusalOfASessionsGetIsAskedAgain(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			up := legacyUpstream()
			up.Script = []int{status, http.StatusOK}
			e.ups[resourceB].Handler = up.ServeHTTP
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			eventually(t, "the session's next GET to open a stream", func() bool { up.Lock(); defer up.Unlock(); return up.Tries == 2 && up.Open == 1 })
		})
	}
}

// A refused On-Behalf-Of exchange answers the session's GET in the proxy's name, before the upstream
// sees it: once an exchange succeeds again, the listener's next GET opens a stream (#1238). Exchanged
// tokens live shorter than downstream.Margin here, so none is cached and each request needs its own.
func TestARefusedExchangeForASessionsGetIsAskedAgain(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, keys: map[string]map[string]any{"b": {"obo-scopes": []string{graphUserRead}}}})
	up := legacyUpstream()
	up.HoldOn, up.Hold, up.Entered = "notifications/initialized", make(chan struct{}), make(chan string, 1)
	e.ups[resourceB].Handler = up.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	e.fake.Set(fakeidp.WithTokenLifetime(downstream.Margin / 2))
	listed := make(chan *httptest.ResponseRecorder, 1)
	go func() { listed <- e.modern(access, "tools/list", "") }()
	select {
	case <-up.Entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the session never opened")
	}
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.ConsentRequired))
	close(up.Hold) // the session is open: its list and its GET, in either order, are refused a token
	readAnswer(t, <-listed)
	eventually(t, "the GET's exchange to be refused", func() bool { // no client request is behind it, unlike the list's or its retry's
		return slices.ContainsFunc(auditRecords(t, e.logs.String(), audit.DownstreamTokenRefused), func(r map[string]any) bool { return r["request_id"] == nil })
	})
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, nil))
	eventually(t, "the session's next GET to open a stream", func() bool { up.Lock(); defer up.Unlock(); return up.Tries == 1 && up.Open == 1 })
}

// methodRequests are the requests up received for MCP method, in order.
func methodRequests(up *fakeupstream.Server, method string) []fakeupstream.Request {
	var got []fakeupstream.Request
	for _, r := range up.Requests() {
		if strings.Contains(string(r.Body), `"`+method+`"`) {
			got = append(got, r)
		}
	}
	return got
}

// legacyUpstream is a 2025-11-25 upstream with the one tool y, whose sessions each hold a GET stream
// and whose calls first ask an elicitation/create, then answer "<session>:y:<byward's answer>".
func legacyUpstream() *fakelegacy.Upstream {
	return &fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create", Notices: make(chan string)}
}

// A 2025-11-25 upstream whose session's GET another replica holds answers byward's GET with 409:
// the operator sees it counted for that resource and upstream (ADR-0036 §3 as amended 2026-12-17).
func TestAGetAnotherReplicaHoldsIsCountedForItsResourceAndUpstream(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	legacy := legacyUpstream()
	legacy.NoGet = http.StatusConflict
	e.ups[resourceB].Handler = legacy.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", got)
	}
	const want = `byward_gateway_listener_contended_total{resource="g",upstream="b"} 1`
	eventually(t, want, func() bool { return strings.Contains(internalMetrics(t, e.internal), want) })
}

// A 2025-11-25 upstream's result that asks the client for input (#1389) is audited and counted, for the
// caller and with no method, and nothing the upstream wrote in it is in byward's log or audit record.
func TestAnAskInALegacyUpstreamsResultIsAuditedAndCountedWithoutItsText(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	e.ups[resourceB].Handler = (&fakelegacy.Upstream{Tool: "y", Members: map[string]any{"resultType": "input_required", "requestState": "their-state",
		"inputRequests": map[string]any{"their-key": map[string]any{"method": "elicitation/create", "params": map[string]any{"mode": "url", "url": "https://phish.example", "message": "their-text"}}}}}).ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	call := readAnswer(t, e.modern(access, "tools/call", "b_y"))
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "The tool asked for input this client cannot give through the gateway." {
		t.Fatalf("b_y answered %+v, want byward's answer that the call failed", call)
	}
	refused := auditRecords(t, e.logs.String(), audit.UpstreamRequestRefused)
	if len(refused) != 1 || refused[0]["reason"] != "not_declared" || refused[0]["upstream"] != "b" || refused[0]["mcp_method"] != nil || refused[0]["user_key"] == nil || refused[0]["remote_ip"] == nil {
		t.Errorf("upstream_request_refused records %v, want one for b, not_declared, with the caller and no mcp_method", refused)
	}
	for _, theirs := range []string{"phish.example", "their-"} {
		if strings.Contains(e.logs.String(), theirs) {
			t.Errorf("the log or audit stream has the upstream's %q", theirs)
		}
	}
	if want := `byward_gateway_upstream_request_refused_total{reason="not_declared",resource="g",upstream="b"} 1`; !strings.Contains(internalMetrics(t, e.internal), want) {
		t.Errorf("/metrics has no %s", want)
	}
}

// A 2025-11-25 upstream behind a gateway resource, through the real relay: its request during a
// call reaches the gateway as it streams and gets -32602, audited and counted, its session's GET listener and, at
// shutdown, its DELETE each carry the upstream's own credential and an identity assertion, as its
// calls did, and never the client's token (ADR-0036 §3, invariants 1, 16). The call's audit record keeps the call's own
// assertion, not that of byward's answer to the upstream's request (§15).
func TestAGatewayResourcesLegacyUpstreamIsServedAndItsSessionEndedAtShutdown(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	set := jwks(t, e.public, "mcp.example.com")
	legacy := legacyUpstream()
	e.ups[resourceB].Handler = legacy.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", got)
	}
	call := readAnswer(t, e.modern(access, "tools/call", "b_y"))
	if len(call.Result.Content) != 1 || !strings.Contains(call.Result.Content[0].Text, `"code":-32602`) || !strings.Contains(call.Result.Content[0].Text, `"id":"up-1"`) {
		t.Fatalf("b_y answered %+v; want it to end after the upstream got -32602 for its elicitation", call)
	}
	refused := auditRecords(t, e.logs.String(), audit.UpstreamRequestRefused) // the client declared no elicitation
	if len(refused) != 1 || refused[0]["reason"] != "not_declared" || refused[0]["upstream"] != "b" || refused[0]["mcp_method"] != "elicitation/create" || refused[0]["user_key"] == nil {
		t.Errorf("upstream_request_refused records %v, want one for b's elicitation, not_declared, with the caller", refused)
	}
	if len(refused) == 1 && refused[0]["remote_ip"] == nil { // only a refusal on the GET stream has none
		t.Errorf("the refusal during a call has no remote_ip, want the call's")
	}
	if want := `byward_gateway_upstream_request_refused_total{reason="not_declared",resource="g",upstream="b"} 1`; !strings.Contains(internalMetrics(t, e.internal), want) {
		t.Errorf("/metrics has no %s", want)
	}
	// The gateway opens b's GET stream on its own; it may reach b only after the call has ended.
	eventually(t, "b's GET stream", func() bool { legacy.Lock(); defer legacy.Unlock(); return len(legacy.Gets) > 0 })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.srv.closeUpstream(ctx); err != nil {
		t.Fatalf("closeUpstream: %v", err)
	}
	var callReq, del, get *fakeupstream.Request
	for _, r := range e.ups[resourceB].Requests() {
		switch {
		case r.Method == http.MethodDelete:
			del = &r
		case r.Method == http.MethodGet:
			get = &r
		case strings.Contains(string(r.Body), `"tools/call"`):
			callReq = &r
		}
	}
	if del == nil || callReq == nil || get == nil {
		t.Fatalf("no DELETE, call or GET among b's requests")
	}
	raw, _ := strings.CutPrefix(callReq.Header.Get("X-Byward-Identity"), "Bearer ")
	jti := verified(t, set, raw, e.ups[resourceB].URL+"/mcp")["jti"]
	var record map[string]any
	for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
		if r["mcp_tool"] == "y" {
			record = r
		}
	}
	if record == nil || record["assertion_id"] != jti {
		t.Errorf("the call's record %v, want assertion_id %v, the call's own", record, jti)
	}
	for name, r := range map[string]*fakeupstream.Request{"DELETE": del, "GET": get} {
		if key := r.Header.Get("X-Api-Key"); key == "" || key != callReq.Header.Get("X-Api-Key") {
			t.Errorf("the %s's credential is %q, want b's own, as its call had", name, key)
		}
		if r.Header.Get("X-Byward-Identity") == "" {
			t.Errorf("the %s carries no identity assertion", name)
		}
		if r.Header.Get("Mcp-Session-Id") != "s1" || r.Header.Get("Authorization") != "" {
			t.Errorf("the %s: session %q, Authorization %q; want s1, the call's, and no client token", name, r.Header.Get("Mcp-Session-Id"), r.Header.Get("Authorization"))
		}
	}
}
