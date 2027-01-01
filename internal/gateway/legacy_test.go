package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/token"
)

// legacyRing is one key ring for a test's boxes, so a session sealed by one gateway opens at another
// (a second replica) and a direct resource's box shares its keys.
func legacyRing(t testing.TB) *token.KeyRing {
	t.Helper()
	ring, err := token.NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// legacyGateway is newGateway serving 2025-11-25 clients for resource "g", its sessions sealed with
// ring and recorded when refused.
func legacyGateway(t testing.TB, ring *token.KeyRing, now func() time.Time, ups ...*fakeUpstream) (*Gateway, *[]string) {
	t.Helper()
	g, _ := newGateway(t, now, ups...)
	box, err := token.NewBox(ring, token.PurposeGatewaySession, now)
	if err != nil {
		t.Fatal(err)
	}
	var rejected []string
	g.c.Resource = "g"
	g.c.Sessions = Sessions{Box: box, Lifetime: time.Hour, Rejected: func(_ *http.Request, reason string) { rejected = append(rejected, reason) }}
	return g, &rejected
}

// legacyPost sends a 2025-11-25 client's body for subject, with session sid ("" for none) and its
// protocol version header, as a client does after initialize.
//
// It wraps the gateway as postAs does (gateway_test.go), with a legacy client's headers.
func legacyPost(g http.Handler, subject, sid, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	return legacyPostID(g, caller(subject), sid, body, edit...)
}

// legacyPostID is legacyPost for the caller id, its claims too.
func legacyPostID(g http.Handler, id resource.Identity, sid, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer client-token")
	if sid != "" {
		r.Header.Set(mcpsession.Header, sid)
		r.Header.Set("MCP-Protocol-Version", LegacyVersion)
	}
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}, fixedIdentity(id), nil, typed(g)).ServeHTTP(w, r)
	return w
}

const initializeBody = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},"clientInfo":{"name":"legacy-client","version":"1.2"}}}`

// initializeDeclaring is initializeBody from a client whose capabilities are caps.
func initializeDeclaring(caps string) string {
	return strings.Replace(initializeBody, `"capabilities":{"elicitation":{}}`, `"capabilities":`+caps, 1)
}

// initialized opens a session for subject and returns its ID.
func initialized(t testing.TB, g http.Handler, subject string) string {
	t.Helper()
	w := legacyPost(g, subject, "", initializeBody)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || !strings.HasPrefix(sid, mcpsession.Prefix) {
		t.Fatalf("initialize: %d %q, session %q", w.Code, w.Body, sid)
	}
	return sid
}

func decoded(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %q: %v", w.Code, w.Body, err)
	}
	return out
}

// #967, ADR-0036 §3, §10: a 2025-11-25 client initializes, lists and calls the tools of 2026-07-28
// upstreams. The answers are 2025-11-25's, and each upstream gets a 2026-07-28 request carrying the
// client info its session holds, no client capabilities, and none of the client's MCP headers.
func TestALegacyClientInitializesListsAndCallsThroughModernUpstreams(t *testing.T) {
	a, b := &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}}
	g, rejected := legacyGateway(t, legacyRing(t), time.Now, a, b)

	w := legacyPost(g, "tid:oid", "", initializeBody)
	sid := w.Header().Get(mcpsession.Header)
	var want map[string]any
	_ = json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true},"prompts":{"listChanged":true},"resources":{"listChanged":true}},"serverInfo":{"name":"byward","version":"gateway"},`+
		`"instructions":"This server gathers the tools, prompts and resources of several MCP servers, its upstreams: a tool or prompt is named <upstream>_<name>, a resource <upstream>+<uri>. Its upstreams: a, b."}}`), &want)
	if got := decoded(t, w); w.Code != http.StatusOK || !equalJSON(got, want) {
		t.Fatalf("initialize: %d %s, want 200 %v", w.Code, w.Body, want)
	}
	if w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != http.StatusAccepted {
		t.Fatalf("notifications/initialized: %d, want 202", w.Code)
	}
	if got := decoded(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)); !equalJSON(got["result"], map[string]any{}) {
		t.Errorf("ping: result %v, want {}", got["result"])
	}
	list := decoded(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	res := list["result"].(map[string]any)
	if names := listed(t, Tools, list); !slices.Equal(names, []string{"a_x", "b_y"}) {
		t.Errorf("tools/list: %v, want [a_x b_y]", names)
	}
	b.setDown(true)
	down := decoded(t, legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"b_y"}}`))
	b.setDown(false)
	proxyAnswer, _ := down["result"].(map[string]any)
	if proxyAnswer["isError"] != true {
		t.Errorf("a call to an upstream that is down: %v, want a proxy answer with isError", down)
	}
	for _, k := range []string{"resultType", "ttlMs", "cacheScope"} {
		for what, r := range map[string]map[string]any{"tools/list": res, "the proxy answer": proxyAnswer} {
			if _, ok := r[k]; ok {
				t.Errorf("%s result has %s, a 2026-07-28 key", what, k)
			}
		}
	}
	call := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"b_y","arguments":{"q":1},"_meta":{"progressToken":"p1","IO.modelcontextprotocol/protocolVersion":"2025-06-18"}}}`,
		func(r *http.Request) { r.Header.Set("Mcp-Param-Q", "2"); r.Header.Set("Mcp-Name", "a_x") })
	if got := decoded(t, call); !strings.Contains(call.Body.String(), `"text":"b:y:{\"q\":1}"`) || got["id"] != float64(3) {
		t.Errorf("tools/call: %s", call.Body)
	}
	reqs, bodies := b.requests()
	sub, body := reqs[len(reqs)-1], bodies[len(bodies)-1]
	if v := sub.Header.Get("MCP-Protocol-Version"); v != Version {
		t.Errorf("the upstream's MCP-Protocol-Version: %q, want %s", v, Version)
	}
	if sub.Header.Get("Mcp-Param-Q") != "" || sub.Header.Get("Mcp-Name") != "y" {
		t.Errorf("the upstream got Mcp-Param-Q %q and Mcp-Name %q: want none of the client's, and y", sub.Header.Get("Mcp-Param-Q"), sub.Header.Get("Mcp-Name"))
	}
	var m struct {
		Params struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	_ = json.Unmarshal([]byte(body), &m)
	wantMeta := map[string]string{"progressToken": `"p1"`, "io.modelcontextprotocol/protocolVersion": `"2026-07-28"`,
		"io.modelcontextprotocol/clientInfo": `{"name":"legacy-client","version":"1.2"}`, "io.modelcontextprotocol/clientCapabilities": `{}`}
	if len(m.Params.Meta) != len(wantMeta) {
		t.Errorf("the upstream's _meta: %s, want exactly %v", body, wantMeta)
	}
	for k, v := range wantMeta {
		if string(m.Params.Meta[k]) != v {
			t.Errorf("the upstream's _meta[%s] = %s, want %s", k, m.Params.Meta[k], v)
		}
	}
	if len(*rejected) > 0 {
		t.Errorf("rejected: %v", *rejected)
	}
}

// equalJSON compares two decoded JSON values; a second copy of fakeidp's (helpers_test.go).
func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// #967, ADR-0036 §17 (P5-4, P5-6): the session state is sealed under its own purpose as one raw JSON
// object, not a JSON string inside another binding, and any gateway with the same keys (a second
// replica) serves the session.
func TestTheSessionStateIsSealedAsRawJSONAndOpensAtAnotherReplica(t *testing.T) {
	ring := legacyRing(t)
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g1, _ := legacyGateway(t, ring, time.Now, a)
	g2, _ := legacyGateway(t, ring, time.Now, a)
	sid := initialized(t, g1, "tid:oid")
	box, _ := token.NewBox(ring, token.PurposeGatewaySession, nil)
	plain, err := box.Open(strings.TrimPrefix(sid, mcpsession.Prefix))
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]json.RawMessage
	if err := json.Unmarshal(plain, &st); err != nil {
		t.Fatalf("the sealed state is not one JSON object: %s", plain)
	}
	if string(st["r"]) != `"g"` || string(st["k"]) != `"user\u0000tid:oid"` || string(st["v"]) != `"2025-11-25"` || string(st["i"]) != `{"name":"legacy-client","version":"1.2"}` || string(st["c"]) != `{"elicitation":{}}` {
		t.Errorf("sealed state %s", plain)
	}
	if names := listed(t, Tools, decoded(t, legacyPost(g2, "tid:oid", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))); !slices.Equal(names, []string{"a_x"}) {
		t.Errorf("tools/list at the second replica: %v, want [a_x]", names)
	}
}

// #967, invariants 13 and 21: a session ID that does not open here gets 404, audited with its reason,
// and reaches no upstream: tampered, not byward's, expired, another caller's, another resource's,
// another key's, a direct resource's (its own purpose: it never opens as a gateway's), one of another
// protocol version, and one without an ID.
func TestASessionThisResourceDoesNotHoldGets404AndReachesNoUpstream(t *testing.T) {
	ring := legacyRing(t)
	now := time.Now()
	clock := func() time.Time { return now }
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, rejected := legacyGateway(t, ring, clock, a)
	sid := initialized(t, g, "tid:oid")
	other, otherRejected := legacyGateway(t, ring, clock, a)
	other.c.Resource = "other"
	otherKey, otherKeyRejected := legacyGateway(t, legacyRing(t), clock, a)
	// The very state this session holds, sealed with the same ring for a direct resource's sessions:
	// only the purpose differs.
	plain, err := g.c.Sessions.Box.Open(strings.TrimPrefix(sid, mcpsession.Prefix))
	if err != nil {
		t.Fatal(err)
	}
	direct, err := token.NewBox(ring, token.PurposeMCPSession, clock)
	if err != nil {
		t.Fatal(err)
	}
	directSID, err := direct.Seal(plain, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// This session's state, changed and sealed again with this gateway's own box.
	reseal := func(edit func(map[string]json.RawMessage)) string {
		var st map[string]json.RawMessage
		if err := json.Unmarshal(plain, &st); err != nil {
			t.Fatal(err)
		}
		edit(st)
		sealed, err := g.c.Sessions.Box.SealJSON(st, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return mcpsession.Prefix + sealed
	}
	otherVersion := reseal(func(st map[string]json.RawMessage) { st["v"] = json.RawMessage(`"` + Version + `"`) })
	noID := reseal(func(st map[string]json.RawMessage) { delete(st, "id") })
	body := []byte(strings.TrimPrefix(sid, mcpsession.Prefix))
	body[len(body)/2] ^= 1
	for _, tc := range []struct {
		name, subject, sid string
		at                 time.Duration
		g                  *Gateway
		rejected           *[]string
		reason             string
	}{
		{"tampered", "tid:oid", mcpsession.Prefix + string(body), 0, g, rejected, RejectedInvalid},
		{"without byward's prefix", "tid:oid", strings.TrimPrefix(sid, mcpsession.Prefix), 0, g, rejected, RejectedInvalid},
		{"expired", "tid:oid", sid, time.Hour + time.Second, g, rejected, RejectedInvalid},
		{"another caller's", "tid:other", sid, 0, g, rejected, RejectedOtherCaller},
		{"another resource's", "tid:oid", sid, 0, other, otherRejected, RejectedOtherResource},
		{"sealed with another key", "tid:oid", sid, 0, otherKey, otherKeyRejected, RejectedInvalid},
		{"a direct resource's", "tid:oid", mcpsession.Prefix + directSID, 0, g, rejected, RejectedInvalid},
		{"of another protocol version", "tid:oid", otherVersion, 0, g, rejected, RejectedInvalid},
		{"without an ID", "tid:oid", noID, 0, g, rejected, RejectedInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now = time.Now().Add(tc.at)
			*tc.rejected = nil
			before, _ := a.requests()
			w := legacyPost(tc.g, tc.subject, tc.sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
			if w.Code != http.StatusNotFound {
				t.Errorf("%d %q, want 404", w.Code, w.Body)
			}
			if after, _ := a.requests(); len(after) != len(before) {
				t.Errorf("the upstream got %d requests", len(after)-len(before))
			}
			if !slices.Equal(*tc.rejected, []string{tc.reason}) {
				t.Errorf("rejected %v, want [%s]", *tc.rejected, tc.reason)
			}
		})
	}
}

// #967: what a 2025-11-25 client cannot send is refused before any upstream, and what the gateway
// cannot give it is answered in its terms.
func TestWhatALegacyClientCannotSendIsRefused(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := legacyGateway(t, legacyRing(t), time.Now, a)
	g.c.Changes = NewHub() // a listen the guard let through would be served and held, so bounded below; its -32601 shows it refused
	bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sid := initialized(t, g, "tid:oid")
	big := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"` + strings.Repeat("n", maxSessionState) + `","version":"1"}}}`
	for _, tc := range []struct {
		name, sid, body string
		edit            func(*http.Request)
		status          int
		want            string
	}{
		{"two session IDs", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, func(r *http.Request) { r.Header.Add(mcpsession.Header, sid) }, http.StatusBadRequest, "send one Mcp-Session-Id"},
		{"initialize with a session", sid, initializeBody, nil, http.StatusBadRequest, "initialize opens a session"},
		{"initialize as a notification", "", `{"jsonrpc":"2.0","method":"initialize","params":{}}`, nil, http.StatusBadRequest, "initialize is a request"},
		{"another protocol version", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", Version) }, http.StatusBadRequest, "this session speaks 2025-11-25"},
		{"a 2026-07-28 method", sid, `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`, nil, http.StatusOK, `"code":-32601`},
		{"a 2026-07-28 listen: this client's GET stream listens", sid, `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}`,
			func(r *http.Request) { *r = *r.WithContext(bounded) }, http.StatusOK, `"code":-32601`},
		{"a response", sid, `{"jsonrpc":"2.0","id":1,"result":{}}`, nil, http.StatusBadRequest, "sent no request to answer"},
		{"client info over the bound", "", big, nil, http.StatusOK, "too large"},
		{"an unknown method", sid, `{"jsonrpc":"2.0","id":1,"method":"completion/complete"}`, nil, http.StatusOK, `"code":-32601`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := a.requests()
			edit := []func(*http.Request){}
			if tc.edit != nil {
				edit = append(edit, tc.edit)
			}
			w := legacyPost(g, "tid:oid", tc.sid, tc.body, edit...)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
				t.Errorf("%d %q, want %d with %q", w.Code, w.Body, tc.status, tc.want)
			}
			if after, _ := a.requests(); len(after) != len(before) {
				t.Errorf("the upstream got %d requests", len(after)-len(before))
			}
			if tc.name == "client info over the bound" && w.Header().Get(mcpsession.Header) != "" {
				t.Errorf("a session was opened")
			}
		})
	}
}

// #967: a 2025-11-25 client's _meta of null is no _meta: the request is served with the gateway's own.
func TestALegacyClientsNullMetaIsServed(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := legacyGateway(t, legacyRing(t), time.Now, a)
	sid := initialized(t, g, "tid:oid")
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":null}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a_x","arguments":{},"_meta":null}}`,
	} {
		if w := legacyPost(g, "tid:oid", sid, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"result"`) {
			t.Errorf("%s: %d %q, want a result", body, w.Code, w.Body)
		}
	}
	_, bodies := a.requests()
	var call struct {
		Params struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if len(bodies) == 0 || json.Unmarshal([]byte(bodies[len(bodies)-1]), &call) != nil {
		t.Fatalf("the upstream got no tools/call: %q", bodies)
	}
	if got := string(call.Params.Meta["io.modelcontextprotocol/protocolVersion"]); got != `"2026-07-28"` || call.Params.Meta["io.modelcontextprotocol/clientInfo"] == nil {
		t.Errorf("the upstream's _meta %s, want the gateway's protocol version 2026-07-28 and the session's client info", call.Params.Meta)
	}
}

// #967: an upstream's answer that asks for input, which a 2025-11-25 client cannot give through the
// gateway, reaches the client as a tool result with isError, never as a result it cannot read.
func TestAnAnswerAskingForInputIsAToolErrorForALegacyClient(t *testing.T) {
	asks := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Method string }
		_ = json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Content-Type", "application/json")
		if m.Method == "tools/list" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[{"name":"x","inputSchema":{"type":"object"}}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"q":{"method":"elicitation/create","params":{}}},"requestState":"s"}}`))
	})
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	setUpstreams(g, Upstream{Name: "a", Handler: asks})
	sid := initialized(t, g, "tid:oid")
	w := legacyPost(g, "tid:oid", sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a_x"}}`)
	out := decoded(t, w)
	res, _ := out["result"].(map[string]any)
	if res["isError"] != true || res["resultType"] != nil || res["inputRequests"] != nil || out["id"] != float64(4) {
		t.Errorf("answer %v, want a tool result with isError and nothing of input_required", out)
	}
	if want := `"The tool asked for input this client cannot give through the gateway; use a client that speaks MCP 2026-07-28."`; !strings.Contains(w.Body.String(), want) {
		t.Errorf("answer %s, want the text %s", w.Body, want)
	}
}

// #967: a gateway without a session box serves 2026-07-28 clients only: an initialize is refused as a
// version it does not speak, and no session is opened.
func TestAGatewayWithoutSessionsRefusesInitialize(t *testing.T) {
	// one upstream: the initialize is refused before any upstream is asked.
	g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
	w := legacyPost(g, "tid:oid", "", initializeBody)
	if w.Code != http.StatusBadRequest || w.Header().Get(mcpsession.Header) != "" || !strings.Contains(w.Body.String(), "-32022") {
		t.Errorf("%d %q %q, want 400 -32022 and no session", w.Code, w.Body, w.Header().Get(mcpsession.Header))
	}
}
