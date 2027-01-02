package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// fakeUpstream is a 2026-07-28 upstream: server/discover answers 2026-07-28, tools/list its tools, a
// page at a time when pageSize is set, and tools/call the tool's name and its arguments;
// prompts/list and resources/list answer its prompts and resource URIs, and prompts/get and
// resources/read the name or URI asked for. It records each request's headers and body but the era
// probe's.
type fakeUpstream struct {
	name     string
	tools    []string
	prompts  []string
	uris     []string
	pageSize int
	sse      bool
	down     bool
	// listError answers a list method with a JSON-RPC error of its code: -32601 as a server
	// without that kind does.
	listError map[string]int
	// strictMeta refuses a request, the era probe included, whose _meta does not give the protocol
	// version and the client capabilities as an object, with HTTP 400 and -32602 (go-sdk's code): as
	// strict as 2026-07-28 lets a server be. A 2025-11-25 initialize, with no _meta, gets it too: HTTP
	// 400, as the 2026-07-28 compatibility matrix gives it, whose code (-32020) the gateway never reads.
	strictMeta bool
	// results answers a call of a tool or prompt, by its name, or a read of a resource, by its URI,
	// with the raw result given, in place of the one above.
	results map[string]string
	mu      sync.Mutex
	got     []*http.Request
	bodies  []string
	probes  int
}

// rpcError answers a request with id with a JSON-RPC error of code, with HTTP status.
func rpcError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeJSON(w, status, answer.Error(id, code, message))
}

func (f *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	if bytes.Contains(body, []byte(`"server/discover"`)) {
		f.probes++
	} else {
		f.got, f.bodies = append(f.got, r.Clone(context.Background())), append(f.bodies, string(body))
	}
	down, strict := f.down, f.strictMeta
	f.mu.Unlock()
	if down {
		http.Error(w, "unavailable", http.StatusBadGateway)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string                     `json:"name"`
			URI       string                     `json:"uri"`
			Arguments json.RawMessage            `json:"arguments"`
			Cursor    string                     `json:"cursor"`
			Meta      map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	var caps map[string]json.RawMessage
	if strict && m.ID != nil && (string(m.Params.Meta[metaPrefix+"protocolVersion"]) != `"`+Version+`"` ||
		json.Unmarshal(m.Params.Meta[metaPrefix+"clientCapabilities"], &caps) != nil || caps == nil) {
		rpcError(w, http.StatusBadRequest, m.ID, -32602, "Invalid params: _meta")
		return
	}
	if code, ok := f.listError[m.Method]; ok {
		rpcError(w, http.StatusOK, m.ID, code, "refused")
		return
	}
	var result any
	page := func(field, key string, names []string, def func(string) map[string]any) any {
		start := 0
		_, _ = fmt.Sscan(m.Params.Cursor, &start)
		end := len(names)
		if f.pageSize > 0 {
			end = min(start+f.pageSize, end)
		}
		var defs []map[string]any
		for _, n := range names[start:end] {
			d := def(n)
			d[key] = n
			defs = append(defs, d)
		}
		res := map[string]any{"resultType": "complete", field: defs, "ttlMs": 60000, "cacheScope": "public"}
		if end < len(names) {
			res["nextCursor"] = fmt.Sprint(end)
		}
		return res
	}
	switch m.Method {
	case "server/discover":
		result = map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": map[string]any{"tools": map[string]any{}}}
	case "tools/list":
		result = page("tools", "name", f.tools, func(t string) map[string]any {
			return map[string]any{"description": f.name + "'s " + t, "inputSchema": map[string]any{"type": "object"}}
		})
	case "prompts/list":
		result = page("prompts", "name", f.prompts, func(p string) map[string]any { return map[string]any{"description": f.name + "'s " + p} })
	case "resources/list":
		result = page("resources", "uri", f.uris, func(u string) map[string]any {
			return map[string]any{"name": f.name + "'s resource", "mimeType": "text/plain"}
		})
	case "prompts/get":
		result = map[string]any{"resultType": "complete", "messages": []map[string]any{{"role": "user", "content": map[string]string{"type": "text", "text": f.name + ":" + m.Params.Name}}}}
	case "resources/read":
		result = map[string]any{"resultType": "complete", "contents": []map[string]string{{"uri": m.Params.URI, "text": f.name + ":" + m.Params.URI}}}
	case "tools/call":
		result = map[string]any{"resultType": "complete", "content": []map[string]string{{"type": "text", "text": f.name + ":" + m.Params.Name + ":" + string(m.Params.Arguments)}}}
	}
	if raw, ok := f.results[m.Params.Name+m.Params.URI]; ok && slices.Contains([]string{"tools/call", "prompts/get", "resources/read"}, m.Method) {
		result = json.RawMessage(raw)
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	if f.sse {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\nevent: message\ndata: %s\n\n", b)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (f *fakeUpstream) requests() ([]*http.Request, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got), slices.Clone(f.bodies)
}

// asked is how many requests the upstream got, era probes included.
func (f *fakeUpstream) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.bodies) + f.probes
}

func (f *fakeUpstream) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

// events records the gateway's callbacks.
type events struct {
	mu                      sync.Mutex
	omitted, routed, hidden []string
	omittedFrom             []string // the list method each omission was of
	refused                 []string // each request of an upstream's byward refused: "<upstream> <method> <reason>"
	stateRefused            []string // each requestState of byward's that resumed nothing: "<noun> <reason>"
	failed                  []string // each call answered that its upstream is unavailable: "<noun> <reason>"
	fannedOut               int
}

func (e *events) add(to *[]string, s string) {
	e.mu.Lock()
	*to = append(*to, s)
	e.mu.Unlock()
}

func newGateway(t testing.TB, now func() time.Time, ups ...*fakeUpstream) (*Gateway, *events) {
	t.Helper()
	ev := &events{}
	// No background retry within a test's own time unless it asks for one (retry_test.go), and none
	// past the test.
	lifetime, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	c := Config{ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100, Now: now,
		RetryFirst: time.Hour, Lifetime: lifetime,
		Omitted: func(_ *http.Request, k *Kind, u, reason string) {
			ev.add(&ev.omitted, u+": "+reason)
			ev.add(&ev.omittedFrom, k.List())
		},
		Routed: func(_ *http.Request, _ *Kind, u, name, _ string) { ev.add(&ev.routed, u+"/"+name) },
		StateRefused: func(_ *http.Request, k *Kind, reason string) {
			ev.add(&ev.stateRefused, k.Noun+" "+reason)
		},
		Failed:    func(_ *http.Request, k *Kind, reason string) { ev.add(&ev.failed, k.Noun+" "+reason) },
		Hidden:    func(k *Kind, u, name string) { ev.add(&ev.hidden, k.Noun+" "+u+"/"+name) },
		FannedOut: func(*http.Request) { ev.mu.Lock(); ev.fannedOut++; ev.mu.Unlock() },
		AskRefused: func(_ *http.Request, u, method, reason string) {
			ev.add(&ev.refused, u+" "+method+" "+reason)
		}}
	for _, u := range ups {
		c.Upstreams = append(c.Upstreams, Upstream{Name: u.name, Handler: u})
	}
	return New(c), ev
}

// modern answers the era probe as a 2026-07-28 upstream, and passes every other request to h.
func modern(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"server/discover"`)) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}`))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	})
}

// setUpstreams makes g a gateway over ups, each a 2026-07-28 upstream (modern), with g's other
// settings: New gives each upstream its state.
func setUpstreams(g *Gateway, ups ...Upstream) {
	c := g.c
	c.Upstreams = nil
	for _, u := range ups {
		c.Upstreams = append(c.Upstreams, Upstream{Name: u.Name, Handler: modern(u.Handler)})
	}
	*g = *New(c)
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// givenUpOnce is a request edit: its client gives up on it once an upstream holds it (entered).
func givenUpOnce[T any](entered <-chan T) func(*http.Request) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-entered; cancel() }()
	return func(r *http.Request) { *r = *r.WithContext(ctx) }
}

// post sends one 2026-07-28 request with its mirrored headers, as a client does, for a caller whose
// token ends at exp.
func post(g http.Handler, method, params string, exp time.Time, edit ...func(*http.Request)) (int, map[string]any) {
	return postAs(g, "user", "tid:oid", method, params, exp, edit...)
}

// postAs is post for the caller of principal type and subject.
func postAs(g http.Handler, principal, subject, method, params string, exp time.Time, edit ...func(*http.Request)) (int, map[string]any) {
	w := postID(g, resource.Identity{Subject: subject, PrincipalType: principal, ExpiresAt: exp}, method, params, edit...)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// postID is postAs for the caller id, its claims too, answered as sent.
func postID(g http.Handler, id resource.Identity, method, params string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	return postMeta(g, id, meta, method, params, edit...)
}

// requestBody is the request postMeta sends for m, method and params: the fuzz seeds build the post
// helpers' bodies with it too (fuzz_test.go).
func requestBody(m, method, params string) string {
	body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + m
	if params != "" {
		body += "," + params
	}
	return body + "}}"
}

// postMeta is postID with m, the "_meta" member of the request's params.
func postMeta(g http.Handler, id resource.Identity, m, method, params string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(requestBody(m, method, params)))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", method)
	r.Header.Set("Authorization", "Bearer client-token")
	var p struct{ Name, URI string }
	_ = json.Unmarshal([]byte("{"+params+"}"), &p)
	switch field, _ := mcpheader.MirroredName(method); field {
	case "name":
		r.Header.Set("Mcp-Name", mcpheader.HeaderValue(p.Name))
	case "uri":
		r.Header.Set("Mcp-Name", mcpheader.HeaderValue(p.URI))
	}
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}, fixedIdentity(id), nil, typed(g)).ServeHTTP(w, r)
	return w
}

func TestToolsListMergesEveryUpstreamsToolsUnderPrefixedNames(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	a := &fakeUpstream{name: "a", tools: []string{"x", "y", "z"}, pageSize: 2}
	b := &fakeUpstream{name: "b", tools: []string{"x"}, sse: true}
	g, ev := newGateway(t, func() time.Time { return now }, a, b)
	status, out := post(g, "tools/list", "", now.Add(90*time.Second))
	res, _ := out["result"].(map[string]any)
	if status != 200 || !slices.Equal(listed(t, Tools, out), []string{"a_x", "a_y", "a_z", "b_x"}) {
		t.Fatalf("status %d, tools %v: %v", status, listed(t, Tools, out), out)
	}
	// §12: private whatever the upstream said, and cached no longer than the caller's token lives.
	if res["cacheScope"] != "private" || res["ttlMs"] != float64(90000) || res["resultType"] != "complete" {
		t.Errorf("cache hints %v %v %v", res["cacheScope"], res["ttlMs"], res["resultType"])
	}
	def := res["tools"].([]any)[3].(map[string]any)
	if def["description"] != "b's x" || def["inputSchema"] == nil {
		t.Errorf("the definition is not the upstream's: %v", def)
	}
	if ev.fannedOut != 1 || len(ev.omitted) != 0 {
		t.Errorf("fanned out %d, omitted %v", ev.fannedOut, ev.omitted)
	}
}

func TestACallReachesOnlyItsOwnUpstreamWithItsOwnNameAndHeadersTheCoreSets(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	b := &fakeUpstream{name: "b", tools: []string{"x"}}
	g, ev := newGateway(t, time.Now, a, b)
	status, out := post(g, "tools/call", `"name":"b_x","arguments":{"q":1}`, time.Time{}, func(r *http.Request) {
		r.Header.Set("Mcp-Param-Q", "1")
		r.Header.Set("X-Client-Header", "kept out")
	})
	res, _ := out["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if status != 200 || out["id"] != float64(7) || len(content) != 1 || content[0].(map[string]any)["text"] != `b:x:{"q":1}` {
		t.Fatalf("status %d: %v", status, out)
	}
	if !slices.Equal(ev.routed, []string{"b/x"}) {
		t.Errorf("routed %v", ev.routed)
	}
	aReqs, _ := a.requests()
	bReqs, bBodies := b.requests()
	var aCalls int
	_, aBodies := a.requests()
	for _, body := range aBodies {
		if strings.Contains(body, `"tools/call"`) {
			aCalls++
		}
	}
	if aCalls != 0 || len(aReqs) != 1 { // a was listed, never called
		t.Errorf("a got %d calls of %d requests", aCalls, len(aReqs))
	}
	call := bReqs[len(bReqs)-1]
	if !strings.Contains(bBodies[len(bBodies)-1], `"name":"x"`) {
		t.Errorf("the upstream got its tool under another name: %s", bBodies[len(bBodies)-1])
	}
	for h, want := range map[string]string{"Mcp-Method": "tools/call", "Mcp-Name": "x", "Mcp-Protocol-Version": "2026-07-28", "Mcp-Param-Q": "1",
		"Authorization": "", "X-Client-Header": ""} {
		if got := call.Header.Get(h); got != want {
			t.Errorf("the call's %s = %q, want %q", h, got, want)
		}
	}
	// A fan-out sends no Mcp-Name and no Mcp-Param-*: they are the routed call's only.
	for _, r := range aReqs {
		if r.Header.Get("Mcp-Name") != "" || r.Header.Get("Mcp-Param-Q") != "" || r.Header.Get("Mcp-Method") != "tools/list" {
			t.Errorf("a list sub-request carries %v", r.Header)
		}
	}
}

// A name no upstream lists under its prefix is unknown, though another upstream lists the bare
// name: a's y is b's, and b's x is a's.
func TestAnUnknownNameIsInvalidParamsAndReachesNoUpstream(t *testing.T) {
	a, b := &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}}
	g, ev := newGateway(t, time.Now, a, b)
	for _, name := range []string{"a_y", "x", "y", "b_x", "a_", "a", "b"} {
		status, out := post(g, "tools/call", `"name":"`+name+`"`, time.Time{})
		e, _ := out["error"].(map[string]any)
		if status != 200 || e["code"] != float64(-32602) || e["message"] != "Unknown tool: "+name {
			t.Errorf("%s: status %d, %v", name, status, out)
		}
	}
	for _, u := range []*fakeUpstream{a, b} {
		if n := countCalls(u, "tools/call"); n != 0 {
			t.Errorf("%s got %d calls of unknown names", u.name, n)
		}
	}
	if len(ev.routed) != 0 {
		t.Errorf("an unknown name was routed: %v", ev.routed)
	}
}

func TestADeadUpstreamIsLeftOutOfTheListAndItsCallsGetAProxyAnswer(t *testing.T) {
	now := time.Now()
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	b := &fakeUpstream{name: "b", tools: []string{"y"}}
	g, ev := newGateway(t, func() time.Time { return now }, a, b)
	post(g, "tools/list", "", now.Add(time.Hour)) // b's last good list
	b.setDown(true)
	_, out := post(g, "tools/list", "", now.Add(time.Hour))
	res, _ := out["result"].(map[string]any)
	if !slices.Equal(listed(t, Tools, out), []string{"a_x"}) || res["ttlMs"] != float64(0) || res["cacheScope"] != "private" {
		t.Errorf("partial list %v, ttlMs %v", listed(t, Tools, out), res["ttlMs"])
	}
	if len(ev.omitted) != 1 || ev.omitted[0] != "b: unavailable" {
		t.Errorf("omitted %v", ev.omitted)
	}
	// Its last good list still resolves the name, so the caller is told it is unavailable, not unknown.
	_, out = post(g, "tools/call", `"name":"b_y"`, time.Time{})
	res, _ = out["result"].(map[string]any)
	if res["isError"] != true || res["resultType"] != "complete" || !strings.Contains(fmt.Sprint(res["content"]), "The upstream b is temporarily unavailable") {
		t.Errorf("a call to a left-out upstream: %v", out)
	}
	// An upstream that fails a call it listed gets the same answer.
	a.setDown(true)
	_, out = post(g, "tools/call", `"name":"a_x"`, time.Time{})
	if res, _ := out["result"].(map[string]any); res["isError"] != true {
		t.Errorf("a failed call: %v", out)
	}
}

func TestWhatTheGatewayCannotServeIsRefusedBeforeAnyUpstream(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	// one upstream: each request is refused before a name is resolved, so no rule picks an upstream.
	g, _ := newGateway(t, time.Now, a)
	send := func(body string, h map[string]string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		typed(g).ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	modern := map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "a_x"}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"a_x"}}`
	for _, tc := range []struct {
		name   string
		body   string
		h      map[string]string
		status int
		code   float64
	}{
		{"a batch", "[" + call + "]", modern, 400, -32600},
		{"a body that is no JSON", "{", modern, 400, -32700},
		{"Mcp-Name not the body's", call, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "a_y"}, 400, -32020},
		{"Mcp-Method not the body's", call, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list", "Mcp-Name": "a_x"}, 400, -32020},
		{"a key repeated beside the name", strings.Replace(call, `"name":"a_x"`, `"other":1,"other":2,"name":"a_x"`, 1), map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "a_x"}, 400, -32020},
		{"the version outside _meta", `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}, 400, mcpmessage.CodeUnsupportedVersion},
		{"no Mcp-Name", call, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call"}, 400, -32020},
		{"MCP-Protocol-Version not the body's", call, map[string]string{"Mcp-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/call", "Mcp-Name": "a_x"}, 400, -32020},
		{"a 2025-11-25 initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, nil, 400, -32022},
		{"a method not served", `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{` + meta + `}}`, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "completion/complete"}, 200, -32601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, out := send(tc.body, tc.h)
			e, _ := out["error"].(map[string]any)
			if status != tc.status || e["code"] != tc.code {
				t.Errorf("status %d, %v; want %d, %v", status, out, tc.status, tc.code)
			}
		})
	}
	if _, bodies := a.requests(); slices.ContainsFunc(bodies, func(b string) bool { return strings.Contains(b, "tools/call") }) {
		t.Error("a refused request reached the upstream")
	}
	r := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	w := httptest.NewRecorder()
	typed(g).ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", w.Code, w.Header())
	}
}

// One caller's list never serves another (§20, invariant 26): a tool an upstream listed for one user
// is unknown to another caller whose own list of it failed, and so has no last good list: another
// user, or an app with the same subject.
func TestOneCallersListNeverResolvesAnothersCall(t *testing.T) {
	for _, k := range kinds {
		for _, other := range []struct{ principal, subject string }{{"user", "tid:bob"}, {"client", "tid:alice"}} {
			t.Run(k.Noun+" "+other.principal+" "+other.subject, func(t *testing.T) {
				a := &fakeUpstream{name: "a", tools: []string{"mine"}, prompts: []string{"mine"}, uris: []string{"file:///mine"}}
				// one upstream: the instances told apart are the two callers.
				g, _ := newGateway(t, time.Now, a)
				mine := map[*Kind]string{Tools: "a_mine", Prompts: "a_mine", Resources: "a+file:///mine"}[k]
				if _, out := postAs(g, "user", "tid:alice", k.list, "", time.Time{}); !slices.Equal(listed(t, k, out), []string{mine}) {
					t.Fatalf("alice's %ss %v", k.Noun, listed(t, k, out))
				}
				a.setDown(true)
				_, out := postAs(g, other.principal, other.subject, k.call, `"`+k.key()+`":"`+mine+`"`, time.Time{})
				if e, _ := out["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
					t.Errorf("a %s of alice's %s: %v, want -32602", k.call, mine, out)
				}
			})
		}
	}
}

// A version key in two cases is refused, never guessed at (§4): the gateway would check one and an
// upstream read the other.
func TestAnAmbiguousVersionIsRefused(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a) // one upstream: the version is checked before any upstream is chosen
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18","IO.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", "tools/list")
	w := httptest.NewRecorder()
	typed(g).ServeHTTP(w, r)
	if n := a.asked(); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32600") || n != 0 {
		t.Errorf("%d %s, %d upstream requests; want 400 -32600 and none", w.Code, w.Body, n)
	}
}

func TestAnUpstreamOverItsBoundsIsLeftOut(t *testing.T) {
	many := make([]string, 101)
	for i := range many {
		many[i] = fmt.Sprint("t", i)
	}
	a := &fakeUpstream{name: "a", tools: many}
	b := &fakeUpstream{name: "b", tools: []string{strings.Repeat("x", 100)}}
	g, ev := newGateway(t, time.Now, a, b)
	g.c.MaxListBytes = 150
	_, out := post(g, "tools/list", "", time.Time{})
	slices.Sort(ev.omitted)
	if len(listed(t, Tools, out)) != 0 || !slices.Equal(ev.omitted, []string{"a: over_bound", "b: over_bound"}) {
		t.Errorf("tools %v, omitted %v", listed(t, Tools, out), ev.omitted)
	}
}

// Sub-requests that end together, every upstream answering at once, run with no data race (P5-3;
// run with -race).
func TestConcurrentFanOutsAndCallsRunWithoutARace(t *testing.T) {
	var ups []*fakeUpstream
	for i := range 8 {
		ups = append(ups, &fakeUpstream{name: fmt.Sprint("u", i), tools: []string{"x"}, sse: i%2 == 0})
	}
	g, _ := newGateway(t, time.Now, ups...)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			if i%2 == 0 {
				post(g, "tools/list", "", time.Time{})
				return
			}
			post(g, "tools/call", fmt.Sprintf(`"name":"u%d_x"`, i%8), time.Time{})
		})
	}
	wg.Wait()
}

func TestDiscoverAndPingAnswerWithoutAnUpstream(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a) // one upstream: the gateway answers both itself, choosing none
	_, out := post(g, "server/discover", "", time.Time{})
	res, _ := out["result"].(map[string]any)
	caps, _ := res["capabilities"].(map[string]any)
	if v, _ := res["supportedVersions"].([]any); len(v) != 1 || v[0] != Version {
		t.Errorf("discover: %v", out)
	}
	// §5: listChanged always, heard through subscriptions/listen; no resource subscriptions, which no
	// listen honours.
	for _, k := range []string{"tools", "prompts", "resources"} {
		if c, _ := caps[k].(map[string]any); len(c) != 1 || c["listChanged"] != true {
			t.Errorf("discover's %s capability %v, want listChanged only", k, caps[k])
		}
	}
	if _, out := post(g, "ping", "", time.Time{}); out["result"] == nil {
		t.Errorf("ping: %v", out)
	}
	if n := a.asked(); n != 0 {
		t.Errorf("the upstream got %d requests, era probes included", n)
	}
}

// A string id comes back byte for byte, < > & included.
func TestTheClientsIDComesBackAsSent(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a) // one upstream: the id's round trip, not which upstream answers
	body := `{"jsonrpc":"2.0","id":"a<b>&c","method":"tools/call","params":{` + meta + `,"name":"a_x"}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", "a_x")
	w := httptest.NewRecorder()
	typed(g).ServeHTTP(w, r)
	if !bytes.Contains(w.Body.Bytes(), []byte(`"id":"a<b>&c"`)) {
		t.Errorf("answer %s", w.Body)
	}
}

// fixedIdentity admits every token as one identity.
type fixedIdentity resource.Identity

func (f fixedIdentity) Validate(context.Context, string) (resource.Identity, error) {
	return resource.Identity(f), nil
}

// Each way an upstream's list can fail leaves it out with its own reason, a closed set the audit
// and the metric carry, never the upstream's text (§5).
func TestEachFailedListLeavesItsUpstreamOutWithItsReason(t *testing.T) {
	answer := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	for _, c := range []struct {
		name   string
		b      http.Handler
		reason string
	}{
		{"slower than the list timeout", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }), OmittedTimeout},
		{"an HTTP error", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "secret upstream text", http.StatusBadGateway)
		}), OmittedUnavailable},
		{"no JSON-RPC answer", answer(`not json`), OmittedUnavailable},
		{"a JSON-RPC error", answer(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"secret upstream text"}}`), OmittedError},
		{"a list with an item that is no object", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"x"},1]}}`), OmittedInvalid},
		{"a result that is no list", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":"none"}}`), OmittedInvalid},
		{"an answer over the byte bound", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"` + strings.Repeat("x", 300) + `"}]}}`), OmittedOverBound},
		{"pages over the item bound", &fakeUpstream{name: "b", tools: []string{"x", "y", "z"}, pageSize: 1}, OmittedOverBound},
		{"a cursor without end", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":"again"}}`), OmittedOverBound},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: []string{"x"}}
			g, ev := newGateway(t, time.Now, a) // one upstream: b, with its own handler, is set next
			setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: c.b})
			g.c.ListTimeout, g.c.MaxListBytes, g.c.MaxListItems = time.Second, 200, 2
			if c.reason == OmittedTimeout { // short only where it is the point: a paused runner must not time out the others
				g.c.ListTimeout = 50 * time.Millisecond
			}
			_, out := post(g, "tools/list", "", time.Time{})
			if !slices.Equal(listed(t, Tools, out), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"b: " + c.reason}) {
				t.Errorf("tools %v, omitted %v; want a_x alone, and b: %s", listed(t, Tools, out), ev.omitted, c.reason)
			}
		})
	}
}

// An upstream whose handler panics is unavailable, never the end of the process: a fan-out runs it on
// a goroutine of its own, which no server recoverer covers (invariant 15). It is left out of the
// list, and a call to it gets the proxy answer.
func TestAnUpstreamWhoseHandlerPanicsIsLeftOutNotFatal(t *testing.T) {
	for _, c := range []struct {
		name   string
		panic  any
		logged bool
	}{
		{"a bug", "bug", true},
		{"an answer broken off on purpose", http.ErrAbortHandler, false}, // as the server's recoverer
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: []string{"x"}}
			b := &fakeUpstream{name: "b", tools: []string{"y"}}
			g, ev := newGateway(t, time.Now, a) // one upstream: b, with its own handler, is set below
			var logs bytes.Buffer
			g.c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
			var panics atomic.Bool
			setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if panics.Load() {
					panic(c.panic)
				}
				b.ServeHTTP(w, r)
			})})
			post(g, "tools/list", "", time.Time{}) // b's last good list
			panics.Store(true)
			_, out := post(g, "tools/list", "", time.Time{})
			if !slices.Equal(listed(t, Tools, out), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"b: unavailable"}) {
				t.Errorf("tools %v, omitted %v; want a_x alone, and b unavailable", listed(t, Tools, out), ev.omitted)
			}
			if logged := strings.Contains(logs.String(), `"msg":"panic"`); logged != c.logged {
				t.Errorf("a panic line logged: %v, want %v:\n%s", logged, c.logged, logs.String())
			}
			_, call := post(g, "tools/call", `"name":"b_y"`, time.Time{})
			if res, _ := call["result"].(map[string]any); res == nil || res["isError"] != true {
				t.Errorf("a call to b_y: %v, want the proxy's isError answer", call)
			}
		})
	}
}

// A panic in a list's fan-out goroutine, outside the upstream's handler, leaves that
// upstream out with reason error, and never ends the process: no server recoverer covers the
// goroutine (#1221). Its log line has the panic's value and nothing of the request.
func TestAPanicInAListsFanOutLeavesTheUpstreamOutNotFatal(t *testing.T) {
	for _, c := range []struct {
		name, value string
		inject      func(*Gateway)
	}{
		{"before the upstream is asked", "nil pointer dereference", func(g *Gateway) { g.c.Upstreams[1].st = nil }},
		{"once the upstream has answered", "bug in Listed", func(g *Gateway) {
			g.c.Listed = func(_ *Kind, u string, _ []string) {
				if u == "b" {
					panic("bug in Listed")
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, ev := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}, &fakeUpstream{name: "b", tools: []string{"y"}})
			var logs bytes.Buffer
			g.c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
			c.inject(g)
			_, out := postAs(g, "user", "canary-subject", "tools/list", `"canary":"canary-param"`, time.Time{})
			if !slices.Equal(listed(t, Tools, out), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"b: " + OmittedError}) {
				t.Errorf("tools %v, omitted %v; want a_x alone, and b: %s", listed(t, Tools, out), ev.omitted, OmittedError)
			}
			if l := logs.String(); !strings.Contains(l, `"msg":"panic"`) || !strings.Contains(l, c.value) || strings.Contains(l, "canary") || strings.Contains(l, "client-token") {
				t.Errorf("want a panic line with %q and nothing of the request:\n%s", c.value, l)
			}
		})
	}
}

// A call does not wait for a down upstream's list again while its failed list is cached: one dead
// server slows no one else's calls (§5), and it is asked again only when the cache runs out.
func TestACallDoesNotWaitForADownUpstreamAgain(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	b := &fakeUpstream{name: "b", down: true}
	clock := fakeclock.New(time.Now())
	g, _ := newGateway(t, clock.Now, a, b)
	asked := b.asked // a down upstream gives no verdict, so it is asked for its era, not its list
	post(g, "tools/list", "", time.Time{})
	for range 3 {
		post(g, "tools/call", `"name":"a_x"`, time.Time{})
	}
	if n := asked(); n != 1 {
		t.Errorf("b was asked for its list %d times, want once while it is cached", n)
	}
	clock.Advance(g.c.CacheFor)
	post(g, "tools/call", `"name":"a_x"`, time.Time{})
	if n := asked(); n != 2 {
		t.Errorf("b was asked %d times, want again once the cache ran out", n)
	}
}

// A list its client gave up on, or a shutdown ended, is not cached as the upstream failing: the
// upstream's calls still reach it, where a cached failure would answer them unavailable for CacheFor.
func TestAListItsClientGaveUpOnLeavesNoUpstreamDown(t *testing.T) {
	for _, ending := range lifecycle.ContextEndings {
		t.Run(ending.Ending.String(), func(t *testing.T) { endedList(t, ending) })
	}
}

func endedList(t *testing.T, ending lifecycle.Ended) {
	t.Helper()
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	b := &fakeUpstream{name: "b", tools: []string{"y"}}
	var stall atomic.Bool
	entered := make(chan struct{}, 1)
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall.Load() {
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		b.ServeHTTP(w, r)
	})
	// one upstream: b, with its own handler, is set below.
	g, _ := newGateway(t, time.Now, a)
	g.c.ListTimeout = time.Minute // only the client's cancel ends b's list, however late it runs
	setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: slow})
	post(g, "tools/list", "", time.Time{})
	stall.Store(true)
	ctx, end := ending.Start(context.Background())
	defer end()
	asked := make(chan struct{})
	go func() { <-entered; close(asked); end() }()
	within(t, func() map[string]any {
		_, out := post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		return out
	})
	select {
	case <-asked:
	default:
		t.Fatal("b was not asked for the list that was ended")
	}
	stall.Store(false)
	_, call := post(g, "tools/call", `"name":"b_y"`, time.Time{})
	if res, _ := call["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Errorf("a call to b_y after a list its client gave up on: %v, want b's answer", call)
	}
	checkNoFetches(t, g)
}

// A body read that fails as the proxy shuts down is answered 503 on a closing connection, so the
// client retries; as its client went away, 499, no failure; on a live request, 400 (#527).
func TestABodyReadCutByShutdownOrItsClientIsNoFailure(t *testing.T) {
	for _, c := range []struct {
		name   string
		end    func(context.Context) context.Context
		status int
		close  bool
	}{
		{"at shutdown", func(ctx context.Context) context.Context {
			ctx, shutDown := shutdown.WithCancel(ctx)
			shutDown()
			return ctx
		}, http.StatusServiceUnavailable, true},
		{"its client went away", func(ctx context.Context) context.Context {
			ctx, cancel := context.WithCancel(ctx)
			cancel()
			return ctx
		}, 499, false},
		{"on a live request", func(ctx context.Context) context.Context { return ctx }, http.StatusBadRequest, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// one upstream: the body read fails before any upstream is chosen.
			g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
			r := httptest.NewRequest(http.MethodPost, "/mcp", iotest.ErrReader(errors.New("connection cut")))
			r = r.WithContext(c.end(r.Context()))
			w := httptest.NewRecorder()
			typed(g).ServeHTTP(w, r)
			if w.Code != c.status || (w.Header().Get("Connection") == "close") != c.close {
				t.Errorf("status %d, Connection %q; want %d, closing %v", w.Code, w.Header().Get("Connection"), c.status, c.close)
			}
		})
	}
}

// What an upstream answers a call is the client's answer under its own id, a JSON-RPC error
// included, and Failed is told nothing of it (#1252); an answer over MaxCallBytes is the upstream
// being unavailable (#917 G7), and a cursor on the merged list, which is one page, is refused.
func TestACallsAnswerIsTheUpstreamsUnderItsBound(t *testing.T) {
	failing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Method string }
		_ = json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Content-Type", "application/json")
		if m.Method == "tools/list" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"x"}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"it failed"}}`))
	})
	g, ev := newGateway(t, time.Now)
	setUpstreams(g, Upstream{Name: "e", Handler: failing}, Upstream{Name: "a", Handler: &fakeUpstream{name: "a", tools: []string{"x"}}})
	post(g, "tools/list", "", time.Time{})
	if _, out := post(g, "tools/call", `"name":"e_x"`, time.Time{}); out["id"] != float64(7) || out["error"].(map[string]any)["message"] != "it failed" {
		t.Errorf("an upstream's error: %v, want it under the client's id", out)
	}
	if failed := ev.recorded(&ev.failed); len(failed) != 0 {
		t.Errorf("Failed was told %q of an upstream's own error, want nothing", failed)
	}
	g.c.MaxCallBytes = 10
	if _, out := post(g, "tools/call", `"name":"a_x"`, time.Time{}); out["result"].(map[string]any)["isError"] != true {
		t.Errorf("an answer over the bound: %v, want the proxy's isError answer", out)
	}
	if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{"tool " + FailedUnavailable}) {
		t.Errorf("Failed was told %q of an answer over the bound, want [tool %s]", failed, FailedUnavailable)
	}
	if _, out := post(g, "tools/list", `"cursor":"1"`, time.Time{}); out["error"].(map[string]any)["code"] != float64(-32602) {
		t.Errorf("a cursor: %v, want -32602", out)
	}
}

// listed is the names, or a resource list's URIs, of a list of k.
func listed(t *testing.T, k *Kind, out map[string]any) []string {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	items, _ := res[k.field].([]any)
	var names []string
	for _, it := range items {
		names = append(names, it.(map[string]any)[k.key()].(string))
	}
	return names
}

// Prompts are merged as <upstream>_<name> and resources as <upstream>+<uri> (§6), and a prompts/get
// or resources/read reaches only its own upstream, under the upstream's own name or URI, with the
// headers the core sets.
func TestPromptsAndResourcesAreMergedUnderPrefixedNamesAndEachReachesOnlyItsOwnUpstream(t *testing.T) {
	for _, tc := range []struct {
		k          *Kind
		want       []string
		call, own  string
		answerPath func(map[string]any) any
	}{
		{Prompts, []string{"a_p", "a_q", "b_p"}, "b_p", "p", func(res map[string]any) any {
			return res["messages"].([]any)[0].(map[string]any)["content"].(map[string]any)["text"]
		}},
		{Resources, []string{"a+file:///p", "a+file:///q", "b+file:///p"}, "b+file:///p", "file:///p", func(res map[string]any) any {
			return res["contents"].([]any)[0].(map[string]any)["text"]
		}},
	} {
		t.Run(tc.k.Noun, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
			a := &fakeUpstream{name: "a", prompts: []string{"p", "q"}, uris: []string{"file:///p", "file:///q"}, pageSize: 1}
			b := &fakeUpstream{name: "b", prompts: []string{"p"}, uris: []string{"file:///p"}, sse: true}
			g, ev := newGateway(t, func() time.Time { return now }, a, b)
			status, out := post(g, tc.k.list, "", now.Add(90*time.Second))
			res, _ := out["result"].(map[string]any)
			if status != 200 || !slices.Equal(listed(t, tc.k, out), tc.want) {
				t.Fatalf("status %d, %v: %v", status, listed(t, tc.k, out), out)
			}
			if res["cacheScope"] != "private" || res["ttlMs"] != float64(90000) {
				t.Errorf("cache hints %v %v", res["cacheScope"], res["ttlMs"])
			}
			def := res[tc.k.field].([]any)[2].(map[string]any)
			if desc, _ := def["description"].(string); desc != "b's p" && def["name"] != "b's resource" {
				t.Errorf("the definition is not the upstream's: %v", def)
			}
			status, out = post(g, tc.k.call, `"`+tc.k.key()+`":"`+tc.call+`"`, time.Time{})
			res, _ = out["result"].(map[string]any)
			if status != 200 || res == nil || tc.answerPath(res) != "b:"+tc.own {
				t.Fatalf("%s %s: status %d, %v", tc.k.call, tc.call, status, out)
			}
			if !slices.Equal(ev.routed, []string{"b/" + tc.own}) {
				t.Errorf("routed %v", ev.routed)
			}
			if _, bodies := a.requests(); slices.ContainsFunc(bodies, func(s string) bool { return strings.Contains(s, tc.k.call) }) {
				t.Errorf("a got the %s meant for b", tc.k.call)
			}
			bReqs, bBodies := b.requests()
			if !strings.Contains(bBodies[len(bBodies)-1], `"`+tc.k.key()+`":"`+tc.own+`"`) {
				t.Errorf("the upstream got another name: %s", bBodies[len(bBodies)-1])
			}
			for h, want := range map[string]string{"Mcp-Method": tc.k.call, "Mcp-Name": tc.own, "Authorization": ""} {
				if got := bReqs[len(bReqs)-1].Header.Get(h); got != want {
					t.Errorf("the %s's %s = %q, want %q", tc.k.call, h, got, want)
				}
			}
		})
	}
}

// A tool or prompt whose prefixed name breaks the tool name rule, or a resource whose own URI is
// not an absolute URI, is hidden, reported once, and never listed or reached: asking for it is
// unknown, as for a name that never existed (§6, invariant 26). An unknown resource gets the spec's
// "Resource not found" with its uri. Another upstream that lists a name a is asked for keeps it, and
// its own broken name is hidden and reported as its own.
func TestAHiddenItemOfAnyKindIsNeitherListedNorReached(t *testing.T) {
	long := strings.Repeat("p", 127) // "a_" + 127 is 129 characters
	for _, tc := range []struct {
		k             *Kind
		items, shown  []string
		hidden, asked []string
		message       func(name string) string
		dataURI       bool
	}{
		{Tools, []string{"ok", "has space", long}, []string{"a_ok", "b_nothing"}, []string{"tool a/has space", "tool a/" + long, "tool b/has space"},
			[]string{"a_has space", "a_" + long, "a_nothing"}, func(n string) string { return "Unknown tool: " + n }, false},
		{Prompts, []string{"ok", "has space", long}, []string{"a_ok", "b_nothing"}, []string{"prompt a/has space", "prompt a/" + long, "prompt b/has space"},
			[]string{"a_has space", "a_" + long, "a_nothing"}, func(n string) string { return "Unknown prompt: " + n }, false},
		{Resources, []string{"file:///ok", "relative/path", "%zz:bad"}, []string{"a+file:///ok", "b+file:///nothing"}, []string{"resource a/relative/path", "resource a/%zz:bad", "resource b/relative/path"},
			[]string{"a+relative/path", "a+%zz:bad", "a+file:///nothing", "file:///ok"}, func(string) string { return "Resource not found" }, true},
	} {
		t.Run(tc.k.Noun, func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: tc.items, prompts: tc.items, uris: tc.items}
			b := &fakeUpstream{name: "b", tools: []string{"nothing", "has space"}, prompts: []string{"nothing", "has space"}, uris: []string{"file:///nothing", "relative/path"}}
			g, ev := newGateway(t, time.Now, a, b)
			post(g, tc.k.list, "", time.Time{})
			_, out := post(g, tc.k.list, "", time.Time{})
			if !slices.Equal(listed(t, tc.k, out), tc.shown) || !slices.Equal(ev.hidden, tc.hidden) {
				t.Errorf("listed %v, hidden %v", listed(t, tc.k, out), ev.hidden)
			}
			for _, name := range tc.asked {
				_, out := post(g, tc.k.call, `"`+tc.k.key()+`":"`+name+`"`, time.Time{})
				e, _ := out["error"].(map[string]any)
				data, _ := e["data"].(map[string]any)
				if e == nil || e["code"] != float64(-32602) || e["message"] != tc.message(name) || (tc.dataURI && data["uri"] != name) || (!tc.dataURI && data != nil) {
					t.Errorf("%s %q: %v", tc.k.call, name, out)
				}
			}
			for _, u := range []*fakeUpstream{a, b} {
				if n := countCalls(u, tc.k.call); n != 0 {
					t.Errorf("a hidden or unknown %s reached %s %d times", tc.k.Noun, u.name, n)
				}
			}
			if len(ev.routed) != 0 {
				t.Errorf("a hidden or unknown %s was routed: %v", tc.k.Noun, ev.routed)
			}
		})
	}
}

// Each kind is its own catalogue: a tool's name never resolves a prompt, nor a prompt's a tool, a
// list of one kind replaces no other's, and a tool and a prompt hidden under one name are each
// reported (§20).
func TestOneKindsNameNeverResolvesAnothers(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"t", "has space"}, prompts: []string{"p", "has space"}, uris: []string{"file:///r"}}
	g, ev := newGateway(t, time.Now, a) // one upstream: the instances told apart are the kinds
	for _, k := range kinds {
		post(g, k.list, "", time.Time{})
	}
	for _, tc := range []struct {
		k    *Kind
		name string
	}{{Prompts, "a_t"}, {Tools, "a_p"}, {Resources, "a_t"}, {Tools, "a+file:///r"}, {Prompts, "a+file:///r"}} {
		_, out := post(g, tc.k.call, `"`+tc.k.key()+`":"`+tc.name+`"`, time.Time{})
		if e, _ := out["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
			t.Errorf("%s %s: %v, want -32602", tc.k.call, tc.name, out)
		}
	}
	for _, tc := range []struct {
		k    *Kind
		name string
	}{{Tools, "a_t"}, {Prompts, "a_p"}, {Resources, "a+file:///r"}} { // each kind's own name still resolves after every list
		if _, out := post(g, tc.k.call, `"`+tc.k.key()+`":"`+tc.name+`"`, time.Time{}); out["result"] == nil {
			t.Errorf("%s %s: %v, want its own upstream's answer", tc.k.call, tc.name, out)
		}
	}
	if !slices.Equal(ev.hidden, []string{"tool a/has space", "prompt a/has space"}) {
		t.Errorf("hidden %v, want the tool and the prompt each", ev.hidden)
	}
	_, bodies := a.requests()
	if len(bodies) != 6 {
		t.Errorf("the upstream got %d requests, want its 3 lists and 3 calls: %v", len(bodies), bodies)
	}
}

// A prompt or resource of a left-out upstream resolves from its last good list, and the caller is
// told the upstream is unavailable: a JSON-RPC internal error, as a prompt or resource has no
// isError result (§5).
func TestAPromptOrResourceOfALeftOutUpstreamIsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		k          *Kind
		name, list string
	}{{Prompts, "b_p", "prompts/list"}, {Resources, "b+file:///p", "resources/list"}} {
		t.Run(tc.k.Noun, func(t *testing.T) {
			a := &fakeUpstream{name: "a", prompts: []string{"p"}, uris: []string{"file:///p"}}
			b := &fakeUpstream{name: "b", prompts: []string{"p"}, uris: []string{"file:///p"}}
			g, ev := newGateway(t, time.Now, a, b)
			post(g, tc.k.list, "", time.Time{})
			b.setDown(true)
			if _, out := post(g, tc.k.list, "", time.Time{}); len(listed(t, tc.k, out)) != 1 || !slices.Equal(ev.omitted, []string{"b: unavailable"}) || !slices.Equal(ev.omittedFrom, []string{tc.list}) {
				t.Errorf("partial list %v, omitted %v from %v; want b, from %s", listed(t, tc.k, out), ev.omitted, ev.omittedFrom, tc.list)
			}
			_, out := post(g, tc.k.call, `"`+tc.k.key()+`":"`+tc.name+`"`, time.Time{})
			if e, _ := out["error"].(map[string]any); e == nil || e["code"] != float64(-32603) || !strings.Contains(fmt.Sprint(e["message"]), "The upstream b is temporarily unavailable") {
				t.Errorf("%s %s: %v", tc.k.call, tc.name, out)
			}
		})
	}
}

// resources/templates/list answers an empty list: a template is not a URI, so no exact lookup
// could route a read made from it (§6).
func TestResourceTemplatesListIsEmptyAndReachesNoUpstream(t *testing.T) {
	a := &fakeUpstream{name: "a", uris: []string{"file:///p"}}
	g, _ := newGateway(t, time.Now, a) // one upstream: the gateway answers itself, choosing none
	_, out := post(g, "resources/templates/list", "", time.Time{})
	res, _ := out["result"].(map[string]any)
	if tpl, ok := res["resourceTemplates"].([]any); !ok || len(tpl) != 0 || res["cacheScope"] != "private" {
		t.Errorf("templates: %v", out)
	}
	if reqs, _ := a.requests(); len(reqs) != 0 {
		t.Errorf("the upstream got %d requests", len(reqs))
	}
}

// An upstream without a kind answers its list with method not found (-32601), each kind being an
// optional capability: its list of that kind is empty, it is not left out, and the merged list stays
// whole (§5). Any other error leaves it out.
func TestAnUpstreamWithoutAKindIsNotLeftOutButOneThatFailsIs(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		k    *Kind
		code int
		want []string // b's, listed whole; nil when a is left out
	}{
		{Tools, -32601, []string{"b_t"}},
		{Prompts, -32601, []string{"b_p"}},
		{Resources, -32601, []string{"b+file:///r"}},
		{Tools, -32603, nil},
		{Prompts, -32603, nil},
		{Resources, -32603, nil},
		{Prompts, -32602, nil},
		{Resources, -32600, nil},
		{Tools, -32000, nil},
	} {
		t.Run(fmt.Sprintf("%s %d", tc.k.Noun, tc.code), func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: []string{"t"}, prompts: []string{"p"}, uris: []string{"file:///r"}, listError: map[string]int{tc.k.list: tc.code}}
			b := &fakeUpstream{name: "b", tools: []string{"t"}, prompts: []string{"p"}, uris: []string{"file:///r"}}
			g, ev := newGateway(t, func() time.Time { return now }, a, b)
			_, out := post(g, tc.k.list, "", now.Add(time.Minute))
			res, _ := out["result"].(map[string]any)
			switch {
			case tc.want != nil && (!slices.Equal(listed(t, tc.k, out), tc.want) || res["ttlMs"] != float64(60000) || len(ev.omitted) != 0):
				t.Errorf("%v, ttlMs %v, omitted %v; want %v whole and none left out", listed(t, tc.k, out), res["ttlMs"], ev.omitted, tc.want)
			case tc.want == nil && (len(listed(t, tc.k, out)) != 1 || res["ttlMs"] != float64(0) || !slices.Equal(ev.omitted, []string{"a: error"})):
				t.Errorf("%v, ttlMs %v, omitted %v; want b's alone, partial, and a left out", listed(t, tc.k, out), res["ttlMs"], ev.omitted)
			}
		})
	}
}

// takeStateRefused is what StateRefused was told since the last take, and forgets it.
func (e *events) takeStateRefused() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	told := e.stateRefused
	e.stateRefused = nil
	return told
}

// recorded is a copy of one of e's lists, read under its lock.
func (e *events) recorded(list *[]string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(*list)
}
