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
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

// fakeUpstream is a 2026-07-28 upstream: tools/list answers its tools, a page at a time when
// pageSize is set, and tools/call answers the tool's name and its arguments. It records each
// request's headers and body.
type fakeUpstream struct {
	name     string
	tools    []string
	pageSize int
	sse      bool
	down     bool
	mu       sync.Mutex
	got      []*http.Request
	bodies   []string
}

func (f *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.got, f.bodies = append(f.got, r.Clone(context.Background())), append(f.bodies, string(body))
	down := f.down
	f.mu.Unlock()
	if down {
		http.Error(w, "unavailable", http.StatusBadGateway)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Cursor    string          `json:"cursor"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	var result any
	switch m.Method {
	case "tools/list":
		start := 0
		_, _ = fmt.Sscan(m.Params.Cursor, &start)
		end := len(f.tools)
		if f.pageSize > 0 {
			end = min(start+f.pageSize, end)
		}
		var defs []map[string]any
		for _, t := range f.tools[start:end] {
			defs = append(defs, map[string]any{"name": t, "description": f.name + "'s " + t, "inputSchema": map[string]any{"type": "object"}})
		}
		res := map[string]any{"resultType": "complete", "tools": defs, "ttlMs": 60000, "cacheScope": "public"}
		if end < len(f.tools) {
			res["nextCursor"] = fmt.Sprint(end)
		}
		result = res
	case "tools/call":
		result = map[string]any{"resultType": "complete", "content": []map[string]string{{"type": "text", "text": f.name + ":" + m.Params.Name + ":" + string(m.Params.Arguments)}}}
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

func (f *fakeUpstream) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

// events records the gateway's callbacks.
type events struct {
	mu                      sync.Mutex
	omitted, routed, hidden []string
	fannedOut               int
}

func (e *events) add(to *[]string, s string) {
	e.mu.Lock()
	*to = append(*to, s)
	e.mu.Unlock()
}

func newGateway(t *testing.T, now func() time.Time, ups ...*fakeUpstream) (*Gateway, *events) {
	t.Helper()
	ev := &events{}
	c := Config{ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100, Now: now,
		Omitted:   func(_ *http.Request, u, reason string) { ev.add(&ev.omitted, u+": "+reason) },
		Routed:    func(_ *http.Request, u, tool string) { ev.add(&ev.routed, u+"/"+tool) },
		Hidden:    func(u, tool string) { ev.add(&ev.hidden, u+"/"+tool) },
		FannedOut: func(*http.Request) { ev.mu.Lock(); ev.fannedOut++; ev.mu.Unlock() }}
	for _, u := range ups {
		c.Upstreams = append(c.Upstreams, Upstream{Name: u.name, Handler: u})
	}
	return New(c), ev
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// post sends one 2026-07-28 request with its mirrored headers, as a client does, for a caller whose
// token ends at exp.
func post(g http.Handler, method, params string, exp time.Time, edit ...func(*http.Request)) (int, map[string]any) {
	return postAs(g, "user", "tid:oid", method, params, exp, edit...)
}

// postAs is post for the caller of principal type and subject.
func postAs(g http.Handler, principal, subject, method, params string, exp time.Time, edit ...func(*http.Request)) (int, map[string]any) {
	body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + meta
	if params != "" {
		body += "," + params
	}
	body += "}}"
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", method)
	r.Header.Set("Authorization", "Bearer client-token")
	var p struct{ Name string }
	_ = json.Unmarshal([]byte("{"+params+"}"), &p)
	if method == "tools/call" {
		r.Header.Set("Mcp-Name", p.Name)
	}
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	guarded := resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}},
		fixedIdentity{Subject: subject, PrincipalType: principal, ExpiresAt: exp}, nil, g)
	guarded.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func toolNames(t *testing.T, out map[string]any) []string {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	var names []string
	for _, tl := range tools {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	return names
}

func TestToolsListMergesEveryUpstreamsToolsUnderPrefixedNames(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	a := &fakeUpstream{name: "a", tools: []string{"x", "y", "z"}, pageSize: 2}
	b := &fakeUpstream{name: "b", tools: []string{"x"}, sse: true}
	g, ev := newGateway(t, func() time.Time { return now }, a, b)
	status, out := post(g, "tools/list", "", now.Add(90*time.Second))
	res, _ := out["result"].(map[string]any)
	if status != 200 || !slices.Equal(toolNames(t, out), []string{"a_x", "a_y", "a_z", "b_x"}) {
		t.Fatalf("status %d, tools %v: %v", status, toolNames(t, out), out)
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

func TestAnUnknownNameIsInvalidParamsAndReachesNoUpstream(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, ev := newGateway(t, time.Now, a)
	for _, name := range []string{"a_y", "x", "b_x", "a_", "a"} {
		status, out := post(g, "tools/call", `"name":"`+name+`"`, time.Time{})
		e, _ := out["error"].(map[string]any)
		if status != 200 || e["code"] != float64(-32602) || e["message"] != "Unknown tool: "+name {
			t.Errorf("%s: status %d, %v", name, status, out)
		}
	}
	if _, bodies := a.requests(); slices.ContainsFunc(bodies, func(b string) bool { return strings.Contains(b, "tools/call") }) || len(ev.routed) != 0 {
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
	if !slices.Equal(toolNames(t, out), []string{"a_x"}) || res["ttlMs"] != float64(0) || res["cacheScope"] != "private" {
		t.Errorf("partial list %v, ttlMs %v", toolNames(t, out), res["ttlMs"])
	}
	if len(ev.omitted) != 1 || ev.omitted[0] != "b: unavailable" {
		t.Errorf("omitted %v", ev.omitted)
	}
	// Its last good list still resolves the name, so the caller is told it is unavailable, not unknown.
	_, out = post(g, "tools/call", `"name":"b_y"`, time.Time{})
	res, _ = out["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(fmt.Sprint(res["content"]), "The upstream b is temporarily unavailable") {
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
	g, _ := newGateway(t, time.Now, a)
	send := func(body string, h map[string]string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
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
		{"no Mcp-Name", call, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call"}, 400, -32020},
		{"MCP-Protocol-Version not the body's", call, map[string]string{"Mcp-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/call", "Mcp-Name": "a_x"}, 400, -32020},
		{"a 2025-11-25 initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, nil, 400, -32022},
		{"a method not served", `{"jsonrpc":"2.0","id":1,"method":"prompts/list","params":{` + meta + `}}`, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "prompts/list"}, 200, -32601},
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
	g.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", w.Code, w.Header())
	}
}

// A tool whose prefixed name breaks the spec's rule is hidden, warned of once, and never listed or
// called: a call to its name is unknown, as for a name that never existed (§6, invariant 26).
func TestAHiddenToolIsNeitherListedNorCalled(t *testing.T) {
	long := strings.Repeat("t", 127) // "a_" + 127 is 129 characters
	a := &fakeUpstream{name: "a", tools: []string{"ok", "has space", long}}
	g, ev := newGateway(t, time.Now, a)
	post(g, "tools/list", "", time.Time{})
	_, out := post(g, "tools/list", "", time.Time{})
	if !slices.Equal(toolNames(t, out), []string{"a_ok"}) || len(ev.hidden) != 2 {
		t.Errorf("tools %v, hidden %v", toolNames(t, out), ev.hidden)
	}
	for _, name := range []string{"a_has space", "a_" + long} {
		_, call := post(g, "tools/call", `"name":"`+name+`"`, time.Time{}, func(r *http.Request) { r.Header.Set("Mcp-Name", mcpheader.HeaderValue(name)) })
		if e, _ := call["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
			t.Errorf("a call to the hidden %q: %v, want -32602", name, call)
		}
	}
	if _, bodies := a.requests(); slices.ContainsFunc(bodies, func(b string) bool { return strings.Contains(b, "tools/call") }) {
		t.Error("a call to a hidden tool reached the upstream")
	}
}

// One caller's list never serves another (§20, invariant 26): a tool an upstream listed for one user
// is unknown to another caller whose own list of it failed, and so has no last good list: another
// user, or an app with the same subject.
func TestOneCallersListNeverResolvesAnothersCall(t *testing.T) {
	for _, other := range []struct{ principal, subject string }{{"user", "tid:bob"}, {"client", "tid:alice"}} {
		t.Run(other.principal+" "+other.subject, func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: []string{"mine"}}
			g, _ := newGateway(t, time.Now, a)
			if _, out := postAs(g, "user", "tid:alice", "tools/list", "", time.Time{}); !slices.Equal(toolNames(t, out), []string{"a_mine"}) {
				t.Fatalf("alice's tools %v", toolNames(t, out))
			}
			a.setDown(true)
			_, out := postAs(g, other.principal, other.subject, "tools/call", `"name":"a_mine"`, time.Time{})
			if e, _ := out["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
				t.Errorf("a call to alice's a_mine: %v, want -32602", out)
			}
		})
	}
}

// A version key in two cases is refused, never guessed at (§4): the gateway would check one and an
// upstream read the other.
func TestAnAmbiguousVersionIsRefused(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18","IO.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", "tools/list")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if _, bodies := a.requests(); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32600") || len(bodies) != 0 {
		t.Errorf("%d %s, %d upstream requests; want 400 -32600 and none", w.Code, w.Body, len(bodies))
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
	if len(toolNames(t, out)) != 0 || !slices.Equal(ev.omitted, []string{"a: over_bound", "b: over_bound"}) {
		t.Errorf("tools %v, omitted %v", toolNames(t, out), ev.omitted)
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

// Each field of Gateway holds configuration, or replica-local state that ReplicaLocal declares
// (ADR-0036 §10): a field added without a declaration fails here by name.
func TestEveryReplicaLocalFieldOfTheGatewayIsDeclared(t *testing.T) {
	config := map[string]bool{"c": true}
	typ := reflect.TypeFor[Gateway]()
	for i := range typ.NumField() {
		f := typ.Field(i).Name
		if _, ok := ReplicaLocal["Gateway."+f]; !ok && !config[f] {
			t.Errorf("Gateway.%s is neither configuration nor declared in ReplicaLocal", f)
		}
	}
	for k, l := range ReplicaLocal {
		if _, ok := typ.FieldByName(strings.TrimPrefix(k, "Gateway.")); !ok || l.Holds == "" || l.Across == "" {
			t.Errorf("ReplicaLocal declares %s, which Gateway has no field for or does not explain", k)
		}
	}
}

func TestDiscoverAndPingAnswerWithoutAnUpstream(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a)
	_, out := post(g, "server/discover", "", time.Time{})
	res, _ := out["result"].(map[string]any)
	if v, _ := res["supportedVersions"].([]any); len(v) != 1 || v[0] != Version || res["capabilities"] == nil {
		t.Errorf("discover: %v", out)
	}
	if _, out := post(g, "ping", "", time.Time{}); out["result"] == nil {
		t.Errorf("ping: %v", out)
	}
	if reqs, _ := a.requests(); len(reqs) != 0 {
		t.Errorf("the upstream got %d requests", len(reqs))
	}
}

// A string id comes back byte for byte, < > & included.
func TestTheClientsIDComesBackAsSent(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, _ := newGateway(t, time.Now, a)
	body := `{"jsonrpc":"2.0","id":"a<b>&c","method":"tools/call","params":{` + meta + `,"name":"a_x"}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", "a_x")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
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
		{"a result that is no list", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":"none"}}`), OmittedInvalid},
		{"an answer over the byte bound", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"` + strings.Repeat("x", 300) + `"}]}}`), OmittedOverBound},
		{"pages over the item bound", &fakeUpstream{name: "b", tools: []string{"x", "y", "z"}, pageSize: 1}, OmittedOverBound},
		{"a cursor without end", answer(`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":"again"}}`), OmittedOverBound},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &fakeUpstream{name: "a", tools: []string{"x"}}
			g, ev := newGateway(t, time.Now, a)
			g.c.Upstreams = append(g.c.Upstreams, Upstream{Name: "b", Handler: c.b})
			g.c.ListTimeout, g.c.MaxListBytes, g.c.MaxListItems = time.Second, 200, 2
			if c.reason == OmittedTimeout { // short only where it is the point: a paused runner must not time out the others
				g.c.ListTimeout = 50 * time.Millisecond
			}
			_, out := post(g, "tools/list", "", time.Time{})
			if !slices.Equal(toolNames(t, out), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"b: " + c.reason}) {
				t.Errorf("tools %v, omitted %v; want a_x alone, and b: %s", toolNames(t, out), ev.omitted, c.reason)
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
			g, ev := newGateway(t, time.Now, a, b)
			var logs bytes.Buffer
			g.c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
			post(g, "tools/list", "", time.Time{}) // b's last good list
			g.c.Upstreams[1].Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(c.panic) })
			_, out := post(g, "tools/list", "", time.Time{})
			if !slices.Equal(toolNames(t, out), []string{"a_x"}) || !slices.Equal(ev.omitted, []string{"b: unavailable"}) {
				t.Errorf("tools %v, omitted %v; want a_x alone, and b unavailable", toolNames(t, out), ev.omitted)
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

// A call does not wait for a down upstream's list again while its failed list is cached: one dead
// server slows no one else's calls (§5), and it is asked again only when the cache runs out.
func TestACallDoesNotWaitForADownUpstreamAgain(t *testing.T) {
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	b := &fakeUpstream{name: "b", down: true}
	clock := fakeclock.New(time.Now())
	g, _ := newGateway(t, clock.Now, a, b)
	asked := func() int { _, bodies := b.requests(); return len(bodies) }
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

// A list its client gave up on is not cached as the upstream failing: the upstream's calls still
// reach it, where a cached failure would answer them unavailable for CacheFor.
func TestAListItsClientGaveUpOnLeavesNoUpstreamDown(t *testing.T) {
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
	g, _ := newGateway(t, time.Now, a)
	g.c.ListTimeout = time.Minute // only the client's cancel ends b's list, however late it runs
	g.c.Upstreams = append(g.c.Upstreams, Upstream{Name: "b", Handler: slow})
	post(g, "tools/list", "", time.Time{})
	stall.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-entered; cancel() }()
	post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
	stall.Store(false)
	_, call := post(g, "tools/call", `"name":"b_y"`, time.Time{})
	if res, _ := call["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Errorf("a call to b_y after a list its client gave up on: %v, want b's answer", call)
	}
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
			g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
			r := httptest.NewRequest(http.MethodPost, "/mcp", iotest.ErrReader(errors.New("connection cut")))
			r = r.WithContext(c.end(r.Context()))
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != c.status || (w.Header().Get("Connection") == "close") != c.close {
				t.Errorf("status %d, Connection %q; want %d, closing %v", w.Code, w.Header().Get("Connection"), c.status, c.close)
			}
		})
	}
}

// What an upstream answers a call is the client's answer under its own id, a JSON-RPC error
// included; an answer over MaxCallBytes is the upstream being unavailable (#917 G7), and a cursor on
// the merged list, which is one page, is refused.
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
	g, _ := newGateway(t, time.Now)
	g.c.Upstreams = []Upstream{{Name: "e", Handler: failing}, {Name: "a", Handler: &fakeUpstream{name: "a", tools: []string{"x"}}}}
	post(g, "tools/list", "", time.Time{})
	if _, out := post(g, "tools/call", `"name":"e_x"`, time.Time{}); out["id"] != float64(7) || out["error"].(map[string]any)["message"] != "it failed" {
		t.Errorf("an upstream's error: %v, want it under the client's id", out)
	}
	g.c.MaxCallBytes = 10
	if _, out := post(g, "tools/call", `"name":"a_x"`, time.Time{}); out["result"].(map[string]any)["isError"] != true {
		t.Errorf("an answer over the bound: %v, want the proxy's isError answer", out)
	}
	if _, out := post(g, "tools/list", `"cursor":"1"`, time.Time{}); out["error"].(map[string]any)["code"] != float64(-32602) {
		t.Errorf("a cursor: %v, want -32602", out)
	}
}
