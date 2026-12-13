package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// modernWeather is a 2026-07-28 HTTP upstream with the tools forecast and "bad name", whose
// prefixed name is not a valid tool name (ADR-0036 §6). SPIKE (#907).
func modernWeather(w http.ResponseWriter, r *http.Request) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&m)
	w.Header().Set("Content-Type", "application/json")
	answer := func(field, v string) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"` + field + `":` + v + `}`))
	}
	switch m.Method {
	case "server/discover":
		answer("result", `{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"serverInfo":{"name":"weather","version":"1"}}`)
	case "tools/list":
		answer("result", `{"tools":[{"name":"forecast","description":"The forecast.","inputSchema":{"type":"object"}},`+
			`{"name":"bad name","inputSchema":{"type":"object"}}],"cacheScope":"private"}`)
	case "tools/call":
		var p struct {
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(m.Params, &p)
		b, _ := json.Marshal("weather " + string(p.Arguments))
		answer("result", `{"content":[{"type":"text","text":`+string(b)+`}]}`)
	default:
		answer("error", `{"code":-32601,"message":"Method not found"}`)
	}
}

// gatewaySession is a 2025-11-25 client's session at the gateway resource a.
type gatewaySession struct {
	e          *severalEnv
	access, id string
}

func (e *severalEnv) openGateway() gatewaySession {
	e.t.Helper()
	access, _ := e.tokenFor(resourceA)
	w := e.rpcWith(resourceA, mcpHeader(access), initializeBody)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get(mcpsession.Header), mcpsession.Prefix) {
		e.t.Fatalf("initialize at the gateway: %d %q %s, want 200 and a sealed session ID", w.Code, w.Header().Get(mcpsession.Header), w.Body)
	}
	return gatewaySession{e: e, access: access, id: w.Header().Get(mcpsession.Header)}
}

// rpc sends method with params in s and returns the response message.
func (s gatewaySession) rpc(method string, params any) (msg struct {
	Result json.RawMessage
	Error  *struct {
		Code    int
		Message string
	}
}) {
	s.e.t.Helper()
	p, _ := json.Marshal(params)
	h := mcpHeader(s.access)
	h.Set(mcpsession.Header, s.id)
	w := s.e.rpcWith(resourceA, h, `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":`+string(p)+`}`)
	if w.Code != http.StatusOK || w.Header().Get(mcpsession.Header) != "" {
		s.e.t.Fatalf("%s at the gateway: %d, session header %q: want 200 and no session ID (an upstream's never reaches the client)", method, w.Code, w.Header().Get(mcpsession.Header))
	}
	if err := json.Unmarshal(w.Body.Bytes(), &msg); err != nil {
		s.e.t.Fatalf("%s at the gateway: %s", method, w.Body)
	}
	return msg
}

// text is a tool result's first text.
func text(t *testing.T, result json.RawMessage) string {
	t.Helper()
	var r struct {
		Content []struct{ Text string }
		IsError bool
	}
	if json.Unmarshal(result, &r) != nil || len(r.Content) == 0 {
		t.Fatalf("no tool result in %s", result)
	}
	return r.Content[0].Text
}

// ADR-0036 §1, §6, §17 phase 1: a gateway resource lists its upstreams' tools under prefixed names,
// one an HTTP upstream of 2026-07-28 and one a stdio upstream of 2025-11-25, and routes each call to
// its one upstream under the tool's own name. A name that is not a valid tool name once prefixed is
// hidden, and answers as an unknown one. The sub-request to the HTTP upstream carries its own
// credential and assertion, never the client's token, session ID or prefixed name.
func TestAGatewayResourceMergesItsUpstreamsToolsAndRoutesEachCall(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: false, gateway: modernWeather})
	s := e.openGateway()
	var list struct{ Tools []struct{ Name string } }
	if err := json.Unmarshal(s.rpc("tools/list", struct{}{}).Result, &list); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if want := []string{"weather_forecast", "files_whoami", "files_elicit", "files_changetools"}; !slices.Equal(names, want) {
		t.Fatalf("tools/list: %v, want %v", names, want)
	}
	if got := text(t, s.rpc("tools/call", map[string]any{"name": "files_whoami", "arguments": map[string]int{"x": 1}}).Result); got != `fakestdio {"x":1}` {
		t.Errorf("files_whoami: %q, want the stdio process's answer", got)
	}
	if got := text(t, s.rpc("tools/call", map[string]any{"name": "weather_forecast", "arguments": map[string]string{"city": "Utrecht"}}).Result); got != `weather {"city":"Utrecht"}` {
		t.Errorf("weather_forecast: %q, want the HTTP upstream's answer", got)
	}
	last, _ := e.ups[resourceA].Last()
	if last.Header.Get("Authorization") != "" || last.Header.Get("Mcp-Session-Id") != "" || last.Header.Get("Mcp-Name") != "forecast" ||
		last.Header.Get("X-Api-Key") != "key-for-weather" || last.Header.Get("X-Byward-Identity") == "" {
		t.Errorf("the HTTP upstream's call carried Authorization %q, session %q, Mcp-Name %q, credential %q, assertion %t: want none, none, its own name, its own, one",
			last.Header.Get("Authorization"), last.Header.Get("Mcp-Session-Id"), last.Header.Get("Mcp-Name"), last.Header.Get("X-Api-Key"), last.Header.Get("X-Byward-Identity") != "")
	}
	var body struct{ Params struct{ Name string } }
	if json.Unmarshal(last.Body, &body) != nil || body.Params.Name != "forecast" {
		t.Errorf("the HTTP upstream's call named %q, want its own name forecast", body.Params.Name)
	}
	for _, name := range []string{"weather_bad name", "weather_nope", "nope"} {
		msg := s.rpc("tools/call", map[string]any{"name": name})
		if msg.Error == nil || msg.Error.Code != -32602 || msg.Error.Message != "Unknown tool: "+name {
			t.Errorf("tools/call of %q: %+v, want -32602 Unknown tool", name, msg.Error)
		}
	}
}

// scriptedUpstream is a 2026-07-28 upstream with the one tool t. A call records jti as its identity
// assertion's, as withAssertion does; with hold, it waits for hold to close after signalling held.
func scriptedUpstream(jti string, held chan<- struct{}, hold <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		recordMinted(r.Context(), jti)
		w.Header().Set("Content-Type", "application/json")
		result := `{}`
		switch m.Method {
		case "server/discover":
			result = `{"supportedVersions":["2026-07-28"]}`
		case "tools/list":
			result = `{"tools":[{"name":"t","inputSchema":{"type":"object"}}]}`
		case "tools/call":
			if hold != nil {
				held <- struct{}{}
				<-hold
			}
			result = `{"content":[{"type":"text","text":"` + jti + `"}]}`
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + result + `}`))
	})
}

// modernRequest is a 2026-07-28 request for method with params, its Mcp-Method set.
func modernRequest(method, params string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+
		`","params":{`+params+`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`))
	r.Header.Set("Mcp-Method", method)
	return r
}

// ADR-0036 §15 as amended (#917 G5): each upstream of a gateway resource has its own in-flight cap,
// so one upstream held at its cap does not stop calls to another; a call to the full one gets a
// tool result with isError naming it.
func TestOneUpstreamAtItsInFlightCapDoesNotStopCallsToAnother(t *testing.T) {
	held, hold := make(chan struct{}), make(chan struct{})
	m := metrics.New()
	g := gateway.New(gateway.Config{Upstreams: []gateway.Upstream{
		{Name: "slow", Handler: admit(1, 1, m, scriptedUpstream("slow", held, hold))},
		{Name: "fast", Handler: admit(1, 1, m, scriptedUpstream("fast", nil, nil))},
	}})
	g.ServeHTTP(httptest.NewRecorder(), modernRequest("tools/list", ""))
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.ServeHTTP(httptest.NewRecorder(), modernRequest("tools/call", `"name":"slow_t",`))
	}()
	<-held
	for _, c := range []struct{ name, want string }{{"fast_t", `"text":"fast"`}, {"slow_t", "The upstream slow is temporarily unavailable."}} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, modernRequest("tools/call", `"name":"`+c.name+`",`))
		if !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s with slow at its cap: %s, want %s", c.name, w.Body, c.want)
		}
	}
	close(hold)
	<-done
}

// ADR-0036 §15 (#917 G4): a list's sub-requests run at once and get no audit holder, so its record
// has no assertion_id; a routed call's record has its upstream's, its upstream and its tool's own name.
func TestAGatewayListIsAuditedWithoutAnAssertionAndACallWithItsUpstreamsOwn(t *testing.T) {
	var logs bytes.Buffer
	rec := audit.New(logging.New(&logs, "json"), nil, time.Now)
	g := gateway.New(gateway.Config{
		Upstreams: []gateway.Upstream{{Name: "a", Handler: fanOutUnaudited(scriptedUpstream("jti-a", nil, nil))},
			{Name: "b", Handler: fanOutUnaudited(scriptedUpstream("jti-b", nil, nil))}},
		Routed: func(r *http.Request, upstream, tool string) { recordRouted(r.Context(), upstream, tool) },
	})
	h := auditRequests(rec, "entra", func(string) bool { return true }, g)
	h.ServeHTTP(httptest.NewRecorder(), modernRequest("tools/list", ""))
	h.ServeHTTP(httptest.NewRecorder(), modernRequest("tools/call", `"name":"b_t",`))
	events := auditRecords(t, logs.String(), audit.MCPRequestHandled)
	if len(events) != 2 {
		t.Fatalf("want two mcp_request_handled: %s", logs.String())
	}
	if _, ok := events[0]["assertion_id"]; ok {
		t.Errorf("the list's record %v: want no assertion_id", events[0])
	}
	if e := events[1]; e["assertion_id"] != "jti-b" || e["upstream"] != "b" || e["mcp_tool"] != "t" {
		t.Errorf("the call's record %v: want b's assertion, upstream b, tool t", e)
	}
}

// SPIKE (#907) observation, #917 G1b: what the relay logs when the core's own list deadline ends a
// sub-request to a slow HTTP upstream. The test pins what was seen: the upstream is left out with the
// core's cause, and the relay logs no error of its own.
func TestAListDeadlineOfTheCoreEndsASlowRelayUpstreamWithoutARelayError(t *testing.T) {
	slow := fakeupstream.New()
	release := make(chan struct{})
	slow.Handler = func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Method string }
		_ = json.NewDecoder(r.Body).Decode(&m)
		if m.Method == "tools/list" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"]}}`))
	}
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	u, _ := url.Parse(slow.URL + "/mcp")
	logs := &logsink.Buffer{}
	log := logging.New(logs, "json")
	r := &config.Resource{Upstream: config.Upstream{URL: u, HeaderTimeout: 30 * time.Second}}
	var omitted []string
	g := gateway.New(gateway.Config{Upstreams: []gateway.Upstream{{Name: "slow", Handler: httpUpstream(r, log)}},
		ListTimeout: 200 * time.Millisecond, Log: log,
		Omitted: func(_ *http.Request, up, reason string) { omitted = append(omitted, up+": "+reason) }})
	w := httptest.NewRecorder()
	g.ServeHTTP(w, modernRequest("tools/list", ""))
	if !slices.Equal(omitted, []string{"slow: the list timed out"}) {
		t.Errorf("omitted %v, want slow with the core's cause", omitted)
	}
	t.Logf("relay logs on the core's deadline:\n%s", logs.String())
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Errorf("the relay logged an error for the core's own deadline")
	}
}

// modernAt posts a 2026-07-28 request for method with params (a JSON object's members, without
// braces) to the resource a with the token access, and returns the response's result.
func (e *severalEnv) modernAt(access, method, name, params string) json.RawMessage {
	e.t.Helper()
	h := mcpHeader(access)
	h.Set("Mcp-Method", method)
	h.Set("Mcp-Protocol-Version", "2026-07-28")
	if name != "" {
		h.Set("Mcp-Name", name)
	}
	w := e.rpcWith(resourceA, h, `{"jsonrpc":"2.0","id":3,"method":"`+method+`","params":{`+params+
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}}}`)
	var msg struct{ Result json.RawMessage }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &msg) != nil || msg.Result == nil {
		e.t.Fatalf("%s at the gateway: %d %s", method, w.Code, w.Body)
	}
	return msg.Result
}

// ADR-0036 §3, §17: a 2025-11-25 stdio upstream's in-call elicitation reaches a 2026-07-28 client as
// input_required, the call parked; the client's retry with the answer resumes it, and the client
// gets the upstream's result, which here is the answer the process was given.
func TestAParkedElicitationOfALegacyStdioUpstreamReachesAModernClientAndBack(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: modernWeather})
	access, _ := e.tokenFor(resourceA)
	var asked struct {
		ResultType    string
		RequestState  string
		InputRequests map[string]struct {
			Method string
			Params json.RawMessage
		}
	}
	res := e.modernAt(access, "tools/call", "files_elicit", `"name":"files_elicit","arguments":{"message":"Proceed?","requestedSchema":{"type":"object"}},`)
	if json.Unmarshal(res, &asked) != nil || asked.ResultType != "input_required" || asked.RequestState == "" ||
		asked.InputRequests["input"].Method != "elicitation/create" || string(asked.InputRequests["input"].Params) != `{"message":"Proceed?","requestedSchema":{"type":"object"}}` {
		t.Fatalf("the first call: %s, want input_required asking the process's elicitation", res)
	}
	res = e.modernAt(access, "tools/call", "files_elicit", `"name":"files_elicit","requestState":"`+asked.RequestState+
		`","inputResponses":{"input":{"action":"accept","content":{"ok":true}}},`)
	var done map[string]any
	if json.Unmarshal(res, &done) != nil || done["resultType"] != "complete" || done["action"] != "accept" {
		t.Errorf("the retry: %s, want complete with the process's result: the answer it was given", res)
	}
}

// stream opens a GET stream of the gateway session s through the live server; lines gets each line.
func (s gatewaySession) stream() (lines <-chan string) {
	s.e.t.Helper()
	r, _ := http.NewRequest(http.MethodGet, s.e.live+"/a", nil)
	r.Host = "mcp.example.com"
	r.Header = mcpHeader(s.access)
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set(mcpsession.Header, s.id)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != http.StatusOK {
		s.e.t.Fatalf("GET stream: %v %v", err, resp)
	}
	s.e.t.Cleanup(func() { _ = resp.Body.Close() })
	ch := make(chan string, 16)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch
}

// heard waits up to 5 s for a list_changed on lines.
func heard(lines <-chan string) bool {
	deadline := time.After(5 * time.Second)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				return false
			}
			if strings.Contains(l, "notifications/tools/list_changed") {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

// ADR-0036 §10, §17: a 2025-11-25 stdio upstream that says its tools changed, outside any request,
// reaches every gateway session of its user through each session's GET stream.
func TestAStdioUpstreamsListChangedReachesEveryGatewaySessionOfItsUser(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: modernWeather})
	one, two := e.openGateway(), e.openGateway()
	streams := []<-chan string{one.stream(), two.stream()}
	one.rpc("tools/list", struct{}{})
	time.Sleep(200 * time.Millisecond) // the core's GET stream to the process's session opens after its initialize
	if got := text(t, one.rpc("tools/call", map[string]any{"name": "files_changetools"}).Result); got != "changing" {
		t.Fatalf("files_changetools: %q", got)
	}
	for i, s := range streams {
		if !heard(s) {
			t.Errorf("session %d heard no list_changed", i+1)
		}
	}
}

// #917 G6: a gateway session is sealed for its resource, so it is refused at another (invariant 21).
func TestAGatewaySessionIsRefusedAtAnotherResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: modernWeather})
	s := e.openGateway()
	access, _ := e.tokenFor(resourceB)
	h := mcpHeader(access)
	h.Set(mcpsession.Header, s.id)
	if w := e.rpcWith(resourceB, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Errorf("the gateway's session at b: %d, want 404", w.Code)
	}
}
