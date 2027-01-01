package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

const legacyInitialize = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy","version":"1"}}}`

// legacyRPC posts body to the gateway resource at target through h, the whole server, as a 2025-11-25
// client does: with bearer (none when ""), and with its session and protocol version once it has one.
func legacyRPC(t *testing.T, h http.Handler, target, bearer, sid, body string) *httptest.ResponseRecorder {
	t.Helper()
	hd := mcpHeader(bearer)
	if sid != "" {
		hd.Set(mcpsession.Header, sid)
		hd.Set("MCP-Protocol-Version", gateway.LegacyVersion)
	}
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header = hd
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// legacySession initializes a 2025-11-25 session at target and returns its ID.
func legacySession(t *testing.T, h http.Handler, target, bearer string) string {
	t.Helper()
	w := legacyRPC(t, h, target, bearer, "", legacyInitialize)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || !strings.HasPrefix(sid, mcpsession.Prefix) || !strings.Contains(w.Body.String(), `"protocolVersion":"2025-11-25"`) {
		t.Fatalf("initialize: %d %q, session %q", w.Code, w.Body, sid)
	}
	return sid
}

// #967, ADR-0036 §10: through the whole server, a 2025-11-25 client opens a session at a gateway
// resource, lists its upstreams' tools and calls one, which carries its upstream's own credential; the
// session ID is the gateway's own, never re-sealed as a direct resource's. A tampered one gets 404 and
// a session_rejected record naming the resource (invariant 13).
func TestALegacyClientUsesAGatewayResourceThroughTheServer(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	// ADR-0036 §17 P5-4: the ID is the gateway's state itself, sealed for gateway sessions with the
	// server's key ring, never wrapped again in a direct resource's binding, and it lasts as long as a
	// grant, as a direct resource's session does (TestASessionBindingLastsTheConfiguredGrantLifetime).
	ring, lifetime := keyRing(t, e.cfg), e.cfg.RefreshTokenLifetime
	opensAt := func(at time.Time) (map[string]json.RawMessage, error) {
		var state map[string]json.RawMessage
		plain, err := sessionIDOpensAt(t, ring, token.PurposeGatewaySession, sid, at)
		if err == nil {
			err = json.Unmarshal(plain, &state)
		}
		return state, err
	}
	if state, err := opensAt(time.Now().Add(lifetime - time.Hour)); err != nil || string(state["r"]) != `"g"` {
		t.Fatalf("the session ID does not open as resource g's gateway state within %s: %v, %s", lifetime, err, state["r"])
	}
	if _, err := opensAt(time.Now().Add(lifetime + time.Hour)); err == nil {
		t.Fatalf("the session ID outlives the %s grant lifetime", lifetime)
	}
	if got := readAnswer(t, legacyRPC(t, e.public, gatewayResource, access, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools/list: %v, want a_x and b_y", got)
	}
	call := readAnswer(t, legacyRPC(t, e.public, gatewayResource, access, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a_x","arguments":{}}}`))
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called x" {
		t.Errorf("tools/call: %+v, want a's answer", call)
	}
	if last, _ := e.ups[resourceA].Last(); last.Header.Get("X-Api-Key") != "key-for-a" || last.Header.Get(mcpsession.Header) != "" || last.Header.Get("MCP-Protocol-Version") != gateway.Version {
		t.Errorf("a's upstream got credential %q, session %q, version %q; want its own, none and %s",
			last.Header.Get("X-Api-Key"), last.Header.Get(mcpsession.Header), last.Header.Get("MCP-Protocol-Version"), gateway.Version)
	}
	tampered := []byte(sid)
	tampered[len(tampered)-3] ^= 1
	if w := legacyRPC(t, e.public, gatewayResource, access, string(tampered), `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Errorf("a tampered session: %d, want 404", w.Code)
	}
	records := auditRecords(t, e.logs.String(), audit.SessionRejected)
	if len(records) != 1 || records[0]["reason"] != gateway.RejectedInvalid || records[0]["resource"] != "g" || records[0]["user_key"] == nil {
		t.Errorf("session_rejected records %v, want one for resource g with its reason and user", records)
	}
}

// #967, ADR-0036 §17 (P5-6): without authentication a gateway resource's 2025-11-25 session is sealed
// all the same, with one key the process makes at start: it serves its client, and a tampered ID, or
// another gateway resource's, gets 404.
func TestALegacySessionIsSealedWithoutAuthentication(t *testing.T) {
	var down atomic.Bool
	up := httptest.NewServer(gatewayUpstream(&down, "x"))
	t.Cleanup(up.Close)
	ups := []any{map[string]any{"name": "a", "upstream-url": up.URL + "/mcp"}}
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/g", "upstreams": ups}, map[string]any{"name": "h", "path": "/h", "upstreams": ups}}})
	file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
	cfg := loadNoAuthResources(t, file)
	logs := &logsink.Buffer{}
	s := started(t, cfg, logging.New(logs, "json"))
	const target = "http://127.0.0.1:8080/g"
	sid := legacySession(t, s.Public.Handler, target, "")
	if got := readAnswer(t, legacyRPC(t, s.Public.Handler, target, "", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"a_x"}) {
		t.Errorf("tools/list: %v, want a_x", got)
	}
	tampered := []byte(sid)
	tampered[len(tampered)-3] ^= 1
	if w := legacyRPC(t, s.Public.Handler, target, "", string(tampered), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Errorf("a tampered session: %d, want 404", w.Code)
	}
	// One key for both resources, made at start: g's session opens at h, which refuses it as g's (invariant 21).
	if w := legacyRPC(t, s.Public.Handler, "http://127.0.0.1:8080/h", "", sid, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Errorf("g's session at h: %d, want 404", w.Code)
	}
	records := auditRecords(t, logs.String(), audit.SessionRejected)
	if len(records) != 2 || records[0]["reason"] != gateway.RejectedInvalid || records[0]["resource"] != "g" ||
		records[1]["reason"] != gateway.RejectedOtherResource || records[1]["resource"] != "h" {
		t.Errorf("session_rejected records %v, want g's tampered session and g's session at h, each with its reason", records)
	}
}

// #967, #970: the go-sdk client (pinned in go.mod), told to speak 2025-11-25, initializes at a gateway
// resource, opens its GET stream, lists the merged tools, hears tools/list_changed on that stream once
// an upstream it found out answers again (ADR-0036 §5), calls one and closes its session, as a real
// legacy client would. It runs over a real TLS server, so the stream is read as it is written.
func TestTheGoSDKSpeaking20251125UsesAGatewayResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	srv := httptest.NewTLSServer(e.public)
	t.Cleanup(srv.Close)
	access, _ := e.tokenFor(gatewayResource)
	transport := &bearerOver{bearer: access, srv: srv}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	changed := make(chan struct{}, 4)
	client := mcp.NewClient(&mcp.Implementation{Name: "go-sdk-legacy", Version: "1.0.0"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: gatewayResource, HTTPClient: &http.Client{Transport: transport}}, &mcp.ClientSessionOptions{ProtocolVersion: gateway.LegacyVersion})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got := session.InitializeResult().ProtocolVersion; got != gateway.LegacyVersion {
		t.Fatalf("negotiated %s, want %s", got, gateway.LegacyVersion)
	}
	if caps := session.InitializeResult().Capabilities; caps.Tools == nil || !caps.Tools.ListChanged {
		t.Fatalf("capabilities %+v, want tools with listChanged", caps)
	}
	toolNames := func() []string {
		t.Helper()
		tools, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		var names []string
		for _, tool := range tools.Tools {
			names = append(names, tool.Name)
		}
		return names
	}
	e.down[resourceB].Store(true)
	if names := toolNames(); !slices.Equal(names, []string{"a_x"}) {
		t.Fatalf("tools with b down: %v, want a_x", names)
	}
	e.down[resourceB].Store(false)
	select { // the background retry, a second on, finds b back
	case <-changed:
	case <-ctx.Done():
		t.Fatal("no tools/list_changed once b answered again")
	}
	if names := toolNames(); !slices.Equal(names, []string{"a_x", "b_y"}) {
		t.Fatalf("tools: %v, want a_x and b_y", names)
	}
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "b_y", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	if text, ok := res.Content[0].(*mcp.TextContent); res.IsError || !ok || text.Text != "called y" {
		t.Fatalf("tools/call result %+v, want b's answer", res)
	}
	if err := session.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	// Its stream (GET) is served; its session's end (DELETE) is answered 405, which the SDK takes as
	// "none". The GET runs beside the POSTs, so the order is not pinned.
	want := []string{"DELETE 405 Method Not Allowed", "GET 200 OK", "POST 200 OK", "POST 200 OK", "POST 200 OK", "POST 200 OK", "POST 202 Accepted"}
	if seen := transport.requests(); !slices.Equal(seen, want) {
		t.Errorf("requests: %q, want %q", seen, want)
	}
}

// A real server that speaks only 2025-11-25, go-sdk's over stdio, refuses byward's probe with -32022, the
// code of a 2026-07-28 server, and lists its one version. It is still taken for a 2025-11-25 one (#1204): a
// client that tries 2026-07-28 first is sent to initialize at a direct resource, and a gateway resource
// speaks 2025-11-25 to it.
func TestAGoSDKStdioServerOf20251125AloneIsReachedByA20260728Client(t *testing.T) {
	bin, err := goSDKStdio()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, resource, tool string
		gateway              bool
	}{
		{"direct", resourceA, "version", false},
		{"behind a gateway resource", gatewayResource, "a_version", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{stdio: true, gateway: c.gateway, keys: map[string]map[string]any{"a": {"upstream-command": []string{bin, gateway.LegacyVersion}}}})
			srv := httptest.NewTLSServer(e.public)
			t.Cleanup(srv.Close)
			access, _ := e.tokenFor(c.resource)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			transport := &bearerOver{bearer: access, srv: srv}
			session, err := mcp.NewClient(&mcp.Implementation{Name: "go-sdk", Version: "1"}, nil).Connect(ctx,
				&mcp.StreamableClientTransport{Endpoint: c.resource, HTTPClient: &http.Client{Transport: transport}}, nil)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			t.Cleanup(func() { _ = session.Close() })
			if fellBack := slices.Contains(transport.requests(), "POST 400 Bad Request"); fellBack == c.gateway {
				t.Errorf("requests %q; want a 400 for the client's server/discover at a direct resource only", transport.requests())
			}
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: c.tool, Arguments: map[string]any{}})
			if err != nil {
				t.Fatalf("tools/call: %v", err)
			}
			if text, ok := res.Content[0].(*mcp.TextContent); res.IsError || !ok || text.Text != gateway.LegacyVersion {
				t.Errorf("tools/call result %+v, want the server called as %s", res.Content[0], gateway.LegacyVersion)
			}
		})
	}
}

// #978, ADR-0036 §3's last build step, through the whole server: a 2025-11-25 client that declared
// elicitation calls a 2025-11-25 upstream's tool, and the upstream's elicitation/create reaches it on
// the call's own event stream with its ID namespaced to the upstream. The client's answer, a separate
// POST, is taken with 202 and reaches the upstream under its own ID, and the call completes. The
// answer's content is sensitive and is in no log line or audit record (§3).
func TestALegacyClientAnswersALegacyUpstreamsElicitationThroughTheServer(t *testing.T) {
	const canary = "canary-4b1d8e"
	e := severalServerWith(t, severalOptions{gateway: true})
	e.ups[resourceB].Handler = (&fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create", AskID: "9"}).ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	declared := strings.Replace(legacyInitialize, `"capabilities":{}`, `"capabilities":{"elicitation":{"form":{}}}`, 1)
	w := legacyRPC(t, e.public, gatewayResource, access, "", declared)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || sid == "" {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	// A real TLS listener, as the call streams while the answer is posted.
	srv := httptest.NewTLSServer(e.public)
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: &bearerOver{bearer: access, srv: srv}}
	post := func(body string) *http.Response {
		r, _ := http.NewRequest(http.MethodPost, gatewayResource, strings.NewReader(body))
		r.Header = mcpHeader(access)
		r.Header.Set(mcpsession.Header, sid)
		r.Header.Set("MCP-Protocol-Version", gateway.LegacyVersion)
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res
	}
	call := post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b_y","arguments":{}}}`)
	if ct := call.Header.Get("Content-Type"); call.StatusCode != http.StatusOK || ct != "text/event-stream" {
		t.Fatalf("the call: %d %q, want 200 and an event stream", call.StatusCode, ct)
	}
	wantNoStore(t, call) // the stream carries the elicitation and the tool's result (#811)
	if got := call.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("X-Accel-Buffering %q, want no: a buffering proxy would hold the elicitation back", got)
	}
	events := eventsOf(t, call.Body)
	next := func() map[string]json.RawMessage {
		var m map[string]json.RawMessage
		if data := events(); json.Unmarshal([]byte(data), &m) != nil {
			t.Fatalf("event %q is not JSON", data)
		}
		return m
	}
	asked := next()
	if string(asked["method"]) != `"elicitation/create"` || string(asked["id"]) != `"b.OQ"` {
		t.Fatalf("first event %s %s, want elicitation/create with ID b.OQ (upstream b, its ID 9)", asked["method"], asked["id"])
	}
	answer := post(`{"jsonrpc":"2.0","id":"b.OQ","result":{"action":"accept","content":{"name":"` + canary + `"}}}`)
	if answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the answer: %d, want 202", answer.StatusCode)
	}
	var final struct {
		ID     json.RawMessage `json:"id"`
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	raw, _ := json.Marshal(next())
	if err := json.Unmarshal(raw, &final); err != nil || string(final.ID) != "2" || len(final.Result.Content) != 1 ||
		!strings.Contains(final.Result.Content[0].Text, `"id":9`) || !strings.Contains(final.Result.Content[0].Text, canary) {
		t.Fatalf("the call's answer %s; want ID 2 and the upstream's report of the client's answer under ID 9", raw)
	}
	_, _ = io.Copy(io.Discard, call.Body) // the stream ends once the handler, and its audit record, is done
	if strings.Contains(e.logs.String(), canary) {
		t.Errorf("the answer's content is logged: %s", e.logs)
	}
	if len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled)) == 0 {
		t.Error("no mcp_request_handled record: the log checked above is not the audit's")
	}
}

// bearerOver sends each request to srv with bearer, as if to the URL it names (its Host kept), and
// records each method and status.
type bearerOver struct {
	bearer string
	srv    *httptest.Server
	mu     sync.Mutex
	seen   []string
}

func (b *bearerOver) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.bearer)
	r.Host = r.URL.Host
	r.URL.Host = strings.TrimPrefix(b.srv.URL, "https://")
	res, err := b.srv.Client().Transport.RoundTrip(r)
	if err == nil {
		b.mu.Lock()
		b.seen = append(b.seen, r.Method+" "+res.Status)
		b.mu.Unlock()
	}
	return res, err
}

// requests are the method and status of each request, sorted.
func (b *bearerOver) requests() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Sorted(slices.Values(b.seen))
}

// A gateway resource without authentication ends its 2025-11-25 upstream's session at shutdown too,
// as one with authentication does (TestAGatewayResourcesLegacyUpstreamIsServedAndItsSessionEndedAtShutdown):
// closeUpstream closes every gateway, whichever way its sessions are sealed (ADR-0036 §3). With a
// 2025-11-25 client's sealed session and a 2026-07-28 client's own, it sends one DELETE, not one for
// each: the sealed session is never ended (§10, P5-5, #969). The DELETE ends s2, the 2026-07-28
// client's, never s1, the sealed one.
func TestAGatewayResourceWithoutAuthenticationEndsItsLegacyUpstreamSessionAtShutdown(t *testing.T) {
	deletes := make(chan http.Header, 4)
	legacy := legacyUpstream()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes <- r.Header.Clone()
		}
		legacy.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/g", "upstreams": []any{map[string]any{"name": "b", "upstream-url": up.URL + "/mcp"}}}}})
	file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
	cfg := loadNoAuthResources(t, file)
	s := started(t, cfg, logging.New(&logsink.Buffer{}, "json"))
	const target = "http://127.0.0.1:8080/g"
	sid := legacySession(t, s.Public.Handler, target, "")
	if got := readAnswer(t, legacyRPC(t, s.Public.Handler, target, "", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"b_y"}) {
		t.Fatalf("tools/list: %v, want b_y", got)
	}
	h := mcpHeader("") // a 2026-07-28 client's request, as severalEnv.modern builds one
	h.Set("MCP-Protocol-Version", gateway.Version)
	h.Set("Mcp-Method", "tools/list")
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+gateway.Version+`"}}}`))
	r.Header = h
	w := httptest.NewRecorder()
	s.Public.Handler.ServeHTTP(w, r)
	if got := readAnswer(t, w).toolNames(); !slices.Equal(got, []string{"b_y"}) {
		t.Fatalf("a 2026-07-28 client's tools/list: %v, want b_y", got)
	}
	if s.closeUpstream == nil {
		t.Fatal("no closeUpstream: the gateway is never closed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.closeUpstream(ctx); err != nil {
		t.Fatalf("closeUpstream: %v", err)
	}
	if n := len(deletes); n != 1 {
		t.Fatalf("%d DELETEs at shutdown, want 1: none for the sealed session", n)
	}
	if h := <-deletes; h.Get("Mcp-Session-Id") != "s2" || h.Get("Authorization") != "" {
		t.Errorf("the DELETE: session %q, Authorization %q; want s2 and none", h.Get("Mcp-Session-Id"), h.Get("Authorization"))
	}
}

// #969, invariant 21: the server hands each gateway upstream its own URL, which a session sealed into
// a 2025-11-25 client's session is bound to. Two gateways with one session box, whose upstream l is at
// two URLs (another replica's config, or l pointed elsewhere since) while k stays put, never send one
// server the session sealed for the other: the second opens its own. The URLs differ in path alone,
// or in host alone, so the whole URL binds; k and l in both orders, so no upstream is handed another's.
func TestASessionSealedForAnUpstreamsURLNeverReachesItAtAnotherURL(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lFirst bool
		there  string // l's URL at the second gateway; at the first it is https://a.example/mcp
	}{
		{"l first, another path", true, "https://a.example/other"},
		{"l second, another path", false, "https://a.example/other"},
		{"l first, another host", true, "https://b.example/mcp"},
		{"l second, another host", false, "https://b.example/mcp"},
	} {
		lFirst := tc.lFirst
		t.Run(tc.name, func(t *testing.T) {
			seals, err := noAuthSeals(Observability{})
			if err != nil {
				t.Fatal(err)
			}
			a, b, k := legacyUpstream(), legacyUpstream(), legacyUpstream()
			a.Prefix, b.Prefix, k.Prefix = "a-", "b-", "k-"
			at := func(u string, h http.Handler) *gateway.Gateway {
				p, _ := url.Parse(u)
				kp, _ := url.Parse("https://k.example/mcp")
				ups := []config.Upstream{{Name: "l", Resource: "g", URL: p}, {Name: "k", Resource: "g", URL: kp}}
				hs := []http.Handler{h, k}
				if !lFirst {
					slices.Reverse(ups)
					slices.Reverse(hs)
				}
				r := &config.Resource{Name: "g", Gateway: ups}
				return gatewayHandler(t.Context(), r, hs, func(resource.Identity) bool { return false }, seals, listChanges{}, slog.New(slog.DiscardHandler), Observability{})
			}
			const target = "http://127.0.0.1:8080/g"
			sid := legacySession(t, at("https://a.example/mcp", a), target, "")
			if got := readAnswer(t, legacyRPC(t, at(tc.there, b), target, "", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Contains(got, "l_y") {
				t.Fatalf("tools/list with l at b: %v, want l_y among them", got)
			}
			if atB := append(b.SentFrom(0), b.GETSessions()...); slices.Contains(atB, "a-s1") {
				t.Errorf("b got sessions %v: a-s1, the one sealed for a", atB)
			}
		})
	}
}

// openStream opens the GET stream of 2025-11-25 session sid at the gateway resource over client, as
// sseData in gateway_replicas_integration_test.go does; the caller closes the response's body.
func openStream(t *testing.T, client *http.Client, bearer, sid string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, gatewayResource, nil)
	r.Header = mcpHeader(bearer)
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set(mcpsession.Header, sid)
	r.Header.Set("MCP-Protocol-Version", gateway.LegacyVersion)
	res, err := client.Do(r)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	return res
}

// toolsListen is a 2026-07-28 subscriptions/listen with id 7 for tools list changes.
var toolsListen = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` +
	gateway.Version + `","io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"toolsListChanged":true}}}`

// openListen opens a 2026-07-28 subscriptions/listen for tools list changes at the gateway resource
// with client, as listenData in gateway_replicas_integration_test.go does for every kind; the caller
// closes the response's body.
func openListen(t *testing.T, client *http.Client, bearer string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, gatewayResource, strings.NewReader(toolsListen))
	r.Header = mcpHeader(bearer)
	r.Header.Set("MCP-Protocol-Version", gateway.Version)
	r.Header.Set("Mcp-Method", mcpmessage.MethodListen)
	res, err := client.Do(r)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return res
}

// A gateway resource's clients' streams, its sessions' GET streams and its 2026-07-28 listens, share
// a cap of MaxStreams for the resource, as a direct resource's do (ADR-0018 §7, ADR-0036 §10): one
// more, of either kind, is answered 503 with Retry-After and counted, another opens once a stream
// ends, and a call beside the full cap is answered: the streams take no upstream's request slots.
func TestAGatewayResourcesClientStreamsAreCappedApartFromItsCalls(t *testing.T) {
	// The streams are opened up to the constant, so the documented cap is pinned as a literal here
	// (ADR-0035, #1176).
	if MaxStreams != 256 {
		t.Fatalf("MaxStreams %d, want 256 (ADR-0035)", MaxStreams)
	}
	for _, c := range []struct {
		name       string
		fill, over func(t *testing.T, client *http.Client, access, sid string) *http.Response
	}{
		{"GET streams", openStream, openStream},
		{"listens, then a GET stream", listenOpener, openStream},
		{"GET streams, then a listen", openStream, listenOpener},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			srv := httptest.NewTLSServer(e.public)
			t.Cleanup(srv.Close)
			access, _ := e.tokenFor(gatewayResource)
			sid := legacySession(t, e.public, gatewayResource, access)
			client := &http.Client{Transport: &bearerOver{bearer: access, srv: srv}}
			var held []*http.Response
			t.Cleanup(func() {
				for _, res := range held {
					_ = res.Body.Close()
				}
			})
			for i := range MaxStreams {
				res := c.fill(t, client, access, sid)
				held = append(held, res)
				if res.StatusCode != http.StatusOK {
					t.Fatalf("stream %d of %d: %d, want 200", i+1, MaxStreams, res.StatusCode)
				}
			}
			over := c.over(t, client, access, sid)
			_ = over.Body.Close()
			if over.StatusCode != http.StatusServiceUnavailable || over.Header.Get("Retry-After") == "" {
				t.Fatalf("a stream over the cap: %d, Retry-After %q; want 503 with Retry-After", over.StatusCode, over.Header.Get("Retry-After"))
			}
			if got := internalMetrics(t, e.internal); !strings.Contains(got, `byward_upstream_busy_total{kind="stream",resource="g",upstream=""} 1`) {
				t.Errorf("metrics lack the refused stream for resource g:\n%s", got)
			}
			if call := readAnswer(t, e.modern(access, "tools/call", "a_x")); call.Result.IsError || len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called x" {
				t.Errorf("a call beside the full stream cap: %+v, want a's answer", call)
			}
			_ = held[0].Body.Close()
			eventually(t, "a stream once one ended", func() bool {
				res := c.over(t, client, access, sid)
				if res.StatusCode != http.StatusOK {
					_ = res.Body.Close()
					return false
				}
				held = append(held, res)
				return true
			})
		})
	}
}

// A listen is counted against the stream cap by its Mcp-Method header alone (admit), so a listen whose
// header is missing or names another method must open no stream: it is refused with -32020 as the
// header does not match its body (2026-07-28 streamable-http), and answered as JSON, not as events.
func TestAListenWhoseMcpMethodIsNotItsOwnOpensNoStream(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	for name, method := range map[string]string{"no Mcp-Method": "", "Mcp-Method tools/list": "tools/list", "Mcp-Method in another case": "Subscriptions/Listen"} {
		t.Run(name, func(t *testing.T) {
			h := mcpHeader(access)
			h.Set("MCP-Protocol-Version", gateway.Version)
			if method != "" {
				h.Set("Mcp-Method", method)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // ends a stream opened by mistake
			defer cancel()
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, gatewayResource, strings.NewReader(toolsListen))
			r.Header = h
			w := httptest.NewRecorder()
			e.public.ServeHTTP(w, r)
			if ct := w.Header().Get("Content-Type"); w.Code != http.StatusBadRequest || strings.HasPrefix(ct, "text/event-stream") {
				t.Fatalf("%d %s %s, want 400 as JSON", w.Code, ct, w.Body)
			}
			var a rpcAnswer // readAnswer takes only a 200
			if json.Unmarshal(w.Body.Bytes(), &a) != nil || a.Error == nil || a.Error.Code != -32020 {
				t.Errorf("answer %s, want -32020", w.Body)
			}
		})
	}
}

// listenOpener is openListen in openStream's shape: a listen needs no session.
func listenOpener(t *testing.T, client *http.Client, access, _ string) *http.Response {
	return openListen(t, client, access)
}

// An upstream whose request slots are all taken leaves a gateway resource's clients' streams their
// own cap: a GET stream and a listen still open (ADR-0036 §10, §15).
func TestAGatewayUpstreamsFullRequestSlotsLeaveTheClientsStreamsOpen(t *testing.T) {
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
	srv := httptest.NewTLSServer(e.public)
	t.Cleanup(srv.Close)
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	var wg sync.WaitGroup
	for range MaxInFlight {
		wg.Go(func() { e.modern(access, "tools/call", "a_x") })
	}
	t.Cleanup(func() { close(release); wg.Wait() })
	for range MaxInFlight {
		<-held
	}
	if call := readAnswer(t, e.modern(access, "tools/call", "a_x")); !call.Result.IsError {
		t.Fatalf("a's call with its slots taken: %+v, want the proxy's isError answer", call)
	}
	client := &http.Client{Transport: &bearerOver{bearer: access, srv: srv}}
	for name, res := range map[string]*http.Response{"GET stream": openStream(t, client, access, sid), "listen": openListen(t, client, access)} {
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Errorf("a %s beside a's full request slots: %d, want 200", name, res.StatusCode)
		}
	}
}
