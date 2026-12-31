package gateway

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
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
)

// sdkUpstream is a go-sdk 2026-07-28 MCP server with the one tool tool, which answers "<name>:<tool>",
// the one prompt tool, which answers "<name>:<tool>" too, and the one resource file:///<tool>, whose
// text is "<name>:<its URI>".
func sdkUpstream(t *testing.T, name, tool string) http.Handler {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: tool}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: name + ":" + tool}}}, nil, nil
	})
	s.AddPrompt(&mcp.Prompt{Name: tool}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: name + ":" + tool}}}}, nil
	})
	s.AddResource(&mcp.Resource{URI: "file:///" + tool, Name: tool}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: name + ":" + req.Params.URI}}}, nil
	})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// sdkServer serves g to a go-sdk client over HTTP, every request as the user tid:oid, whose token
// lives an hour.
func sdkServer(t *testing.T, g http.Handler) *httptest.Server {
	t.Helper()
	h := resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}},
		fixedIdentity{Subject: "tid:oid", PrincipalType: "user", ExpiresAt: time.Now().Add(time.Hour)}, nil, typed(g))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer client-token") // fixedIdentity admits any token
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A real 2026-07-28 client, go-sdk's, discovers the gateway, lists the merged tools, prompts and
// resources and calls, gets and reads each, in front of two go-sdk servers: the wire shapes the
// gateway writes and reads are the SDK's. Each is spoken to as 2026-07-28, in no session (ADR-0036
// §3).
func TestTheGoSDKClientListsAndReachesEveryKindThroughTheGateway(t *testing.T) {
	g := New(Config{Upstreams: []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: sdkUpstream(t, "a", "x")}, {Name: "b", URL: "https://b.example/mcp", Handler: sdkUpstream(t, "b", "y")}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	srv := sdkServer(t, g)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Equal(names, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", names)
	}
	for name, want := range map[string]string{"a_x": "a:x", "b_y": "b:y"} {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil || res.IsError || len(res.Content) != 1 {
			t.Fatalf("calling %s: %v %+v", name, err, res)
		}
		if text, _ := res.Content[0].(*mcp.TextContent); text == nil || text.Text != want {
			t.Errorf("%s answered %+v, want %q", name, res.Content[0], want)
		}
	}
	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil {
		t.Fatalf("prompts/list: %v", err)
	}
	names = nil
	for _, p := range prompts.Prompts {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"a_x", "b_y"}) {
		t.Fatalf("prompts %v, want a_x and b_y", names)
	}
	for name, want := range map[string]string{"a_x": "a:x", "b_y": "b:y"} {
		res, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: name})
		if err != nil || len(res.Messages) != 1 {
			t.Fatalf("getting %s: %v %+v", name, err, res)
		}
		if text, _ := res.Messages[0].Content.(*mcp.TextContent); text == nil || text.Text != want {
			t.Errorf("%s answered %+v, want %q", name, res.Messages[0].Content, want)
		}
	}
	resources, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("resources/list: %v", err)
	}
	var uris []string
	for _, r := range resources.Resources {
		uris = append(uris, r.URI)
	}
	if !slices.Equal(uris, []string{"a+file:///x", "b+file:///y"}) {
		t.Fatalf("resources %v, want a+file:///x and b+file:///y", uris)
	}
	for uri, want := range map[string]string{"a+file:///x": "a:file:///x", "b+file:///y": "b:file:///y"} {
		res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err != nil || len(res.Contents) != 1 || res.Contents[0].Text != want {
			t.Fatalf("reading %s: %v %+v, want %q", uri, err, res, want)
		}
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "a+file:///nothing"}); err == nil || !strings.Contains(err.Error(), "Resource not found") {
		t.Errorf("reading an unknown resource: %v, want Resource not found", err)
	}
	for _, name := range []string{"a", "b"} { // spoken to as 2026-07-28: go-sdk's server would take a 2025-11-25 session too
		st := g.states[name]
		st.mu.Lock()
		v, n := st.verdict, len(st.sessions)
		st.mu.Unlock()
		if v != eraModern || n != 0 {
			t.Errorf("%s: verdict %v with %d sessions, want 2026-07-28 and none", name, v, n)
		}
	}
}

// sdkLegacyUpstream is a go-sdk MCP server pinned to 2025-11-25, with sessions, with the one tool
// tool, which answers "<name>:<tool>:<the session's version>" after a short wait, so concurrent calls
// are in flight together, and a prompt and a resource as sdkUpstream's. It records each request's HTTP method in methods.
func sdkLegacyUpstream(t *testing.T, name, tool string, mu *sync.Mutex, methods *[]string) http.Handler {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, &mcp.ServerOptions{SupportedProtocolVersions: []string{LegacyVersion}})
	mcp.AddTool(s, &mcp.Tool{Name: tool}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		time.Sleep(20 * time.Millisecond)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: name + ":" + tool + ":" + req.Session.InitializeParams().ProtocolVersion}}}, nil, nil
	})
	s.AddPrompt(&mcp.Prompt{Name: tool}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: name + ":" + tool}}}}, nil
	})
	s.AddResource(&mcp.Resource{URI: "file:///" + tool, Name: tool}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: name + ":" + req.Params.URI}}}, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*methods = append(*methods, r.Method)
		mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

// A real 2026-07-28 client, go-sdk's, lists the merged tools and calls each, several times at once,
// then lists, gets and reads the prompts and resources, in front of a go-sdk 2026-07-28 server and
// one pinned to 2025-11-25 with sessions (ADR-0036 §3), whose session gets a DELETE at Close. Every
// kind of a 2026-07-28 pair is TestTheGoSDKClientListsAndReachesEveryKindThroughTheGateway's.
func TestTheGoSDKClientReachesA2025UpstreamThroughTheGateway(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: sdkUpstream(t, "a", "x")}, {Name: "b", Handler: sdkLegacyUpstream(t, "b", "y", &mu, &methods)}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	srv := sdkServer(t, g)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Equal(names, []string{"a_x", "b_y"}) {
		t.Fatalf("tools %v, want a_x and b_y", names)
	}
	var wg sync.WaitGroup
	for name, want := range map[string]string{"a_x": "a:x", "b_y": "b:y:" + LegacyVersion} {
		for range 4 { // one session, several requests in flight: each its own request ID
			wg.Go(func() {
				res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
				if err != nil || res.IsError || len(res.Content) != 1 {
					t.Errorf("calling %s: %v %+v", name, err, res)
					return
				}
				if text, _ := res.Content[0].(*mcp.TextContent); text == nil || text.Text != want {
					t.Errorf("%s answered %+v, want %q", name, res.Content[0], want)
				}
			})
		}
	}
	wg.Wait()
	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) != 2 || prompts.Prompts[1].Name != "b_y" {
		t.Fatalf("prompts/list: %v %+v, want a_x and b_y", err, prompts)
	}
	if p, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "b_y"}); err != nil || len(p.Messages) != 1 {
		t.Errorf("prompts/get b_y: %v %+v", err, p)
	} else if text, _ := p.Messages[0].Content.(*mcp.TextContent); text == nil || text.Text != "b:y" {
		t.Errorf("b_y answered %+v, want b:y", p.Messages[0].Content)
	}
	resources, err := cs.ListResources(ctx, nil)
	if err != nil || len(resources.Resources) != 2 || resources.Resources[1].URI != "b+file:///y" {
		t.Fatalf("resources/list: %v %+v, want a+file:///x and b+file:///y", err, resources)
	}
	if r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "b+file:///y"}); err != nil || len(r.Contents) != 1 || r.Contents[0].Text != "b:file:///y" {
		t.Errorf("resources/read b+file:///y: %v %+v, want b:file:///y", err, r)
	}
	if err := g.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(methods, http.MethodDelete) {
		t.Errorf("the 2025-11-25 server got %v, no DELETE", methods)
	}
}

// A 2025-11-25 client reaches the tools, prompts and resources of a go-sdk server that speaks only
// 2025-11-25: the client adapter (legacy.go) at one edge, the upstream adapter (legacyup.go) at the
// other, the core in 2026-07-28's terms between. The client is offered every kind, as over
// 2026-07-28 upstreams. The upstream's session, opened at the client's initialize and sealed into its
// session, serves a second replica too, which opens no session of its own, and gets no DELETE at
// Close: another replica may be using it (ADR-0036 §3, §10, P5-5).
func TestALegacyClientReachesALegacyUpstreamsToolsPromptsAndResources(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	c := g.c
	c.Upstreams = []Upstream{{Name: "b", Handler: sdkLegacyUpstream(t, "b", "y", &mu, &methods), URL: "https://b.example/mcp"}} // an HTTP upstream: one without a URL is stdio, never sealed
	g = New(c)
	w := legacyPost(g, "tid:oid", "", initializeBody)
	caps, _ := decoded(t, w)["result"].(map[string]any)["capabilities"].(map[string]any)
	for _, kind := range []string{"tools", "prompts", "resources"} {
		if _, ok := caps[kind]; !ok {
			t.Errorf("initialize offers %v, no %s", caps, kind)
		}
	}
	sid := w.Header().Get(mcpsession.Header)
	for _, c := range []struct{ body, want string }{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `"name":"b_y"`},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b_y","arguments":{}}}`, `"text":"b:y:` + LegacyVersion + `"`},
		{`{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`, `"name":"b_y"`},
		{`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"b_y"}}`, `"text":"b:y"`},
		{`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`, `"uri":"b+file:///y"`},
		{`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"b+file:///y"}}`, `"text":"b:file:///y"`},
	} {
		if w := legacyPost(g, "tid:oid", sid, c.body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s, want %s", c.body, w.Code, w.Body, c.want)
		}
	}
	mu.Lock()
	before := len(methods)
	mu.Unlock()
	replica := New(c) // the same keys, its own upstream state
	if w := legacyPost(replica, "tid:oid", sid, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"b_y","arguments":{}}}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"text":"b:y:`+LegacyVersion+`"`) {
		t.Errorf("a call at a second replica: %d %s", w.Code, w.Body)
	}
	waitFor(t, func() bool { // each replica's GET listener in the sealed session (§10), which the server holds open
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(methods[before:], http.MethodGet)
	})
	for _, g := range []*Gateway{g, replica} {
		if err := g.Close(context.Background()); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(methods, http.MethodDelete) {
		t.Errorf("the 2025-11-25 server got %v: a DELETE of the sealed session", methods)
	}
	posts := slices.DeleteFunc(slices.Clone(methods[before:]), func(m string) bool { return m == http.MethodGet })
	if n := len(posts); n != 3 { // its probe, its own tools/list to resolve the call, the call: no initialize
		t.Errorf("the second replica sent %d requests besides its GET listener's, want 3: its probe, then its list and the call in the sealed session: %v", n, methods[before:])
	}
}

// #979: a real 2026-07-28 client, go-sdk's, opens a subscriptions/listen of its own accord once the
// gateway's server/discover declares listChanged, and its handlers hear its caller's list changes of
// each kind, and not another caller's; closing the client closes its listen. The wire shapes of the
// acknowledgement and the notices are the SDK's.
func TestTheGoSDKClientHearsItsCallersListChangesThroughAListen(t *testing.T) {
	g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: sdkUpstream(t, "a", "x")}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	g.c.Resource, g.c.Changes = "g", NewHub()
	srv := sdkServer(t, g)
	heard := make(chan string, 8)
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) { heard <- "tools" },
		PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) { heard <- "prompts" },
		ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) { heard <- "resources" },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 }) // the SDK's own listen
	g.changed("user\x00someone else", "a", Tools)
	for _, k := range []*Kind{Tools, Prompts, Resources} {
		g.changed("user\x00tid:oid", "a", k)
	}
	for _, want := range []string{"tools", "prompts", "resources"} {
		select {
		case got := <-heard:
			if got != want {
				t.Fatalf("heard %s, want %s: another caller's change first?", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("heard nothing of the %s change", want)
		}
	}
	_ = cs.Close()
	waitFor(t, func() bool { return g.c.Changes.subscribers() == 0 }) // closing the client closes its listen
}

// A caller whose _meta go-sdk's 2026-07-28 server refuses does not move that upstream to 2025-11-25
// for every caller (#1168): the probe sends byward's own _meta, so the next caller lists the tools
// as 2026-07-28, and no 2025-11-25 initialize reaches the upstream. go-sdk serves both eras, so a
// probe sent with the caller's _meta would have opened a 2025-11-25 session for each caller instead.
func TestAGoSDKUpstreamStaysModernAfterACallerWhoseMetaItRefuses(t *testing.T) {
	sdk := sdkUpstream(t, "l", "x").(*mcp.StreamableHTTPHandler) // a concrete call: see recorder
	var mu sync.Mutex
	var methods []string
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m struct{ Method string }
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		methods = append(methods, m.Method)
		mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(b))
		sdk.ServeHTTP(w, r)
	})
	g := legacyUpGateway(t, fakeclock.New(time.Now()), up, onlyL)
	junk := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"junk"}`
	var out map[string]any
	if err := json.Unmarshal(postMeta(g, resource.Identity{Subject: "tid:mallory", PrincipalType: resource.PrincipalUser}, junk, "tools/list", "").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := listed(t, Tools, out); len(got) != 0 {
		t.Errorf("the caller whose _meta go-sdk refuses listed %v, want nothing", got)
	}
	if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"l_x"}) {
		t.Errorf("another caller listed %v, want l_x", listed(t, Tools, out))
	}
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(methods, "initialize") {
		t.Errorf("the upstream got %v, want no initialize: it was taken for 2025-11-25", methods)
	}
}

// #1122: a real 2026-07-28 upstream, go-sdk's, hears the gateway's listen as one of its clients', and
// the list change it then sends, as its tools change, reaches the caller's client, go-sdk's too,
// through the client's own listen. The wire shapes of both listens are the SDK's.
func TestAGoSDKUpstreamsListChangeReachesTheGoSDKClient(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "a", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "x"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true})
	acked := make(chan struct{}, 1)
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // go-sdk flushes through Unwrap
		sdk.ServeHTTP(changeOnAck{w, func() {
			select {
			case acked <- struct{}{}:
			default:
			}
		}}, r)
	})
	g := New(Config{Upstreams: []Upstream{{Name: "a", URL: "https://a.example/mcp", Handler: up}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	g.c.Resource, g.c.Changes = "g", NewHub()
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	heard := make(chan struct{}, 8)
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { heard <- struct{}{} },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: sdkServer(t, g).URL}, nil)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	select {
	case <-acked: // the gateway's listen to the upstream
	case <-ctx.Done():
		t.Fatal("the upstream heard no listen")
	}
	mcp.AddTool(s, &mcp.Tool{Name: "y"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	select {
	case <-heard:
	case <-ctx.Done():
		t.Fatal("the client heard no tools list change")
	}
}

// askingState is the requestState sdkAsking's tool answers with: characters a rewrite or a second
// encoding would change.
const askingState = "opaque/+=~ \u00e9:1"

// sdkAsking is a go-sdk 2026-07-28 MCP server with the one tool ask, which asks for a name (an
// elicitation, as an input request) with askingState, and answers "hello <name>" to the retry that
// echoes askingState and carries an accepted name; any other retry asks again. It records the
// requestState of each call it gets.
func sdkAsking(t *testing.T, mu *sync.Mutex, states *[]string) http.Handler {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "asking", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "ask"}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		mu.Lock()
		*states = append(*states, req.Params.RequestState)
		mu.Unlock()
		if r, ok := req.Params.InputResponses["name"].(*mcp.ElicitResult); ok && req.Params.RequestState == askingState && r.Action == "accept" {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("hello %v", r.Content["name"])}}}, nil, nil
		}
		return &mcp.CallToolResult{RequestState: askingState, InputRequests: mcp.InputRequestMap{"name": &mcp.ElicitParams{
			Message:         "your name?",
			RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}},
		}}}, nil, nil
	})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// A 2026-07-28 upstream's request for input reaches a 2026-07-28 client through the gateway, and the
// client's retry reaches that upstream with its requestState as the upstream wrote it (#1122): go-sdk's
// client answers the elicitation and retries, go-sdk's server sees its own state back and completes.
// The gateway keeps no state for it, so any replica forwards the retry.
func TestAGoSDKUpstreamsRequestForInputReachesTheClientAndItsRetryTheUpstream(t *testing.T) {
	var mu sync.Mutex
	var states []string
	g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: sdkAsking(t, &mu, &states)}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	srv := sdkServer(t, g)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	asked := 0
	c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked++
			if req.Params.Message != "your name?" {
				t.Errorf("the client was asked %q, want the upstream's question", req.Params.Message)
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "ann"}}, nil
		},
	})
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "a_ask", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	if res.IsError || len(res.Content) != 1 || res.Content[0].(*mcp.TextContent).Text != "hello ann" {
		t.Errorf("the call answered %+v, want the upstream's hello ann", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != 1 || !slices.Equal(states, []string{"", askingState}) {
		t.Errorf("the client was asked %d times and the upstream got requestStates %q; want one question, then the upstream's own state back", asked, states)
	}
}

// #1366: a real 2026-07-28 client recovers from an upstream's -32020 through the gateway: go-sdk's
// lists the tools again and resends the call once. That list is fetched from the upstream, never the
// one kept for calls, so a client whose definition is stale gets the new one. A call the upstream
// refuses each time is sent twice, not in a loop.
func TestTheGoSDKClientRecoversFromAHeaderMismatchThroughTheGateway(t *testing.T) {
	for _, c := range []struct {
		name   string
		listed string // the header the tool declares when the client lists it, "" for a client that never lists
		sent   []string
		always bool // the upstream refuses every call
	}{
		{name: "called before it was listed", sent: []string{"", "eu"}},
		{name: "listed with another header", listed: "Zone", sent: []string{"", "eu"}},
		{name: "refused each time", sent: []string{"", "eu"}, always: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := mcp.NewServer(&mcp.Implementation{Name: "a", Version: "1"}, nil)
			declare := func(header string) {
				s.AddTool(&mcp.Tool{Name: "x", InputSchema: json.RawMessage(`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"` + header + `"}}}`)},
					func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
						return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil
					})
			}
			sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
			var mu sync.Mutex
			var sent []string // each call's Mcp-Param-Region
			up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Mcp-Method") == "tools/call" {
					mu.Lock()
					sent = append(sent, r.Header.Get("Mcp-Param-Region"))
					mu.Unlock()
					if c.always {
						rpcError(w, http.StatusBadRequest, json.RawMessage(subID), -32020, "Header mismatch")
						return
					}
				}
				sdk.ServeHTTP(w, r)
			})
			g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: up}},
				ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
			srv := sdkServer(t, g)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, nil)
			if err != nil {
				t.Fatalf("connecting: %v", err)
			}
			t.Cleanup(func() { _ = cs.Close() })
			if c.listed != "" {
				declare(c.listed)
				if _, err := cs.ListTools(ctx, nil); err != nil {
					t.Fatalf("tools/list: %v", err)
				}
			}
			declare("Region")
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "a_x", Arguments: map[string]any{"region": "eu"}})
			if refused := err != nil && strings.Contains(err.Error(), "Header mismatch"); refused != c.always || !c.always && (err != nil || res.IsError) {
				t.Errorf("the call gave %+v, %v; want it refused: %v", res, err, c.always)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sent, c.sent) {
				t.Errorf("the upstream got calls with Mcp-Param-Region %q, want %q", sent, c.sent)
			}
		})
	}
}
