package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/resource"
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

// A real 2026-07-28 client, go-sdk's, discovers the gateway, lists the merged tools, prompts and
// resources and calls, gets and reads each, in front of two go-sdk servers: the wire shapes the
// gateway writes and reads are the SDK's.
func TestTheGoSDKClientListsAndReachesEveryKindThroughTheGateway(t *testing.T) {
	g := New(Config{Upstreams: []Upstream{{Name: "a", Handler: sdkUpstream(t, "a", "x")}, {Name: "b", Handler: sdkUpstream(t, "b", "y")}},
		ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxCallBytes: 1 << 20, MaxListItems: 100})
	guarded := resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}},
		fixedIdentity{Subject: "tid:oid", PrincipalType: "user", ExpiresAt: time.Now().Add(time.Hour)}, nil, g)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer client-token") // fixedIdentity admits any token
		guarded.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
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
}
