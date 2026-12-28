package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// sdkElicitingUpstream is a go-sdk MCP server pinned to 2025-11-25, with sessions, whose one tool
// "ask" asks its client for a name (elicitation/create) and answers "got:<name>", or "declined". It
// counts the client answers it is posted in answers. sdkLegacyUpstream (gosdk_test.go) is the first
// copy of its setup; its tools are other tests' counts.
func sdkElicitingUpstream(t *testing.T, mu *sync.Mutex, answers *int) http.Handler {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "e", Version: "1"}, &mcp.ServerOptions{SupportedProtocolVersions: []string{LegacyVersion}})
	mcp.AddTool(s, &mcp.Tool{Name: "ask"}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{Message: "your name?", RequestedSchema: map[string]any{
			"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}}})
		if err != nil {
			return nil, nil, err
		}
		text := "declined"
		if res.Action == "accept" {
			text = "got:" + res.Content["name"].(string)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if isAnswer(body) {
			mu.Lock()
			*answers++
			mu.Unlock()
		}
		h.ServeHTTP(w, r)
	})
}

// isAnswer reports whether body is a JSON-RPC response, as the gateway classifies one.
func isAnswer(body []byte) bool {
	e, err := mcpmessage.ParseEnvelope(body)
	return err == nil && e.Kind() == mcpmessage.KindResponse
}

// #978, ADR-0036 §3's last build step: a real 2025-11-25 client, go-sdk's, calls a tool of a go-sdk
// 2025-11-25 server that asks it for input during the call. The request reaches the client on its
// POST stream at the replica serving the call, and the client's answer, sent to another replica, goes
// into the sealed upstream session there and completes the call.
func TestAGoSDKLegacyClientAnswersALegacyUpstreamsElicitationThroughAnotherReplica(t *testing.T) {
	var mu sync.Mutex
	var upstreamAnswers, atB int
	g, _ := legacyGateway(t, legacyRing(t), time.Now)
	c := g.c
	c.Upstreams = []Upstream{{Name: "e", URL: "https://e.example/mcp", Handler: sdkElicitingUpstream(t, &mu, &upstreamAnswers)}}
	a, b := New(c), New(c) // two replicas: the same keys, each its own upstream state
	guard := func(h http.Handler) http.Handler {
		return resource.Guard(resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}},
			fixedIdentity{Subject: "tid:oid", PrincipalType: "user", ExpiresAt: time.Now().Add(time.Hour)}, nil, typed(h))
	}
	ga, gb := guard(a), guard(b)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer client-token") // fixedIdentity admits any token
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if isAnswer(body) { // the client's answers go to replica b, everything else to a
			mu.Lock()
			atB++
			mu.Unlock()
			gb.ServeHTTP(w, r)
			return
		}
		ga.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			schema, _ := json.Marshal(req.Params.RequestedSchema)
			if req.Params.Message != "your name?" || !strings.Contains(string(schema), `"name":{"type":"string"}`) {
				return &mcp.ElicitResult{Action: "decline"}, nil // not the upstream's own prompt and form
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "ada"}}, nil
		}})
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL}, &mcp.ClientSessionOptions{ProtocolVersion: LegacyVersion})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "e_ask"})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(res.Content) != 1 || res.Content[0].(*mcp.TextContent).Text != "got:ada" || res.IsError {
		t.Errorf("the call's result: %+v, want got:ada", res.Content)
	}
	mu.Lock()
	defer mu.Unlock()
	if atB != 1 || upstreamAnswers != 1 {
		t.Errorf("%d answers sent to replica b, %d reached the upstream; want 1 and 1", atB, upstreamAnswers)
	}
	for _, g := range []*Gateway{a, b} {
		if err := g.Close(context.Background()); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}
