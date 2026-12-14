package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/modelcontextprotocol/go-sdk/mcp"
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
// all the same, with a key the process makes at start: it serves its client, and a tampered ID gets 404.
func TestALegacySessionIsSealedWithoutAuthentication(t *testing.T) {
	var down atomic.Bool
	up := httptest.NewServer(gatewayUpstream(&down, "x"))
	t.Cleanup(up.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/g", "upstreams": []any{map[string]any{"name": "a", "upstream-url": up.URL + "/mcp"}}}}})
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(nil, []string{"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_PUBLIC_URL=http://127.0.0.1:8080", "BYWARD_RESOURCES_FILE=" + file}, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s := started(t, cfg, slog.New(slog.DiscardHandler))
	const target = "http://127.0.0.1:8080/g"
	sid := legacySession(t, s.Public.Handler, target, "")
	if got := readAnswer(t, legacyRPC(t, s.Public.Handler, target, "", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"a_x"}) {
		t.Errorf("tools/list: %v, want a_x", got)
	}
	if w := legacyRPC(t, s.Public.Handler, target, "", strings.TrimPrefix(sid, mcpsession.Prefix), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); w.Code != http.StatusNotFound {
		t.Errorf("an unsealed-looking session: %d, want 404", w.Code)
	}
}

// #967: the go-sdk client (pinned in go.mod), told to speak 2025-11-25, initializes at a gateway
// resource, lists the merged tools, calls one and closes its session, as a real legacy client would.
func TestTheGoSDKSpeaking20251125UsesAGatewayResource(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	transport := &bearerVia{bearer: access, h: e.public}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "go-sdk-legacy", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: gatewayResource, HTTPClient: &http.Client{Transport: transport}}, &mcp.ClientSessionOptions{ProtocolVersion: gateway.LegacyVersion})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if got := session.InitializeResult().ProtocolVersion; got != gateway.LegacyVersion {
		t.Fatalf("negotiated %s, want %s", got, gateway.LegacyVersion)
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"a_x", "b_y"}) {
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
	// Its stream (GET) and its session's end (DELETE) are answered 405, which the SDK takes as "none".
	want := []string{"POST 200 OK", "GET 405 Method Not Allowed", "POST 202 Accepted", "POST 200 OK", "POST 200 OK", "DELETE 405 Method Not Allowed"}
	if !slices.Equal(transport.seen, want) {
		t.Errorf("requests: %q, want %q", transport.seen, want)
	}
}

// bearerVia sends each request with bearer to h in process (viaHandler), and records its method and status.
type bearerVia struct {
	bearer string
	h      http.Handler
	seen   []string
}

func (b *bearerVia) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.bearer)
	res, err := viaHandler{b.h}.RoundTrip(r)
	if err == nil {
		b.seen = append(b.seen, r.Method+" "+res.Status)
	}
	return res, err
}
