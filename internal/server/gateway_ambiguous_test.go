package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
)

// #1299, ADR-0036 §4, through a whole sign-in: a 2025-11-25 client whose rules allow one item gives
// its name beside another's, under the same key or the key in another case. The call is refused, and the
// 2025-11-25 upstream never gets it; the same call with the name alone does reach it.
func TestALegacyClientCannotNameASecondItemBesideThePermittedOne(t *testing.T) {
	rule := func(name string) []any {
		return []any{map[string]any{"callers": []string{"readers"}, "allow": []string{name}}}
	}
	opts := permissionOptions(readers)
	opts.keys = map[string]map[string]any{"a": {"tools": rule("x"), "prompts": rule("x"), "resources": rule("file:///x")}}
	e := severalServerWith(t, opts)
	up := &fakelegacy.Upstream{Tool: "x"}
	e.ups[resourceA].Handler = up.ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	calls := func(method string) (n int) {
		up.Lock()
		defer up.Unlock()
		for _, b := range up.Bodies {
			if strings.Contains(b, `"`+method+`"`) {
				n++
			}
		}
		return n
	}
	for i, c := range []struct{ method, key, allowed, hidden string }{
		{"tools/call", "name", "a_x", "z"},
		{"prompts/get", "name", "a_x", "z"},
		{"resources/read", "uri", "a+file:///x", "file:///z"},
	} {
		for j, second := range []string{c.key, strings.ToUpper(c.key)} {
			t.Run(c.method+" "+c.key+" and "+second, func(t *testing.T) {
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%q:%q,%q:%q}}`, 10*i+j+1, c.method, second, c.hidden, c.key, c.allowed)
				before := calls(c.method)
				if w := legacyRPC(t, e.public, gatewayResource, access, sid, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32600") {
					t.Errorf("%d %s, want 400 and -32600", w.Code, w.Body)
				}
				if n := calls(c.method) - before; n != 0 {
					t.Errorf("the upstream got %d of the calls, want none", n)
				}
			})
		}
	}
	// Each refusal's audit record names the method and the permitted item, as byward read them.
	var named []string
	for _, r := range auditRecords(t, e.logs.String(), audit.MCPRequestHandled) {
		if r["status"] == float64(http.StatusBadRequest) {
			named = append(named, fmt.Sprint(r["mcp_method"], " ", r["mcp_name"], " ", r["outcome"]))
		}
	}
	if want := []string{"tools/call a_x failure", "tools/call a_x failure", "prompts/get a_x failure", "prompts/get a_x failure", "resources/read a+file:///x failure", "resources/read a+file:///x failure"}; !slices.Equal(named, want) {
		t.Errorf("the refusals are audited as %q, want %q", named, want)
	}
	// Alone, the permitted item is served, by the rule that allows it and no other item.
	for i, c := range []struct{ method, params, rule string }{
		{"tools/call", `"name":"a_x"`, "a.tools[0]"},
		{"prompts/get", `"name":"a_x"`, "a.prompts[0]"},
		{"resources/read", `"uri":"a+file:///x"`, "a.resources[0]"},
	} {
		before := calls(c.method)
		w := legacyRPC(t, e.public, gatewayResource, access, sid, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s}}`, 100+i, c.method, c.params))
		if n := calls(c.method) - before; w.Code != http.StatusOK || n != 1 {
			t.Errorf("the permitted item alone: %s: %d %s, and %d calls at the upstream; want it called once", c.method, w.Code, w.Body, n)
		}
		records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
		if got := records[len(records)-1]["permission_rule"]; got != c.rule {
			t.Errorf("%s is audited under rule %v, want %s", c.method, got, c.rule)
		}
	}
}

// The go-sdk client (pinned in go.mod), speaking 2025-11-25 and answering sampling, roots and form
// elicitations, runs no handler for an upstream's request that byward could read as a form elicitation
// and the client as another: the upstream gets -32600, and the refusal is audited as ambiguous. It
// connects as TestTheGoSDKSpeaking20251125UsesAGatewayResource does (a second copy).
func TestTheGoSDKClientIsNeverSentAnUpstreamsRequestGivenTwoWays(t *testing.T) {
	for _, c := range []struct{ name, ask string }{
		{"sampling", `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","Method":"elicitation/create","params":{"messages":[],"maxTokens":10,"message":"m"}}`},
		{"roots", `{"jsonrpc":"2.0","id":7,"method":"roots/list","Method":"elicitation/create","params":{}}`},
		{"URL mode", `{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{"mode":"url","Mode":"form","message":"m","elicitationId":"e","url":"https://up.example/"}}`},
		{"the method twice", `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","method":"elicitation/create","params":{"messages":[],"maxTokens":10,"message":"m"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			up := &fakelegacy.Upstream{Ask: "elicitation/create", AskID: "7", RawAsk: c.ask}
			e.ups[resourceA].Handler = up.ServeHTTP
			access, _ := e.tokenFor(gatewayResource)
			srv := httptest.NewTLSServer(e.public)
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			handled := make(chan string, 4)
			client := mcp.NewClient(&mcp.Implementation{Name: "go-sdk-legacy", Version: "1.0.0"}, &mcp.ClientOptions{
				CreateMessageHandler: func(context.Context, *mcp.CreateMessageRequest) (*mcp.CreateMessageResult, error) { //nolint:staticcheck // deprecated in 2026-07-28, and what a 2025-11-25 client has
					handled <- "sampling"
					return &mcp.CreateMessageResult{Model: "m", Role: "assistant", Content: &mcp.TextContent{Text: "client-canary"}}, nil //nolint:staticcheck // deprecated in 2026-07-28, and what a 2025-11-25 client has
				},
				ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					handled <- "elicitation in mode " + r.Params.Mode
					return &mcp.ElicitResult{Action: "accept"}, nil
				},
			})
			client.AddRoots(&mcp.Root{URI: "file:///client-canary", Name: "home"}) //nolint:staticcheck // deprecated in 2026-07-28, and what a 2025-11-25 client has
			session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: gatewayResource, HTTPClient: &http.Client{Transport: &bearerOver{bearer: access, srv: srv}}, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: gateway.LegacyVersion})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer func() { _ = session.Close() }()
			if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "a_x", Arguments: map[string]any{}}); err != nil {
				t.Fatalf("tools/call: %v", err)
			}
			select {
			case h := <-handled:
				t.Errorf("the client ran its handler for %s", h)
			default:
			}
			got := up.Answered()
			if len(got) != 1 || !strings.Contains(got[0], `"code":-32600`) || strings.Contains(got[0], "client-canary") {
				t.Errorf("the upstream got %q, want one answer, byward's -32600", got)
			}
			var reasons []any
			for _, r := range auditRecords(t, e.logs.String(), audit.UpstreamRequestRefused) {
				reasons = append(reasons, r["reason"])
				if r["user_key"] == nil || r["remote_ip"] == nil {
					t.Errorf("the refusal's record %v names no user or address, want the call's", r)
				}
				if m, ok := r["mcp_method"]; ok {
					t.Errorf("the refusal's record names method %v, want none", m)
				}
			}
			if !slices.Equal(reasons, []any{"ambiguous"}) {
				t.Errorf("audited %v, want one refusal, ambiguous", reasons)
			}
			if want := `byward_gateway_upstream_request_refused_total{reason="ambiguous",resource="g",upstream="a"} 1`; !strings.Contains(internalMetrics(t, e.internal), want) {
				t.Errorf("no metric line %s", want)
			}
		})
	}
}
