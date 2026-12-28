package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
)

// A call answered that its upstream is unavailable is audited as a failure with the reason
// upstream_unavailable, though its status is 200 (#1252): one whose upstream fails it, and one to an
// upstream already left out of the caller's list, which is sent nowhere. The record keeps where the
// call was routed. A call its upstream answers stays a success with no reason.
func TestACallToAnUnavailableUpstreamIsAuditedAsAFailure(t *testing.T) {
	for _, c := range []struct{ list, method, asked, field, own string }{
		{"tools/list", "tools/call", "b_y", "mcp_tool", "y"},
		{"prompts/list", "prompts/get", "b_y", "mcp_prompt", "y"},
		{"resources/list", "resources/read", "b+file:///y", "mcp_resource", "file:///y"},
	} {
		t.Run(c.method, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, c.list, "")) // b's last good list
			for _, step := range []struct {
				name            string
				before          func()
				outcome, reason any
				sent            int // the calls b has got by then
			}{
				{"answered", func() {}, audit.Success, nil, 1},
				{"failed by its upstream", func() { e.down[resourceB].Store(true) }, audit.Failure, "upstream_unavailable", 2},
				{"to a left-out upstream", func() { readAnswer(t, e.modern(access, c.list, "")) }, audit.Failure, "upstream_unavailable", 2},
			} {
				step.before()
				seen := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
				if w := e.modern(access, c.method, c.asked); w.Code != http.StatusOK {
					t.Fatalf("%s: answered %d %s, want 200", step.name, w.Code, w.Body)
				}
				if n := len(methodRequests(e.ups[resourceB], c.method)); n != step.sent {
					t.Fatalf("%s: b has got %d calls, want %d", step.name, n, step.sent)
				}
				recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[seen:]
				if len(recs) != 1 {
					t.Fatalf("%s: %d records, want 1: %v", step.name, len(recs), recs)
				}
				if r := recs[0]; r["outcome"] != step.outcome || r["reason"] != step.reason || r["status"] != float64(http.StatusOK) ||
					r["upstream"] != "b" || r[c.field] != c.own || r["mcp_name"] != c.asked {
					t.Errorf("%s: record %v; want outcome %v, reason %v, status 200, upstream b, %s %s", step.name, r, step.outcome, step.reason, c.field, c.own)
				}
			}
		})
	}
}

// A call whose client goes away while its upstream works on it is no failure of the upstream's: its
// record is a success with no reason, as any request its client ends is (auditRequests).
func TestACallItsClientGaveUpOnIsNotAuditedAsItsUpstreamsFailure(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	ctx, giveUp := context.WithCancel(context.Background())
	defer giveUp()
	e.ups[resourceB].Handler = func(_ http.ResponseWriter, r *http.Request) { giveUp(); <-r.Context().Done() }
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, gatewayResource, strings.NewReader(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"b_y","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"`+gateway.Version+`"}}}`))
	r.Header = mcpHeader(access)
	r.Header.Set("MCP-Protocol-Version", gateway.Version)
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", "b_y")
	e.public.ServeHTTP(httptest.NewRecorder(), r)
	recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if last := recs[len(recs)-1]; last["mcp_tool"] != "y" || last["outcome"] != audit.Success || last["reason"] != nil {
		t.Errorf("record %v, want b's y, a success with no reason", last)
	}
}
