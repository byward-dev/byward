package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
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
				sent            int  // the calls b has got by then
				reached         bool // this call is one of them
			}{
				{"answered", func() {}, audit.Success, nil, 1, true},
				{"failed by its upstream", func() { e.down[resourceB].Store(true) }, audit.Failure, "upstream_unavailable", 2, true},
				{"to a left-out upstream", func() { readAnswer(t, e.modern(access, c.list, "")) }, audit.Failure, "upstream_unavailable", 2, false},
			} {
				step.before()
				seen := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
				w := e.modern(access, c.method, c.asked)
				if told := strings.Contains(w.Body.String(), "The upstream b is temporarily unavailable"); w.Code != http.StatusOK || told != (step.reason != nil) {
					t.Fatalf("%s: answered %d %s, want 200, and that b is unavailable only when it is", step.name, w.Code, w.Body)
				}
				if n := len(methodRequests(e.ups[resourceB], c.method)); n != step.sent {
					t.Fatalf("%s: b has got %d calls, want %d", step.name, n, step.sent)
				}
				recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[seen:]
				if len(recs) != 1 {
					t.Fatalf("%s: %d records, want 1: %v", step.name, len(recs), recs)
				}
				if asserted := recs[0]["assertion_id"] != nil; asserted != step.reached {
					t.Errorf("%s: record %v; want an assertion_id only for a call that was sent", step.name, recs[0])
				}
				if r := recs[0]; r["outcome"] != step.outcome || r["reason"] != step.reason || r["status"] != float64(http.StatusOK) ||
					r["upstream"] != "b" || r[c.field] != c.own || r["mcp_name"] != c.asked {
					t.Errorf("%s: record %v; want outcome %v, reason %v, status 200, upstream b, %s %s, mcp_name %s", step.name, r, step.outcome, step.reason, c.field, c.own, c.asked)
				}
			}
		})
	}
}

// A call its upstream answers with a JSON-RPC error and HTTP 400, as MCP 2026-07-28 has it send some
// errors, is audited as a failure for that status, with no reason: the upstream is not unavailable
// (#1366). The client gets the error as the upstream sent it. A 400 with anything else is an outage.
func TestAnUpstreamsErrorWithHTTP400IsNotAuditedAsItsUnavailability(t *testing.T) {
	for _, c := range []struct {
		name, body string
		status     int
		reason     any
		told       string
	}{
		{"a JSON-RPC error", `{"jsonrpc":"2.0","id":1,"error":{"code":-32021,"message":"needs elicitation"}}`, http.StatusBadRequest, nil, `"code":-32021,"message":"needs elicitation"`},
		{"no JSON-RPC answer", `bad request`, http.StatusOK, "upstream_unavailable", "The upstream b is temporarily unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			e.ups[resourceB].Handler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(c.body))
			}
			w := e.modern(access, "tools/call", "b_y")
			if w.Code != c.status || !strings.Contains(w.Body.String(), c.told) {
				t.Errorf("answered %d %s, want %d and %s", w.Code, w.Body, c.status, c.told)
			}
			recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
			if last := recs[len(recs)-1]; last["outcome"] != audit.Failure || last["reason"] != c.reason || last["status"] != float64(c.status) || last["upstream"] != "b" || last["mcp_tool"] != "y" {
				t.Errorf("record %v, want b's y, a failure with reason %v and status %d", last, c.reason, c.status)
			}
		})
	}
}

// A call that its client, or the proxy's shutdown, ends while its upstream works on it is no failure
// of the upstream's: its record is a success with no reason, as any request so ended is
// (auditRequests).
func TestACallEndedBeforeItsUpstreamAnswersIsNotAuditedAsItsUpstreamsFailure(t *testing.T) {
	for _, ending := range lifecycle.ContextEndings {
		t.Run(ending.Ending.String(), func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			ctx, end := ending.Start(context.Background())
			defer end()
			e.ups[resourceB].Handler = func(_ http.ResponseWriter, r *http.Request) { end(); <-r.Context().Done() }
			public := e.public
			e.public = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { public.ServeHTTP(w, r.WithContext(ctx)) })
			e.modern(access, "tools/call", "b_y")
			if n := len(methodRequests(e.ups[resourceB], "tools/call")); n != 1 {
				t.Fatalf("b got %d calls, want the one that was ended", n)
			}
			recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
			if last := recs[len(recs)-1]; last["upstream"] != "b" || last["mcp_tool"] != "y" || last["outcome"] != audit.Success || last["reason"] != nil {
				t.Errorf("record %v, want b's y, a success with no reason", last)
			}
		})
	}
}
