package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/shutdown"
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
				if asserted := recs[0]["assertion_id"] != nil; asserted != (step.name != "to a left-out upstream") {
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

// A call that its client, or the proxy's shutdown, ends while its upstream works on it is no failure
// of the upstream's: its record is a success with no reason, as any request so ended is
// (auditRequests).
func TestACallEndedBeforeItsUpstreamAnswersIsNotAuditedAsItsUpstreamsFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		ends func(context.Context) (context.Context, func())
	}{
		{"its client goes away", func(ctx context.Context) (context.Context, func()) { return context.WithCancel(ctx) }},
		{"the proxy shuts down", shutdown.WithCancel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true})
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			ctx, end := tc.ends(context.Background())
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
