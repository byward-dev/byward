//go:build linux || darwin

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/mcpsession"
)

// A stdio upstream's requests are audited too, in both eras: the user's, with the method its header
// claims, and no assertion_id, since no assertion is sent (#773).
func TestEveryAdmittedRequestToAStdioUpstreamIsAuditedOnceWithItsUser(t *testing.T) {
	modernBody := `{"jsonrpc":"2.0","id":1,"method":"env","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	for _, tc := range []struct {
		era, flag, body string
		header          []string
		method          any // nil: no mcp_method
	}{
		{"legacy", "-mcp", initializeBody, nil, nil},
		{"modern", "-modern", modernBody, []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "env"}, "env"},
	} {
		t.Run(tc.era, func(t *testing.T) {
			srv, _, logs := stdioProxyRunning(t, []string{tc.flag})
			res, _ := mcpPost(t, srv, "tok-alice", "", tc.body, tc.header...)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status %d", res.StatusCode)
			}
			handled := auditRecords(t, logs.String(), audit.MCPRequestHandled)
			if len(handled) != 1 {
				t.Fatalf("want one mcp_request_handled:\n%s", logs.String())
			}
			e := handled[0]
			if e["user_key"] != "tid:alice" || e["status"] != float64(http.StatusOK) || e["outcome"] != audit.Success || e["mcp_method"] != tc.method {
				t.Errorf("record %v", e)
			}
			if _, ok := e["assertion_id"]; ok {
				t.Errorf("assertion_id with no assertion sent: %v", e)
			}
		})
	}
}

// A request to a stdio upstream in direct mode that byward answers in its process's place is a failure
// with why, over its 200 (#1261), in either era: the process did not answer in time, or exited. One a
// client's own DELETE of its session ends is no failure of the upstream's.
func TestARequestAStdioUpstreamFailsIsAuditedAsAFailureWithWhy(t *testing.T) {
	body := func(method, meta string) string {
		return `{"jsonrpc":"2.0","id":5,"method":"` + method + `","params":{` + meta + `}}`
	}
	const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	for _, tc := range []struct {
		name, method string
		modern, end  bool // end: the client ends its session while the request waits
		outcome      string
		reason       any
	}{
		{name: "a 2025-11-25 request never answered", method: "hold", outcome: audit.Failure, reason: "upstream_timeout"},
		{name: "a 2025-11-25 request whose process exited", method: "crash", outcome: audit.Failure, reason: "upstream_exited"},
		{name: "a 2025-11-25 request its client's DELETE ended", method: "hold", end: true, outcome: audit.Success},
		{name: "a 2026-07-28 request never answered", method: "hold", modern: true, outcome: audit.Failure, reason: "upstream_timeout"},
		{name: "a 2026-07-28 request whose process exited", method: "crash", modern: true, outcome: audit.Failure, reason: "upstream_exited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flag, timeout := "-mcp", "1s"
			if tc.modern {
				flag = "-modern"
			}
			if tc.end {
				timeout = "1m"
			}
			srv, _, logs := stdioProxyRunning(t, []string{flag}, "BYWARD_STDIO_REQUEST_TIMEOUT="+timeout)
			session, meta, header := "", modernMeta, []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", tc.method}
			if !tc.modern {
				res, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
				session, meta, header = res.Header.Get(mcpsession.Header), "", nil
			}
			if tc.end {
				go func() {
					for !strings.Contains(logs.String(), "holding") { // the process has the request
						time.Sleep(5 * time.Millisecond)
					}
					r := mcpRequest(context.Background(), srv, "tok-alice", "")
					r.Method = http.MethodDelete
					r.Header.Set(mcpsession.Header, session)
					if res, err := http.DefaultClient.Do(r); err == nil {
						_ = res.Body.Close()
					}
				}()
			}
			res, events := mcpPost(t, srv, "tok-alice", session, body(tc.method, meta), header...)
			if res.StatusCode != http.StatusOK || len(events) != 1 || !strings.Contains(events[0], "-32603") {
				t.Fatalf("answered %d %q, want 200 with byward's own -32603", res.StatusCode, events)
			}
			var waited map[string]any // the longest-running record: the request's, not initialize's or DELETE's
			for _, r := range auditRecords(t, logs.String(), audit.MCPRequestHandled) {
				if r["reason"] != nil || waited == nil || waited["reason"] == nil && r["duration_ms"].(float64) > waited["duration_ms"].(float64) {
					waited = r
				}
			}
			if waited["outcome"] != tc.outcome || waited["reason"] != tc.reason || waited["status"] != float64(http.StatusOK) {
				t.Errorf("record %v; want outcome %v, reason %v, status 200", waited, tc.outcome, tc.reason)
			}
		})
	}
}
