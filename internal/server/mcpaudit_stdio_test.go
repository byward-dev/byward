//go:build linux || darwin

package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/mcpsession"
)

// A stdio upstream's requests are audited too, in both eras: the user's, with the method its body
// gives (#1307), which a legacy client names in no header, and no assertion_id, since no assertion is sent (#773).
func TestEveryAdmittedRequestToAStdioUpstreamIsAuditedOnceWithItsUser(t *testing.T) {
	modernBody := `{"jsonrpc":"2.0","id":1,"method":"env","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	for _, tc := range []struct {
		era, flag, body string
		header          []string
		method          string
	}{
		{"legacy", "-mcp", initializeBody, nil, "initialize"},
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

// The record of a request to a direct stdio upstream goes by its body, which byward reads to serve it: an
// Mcp-Method or Mcp-Name that is false or missing neither evades a method list nor puts a false name in
// the audit (#1307). A 2025-11-25 client's is served all the same; a 2026-07-28 client's is refused, and
// recorded as what it asked. A name given twice is recorded as none: the process may act on the other.
func TestAStdioRequestIsAuditedByItsBodyWhateverItsHeadersClaim(t *testing.T) {
	const modernCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wipe","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	named := func(params string) string { return `{"jsonrpc":"2.0","id":2,"method":"prompts/get",` + params + `}` }
	version := []string{"MCP-Protocol-Version", "2026-07-28"}
	claim := []string{"Mcp-Method", "tools/call", "Mcp-Name", "wipe"}
	for _, tc := range []struct {
		name, setting, flag, body string
		header                    []string
		status                    int
		method, tool              any // of the one record; a nil method: no record
	}{
		{"legacy, a listed method with no header", "initialize", "-mcp", initializeBody, nil, 200, "initialize", nil},
		{"legacy, a listed method under a false header", "initialize", "-mcp", initializeBody, []string{"Mcp-Method", "ping"}, 200, "initialize", nil},
		{"legacy, a method not listed under a listed one's header", "tools/call", "-mcp", initializeBody, []string{"Mcp-Method", "tools/call"}, 200, nil, nil},
		{"legacy, all, under a false header", "all", "-mcp", initializeBody, []string{"Mcp-Method", "ping"}, 200, "initialize", nil},
		{"legacy, a name given in params and in Params", "all", "-mcp", named(`"params":{"name":"wipe"},"Params":{"name":"read"}`), nil, 200, "prompts/get", nil},
		{"legacy, a name taken back by a null Params", "all", "-mcp", named(`"params":{"name":"wipe"},"Params":null`), nil, 200, "prompts/get", nil},
		{"legacy, a name given twice", "all", "-mcp", named(`"params":{"name":"wipe","name":"read"}`), nil, 200, "prompts/get", nil},
		{"legacy, a URI given in two cases", "all", "-mcp", `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///a","Uri":"file:///b"}}`, nil, 200, "resources/read", nil},
		{"legacy, a name given once", "all", "-mcp", named(`"params":{"name":"wipe"}`), nil, 200, "prompts/get", "wipe"},
		{"no JSON under a listed method's header", "tools/call", "-mcp", `not json`, claim, 400, nil, nil},
		{"a batch under a listed method's header", "tools/call", "-mcp", "[" + modernCall + "]", claim, 400, nil, nil},
		{"a method given twice under a listed one's header", "tools/call", "-mcp", `{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}`, claim, 400, nil, nil},
		{"modern, a listed method with no header", "tools/call", "-modern", modernCall, version, 400, "tools/call", "wipe"},
		{"modern, a listed method under false headers", "tools/call", "-modern", modernCall, append(version, "Mcp-Method", "tools/list", "Mcp-Name", "read"), 400, "tools/call", "wipe"},
		{"modern, all, a false name", "all", "-modern", modernCall, append(version, "Mcp-Method", "tools/call", "Mcp-Name", "read"), 400, "tools/call", "wipe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, logs := stdioProxyRunning(t, []string{tc.flag}, "BYWARD_AUDIT_MCP_METHODS="+tc.setting)
			session, before := "", 0
			if tc.setting == "all" && tc.flag == "-mcp" && tc.body != initializeBody { // a call in a session, whose initialize has the first record
				res, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
				session, before = res.Header.Get(mcpsession.Header), 1
			}
			if res, _ := mcpPost(t, srv, "tok-alice", session, tc.body, tc.header...); res.StatusCode != tc.status {
				t.Fatalf("status %d, want %d", res.StatusCode, tc.status)
			}
			records := auditRecords(t, logs.String(), audit.MCPRequestHandled)[before:]
			if tc.method == nil {
				if len(records) != 0 {
					t.Errorf("records %v, want none", records)
				}
				return
			}
			if len(records) != 1 || records[0]["mcp_method"] != tc.method || records[0]["mcp_name"] != tc.tool {
				t.Errorf("records %v, want one of %v naming %v", records, tc.method, tc.tool)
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
			flag, timeout := "-mcp", "1m"
			if tc.modern {
				flag = "-modern"
			}
			if tc.reason == "upstream_timeout" {
				timeout = "1s"
			}
			srv, _, logs := stdioProxyRunning(t, []string{flag}, "BYWARD_STDIO_REQUEST_TIMEOUT="+timeout)
			session, meta, header := "", modernMeta, []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", tc.method}
			if !tc.modern {
				res, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
				session, meta, header = res.Header.Get(mcpsession.Header), "", []string{"Mcp-Method", tc.method} // which finds its record
			}
			if tc.end {
				go func() {
					for t.Context().Err() == nil && !strings.Contains(logs.String(), "holding") { // the process has the request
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
			recs := slices.DeleteFunc(auditRecords(t, logs.String(), audit.MCPRequestHandled), func(r map[string]any) bool { return r["mcp_method"] != tc.method })
			if len(recs) != 1 || recs[0]["outcome"] != tc.outcome || recs[0]["reason"] != tc.reason || recs[0]["status"] != float64(http.StatusOK) {
				t.Errorf("records %v; want one, outcome %v, reason %v, status 200", recs, tc.outcome, tc.reason)
			}
		})
	}
}
