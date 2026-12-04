//go:build linux || darwin

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/testutil/logsink"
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
			var handled []map[string]any
			for _, raw := range logsink.Records[json.RawMessage](t, logs.String()) {
				var r map[string]any
				if json.Unmarshal(raw, &r) == nil && r["event"] == audit.MCPRequestHandled {
					handled = append(handled, r)
				}
			}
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
