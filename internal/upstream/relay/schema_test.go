package relay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/mcpschema"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Every message the relay writes itself keeps to MCP's schema of each revision (#1362): the relay
// answers a client of either with the same bytes.
func TestEveryMessageTheRelayWritesKeepsToMCPsSchema(t *testing.T) {
	const list = `{"jsonrpc":"2.0","id":"a-1","method":"tools/list"}`
	sent := func(h func(t *testing.T) http.Handler, body string) func(*testing.T) string {
		return func(t *testing.T) string {
			w := httptest.NewRecorder()
			h(t).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
			return w.Body.String()
		}
	}
	answered := func(*testing.T) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			Answer(w, r, "refused here", map[string]string{"downstream": "consent_required"}, http.StatusServiceUnavailable, answer.FailedDownstreamToken)
		})
	}
	refused := func(t *testing.T) http.Handler { return refuse(t, http.StatusForbidden, "") }
	timedOut := func(body string) func(*testing.T) string {
		return func(t *testing.T) string {
			h, _, _ := stalled(t)
			return serveStalled(t, h, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))).Body.String()
		}
	}
	mcpschema.Table(t, ".", nil, nil, []mcpschema.Row{
		{Site: "Answer: JSONRPC", Method: "tools/call", Want: "refused here", Send: sent(answered, toolsCall)},
		{Site: "Answer: JSONRPC", Method: "tools/list", Want: "refused here", Send: sent(answered, list)},
		{Site: "synthesize: JSONRPC", Method: "tools/call", Want: "denied this request", Send: sent(refused, toolsCall)},
		{Site: "synthesize: JSONRPC", Method: "tools/list", Want: "denied this request", Send: sent(refused, list)},
		{Site: "answerTimeout: Timeout", Method: "tools/call", Want: "did not answer in time", Send: timedOut(toolsCall)},
		{Site: "answerTimeout: Timeout", Method: "tools/list", Want: "did not answer in time", Send: timedOut(list)},
	})
}
