package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// ADR-0025's answer shapes for a refusal decided before relaying; each is marked as byward's own, so
// a sender that asked (answer.WatchProxyAnswer), such as the gateway's era probe, reads nothing of
// the upstream's in it (#1205).
func TestAnswerFollowsTheRefusalShapes(t *testing.T) {
	const msg = "This tool needs an administrator to grant access; ask your operator."
	data := map[string]string{"downstream": "consent_required"}
	cases := []struct {
		name, method, body string
		wantStatus         int
		wantBody           string // a substring; "" means empty
	}{
		{"tools/call: a tool error the model can read", "POST", toolsCall, 200,
			`{"id":7,"jsonrpc":"2.0","result":{"content":[{"text":"` + msg + `","type":"text"}],"isError":true,"resultType":"complete"}}`},
		{"another method: JSON-RPC error with data", "POST", `{"jsonrpc":"2.0","id":"a-1","method":"tools/list"}`, 200,
			`{"error":{"code":-32603,"data":{"downstream":"consent_required"},"message":"` + msg + `"},"id":"a-1","jsonrpc":"2.0"}`},
		{"notification: accepted", "POST", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202, ""},
		{"GET: no stream offered", "GET", ``, 405, ""},
		{"not JSON-RPC: id unknown, the fallback status", "POST", `hello`, 503, msg},
		{"over the capture limit: id unknown, the fallback status", "POST", overCapture, 503, msg},
		{"over the capture limit, its readable part a whole request: id unknown, the fallback status", "POST", padded, 503, msg},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			ctx, byward := answer.WatchProxyAnswer(t.Context())
			ctx, failure := answer.WatchFailure(ctx)
			Answer(w, httptest.NewRequestWithContext(ctx, c.method, "/mcp", strings.NewReader(c.body)), msg, data, http.StatusServiceUnavailable, answer.FailedDownstreamToken)
			if failure() != "downstream_token_refused" {
				t.Errorf("failed as %q, want the reason given", failure())
			}
			if !byward() {
				t.Error("the answer is not marked as byward's own")
			}
			if w.Code != c.wantStatus {
				t.Fatalf("status %d, want %d (body %q)", w.Code, c.wantStatus, w.Body)
			}
			if c.wantBody == "" && w.Body.Len() != 0 {
				t.Fatalf("body %q, want empty", w.Body)
			}
			if !strings.Contains(w.Body.String(), c.wantBody) {
				t.Fatalf("body %q, want %q", w.Body, c.wantBody)
			}
			if c.wantStatus == 200 && (!json.Valid(w.Body.Bytes()) || w.Header().Get("Content-Type") != "application/json") {
				t.Fatalf("Content-Type %q, body %s; want JSON", w.Header().Get("Content-Type"), w.Body)
			}
			if c.method != "POST" && w.Header().Get("Allow") != "POST" {
				t.Fatalf("Allow %q, want POST", w.Header().Get("Allow"))
			}
		})
	}
}
