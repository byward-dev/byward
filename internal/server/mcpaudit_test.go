package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

// auditedCall is one MCP request through a, by the user tid:oid with client claude-code: its
// status, the proxy's log records for it, and the jti of the assertion the upstream got ("" when
// it got none).
type auditedCall struct {
	status  int
	records []map[string]any
	jti     string
}

// sendAudited sends body with header to a's MCP endpoint, with ctx, and returns what it logged.
func (a asserting) sendAudited(t *testing.T, ctx context.Context, body string, header http.Header) auditedCall {
	t.Helper()
	before := len(a.up.Requests())
	now := time.Now()
	tok, err := a.sealer.Seal(token.Access, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(body))
	r.Header = mcpHeader(tok)
	for k, v := range header {
		r.Header[k] = v
	}
	from := a.logs.Len()
	rec := httptest.NewRecorder()
	a.public.ServeHTTP(rec, r)
	got := auditedCall{status: rec.Code, records: logsink.Records[map[string]any](t, a.logs.String()[from:])}
	if reqs := a.up.Requests(); len(reqs) > before {
		got.jti = assertionJTI(t, reqs[len(reqs)-1].Header.Get("Authorization"))
	}
	return got
}

// assertionJTI is the jti claim of the assertion in an Authorization value, read as an upstream
// would after verifying it.
func assertionJTI(t *testing.T, authorization string) string {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("the upstream got no assertion: %q", authorization)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ JTI string }
	if err != nil || json.Unmarshal(payload, &c) != nil || c.JTI == "" {
		t.Fatalf("assertion payload %q: %v", payload, err)
	}
	return c.JTI
}

// handled is the call's mcp_request_handled records.
func (c auditedCall) handled() []map[string]any {
	var out []map[string]any
	for _, r := range c.records {
		if r["event"] == audit.MCPRequestHandled {
			out = append(out, r)
		}
	}
	return out
}

// requestID is the request line's request_id.
func (c auditedCall) requestID(t *testing.T) any {
	t.Helper()
	for _, r := range c.records {
		if r["msg"] == "request" {
			return r["request_id"]
		}
	}
	t.Fatalf("no request line in %v", c.records)
	return nil
}

const toolCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"météo","arguments":{}}}`

// Every MCP request Guard admits is audited once, when it ends, whatever the HTTP upstream answered
// or the proxy did: who sent it, what its headers claim, the jti of the assertion the upstream got,
// and the status the client got (#773).
func TestEveryAdmittedRequestToAnHTTPUpstreamIsAuditedOnceWithItsUserAndAssertion(t *testing.T) {
	a := newAssertingLogged(t, "json", "BYWARD_UPSTREAM_HEADER_TIMEOUT=1s")
	header := http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {"=?base64?bcOpdMOpbw==?="}}
	for _, tc := range []struct {
		name     string
		upstream http.HandlerFunc // nil echoes
		gone     bool             // the client goes away while the upstream holds the request
		status   int
		outcome  string
	}{
		{name: "relayed", status: http.StatusOK, outcome: audit.Success},
		{name: "the upstream fails", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }, status: http.StatusBadGateway, outcome: audit.Failure},
		{name: "the upstream refuses the proxy", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, status: http.StatusOK, outcome: audit.Success},
		{name: "the upstream does not answer in time", upstream: func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}, status: http.StatusOK, outcome: audit.Success},
		// Not the request's failure, as the request line logs none (docs/reference/observability.md).
		{name: "the client goes away", gone: true, status: 499, outcome: audit.Success},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.up.Handler = tc.upstream
			if tc.gone {
				a.up.Handler = func(_ http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }
			}
			got := a.sendAudited(t, ctx, toolCall, header)
			events := got.handled()
			if got.status != tc.status || len(events) != 1 {
				t.Fatalf("status %d, want %d; want one mcp_request_handled, got %v", got.status, tc.status, got.records)
			}
			want := map[string]any{"log.type": "audit", "event": audit.MCPRequestHandled, "outcome": tc.outcome, "status": float64(tc.status),
				"user_key": "tid:oid", "client_id": "claude-code", "principal_type": "user", "grant_id": "g1", "idp": "entra",
				"mcp_method": "tools/call", "mcp_name": "météo", "assertion_id": got.jti, "request_id": got.requestID(t)}
			for k, v := range want {
				if events[0][k] != v {
					t.Errorf("%s = %v, want %v; record %v", k, events[0][k], v, events[0])
				}
			}
			if _, ok := events[0]["duration_ms"].(float64); !ok || got.jti == "" {
				t.Errorf("duration_ms %v, jti %q", events[0]["duration_ms"], got.jti)
			}
		})
	}
}

// No body is read for the record: a tool's arguments, a secret among them, reach no log line, nor
// does the upstream's result (#773).
func TestTheAuditRecordShowsNoArgumentOrResultOfATool(t *testing.T) {
	a := newAssertingLogged(t, "json")
	const marker, secret = "ARGUMENT-MARKER-7f3", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"` + marker + `","key":"` + secret + `"}}}`
	got := a.sendAudited(t, context.Background(), body, http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {"search"}})
	if len(got.handled()) != 1 {
		t.Fatalf("want one mcp_request_handled: %v", got.records)
	}
	if logs := a.logs.String(); strings.Contains(logs, marker) || strings.Contains(logs, secret) || strings.Contains(logs, "ghp_") {
		t.Fatalf("an argument reached the log:\n%s", logs)
	}
}

// BYWARD_AUDIT_MCP_METHODS: all records every request, one without Mcp-Method too; a list records
// its methods only, compared exactly; none records nothing, so the request logs only its request
// line, as before the event.
func TestTheAuditedMethodsAreTheOnesTheSettingNames(t *testing.T) {
	for _, tc := range []struct {
		setting  string
		method   string // the Mcp-Method header; "" sends none
		recorded bool
	}{
		{"all", "tools/call", true},
		{"all", "", true},
		{"tools/call,prompts/get", "tools/call", true},
		{"tools/call,prompts/get", "prompts/get", true},
		{"tools/call,prompts/get", "tools/list", false},
		{"tools/call,prompts/get", "Tools/Call", false},
		{"tools/call,prompts/get", "", false},
		{"none", "tools/call", false},
	} {
		t.Run(tc.setting+" "+tc.method, func(t *testing.T) {
			a := newAssertingLogged(t, "json", "BYWARD_AUDIT_MCP_METHODS="+tc.setting)
			header := http.Header{}
			if tc.method != "" {
				header.Set("Mcp-Method", tc.method)
			}
			got := a.sendAudited(t, context.Background(), `{"jsonrpc":"2.0","id":1,"method":"ping"}`, header)
			if n := len(got.handled()); (n == 1) != tc.recorded || n > 1 {
				t.Fatalf("%d records, want recorded %v: %v", n, tc.recorded, got.records)
			}
			if !tc.recorded && len(got.records) != 1 {
				t.Fatalf("want only the request line: %v", got.records)
			}
			if tc.recorded && tc.method == "" {
				if _, ok := got.handled()[0]["mcp_method"]; ok {
					t.Fatalf("mcp_method without the header: %v", got.handled()[0])
				}
			}
		})
	}
}

// A request Guard refuses is audited as before, as access_token_rejected, and never also as handled.
func TestARefusedTokenIsAuditedOnlyAsRejected(t *testing.T) {
	a := newAssertingLogged(t, "json")
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(toolCall))
	r.Header = mcpHeader("not-a-proxy-token")
	r.Header.Set("Mcp-Method", "tools/call")
	from := a.logs.Len() // after the startup events
	rec := httptest.NewRecorder()
	a.public.ServeHTTP(rec, r)
	var events []any
	for _, l := range logsink.Records[map[string]any](t, a.logs.String()[from:]) {
		if l["event"] != nil {
			events = append(events, l["event"])
		}
	}
	if rec.Code != http.StatusUnauthorized || len(events) != 1 || events[0] != audit.AccessTokenRejected {
		t.Fatalf("status %d, events %v", rec.Code, events)
	}
}

// Mcp-Name is shown as the record's mcp_name for the methods it names something in: decoded, a
// resource's URI without what can carry a secret, and a secret-shaped name redacted (#773).
func TestTheRecordShowsMcpNameDecodedAndScrubbed(t *testing.T) {
	a := newAssertingLogged(t, "json")
	sentinel := func(s string) string { return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?=" }
	for name, tc := range map[string]struct {
		method, header string
		want           any // nil: no mcp_name
	}{
		"a tool":                                {"tools/call", "search", "search"},
		"a prompt in the Base64 form":           {"prompts/get", sentinel("résumé"), "résumé"},
		"a resource with user, query, fragment": {"resources/read", sentinel("https://ann:pw@files.example/r/a.csv?sig=s3cr3t#p"), "https://files.example/r/a.csv"},
		"a resource that is no URL":             {"resources/read", "notes", nil},
		"a name that does not decode":           {"tools/call", "=?base64?!!?=", nil},
		"a name for a method that has none":     {"tools/list", "search", nil},
		"a JWT as a tool's name":                {"tools/call", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "[REDACTED]"},
	} {
		t.Run(name, func(t *testing.T) {
			got := a.sendAudited(t, context.Background(), toolCall, http.Header{"Mcp-Method": {tc.method}, "Mcp-Name": {tc.header}})
			events := got.handled()
			if len(events) != 1 || events[0]["mcp_name"] != tc.want {
				t.Fatalf("mcp_name %v, want %v: %v", events, tc.want, got.records)
			}
			if strings.Contains(a.logs.String(), "s3cr3t") || strings.Contains(a.logs.String(), ":pw@") {
				t.Fatalf("a URI's secret reached the log:\n%s", a.logs.String())
			}
		})
	}
}
