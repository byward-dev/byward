package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// auditRecords are log's audit records of event, in order; log is a JSON log.
func auditRecords(t testing.TB, log, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range logsink.Records[map[string]any](t, log) {
		if r["event"] == event {
			out = append(out, r)
		}
	}
	return out
}

// awaitAuditRecord waits until log holds an audit record of event, such as one a background eviction
// writes, and returns the first.
func awaitAuditRecord(t *testing.T, log func() string, event string) map[string]any {
	t.Helper()
	var recs []map[string]any
	eventually(t, "a "+event+" audit record", func() bool { recs = auditRecords(t, log(), event); return len(recs) > 0 })
	return recs[0]
}

// auditedCall is one MCP request through a, by the user tid:oid with client claude-code: its
// status, the proxy's log for it, and the jti of the assertion the upstream got ("" when it got
// none).
type auditedCall struct {
	status int
	log    string
	jti    string
}

// handled is the call's mcp_request_handled records.
func (c auditedCall) handled(t *testing.T) []map[string]any {
	t.Helper()
	return auditRecords(t, c.log, audit.MCPRequestHandled)
}

// send sends body with header to a's MCP endpoint, with ctx and a proxy token for c, and returns
// the answer. asserting.call and sendAudited both send through it.
func (a asserting) send(t *testing.T, ctx context.Context, c token.Claims, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	now := time.Now()
	c.IssuedAt, c.ExpiresAt = now, now.Add(time.Hour)
	tok, err := a.sealer.Seal(token.Access, c)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(body))
	r.Header = mcpHeader("")
	for k, v := range header {
		r.Header[k] = v
	}
	r.Header.Set("Authorization", "Bearer "+tok) // after header, which cannot replace the token
	rec := httptest.NewRecorder()
	a.public.ServeHTTP(rec, r)
	return rec
}

// sendAudited is send by tid:oid with claude-code, returning what a, logging JSON, logged for it.
func (a asserting) sendAudited(t *testing.T, ctx context.Context, body string, header http.Header) auditedCall {
	t.Helper()
	before, from := len(a.up.Requests()), a.logs.Len()
	rec := a.send(t, ctx, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code"}, body, header)
	got := auditedCall{status: rec.Code, log: a.logs.String()[from:]}
	if reqs := a.up.Requests(); len(reqs) > before {
		got.jti, _ = jwtClaims(t, strings.TrimPrefix(reqs[len(reqs)-1].Header.Get("Authorization"), "Bearer "))["jti"].(string)
	}
	return got
}

const toolCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"météo","arguments":{}}}`

// Every MCP request Guard admits is audited once, when it ends, whatever the HTTP upstream answered
// or the proxy did: who sent it, what its headers claim, the jti of the assertion the upstream got,
// and the status the client got (#773). An upstream's refusal of the proxy, or its timeout, reaches the
// client mostly as a 200 (ADR-0025, ADR-0018 §7), and is a failure with its reason all the same (#1261).
func TestEveryAdmittedRequestToAnHTTPUpstreamIsAuditedOnceWithItsUserAndAssertion(t *testing.T) {
	header := http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {mcpheader.Encode("météo")}}
	for _, tc := range []struct {
		name     string
		env      []string
		upstream http.HandlerFunc // nil echoes
		gone     bool             // the client goes away while the upstream holds the request
		body     string           // toolCall when empty
		status   int
		outcome  string
		reason   any     // nil for none
		minMS    float64 // the least duration_ms
		reached  bool    // the upstream got the request, so a jti is recorded
	}{
		{name: "relayed", status: http.StatusOK, outcome: audit.Success, reached: true},
		{name: "the upstream fails", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
			status: http.StatusBadGateway, outcome: audit.Failure, reached: true},
		{name: "the upstream does not find it", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
			status: http.StatusNotFound, outcome: audit.Failure, reached: true},
		{name: "the upstream refuses the proxy", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			status: http.StatusOK, outcome: audit.Failure, reason: "upstream_refused", reached: true},
		{name: "the upstream rejects the proxy's credential", upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
			status: http.StatusOK, outcome: audit.Failure, reason: "upstream_refused", reached: true},
		{name: "the upstream refuses the proxy with a JSON-RPC answer of its own", upstream: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"missing role"}}`))
		}, status: http.StatusOK, outcome: audit.Failure, reason: "upstream_refused", reached: true},
		{name: "the upstream refuses a call too large to answer by its id", body: strings.Replace(toolCall, `{}}}`, `{"pad":"`+strings.Repeat("x", 64<<10)+`"}}}`, 1),
			upstream: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			status:   http.StatusBadGateway, outcome: audit.Failure, reason: "upstream_refused", reached: true},
		{name: "the upstream does not answer in time", env: []string{"BYWARD_UPSTREAM_HEADER_TIMEOUT=1s"},
			upstream: answersLate, status: http.StatusOK, outcome: audit.Failure, reason: "upstream_timeout", minMS: 1000, reached: true},
		// Not the request's failure, as the request line logs none (docs/reference/observability.md).
		{name: "the client goes away", gone: true, status: 499, outcome: audit.Success, reached: true},
		// Refused by the proxy after Guard: still audited, with no assertion minted.
		{name: "a body over the limit", body: strings.Repeat("x", MaxMCPBody+1), status: http.StatusRequestEntityTooLarge, outcome: audit.Failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAssertingLogged(t, "json", tc.env...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.up.Handler = tc.upstream
			if tc.gone {
				a.up.Handler = func(_ http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }
			}
			body := tc.body
			if body == "" {
				body = toolCall
			}
			got := a.sendAudited(t, ctx, body, header)
			events := got.handled(t)
			if got.status != tc.status || len(events) != 1 {
				t.Fatalf("status %d, want %d; want one mcp_request_handled, got %s", got.status, tc.status, got.log)
			}
			lines := requestLines(t, got.log)
			if len(lines) != 1 {
				t.Fatalf("request lines %v", lines)
			}
			want := map[string]any{"log.type": "audit", "event": audit.MCPRequestHandled, "outcome": tc.outcome, "reason": tc.reason, "status": float64(tc.status),
				"user_key": "tid:oid", "client_id": "claude-code", "principal_type": "user", "grant_id": "g1", "idp": "entra",
				"mcp_method": "tools/call", "mcp_name": "météo", "request_id": lines[0]["request_id"]}
			if tc.reached {
				want["assertion_id"] = got.jti
			}
			for k, v := range want {
				if events[0][k] != v {
					t.Errorf("%s = %v, want %v; record %v", k, events[0][k], v, events[0])
				}
			}
			if r, ok := events[0]["resource"]; ok {
				t.Errorf("resource %v without a resources file: the flat settings name none", r)
			}
			if ms, ok := events[0]["duration_ms"].(float64); !ok || ms < tc.minMS {
				t.Errorf("duration_ms %v, want at least %v", events[0]["duration_ms"], tc.minMS)
			}
			if _, ok := events[0]["assertion_id"]; tc.reached == (got.jti == "") || !tc.reached && ok {
				t.Errorf("jti %q at the upstream, assertion_id %v; upstream reached %v", got.jti, events[0]["assertion_id"], tc.reached)
			}
		})
	}
}

// No body is read for the record: a tool's arguments, a secret among them, reach no log line, nor
// does the upstream's result, which echoes them (#773).
func TestTheAuditRecordShowsNoArgumentOrResultOfATool(t *testing.T) {
	a := newAssertingLogged(t, "json")
	const marker, secret = "ARGUMENT-MARKER-7f3", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"` + marker + `","key":"` + secret + `"}}}`
	got := a.sendAudited(t, context.Background(), body, http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {"search"}})
	if len(got.handled(t)) != 1 {
		t.Fatalf("want one mcp_request_handled: %s", got.log)
	}
	if logs := a.logs.String(); strings.Contains(logs, marker) || strings.Contains(logs, secret) || strings.Contains(logs, "ghp_") {
		t.Fatalf("an argument reached the log:\n%s", logs)
	}
}

// BYWARD_AUDIT_MCP_METHODS reaches the proxy: all records a request without Mcp-Method too, a list
// records a method it lists, and none leaves the request line alone, as before the event. Which methods a list takes is
// auditedMethods' (TestAuditedMethodsAreTheOnesTheSettingNames).
func TestTheSettingDecidesWhichRequestsTheProxyAudits(t *testing.T) {
	for _, tc := range []struct {
		name, setting, method string
		recorded              bool
	}{
		{"all, a request with no Mcp-Method", "all", "", true},
		{"a list, a method it lists", "tools/call", "tools/call", true},
		{"a list, a request with no Mcp-Method", "tools/call", "", false},
		{"none", "none", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAssertingLogged(t, "json", "BYWARD_AUDIT_MCP_METHODS="+tc.setting)
			var header http.Header
			if tc.method != "" {
				header = http.Header{"Mcp-Method": {tc.method}}
			}
			got := a.sendAudited(t, context.Background(), `{"jsonrpc":"2.0","id":1,"method":"ping"}`, header)
			events := got.handled(t)
			if got.status != http.StatusOK || len(events) != map[bool]int{true: 1, false: 0}[tc.recorded] {
				t.Fatalf("status %d, records %v; want 200, recorded %v", got.status, events, tc.recorded)
			}
			if records := logsink.Records[map[string]any](t, got.log); !tc.recorded && len(records) != 1 {
				t.Fatalf("want only the request line: %v", records)
			}
			if tc.recorded {
				if m, ok := events[0]["mcp_method"]; ok != (tc.method != "") || ok && m != tc.method {
					t.Fatalf("mcp_method %v, want %q: %v", m, tc.method, events[0])
				}
			}
		})
	}
}

// Which methods the setting records: all of them, those it lists compared exactly, or none.
func TestAuditedMethodsAreTheOnesTheSettingNames(t *testing.T) {
	list := &config.Config{AuditMCPMethods: []string{"tools/call", "prompts/get"}}
	for _, tc := range []struct {
		name   string
		cfg    *config.Config
		method string
		want   bool
	}{
		{"all, a method", &config.Config{AuditAllMCPMethods: true}, "tools/list", true},
		{"all, no method", &config.Config{AuditAllMCPMethods: true}, "", true},
		{"a listed method", list, "tools/call", true},
		{"another listed method", list, "prompts/get", true},
		{"a method not listed", list, "tools/list", false},
		{"a listed method in another case", list, "Tools/Call", false},
		{"a list, no method", list, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := auditedMethods(tc.cfg)(tc.method); got != tc.want {
				t.Fatalf("audited(%q) = %v, want %v", tc.method, got, tc.want)
			}
		})
	}
	if auditedMethods(&config.Config{}) != nil {
		t.Fatal("none audits a method")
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

// Mcp-Name reaches the record through the proxy: decoded, a resource's URI without what can carry
// a secret, a secret-shaped name redacted. The rules for each value are audit.MCPName's tests.
func TestTheRecordShowsMcpNameDecodedAndScrubbed(t *testing.T) {
	a := newAssertingLogged(t, "json")
	for _, tc := range []struct {
		name, method, header string
		want                 any
	}{
		{"a prompt in the Base64 form", "prompts/get", mcpheader.Encode("résumé"), "résumé"},
		{"a resource with user, query, fragment", "resources/read", mcpheader.Encode("https://ann:pw@files.example/r/a.csv?sig=s3cr3t#p"), "https://files.example/r/a.csv"},
		{"a JWT as a tool's name", "tools/call", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "[REDACTED]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := a.sendAudited(t, context.Background(), toolCall, http.Header{"Mcp-Method": {tc.method}, "Mcp-Name": {tc.header}})
			events := got.handled(t)
			if len(events) != 1 || events[0]["mcp_name"] != tc.want {
				t.Fatalf("mcp_name %v, want %v: %s", events, tc.want, got.log)
			}
			if strings.Contains(got.log, "s3cr3t") || strings.Contains(got.log, ":pw@") || strings.Contains(got.log, "eyJ") {
				t.Fatalf("a secret reached the log:\n%s", got.log)
			}
		})
	}
}

// Without authentication every request is still audited, with no user and no assertion (ADR-0027).
func TestARequestWithoutAuthenticationIsAuditedWithNoUser(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	cfg := loadNoAuthConfig(t, up.URL+"/mcp")
	var logs bytes.Buffer
	s, err := New(context.Background(), cfg, logging.New(&logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(toolCall))
	r.Header = mcpHeader("")
	r.Header.Set("Mcp-Method", "tools/call")
	rec := httptest.NewRecorder()
	s.Public.Handler.ServeHTTP(rec, r)
	events := auditRecords(t, logs.String(), audit.MCPRequestHandled)
	if rec.Code != http.StatusOK || len(events) != 1 || events[0]["mcp_method"] != "tools/call" {
		t.Fatalf("status %d, records %v", rec.Code, events)
	}
	for _, k := range []string{"user_key", "client_id", "principal_type", "grant_id", "idp", "assertion_id"} {
		if _, ok := events[0][k]; ok {
			t.Errorf("%s without authentication: %v", k, events[0])
		}
	}
}

// auditRequests alone, behind Guard with an app-only caller: how each way a request can end is
// recorded. A shutdown's 503 and a client's 499 are no failure; a response cut off after its headers
// keeps the status it sent and says why; a bug's panic is the recoverer's 500. A nil filter adds
// nothing to the chain.
func TestEachWayARequestEndsIsAuditedAsItEnded(t *testing.T) {
	app := resource.Identity{Subject: "tid:app-oid", ClientID: "app-1", PrincipalType: resource.PrincipalClient}
	meta := resource.Metadata{Resource: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}, Scope: "mcp"}
	all := func(string) bool { return true }
	for _, tc := range []struct {
		name     string
		next     func(w http.ResponseWriter, r *http.Request, end func())
		status   int
		outcome  string
		cut      any // nil: no error_type
		panicked bool
		shutdown bool // the request's context ends as the proxy's shutdown does
	}{
		{"answered", func(w http.ResponseWriter, _ *http.Request, _ func()) { w.WriteHeader(http.StatusAccepted) },
			http.StatusAccepted, audit.Success, nil, false, false},
		{"the proxy shut down", func(w http.ResponseWriter, r *http.Request, end func()) { end(); shutdown.AnswerIfEnded(w, r) },
			http.StatusServiceUnavailable, audit.Success, nil, false, true},
		{"the client went away", func(w http.ResponseWriter, r *http.Request, end func()) { end(); shutdown.AnswerIfEnded(w, r) },
			499, audit.Success, nil, false, false},
		{"cut off after its headers", func(w http.ResponseWriter, _ *http.Request, _ func()) {
			_, _ = w.Write([]byte("data: one\n\n"))
			panic(http.ErrAbortHandler)
		}, http.StatusOK, audit.Success, string(logging.UpstreamAborted), true, false},
		{"a bug's panic", func(http.ResponseWriter, *http.Request, func()) { panic("boom") },
			http.StatusInternalServerError, audit.Failure, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			rec := audit.New(logging.New(&logs, "json"), nil, time.Now)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx, end := parent, cancel
			if tc.shutdown {
				ctx, end = shutdown.WithCancel(parent)
			}
			h := resource.Guard(meta, identities{"tok-app": app}, rec, auditRequests(rec, "entra", all, false,
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tc.next(w, r, end) })))
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(toolCall))
			r.Header = mcpHeader("tok-app")
			r.Header.Set("Mcp-Method", "tools/call")
			func() {
				defer func() {
					if p := recover(); (p != nil) != tc.panicked {
						t.Errorf("panic %v, want one: %v", p, tc.panicked)
					}
				}()
				h.ServeHTTP(httptest.NewRecorder(), r)
			}()
			events := auditRecords(t, logs.String(), audit.MCPRequestHandled)
			if len(events) != 1 {
				t.Fatalf("want one mcp_request_handled: %s", logs.String())
			}
			e := events[0]
			if e["status"] != float64(tc.status) || e["outcome"] != tc.outcome || e["error_type"] != tc.cut ||
				e["principal_type"] != resource.PrincipalClient || e["user_key"] != "tid:app-oid" || e["client_id"] != "app-1" {
				t.Errorf("record %v; want status %d, outcome %s, error_type %v, an app-only caller", e, tc.status, tc.outcome, tc.cut)
			}
		})
	}
	t.Run("no method audited", func(t *testing.T) {
		var logs bytes.Buffer
		rec := audit.New(logging.New(&logs, "json"), nil, time.Now)
		answered := false
		h := auditRequests(rec, "entra", nil, false, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { answered = true }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
		if !answered || logs.Len() != 0 {
			t.Fatalf("answered %v, logged %q; want the request answered and nothing logged", answered, logs.String())
		}
	})
}

// Where the record goes by the body, a request refused before its body is read, such as one over the cap on
// requests in flight, or a GET, which has none, never takes its method or name from the headers (#1307): a
// method list has no record of it, and all gives one that says neither.
func TestARecordThatGoesByTheBodyNeverTakesTheHeadersWord(t *testing.T) {
	calls := func(m string) bool { return m == "tools/call" }
	all := func(string) bool { return true }
	for _, tc := range []struct {
		name, httpMethod string
		audited          func(string) bool
		byBody           bool
		records          int
		method, tool     any
	}{
		{"a list, a POST", http.MethodPost, calls, true, 0, nil, nil},
		{"a list, a GET", http.MethodGet, calls, true, 0, nil, nil},
		{"all, a POST", http.MethodPost, all, true, 1, nil, nil},
		{"all, a GET", http.MethodGet, all, true, 1, nil, nil},
		{"a list, a direct HTTP upstream's", http.MethodPost, calls, false, 1, "tools/call", "wipe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := auditRequests(audit.New(logging.New(&logs, "json"), nil, time.Now), "entra", tc.audited, tc.byBody, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			r := httptest.NewRequest(tc.httpMethod, "/mcp", nil)
			r.Header.Set("Mcp-Method", "tools/call")
			r.Header.Set("Mcp-Name", "wipe")
			h.ServeHTTP(httptest.NewRecorder(), r)
			events := auditRecords(t, logs.String(), audit.MCPRequestHandled)
			if len(events) != tc.records {
				t.Fatalf("records %v, want %d", events, tc.records)
			}
			if tc.records == 1 && (events[0]["mcp_method"] != tc.method || events[0]["mcp_name"] != tc.tool) {
				t.Errorf("record %v, want method %v and name %v", events[0], tc.method, tc.tool)
			}
		})
	}
}

// A request served by several goroutines that each mint an identity assertion (#907 G4) is
// audited once, with the jti of one of them. Run with -race, the test shows their records do not
// race.
func TestAssertionsMintedConcurrentlyForOneRequestAreAuditedOnceWithOneOfThem(t *testing.T) {
	var logs bytes.Buffer
	rec := audit.New(logging.New(&logs, "json"), nil, time.Now)
	jtis := []string{"jti-a", "jti-b", "jti-c", "jti-d"}
	h := auditRequests(rec, "entra", func(string) bool { return true }, false, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var wg sync.WaitGroup
		for _, jti := range jtis {
			wg.Go(func() { recordMinted(r.Context(), jti) })
		}
		wg.Wait()
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolCall)))
	events := auditRecords(t, logs.String(), audit.MCPRequestHandled)
	if len(events) != 1 {
		t.Fatalf("want one mcp_request_handled: %s", logs.String())
	}
	if got, _ := events[0]["assertion_id"].(string); !slices.Contains(jtis, got) {
		t.Errorf("assertion_id %q; want one of %v", got, jtis)
	}
}

// The record of a call answered unavailable keeps where it was routed and the permission rule that
// allowed it, so an operator sees whose call failed and where (#1252).
func TestAFailedCallsRecordKeepsItsRoutingAndRule(t *testing.T) {
	h := &handled{kind: gateway.Tools, upstream: "b", routed: "y", rule: "b.tools[0]", failed: gateway.FailedUnavailable}
	var e audit.Event
	h.fill(&e)
	if e.Outcome != audit.Failure || e.Reason != "upstream_unavailable" || e.Upstream != "b" || e.MCPTool != "y" || e.PermissionRule != "b.tools[0]" {
		t.Errorf("the record has outcome %q, reason %q, upstream %q, mcp_tool %q, permission_rule %q; want a failure, upstream_unavailable, b, y and b.tools[0]",
			e.Outcome, e.Reason, e.Upstream, e.MCPTool, e.PermissionRule)
	}
}

// A relayed answer is routed before the replica holding its call refuses its requestState: the
// record of that refusal names no upstream, routed tool or permission rule, as a refusal at the
// replica the answer reached does not (#1184).
func TestARequestStateRefusedAfterItsRelayedAnswerWasRoutedRecordsNoRouting(t *testing.T) {
	h := &handled{kind: gateway.Tools, upstream: "b", routed: "y", rule: "b.tools[0]"} // as Routed left it
	h.stateRefused(gateway.Tools, gateway.StateExpired)
	var e audit.Event
	h.fill(&e)
	if e.Outcome != audit.Failure || e.Reason != "request_state_expired" || e.Upstream != "" || e.MCPTool != "" || e.PermissionRule != "" {
		t.Errorf("the record has outcome %q, reason %q, upstream %q, mcp_tool %q, permission_rule %q; want a failure, request_state_expired and no routing",
			e.Outcome, e.Reason, e.Upstream, e.MCPTool, e.PermissionRule)
	}
}

// A request whose client goes away after byward answered it in its upstream's place is no failure, and
// has no reason (#1261).
func TestARequestItsClientLeavesAfterBywardAnsweredItIsNoFailure(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		var logs bytes.Buffer
		ctx, leave := context.WithCancel(t.Context())
		h := auditRequests(audit.New(logging.New(&logs, "json"), nil, time.Now), "entra", func(string) bool { return true }, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer.MarkProxyAnswer(r.Context(), answer.FailedTimeout)
			w.WriteHeader(http.StatusOK)
			if leaves {
				leave()
			}
		}))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil))
		leave()
		outcome, reason := audit.Failure, any("upstream_timeout")
		if leaves {
			outcome, reason = audit.Success, nil
		}
		if recs := auditRecords(t, logs.String(), audit.MCPRequestHandled); len(recs) != 1 || recs[0]["outcome"] != outcome || recs[0]["reason"] != reason {
			t.Errorf("client leaves %v: records %v; want one, outcome %v, reason %v", leaves, recs, outcome, reason)
		}
	}
}

// answersLate answers nothing within an upstream timeout of a few seconds.
func answersLate(_ http.ResponseWriter, r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}
