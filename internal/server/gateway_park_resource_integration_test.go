//go:build integration

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// #1167, invariant 27, on the production wiring (New, a resources file, PostgreSQL's store relay):
// the gateway resources g and h seal their parked calls' requestState with the same box, and h
// governs no tool. A reader parks a call at g, then leaves the group g's tool rule allows. g's state
// resumed at h, with h's own current token, is unreadable: the call does not complete at g's
// upstream, which is never sent the answer, and h's record of the request names neither g's
// upstream nor the tool, and no permission rule. At g, the same caller's other parked call is
// withdrawn, as the rule now has it.
func TestIntegrationAParkedCallsStateDoesNotResumeAtAnotherGatewayResource(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)
	legacy := &fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create"}
	upL := httptest.NewServer(legacy)
	t.Cleanup(upL.Close)
	upM := httptest.NewServer(gatewayUpstream(new(atomic.Bool), "z"))
	t.Cleanup(upM.Close)

	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{severalPublic + "/callback/entra"}}
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app), fakeidp.WithUser(ada(readers)))
	useFakeEntra(t, fake, app)
	env := []string{"BYWARD_AUDIT_MCP_METHODS=tools/call"}
	for _, kv := range postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "unused") {
		if !strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") && !strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") {
			env = append(env, kv)
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"callers": map[string]any{"readers": map[string]any{"groups": []string{strings.ToLower(readers)}}},
		"resources": []any{
			map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": []any{map[string]any{"name": "l", "upstream-url": upL.URL + "/mcp",
				"tools": []any{map[string]any{"callers": []string{"readers"}, "allow": []string{"y"}}}}}},
			map[string]any{"name": "h", "path": "/h", "scope": "tools2", "upstreams": []any{map[string]any{"name": "m", "upstream-url": upM.URL + "/mcp"}}},
		}})
	cfg := loadResourcesFile(t, env, fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600))
	logs := &logsink.Buffer{}
	s, err := New(t.Context(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	go s.background(t.Context())
	h := httptest.NewServer(s.Public.Handler)
	t.Cleanup(h.Close)
	e := &severalEnv{t: t, fake: fake, srv: s, b: newTestBrowser(t, h.URL, severalPublic), public: s.Public.Handler, logs: logs, cfg: cfg}
	const resG, resH = severalPublic + "/g", severalPublic + "/h"

	call := func(res, bearer string, extra map[string]any) map[string]any {
		t.Helper()
		p := map[string]any{"name": "l_y", "arguments": map[string]any{}, "_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": gateway.Version,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{"elicitation": map[string]any{}}}}
		for k, v := range extra {
			p[k] = v
		}
		hd := mcpHeader(bearer)
		hd.Set("MCP-Protocol-Version", gateway.Version)
		hd.Set("Mcp-Method", "tools/call")
		hd.Set("Mcp-Name", mcpheader.HeaderValue("l_y"))
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": p})
		w := e.rpcWith(res, hd, string(body))
		var out map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s: %d %s", res, w.Code, w.Body)
		}
		return out
	}
	park := func(bearer string) string {
		t.Helper()
		res, _ := call(resG, bearer, nil)["result"].(map[string]any)
		st, _ := res["requestState"].(string)
		if res["resultType"] != "input_required" || !strings.HasPrefix(st, "byw_rs_") {
			t.Fatalf("the call at g answered %v, want input_required with byward's requestState", res)
		}
		return st
	}
	answer := map[string]any{"elicitation": map[string]any{"action": "accept", "content": map[string]any{"n": 1}}}
	refusal := func(out map[string]any) (code any, reason any) {
		er, _ := out["error"].(map[string]any)
		data, _ := er["data"].(map[string]any)
		return er["code"], data["reason"]
	}

	accessG, refreshG := e.tokenFor(resG)
	atG, atH := park(accessG), park(accessG)
	fake.Set(fakeidp.WithUser(ada("other-group"))) // the caller leaves the group; the refresh seals that (ADR-0036 §11)
	status, body := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshG}})
	newG, _ := body["access_token"].(string)
	if status != http.StatusOK || newG == "" {
		t.Fatalf("refresh at g: %d %v", status, body)
	}
	accessH, _ := e.tokenFor(resH)

	before := len(auditRecords(t, logs.String(), audit.MCPRequestHandled))
	out := call(resH, accessH, map[string]any{"requestState": atH, "inputResponses": answer})
	if code, reason := refusal(out); code != float64(-32602) || reason != gateway.StateUnreadable {
		t.Errorf("g's state at h answered %v, want -32602 with reason %s", out, gateway.StateUnreadable)
	}
	if n := len(legacy.Answered()); n != 0 {
		t.Errorf("g's upstream got %d answers, want none", n)
	}
	recs := auditRecords(t, logs.String(), audit.MCPRequestHandled)
	if len(recs) != before+1 {
		t.Fatalf("%d mcp_request_handled records for the resume at h, want one", len(recs)-before)
	}
	for _, field := range []string{"upstream", "mcp_tool", "permission_rule", "assertion_id"} {
		if v, ok := recs[before][field]; ok {
			t.Errorf("h's record of g's state has %s %v, want none: nothing was routed", field, v)
		}
	}

	out = call(resG, newG, map[string]any{"requestState": atG, "inputResponses": answer})
	if er, _ := out["error"].(map[string]any); er["code"] != float64(-32602) || !strings.Contains(er["message"].(string), "l_y") {
		t.Errorf("the withdrawn call resumed at g answered %v, want -32602 as for a hidden name", out)
	}
	if n := len(legacy.Answered()); n != 0 {
		t.Errorf("g's upstream got %d answers after the withdrawal, want none", n)
	}
}
