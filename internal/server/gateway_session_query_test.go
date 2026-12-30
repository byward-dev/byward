package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
)

// Each call of a gateway resource reaches its upstream with its own query, also in the one session byward keeps at a
// 2025-11-25 upstream for all of a user's clients: never with the query of the client that opened it (#1321).
func TestEachCallReachesALegacyUpstreamWithItsOwnQuery(t *testing.T) {
	clients := fileAt(t, filepath.Join(t.TempDir(), "clients.json"), `{"clients":[
{"client_id":"test-app","client_name":"A","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]},
{"client_id":"client-b","client_name":"B","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]}]}`, 0o600)
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{"BYWARD_STATIC_CLIENTS_FILE=" + clients}})
	legacy := &fakelegacy.Upstream{Tool: "y"}
	e.ups[resourceB].Handler = legacy.ServeHTTP
	tokenOf := func(client string) string {
		t.Helper()
		code, _ := e.signIn(url.Values{"client_id": {client}, "resource": {gatewayResource}})
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}}
		r := httptest.NewRequest(http.MethodPost, severalPublic+"/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		e.public.ServeHTTP(w, r)
		var body struct {
			Access string `json:"access_token"`
		}
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Access == "" {
			t.Fatalf("token for %s: %d %s", client, w.Code, w.Body)
		}
		return body.Access
	}
	a, b := tokenOf("test-app"), tokenOf("client-b")
	for _, c := range []struct{ bearer, query string }{{a, "tenant=A"}, {b, "tenant=B&readonly=true"}, {b, ""}, {a, "tenant=A"}} {
		h := mcpHeader(c.bearer)
		h.Set("MCP-Protocol-Version", gateway.Version)
		h.Set("Mcp-Method", "tools/call")
		h.Set("Mcp-Name", "b_y")
		w := e.rpcWith(gatewayResource+"?"+c.query, h, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"b_y","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"`+gateway.Version+`"}}}`)
		if got := readAnswer(t, w); got.Error != nil || got.Result.IsError {
			t.Fatalf("b_y answered %s", w.Body)
		}
		calls := methodRequests(e.ups[resourceB], "tools/call")
		if got := calls[len(calls)-1].RawQuery; got != c.query {
			t.Errorf("a call sent with %q reached the upstream with %q", c.query, got)
		}
	}
	legacy.Lock()
	defer legacy.Unlock()
	if len(legacy.Inits) != 1 {
		t.Errorf("%d sessions opened, want the one both clients share", len(legacy.Inits))
	}
}
