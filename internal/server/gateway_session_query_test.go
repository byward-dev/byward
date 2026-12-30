package server

import (
	"net/url"
	"path/filepath"
	"testing"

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
		status, body := postForm(e.public, severalPublic+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}})
		access, _ := body["access_token"].(string)
		if access == "" {
			t.Fatalf("token for %s: %d %v: %v", client, status, body["error"], body["error_description"])
		}
		return access
	}
	a, b := tokenOf("test-app"), tokenOf("client-b")
	for _, c := range []struct{ bearer, query string }{{a, "tenant=A"}, {b, "tenant=B&readonly=true"}, {b, ""}, {a, "tenant=A"}} {
		w := e.modernAt(gatewayResource+"?"+c.query, c.bearer, "tools/call", nil, map[string]any{"name": "b_y", "arguments": map[string]any{}})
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
