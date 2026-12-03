//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// keycloakAdminPassword is the throwaway bootstrap admin's password of the test container.
const keycloakAdminPassword = "byward-test-admin" //nolint:gosec // G101: a throwaway test container's admin

// ADR-0033 against a real Keycloak (keycloakImage, the version #430's spike measured): byward's
// client exchanges a signed-in user's access token for one whose only audience is downstream-api,
// with the setup docs/how-to/keycloak.md gives: the Standard token exchange switch, an Audience
// mapper adding byward to its own tokens, and a client scope whose Audience mapper adds
// downstream-api, optional on byward's client and named in BYWARD_OBO_SCOPES. The HTTP upstream gets
// it in the downstream header. Two setup errors are then refused in the proxy's name, each with its
// fixed hint and never Keycloak's description (measured on 26.8.2): the client scope without its
// Audience mapper is 400 invalid_request "Requested audience not available" (failed); the client
// scope no longer assigned to byward's client is 400 invalid_scope (consent_required).
func TestIntegrationKeycloakExchangesTheUsersTokenForTheDownstreamAPI(t *testing.T) {
	if os.Getenv("BYWARD_REAL_CLIENTS") != "1" {
		t.Skip("set BYWARD_REAL_CLIENTS=1 to run Keycloak (needs Docker and the network)")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public := "http://" + ln.Addr().String()
	kc := startKeycloak(t, keycloakExchangeRealm(public+"/callback/keycloak"))
	admin := keycloakAdmin(t, kc)
	scopeID := admin.create(t, "/client-scopes", map[string]any{"name": "downstream-api", "protocol": "openid-connect",
		"attributes": map[string]any{"include.in.token.scope": "true"}})
	mapperID := admin.create(t, "/client-scopes/"+scopeID+"/protocol-mappers/models", map[string]any{"name": "aud-downstream-api", "protocol": "openid-connect",
		"protocolMapper": "oidc-audience-mapper", "config": map[string]any{"included.client.audience": "downstream-api", "access.token.claim": "true"}})
	bywardID := admin.clientID(t, "byward")
	_ = admin.do(t, http.MethodPut, "/clients/"+bywardID+"/optional-client-scopes/"+scopeID, nil, http.StatusNoContent).Body.Close()

	up := fakeupstream.New()
	t.Cleanup(up.Close)
	env := append(oidcEnv(t, "keycloak", kc+"/realms/byward", "byward", keycloakClientSecret), "BYWARD_GATE_ROLES=mcp-user",
		"BYWARD_PUBLIC_URL="+public+"/mcp", "BYWARD_UPSTREAM_URL="+up.URL+"/mcp", "BYWARD_OBO_AUDIENCE=downstream-api", "BYWARD_OBO_SCOPES=downstream-api")
	cfg, _, err := config.Load([]string{"--dev"}, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logsink.Buffer{}
	s, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.closeStore != nil {
			_ = s.closeStore()
		}
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: s.Public.Handler, ReadHeaderTimeout: 10 * time.Second}}
	srv.Start()
	t.Cleanup(srv.Close)
	accessFor := func(user, verifier string) string {
		code := keycloakSignIn(t, public, user, http.StatusFound, verifier)
		tok := tokenRequest(t, public, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"test-app"},
			"redirect_uri": {"http://127.0.0.1:5555/callback"}, "code_verifier": {verifier}})
		return tok["access_token"].(string)
	}

	t.Run("the upstream gets a token for downstream-api issued to byward", func(t *testing.T) {
		status, body := keycloakMCP(t, public, accessFor("alice", testVerifier))
		got, ok := up.Last()
		if status != http.StatusOK || !ok {
			t.Fatalf("MCP request: %d %s, upstream reached %v", status, body, ok)
		}
		tok, isBearer := strings.CutPrefix(got.Header.Get("X-Byward-Downstream-Token"), "Bearer ")
		if !isBearer {
			t.Fatal("the upstream got no downstream token")
		}
		if c := jwtClaims(t, tok); c["aud"] != "downstream-api" || c["azp"] != "byward" || c["typ"] != "Bearer" {
			t.Fatalf("downstream token aud %v azp %v typ %v, want downstream-api alone, issued to byward", c["aud"], c["azp"], c["typ"])
		}
		if strings.Contains(logs.String(), tok) {
			t.Error("the downstream token reached the log")
		}
	})

	// Each refusal is for another user: a user's token is cached until shortly before it expires.
	for _, c := range []struct {
		name, user, answer, reason string
		breakIt                    func(t *testing.T)
	}{
		{"the client scope without its Audience mapper", "carol", "could not get access to the application downstream-api",
			"failed: the IdP refused the token exchange (invalid_request)", func(t *testing.T) {
				_ = admin.do(t, http.MethodDelete, "/client-scopes/"+scopeID+"/protocol-mappers/models/"+mapperID, nil, http.StatusNoContent).Body.Close()
			}},
		{"the client scope no longer on byward's client", "dave", "needs an administrator to grant access to the application downstream-api",
			"consent_required: the IdP does not let byward's client get a token for downstream-api (invalid_scope)", func(t *testing.T) {
				_ = admin.do(t, http.MethodDelete, "/clients/"+bywardID+"/optional-client-scopes/"+scopeID, nil, http.StatusNoContent).Body.Close()
			}},
	} {
		t.Run(c.name+" is refused in the proxy's name", func(t *testing.T) {
			c.breakIt(t)
			before := len(up.Requests())
			status, body := keycloakMCP(t, public, accessFor(c.user, "verifier-"+c.user+"-0123456789-0123456789-0123456789"))
			if status != http.StatusOK || !strings.Contains(body, `"isError":true`) || !strings.Contains(body, c.answer) {
				t.Fatalf("answer %d %s, want a tool error in the proxy's name naming %q", status, body, c.answer)
			}
			if len(up.Requests()) != before {
				t.Fatal("a request without a downstream token reached the upstream")
			}
			l := logs.String()
			if !strings.Contains(l, `"reason":"`+c.reason) || strings.Contains(l, "Requested audience not available") || strings.Contains(l, "Invalid scopes") {
				t.Fatalf("the refusal line lacks %q, or carries Keycloak's description:\n%s", c.reason, l)
			}
		})
	}
}

// keycloakExchangeRealm is keycloakRealm with what a token exchange needs on byward's client: the
// Standard token exchange switch and an Audience mapper adding byward to its own access tokens; the
// downstream-api client; and carol and dave, more users with the role. The client scope that adds
// downstream-api is made through the admin API: a realm import that lists client scopes replaces
// the built-in ones the sign-in needs.
func keycloakExchangeRealm(redirect string) map[string]any {
	realm := keycloakRealm(redirect)
	clients := realm["clients"].([]any)
	byward := clients[0].(map[string]any)
	byward["attributes"].(map[string]any)["standard.token.exchange.enabled"] = "true"
	byward["protocolMappers"] = append(byward["protocolMappers"].([]any), map[string]any{"name": "aud-byward", "protocol": "openid-connect",
		"protocolMapper": "oidc-audience-mapper", "config": map[string]any{"included.client.audience": "byward", "access.token.claim": "true"}})
	realm["clients"] = append(clients, map[string]any{"clientId": "downstream-api", "enabled": true, "publicClient": false,
		"secret": "downstream-api-test-secret", "standardFlowEnabled": false, "directAccessGrantsEnabled": false})
	for _, name := range []string{"carol", "dave"} {
		realm["users"] = append(realm["users"].([]any), keycloakUser(name, "mcp-user"))
	}
	return realm
}

// keycloakMCP sends a tools/call with access and returns the answer's status and body.
func keycloakMCP(t *testing.T, public, access string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, public+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer "+access)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, readAll(t, res)
}

// kcAdmin calls the admin API of the test container's byward realm as its bootstrap admin.
type kcAdmin struct{ base, token string }

func keycloakAdmin(t *testing.T, kc string) kcAdmin {
	t.Helper()
	res, err := http.PostForm(kc+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, //nolint:gosec // G107: the test container
		"username": {"admin"}, "password": {keycloakAdminPassword}})
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&body)
	_ = res.Body.Close()
	if body.AccessToken == "" {
		t.Fatalf("Keycloak admin token: %d", res.StatusCode)
	}
	return kcAdmin{base: kc + "/admin/realms/byward", token: body.AccessToken}
}

// do sends v as JSON to path and requires want; it returns the response.
func (a kcAdmin) do(t *testing.T, method, path string, v any, want int) *http.Response {
	t.Helper()
	var body io.Reader
	if v != nil {
		data, _ := json.Marshal(v)
		body = bytes.NewReader(data)
	}
	r, _ := http.NewRequest(method, a.base+path, body)
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, res.StatusCode, readAll(t, res), want)
	}
	return res
}

// create posts v to path and returns the new object's ID, from its Location.
func (a kcAdmin) create(t *testing.T, path string, v any) string {
	t.Helper()
	res := a.do(t, http.MethodPost, path, v, http.StatusCreated)
	_ = res.Body.Close()
	loc := res.Header.Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

// clientID is the internal ID of the client with clientId.
func (a kcAdmin) clientID(t *testing.T, clientID string) string {
	t.Helper()
	res := a.do(t, http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil, http.StatusOK)
	var clients []struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(res.Body).Decode(&clients)
	_ = res.Body.Close()
	if len(clients) != 1 {
		t.Fatalf("%d clients named %s", len(clients), clientID)
	}
	return clients[0].ID
}
