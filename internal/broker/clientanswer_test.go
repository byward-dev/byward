package broker

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// An unknown client ID and a known client with a wrong secret get the same answer at /token and
// /revoke, so the answer does not say whether a client ID exists (#939): status, error code,
// description and challenge, all literal. The audit stream records both as token_rejected
// invalid_client, as observability.md documents.
func TestAnUnknownClientAndAWrongSecretGetTheSameAnswer(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef" // registration.MinSecretBytes long
	reg := staticRegistry(t, `{"clients":[{"client_id":"post","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://a.example/cb"],"client_secret_file":"/s"}]}`,
		map[string]string{"/s": secret})
	withReg := func(c *Config) { c.Clients = reg }
	for endpoint, ep := range clientAuthEndpoints {
		for name, client := range map[string]url.Values{
			"an unknown client ID":           {"client_id": {"nobody"}, "client_secret": {secret}},
			"a known client, a wrong secret": {"client_id": {"post"}, "client_secret": {strings.Repeat("x", len(secret))}},
		} {
			t.Run(endpoint+"/"+name, func(t *testing.T) {
				e := newEnv(t, withReg)
				f := url.Values{}
				for k, v := range ep.form {
					f[k] = v
				}
				for k, v := range client {
					f[k] = v
				}
				res := e.do(t, "POST", "/"+endpoint, f, nil)
				defer func() { _ = res.Body.Close() }()
				var body map[string]string
				if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				desc, _, _ := strings.Cut(body["error_description"], " (reference ")
				if res.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" || desc != "client authentication failed" ||
					res.Header.Get("WWW-Authenticate") != `Basic realm="token"` || len(body) != 2 {
					t.Fatalf("%d %q %v, want 401 invalid_client \"client authentication failed\"", res.StatusCode, res.Header.Get("WWW-Authenticate"), body)
				}
				e.oneAuditEvent(t, "token_rejected", map[string]any{"outcome": "failure", "reason": "invalid_client"})
			})
		}
	}
	// The right secret passes, so the wrong-secret case above failed on its secret alone.
	res := newEnv(t, withReg).do(t, "POST", "/revoke", url.Values{"token": {"unknown"}, "client_id": {"post"}, "client_secret": {secret}}, nil)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the right secret at /revoke: status %d, want 200", res.StatusCode)
	}
}
