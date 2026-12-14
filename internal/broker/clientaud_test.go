package broker

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// /token and /revoke accept a client assertion whose aud is the token endpoint (RFC 7523) or the
// issuer alone (RFC 10070 §4, the MCP TypeScript SDK's default), as the metadata advertises them, and
// refuse a near miss of either (#997).
func TestClientAssertionAudIsTheTokenEndpointOrTheIssuerAlone(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	// The client set up as in TestClientAssertionAtTokenAndRevokeIgnoresKeysTheAssertionOffers.
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &cert.Key.PublicKey, KeyID: "k0", Use: "sig", Algorithm: "PS256"}}})
	if err != nil {
		t.Fatal(err)
	}
	clients := `{"clients":[{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":` + string(jwks) + `}]}`
	reg, err := registration.LoadStatic("/c.json", func(string) ([]byte, error) { return []byte(clients), nil }, registration.NewStoreJTICache(memstore.New()))
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(c *Config) { c.Clients = reg })
	var md map[string]any
	res := e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil)
	err = json.NewDecoder(res.Body).Decode(&md)
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	advertisedIssuer, okIssuer := md["issuer"].(string)
	advertisedToken, okToken := md["token_endpoint"].(string)
	if !okIssuer || !okToken {
		t.Fatalf("the metadata has no issuer or token_endpoint string: %v", md)
	}
	for _, tc := range []struct {
		name string
		aud  any
		ok   bool
	}{
		{"the token endpoint", advertisedToken, true},
		{"the issuer", advertisedIssuer, true},
		{"the issuer, one-element array", []any{advertisedIssuer}, true},
		{"the issuer and the token endpoint", []any{advertisedIssuer, advertisedToken}, true},
		{"the issuer beside another value", []any{advertisedIssuer, "https://other.example"}, false},
		{"the issuer with a trailing slash", advertisedIssuer + "/", false},
		{"the issuer with a trailing slash, one-element array", []any{advertisedIssuer + "/"}, false},
		{"the token endpoint with a trailing slash", advertisedToken + "/", false},
	} {
		// authorized is the status once the client is authenticated (refresh.go and revoke.go
		// authenticate first): the token in form is unknown.
		for endpoint, ep := range map[string]struct {
			form       url.Values
			authorized int
		}{
			"token":  {url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"unknown"}}, http.StatusBadRequest},
			"revoke": {url.Values{"token": {"unknown"}}, http.StatusOK},
		} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				s, err := cert.SignJWT("PS256", map[string]any{"kid": "k0"}, map[string]any{"iss": "jwt", "sub": "jwt", "aud": tc.aud,
					"jti": fakeidp.NewGUID(), "iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix()})
				if err != nil {
					t.Fatal(err)
				}
				f := url.Values{"client_id": {"jwt"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {s}}
				for k, v := range ep.form {
					f[k] = v
				}
				res := e.do(t, "POST", "/"+endpoint, f, nil)
				_ = res.Body.Close()
				want := http.StatusUnauthorized
				if tc.ok {
					want = ep.authorized
				}
				if res.StatusCode != want {
					t.Fatalf("aud %v: status %d, want %d", tc.aud, res.StatusCode, want)
				}
			})
		}
	}
}
