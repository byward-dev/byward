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

// /token and /revoke take a private_key_jwt client's key only from its registered JWKS: an assertion
// signed by another key is refused whichever JOSE header offers that key, and no URL in it is
// fetched (ASVS 9.1.3, #813).
func TestClientAssertionAtTokenAndRevokeIgnoresKeysTheAssertionOffers(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	// The client's registered key, as registration's publicJWKS (static_test.go) writes it.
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
	assertion := func(t *testing.T) string {
		t.Helper()
		s, err := cert.SignJWT("PS256", map[string]any{"kid": "k0"}, map[string]any{"iss": "jwt", "sub": "jwt", "aud": issuer + "/token",
			"jti": fakeidp.NewGUID(), "iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for endpoint, tc := range map[string]struct {
		form       url.Values
		authorized int // the status once the client is authenticated (refresh.go and revoke.go authenticate first): the token in form is unknown
	}{
		"token":  {form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"unknown"}}, authorized: http.StatusBadRequest},
		"revoke": {form: url.Values{"token": {"unknown"}}, authorized: http.StatusOK},
	} {
		t.Run(endpoint, func(t *testing.T) {
			post := func(t *testing.T, assertion string) int {
				t.Helper()
				f := url.Values{"client_id": {"jwt"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
				for k, v := range tc.form {
					f[k] = v
				}
				res := e.do(t, "POST", "/"+endpoint, f, nil)
				_ = res.Body.Close()
				return res.StatusCode
			}
			attacker := fakeidp.NewKeyHeaders(t)
			// Forged from an assertion never presented, so a forgery that got past the key would not
			// then be refused as the control's replay.
			forged := attacker.Forge(t, assertion(t))
			if got := post(t, assertion(t)); got != tc.authorized {
				t.Fatalf("assertion signed by the registered key: status %d, want %d", got, tc.authorized)
			}
			for _, header := range []string{"jku", "x5u", "jwk", "x5c"} {
				t.Run(header, func(t *testing.T) {
					if got := post(t, forged[header]); got != http.StatusUnauthorized {
						t.Errorf("assertion signed by the key its %s header offers: status %d, want 401", header, got)
					}
				})
			}
			if n := attacker.Fetches(); n != 0 {
				t.Errorf("the attacker's server had %d requests, want none", n)
			}
		})
	}
}
