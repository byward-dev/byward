package broker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// staticRegistry is a real static client registry, loaded from clients (the static clients file at
// /c.json) and files (the other paths it names, such as a secret file), for tests that need /token
// and /revoke to check a credential: the env's fake clients check none.
func staticRegistry(t *testing.T, clients string, files map[string]string) *registration.StaticRegistry {
	t.Helper()
	reg, err := registration.LoadStatic("/c.json", func(p string) ([]byte, error) {
		if p == "/c.json" {
			return []byte(clients), nil
		}
		if f, ok := files[p]; ok {
			return []byte(f), nil
		}
		return nil, fmt.Errorf("no file %s", p)
	}, registration.NewStoreJTICache(memstore.New()))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// jwtClient is a static private_key_jwt client's entry for staticRegistry: client ID id, redirect
// clientCB, and cert's public key as its JWKS (k0, PS256), as registration's publicJWKS (static_test.go)
// writes it.
func jwtClient(t *testing.T, cert *fakeidp.Certificate, id string) string {
	t.Helper()
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &cert.Key.PublicKey, KeyID: "k0", Use: "sig", Algorithm: "PS256"}}})
	if err != nil {
		t.Fatal(err)
	}
	return `{"client_id":"` + id + `","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["` + clientCB + `"],"jwks":` + string(jwks) + `}`
}

// signedAssertion is a client assertion for client id with aud, signed by cert's k0, valid for 2
// minutes from the env's clock with a fresh jti, as registration's authEnv.assertion (clientauth_test.go)
// signs one.
func (e *env) signedAssertion(t *testing.T, cert *fakeidp.Certificate, id string, aud any) string {
	t.Helper()
	s, err := cert.SignJWT("PS256", map[string]any{"kid": "k0"}, map[string]any{"iss": id, "sub": id, "aud": aud,
		"jti": fakeidp.NewGUID(), "iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// assertionForm authenticates client id with assertion, to be added to a /token or /revoke form.
func assertionForm(id, assertion string) url.Values {
	return url.Values{"client_id": {id}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
}

// clientAuthEndpoints are /token and /revoke, each with a request that names an unknown token.
// Both authenticate the client first (refresh.go, revoke.go), so authorized is the status once the
// client is authenticated: 400 at /token, 200 at /revoke. Copy form before adding to it.
var clientAuthEndpoints = map[string]struct {
	form       url.Values
	authorized int
}{
	"token":  {url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"unknown"}}, http.StatusBadRequest},
	"revoke": {url.Values{"token": {"unknown"}}, http.StatusOK},
}
