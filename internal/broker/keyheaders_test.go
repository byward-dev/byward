package broker

import (
	"net/http"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// /token and /revoke take a private_key_jwt client's key only from its registered JWKS: an assertion
// signed by another key is refused whichever JOSE header offers that key, and no URL in it is
// fetched (ASVS 9.1.3, #813).
func TestClientAssertionAtTokenAndRevokeIgnoresKeysTheAssertionOffers(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	reg := staticRegistry(t, `{"clients":[`+jwtClient(t, cert, "jwt")+`]}`, nil)
	e := newEnv(t, func(c *Config) { c.Clients = reg })
	assertion := func(t *testing.T) string { return e.signedAssertion(t, cert, "jwt", issuer+"/token") }
	for endpoint, tc := range clientAuthEndpoints {
		t.Run(endpoint, func(t *testing.T) {
			post := func(t *testing.T, assertion string) int {
				t.Helper()
				f := assertionForm("jwt", assertion)
				for k, v := range tc.form {
					f[k] = v
				}
				res := e.do(t, "POST", "/"+endpoint, f, nil)
				_ = res.Body.Close()
				return res.StatusCode
			}
			if got := post(t, assertion(t)); got != tc.authorized {
				t.Fatalf("assertion signed by the registered key: status %d, want %d", got, tc.authorized)
			}
			// Forged from an assertion never presented, so a forgery that got past the key would not
			// then be refused as the control's replay.
			fakeidp.NewKeyHeaders(t).Refused(t, assertion(t), func(t *testing.T, header, forged string) {
				if got := post(t, forged); got != http.StatusUnauthorized {
					t.Errorf("assertion signed by the key its %s header offers: status %d, want 401", header, got)
				}
			})
		})
	}
}
