package registration

import (
	"net/url"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// A private_key_jwt assertion takes its key only from the client's registered JWKS: one signed by
// another key is refused whichever JOSE header offers that key, and no URL in it is fetched
// (ASVS 9.1.3, #813).
func TestClientAssertionIgnoresKeysTheAssertionOffers(t *testing.T) {
	e := newAuthEnv(t)
	if _, err := e.auth(t, "jwt", e.assertion(t, e.cert, "PS256", nil), nil); err != nil {
		t.Fatalf("assertion signed by the registered key: %v", err)
	}
	// Forged from an assertion never presented, so a forgery that got past the key would not then
	// be refused as the control's replay.
	unsent := e.assertion(t, e.cert, "PS256", nil).Get("client_assertion")
	fakeidp.NewKeyHeaders(t).Refused(t, unsent, func(t *testing.T, header, forged string) {
		form := url.Values{"client_id": {"jwt"}, "client_assertion_type": {clientAssertionType}, "client_assertion": {forged}}
		if _, err := e.auth(t, "jwt", form, nil); err == nil {
			t.Errorf("assertion signed by the key its %s header offers: accepted", header)
		}
	})
}
