package entra

import (
	"context"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// Entra tokens take their key only from the tenant's JWKS: one signed by another key is refused
// whichever JOSE header offers that key, and no URL in the token is fetched (ASVS 9.1.3, #813).
func TestTokensIgnoreKeysTheTokenOffers(t *testing.T) {
	ctx := context.Background()
	// Each verifier, with a token it accepts.
	for name, setup := range map[string]func(t *testing.T) (verify func(raw string) error, valid string){
		"ID token": func(t *testing.T) (func(string) error, string) {
			e := newEnv(t, Config{})
			return func(raw string) error { _, err := e.p.identity(ctx, raw, ""); return err },
				e.fake.Mint(v2Claims(e.fake.TenantID(), e.client.ID))
		},
		"app-only token": func(t *testing.T) (func(string) error, string) {
			e, caller := appEnv(t, []string{"byward.app"}, fakeidp.WithIDTypClaim(true))
			return func(raw string) error { _, err := e.p.VerifyApp(ctx, raw); return err },
				e.fake.AppToken(t, caller.ID, callerSecret, e.client.ID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			verify, valid := setup(t)
			if err := verify(valid); err != nil {
				t.Fatalf("token signed by the tenant's key: %v", err)
			}
			attacker := fakeidp.NewKeyHeaders(t)
			forged := attacker.Forge(t, valid)
			for _, header := range []string{"jku", "x5u", "jwk", "x5c"} {
				t.Run(header, func(t *testing.T) {
					if err := verify(forged[header]); err == nil {
						t.Errorf("token signed by the key its %s header offers: accepted", header)
					}
				})
			}
			if n := attacker.Fetches(); n != 0 {
				t.Errorf("the attacker's server had %d requests, want none", n)
			}
		})
	}
}
