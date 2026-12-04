package oidc

import (
	"context"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// An ID token takes its key only from the provider's discovered JWKS: one signed by another key is
// refused whichever JOSE header offers that key, and no URL in the token is fetched (ASVS 9.1.3, #813).
func TestIDTokenIgnoresKeysTheTokenOffers(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := context.Background()
	if err := e.p.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	valid := e.fake.Mint(validClaims(e.p.cfg.Issuer, e.client.ID))
	if _, err := e.p.identity(ctx, valid, "nonce-1"); err != nil {
		t.Fatalf("token signed by the provider's key: %v", err)
	}
	attacker := fakeidp.NewKeyHeaders(t)
	forged := attacker.Forge(t, valid)
	for _, header := range []string{"jku", "x5u", "jwk", "x5c"} {
		t.Run(header, func(t *testing.T) {
			if _, err := e.p.identity(ctx, forged[header], "nonce-1"); err == nil {
				t.Errorf("token signed by the key its %s header offers: accepted", header)
			}
		})
	}
	if n := attacker.Fetches(); n != 0 {
		t.Errorf("the attacker's server had %d requests, want none", n)
	}
}
