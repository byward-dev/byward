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
	fakeidp.NewKeyHeaders(t).Refused(t, valid, func(t *testing.T, header, forged string) {
		if _, err := e.p.identity(ctx, forged, "nonce-1"); err == nil {
			t.Errorf("token signed by the key its %s header offers: accepted", header)
		}
	})
}
