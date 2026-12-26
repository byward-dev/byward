package oidc

import (
	"context"
	"crypto/fips140"
	"fmt"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// Under GODEBUG fips140=only, a key set whose keys carry an x5c chain cannot be parsed (#1123): the
// ID-JAG issuer check fails and names the cause instead of crashing doctor. Enforcement is read once
// per process, so the check runs in a child.
func TestDiagnoseIDJAGUnderFIPS140OnlyFailsNamingTheX5CThumbprint(t *testing.T) {
	if rerun.Child() {
		var fake *fakeidp.IdP
		fips140.WithoutEnforcement(func() { fake = fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now)) }) // its kid is a SHA-1 thumbprint
		p, err := New(Config{Issuer: fake.Issuer(), ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		p.fetch.Backoff = 0
		r := p.DiagnoseIDJAG(context.Background())
		fmt.Printf("NAME=%s\nSTATUS=%s\nMESSAGE=%s\nFIX=%s\n", r.Name, r.Status, r.Message, r.Fix)
		return
	}
	out := rerun.Run(t, "TestDiagnoseIDJAGUnderFIPS140OnlyFailsNamingTheX5CThumbprint", "GODEBUG=fips140=only")
	for _, want := range []string{
		"NAME=" + doctor.CheckIDJAGIssuer.Name() + "\n",
		"STATUS=" + string(doctor.Fail) + "\n",
		"MESSAGE=the key set of the configured issuer cannot be read: idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses\n",
		"FIX=set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("child output %q; want %q", out, want)
		}
	}
}

// Under GODEBUG fips140=only, the IdP's key set, whose keys carry an x5c chain as Keycloak's do,
// cannot be parsed (#1123): the signing-keys check fails and names the cause, where sign-in gets a
// 502 (#1149). Enforcement is read once per process, so the check runs in a child.
func TestDiagnoseKeysUnderFIPS140OnlyFailsNamingTheX5CThumbprint(t *testing.T) {
	if rerun.Child() {
		var e *env
		fips140.WithoutEnforcement(func() { e = newEnv(t, Config{}) }) // the fake's kid is a SHA-1 thumbprint
		e.p.fetch.Backoff = 0
		r := e.p.DiagnoseKeys(context.Background())
		fmt.Printf("NAME=%s\nSTATUS=%s\nMESSAGE=%s\nFIX=%s\n", r.Name, r.Status, r.Message, r.Fix)
		return
	}
	out := rerun.Run(t, "TestDiagnoseKeysUnderFIPS140OnlyFailsNamingTheX5CThumbprint", "GODEBUG=fips140=only")
	for _, want := range []string{
		"NAME=" + doctor.CheckSigningKeys.Name() + "\n",
		"STATUS=" + string(doctor.Fail) + "\n",
		"MESSAGE=the IdP's key set cannot be read: idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses\n",
		"FIX=set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("child output %q; want %q", out, want)
		}
	}
}
