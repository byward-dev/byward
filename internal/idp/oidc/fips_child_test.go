package oidc

import (
	"context"
	"crypto/fips140"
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
		rerun.Print(p.DiagnoseIDJAG(context.Background()))
		return
	}
	r := rerun.Decode[doctor.Result](t, rerun.Run(t, "TestDiagnoseIDJAGUnderFIPS140OnlyFailsNamingTheX5CThumbprint", "GODEBUG=fips140=only"))
	want := doctor.CheckIDJAGIssuer.Result(doctor.Fail,
		"the key set of the configured issuer cannot be read: idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses",
		"set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)")
	if r != want {
		t.Fatalf("result %+v; want %+v", r, want)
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
		rerun.Print(e.p.DiagnoseKeys(context.Background()))
		return
	}
	r := rerun.Decode[doctor.Result](t, rerun.Run(t, "TestDiagnoseKeysUnderFIPS140OnlyFailsNamingTheX5CThumbprint", "GODEBUG=fips140=only"))
	want := doctor.CheckSigningKeys.Result(doctor.Fail,
		"the IdP's key set cannot be read: idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses",
		"set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)")
	if r != want {
		t.Fatalf("result %+v; want %+v", r, want)
	}
}
