package entra

import (
	"context"
	"crypto/fips140"
	"fmt"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// Under GODEBUG fips140=only, Entra's keys, which carry an x5c chain, cannot be parsed (#1123): the
// signing-keys check fails and names the cause instead of crashing doctor. Enforcement is read once
// per process, so the check runs in a child.
func TestDiagnoseKeysUnderFIPS140OnlyFailsNamingTheX5CThumbprint(t *testing.T) {
	if rerun.Child() {
		var e *env
		fips140.WithoutEnforcement(func() { e = newEnv(t, Config{}) }) // the fake's kid is a SHA-1 thumbprint, as Entra's
		r := e.p.diagnoseKeys(context.Background())
		fmt.Printf("NAME=%s\nSTATUS=%s\nMESSAGE=%s\nFIX=%s\n", r.Name, r.Status, r.Message, r.Fix)
		return
	}
	out := rerun.Run(t, "TestDiagnoseKeysUnderFIPS140OnlyFailsNamingTheX5CThumbprint", "GODEBUG=fips140=only")
	for _, want := range []string{
		"NAME=" + doctor.CheckEntraSigningKeys.Name() + "\n",
		"STATUS=" + string(doctor.Fail) + "\n",
		"MESSAGE=the tenant's key set cannot be read: idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses\n",
		"FIX=set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("child output %q; want %q", out, want)
		}
	}
}
