package idp

import (
	"context"
	"errors"
	"fmt"

	"github.com/byward-dev/byward/internal/doctor"
)

// KeySetCheck is doctor's check of an IdP's key set, read as sign-in reads it (FetchJWKS): the
// Entra tenant's, the oidc IdP's and the ID-JAG issuer's. A key the proxy cannot use is skipped,
// not a failure (RFC 7517 §5).
type KeySetCheck struct {
	Check doctor.Check
	// Set and Keys name the key set and its signing keys in messages, such as "the tenant's key
	// set" and "the tenant's signing keys".
	Set, Keys string
	// ReachFix is the fix for a fetch that failed; RewriteFix the one for an answer that is not a
	// JWK Set or has no signing key.
	ReachFix, RewriteFix string
}

// x5cFix is the fix for a key set that GODEBUG fips140=only cannot read (#1123).
const x5cFix = "set GODEBUG fips140=on, or leave it unset (docs/how-to/fips.md)"

// Diagnose fetches the key set at url through f and returns the check's result and the number of
// signing keys. It fails, naming the cause, on a key with an x5c chain under fips140=only, an
// answer that is not a JWK Set, a fetch that failed, or a set with no signing key; a pass says how
// many signing keys the set has.
func (c KeySetCheck) Diagnose(ctx context.Context, f *Fetcher, url string) (doctor.Result, int) {
	set, err := FetchJWKS(ctx, f, url)
	switch {
	case errors.Is(err, ErrX5CNeedsSHA1): // sign-in fails the same way
		return c.Check.Result(doctor.Fail, c.Set+" cannot be read: "+err.Error(), x5cFix), 0
	case errors.Is(err, ErrNotAKeySet): // JSON, but not a key set
		return c.Check.Result(doctor.Fail, c.Set+" is not a JWK Set: "+err.Error(), c.RewriteFix), 0
	case err != nil:
		return c.Check.Result(doctor.Fail, "cannot fetch "+c.Keys+": "+err.Error(), c.ReachFix), 0
	}
	n := SigningKeys(set)
	if n == 0 {
		return c.Check.Result(doctor.Fail, c.Set+" has no signing key", c.RewriteFix), 0
	}
	return c.Check.Result(doctor.Pass, fmt.Sprintf("%s has %d signing key(s)", c.Set, n), ""), n
}
