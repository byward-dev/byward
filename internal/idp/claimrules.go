package idp

import (
	"errors"
	"time"
)

// OnlyAudience is aud naming want and nothing else: a string, or an array of that one string. ID
// tokens (OIDC Core §3.1.3.7 step 3), Entra app-only tokens (ADR-0022 §3) and ID-JAGs (ADR-0034
// §3) trust no audience besides ours; a client assertion naming our issuer does too (RFC 10070 §4,
// ADR-0008 §6).
func OnlyAudience(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		return len(a) == 1 && a[0] == want
	}
	return false
}

// TimeRules are what a token kind adds to the time rules every JWT the proxy accepts shares.
type TimeRules struct {
	// RequireIAT refuses a token without iat; without it, an absent iat passes.
	RequireIAT bool
	// MaxAhead, when set, refuses an exp further ahead than this (plus Leeway).
	MaxAhead time.Duration
}

// CheckTimes's refusals; callers wrap or replace them with their token kind's wording.
var (
	ErrNoExp          = errors.New("has no exp")
	ErrExpired        = errors.New("expired")
	ErrExpTooFarAhead = errors.New("exp is too far ahead")
	ErrNoIAT          = errors.New("has no iat")
	ErrIATInFuture    = errors.New("iat is in the future")
	ErrNBFInFuture    = errors.New("nbf is in the future")
)

// CheckTimes applies the time rules of a JWT from an IdP or a client, with Leeway for clock skew:
// exp present and not passed, at most r.MaxAhead ahead when set; iat (required when
// r.RequireIAT) and nbf not in the future. It returns exp. ID tokens (ADR-0011 §5), app-only
// tokens (ADR-0022 §3), client assertions (ADR-0008 §6) and ID-JAGs (ADR-0034 §3) use it.
func CheckTimes(c map[string]any, now time.Time, r TimeRules) (time.Time, error) {
	exp, ok := numericDate(c["exp"])
	switch {
	case !ok:
		return time.Time{}, ErrNoExp
	case !now.Before(exp.Add(Leeway)):
		return time.Time{}, ErrExpired
	case r.MaxAhead > 0 && exp.After(now.Add(r.MaxAhead+Leeway)):
		return time.Time{}, ErrExpTooFarAhead
	}
	iat, ok := numericDate(c["iat"])
	switch {
	case !ok && r.RequireIAT:
		return time.Time{}, ErrNoIAT
	case ok && iat.After(now.Add(Leeway)):
		return time.Time{}, ErrIATInFuture
	}
	if nbf, ok := numericDate(c["nbf"]); ok && nbf.After(now.Add(Leeway)) {
		return time.Time{}, ErrNBFInFuture
	}
	return exp, nil
}
