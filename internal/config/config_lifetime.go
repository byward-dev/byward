package config

import (
	"time"

	"github.com/byward-dev/byward/internal/registration"
)

// The token lifetimes' bounds (ADR-0006 §5 and its amendment for #722). The broker checks the same
// bounds again (broker.withLifetimes).
const (
	minAccessTokenLifetime  = 5 * time.Minute
	maxAccessTokenLifetime  = time.Hour
	minRefreshTokenLifetime = time.Hour
	// maxRefreshTokenLifetime keeps a grant inside its dynamically registered client's registration,
	// which a use renews only by at least DCRRenewal (ADR-0006, constraint on F6): 89 days.
	maxRefreshTokenLifetime = registration.DCRLifetime - registration.DCRRenewal
)

// lifetimes parses the access-token, refresh-token and refresh-token idle lifetimes, each in whole
// minutes within its bounds, and refuses an idle lifetime outside the access-token lifetime to the
// refresh-token lifetime, naming both settings and the value each would need.
func (c *Config) lifetimes(v *Values) []error {
	access, errA := parseLifetime(v.value("access-token-lifetime"), "a duration from 5m to 1h in whole minutes, such as 1h", minAccessTokenLifetime, maxAccessTokenLifetime)
	refresh, errR := parseLifetime(v.value("refresh-token-lifetime"), "a duration from 1h to 2136h (89 days) in whole minutes, such as 720h", minRefreshTokenLifetime, maxRefreshTokenLifetime)
	idle, errI := parseLifetime(v.value("refresh-token-idle-lifetime"), "a duration from the access-token lifetime to the refresh-token lifetime in whole minutes, such as 336h", minAccessTokenLifetime, maxRefreshTokenLifetime)
	var errs []error
	for _, err := range []error{errA, errR, errI} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errs
	}
	// Each suggested value is inside its own setting's bounds: idle is within both by the parse above.
	idleName, accessName, refreshName := v.value("refresh-token-idle-lifetime").nameAsGiven(), v.value("access-token-lifetime").nameAsGiven(), v.value("refresh-token-lifetime").nameAsGiven()
	switch {
	case idle > refresh:
		return []error{errorf("%s %v is longer than %s %v: set %s to %v or less, or %s to %v or more", idleName, idle, refreshName, refresh, idleName, refresh, refreshName, idle)}
	case idle < access:
		return []error{errorf("%s %v is shorter than %s %v: set %s to %v or more, or %s to %v or less", idleName, idle, accessName, access, idleName, access, accessName, idle)}
	}
	c.AccessTokenLifetime, c.RefreshTokenLifetime, c.RefreshTokenIdleLifetime = access, refresh, idle
	return nil
}

// parseLifetime parses one lifetime: a duration from lo to hi in whole minutes.
func parseLifetime(val Value, want string, lo, hi time.Duration) (time.Duration, error) {
	d, err := parseDuration(val, want, func(d time.Duration) bool { return d >= lo && d <= hi })
	if err != nil {
		return 0, err
	}
	if d%time.Minute != 0 {
		return 0, refusedMeaning(val, whole, d.String(), want, "it is not a whole number of minutes")
	}
	return d, nil
}
