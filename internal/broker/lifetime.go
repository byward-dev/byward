package broker

import (
	"fmt"
	"time"

	"github.com/byward-dev/byward/internal/registration"
)

// The configurable lifetimes' defaults and bounds (ADR-0006 §5 and its amendment for #722). The
// config package refuses a setting outside them with the setting's name; New refuses it again, so no
// caller can build a broker past them.
const (
	DefaultAccessLifetime = time.Hour
	MinAccessLifetime     = 5 * time.Minute
	// MaxAccessLifetime is the longest access token. store.GrantRevocationRetention outlives it whatever
	// is configured, so a token minted before a restart that lowered the lifetime stays refused
	// until its own exp.
	MaxAccessLifetime = time.Hour

	DefaultGrantLifetime = 30 * 24 * time.Hour
	MinGrantLifetime     = time.Hour
	// MaxGrantLifetime keeps every grant inside its client's registration (ADR-0006, constraint on
	// F6): a dynamically registered client is renewed on use only by at least DCRRenewal, so after a
	// redeem or refresh it may have DCRLifetime - DCRRenewal left.
	MaxGrantLifetime = registration.DCRLifetime - registration.DCRRenewal

	DefaultRefreshIdleLifetime = 14 * 24 * time.Hour
)

// withLifetimes fills cfg's unset lifetimes with the defaults and refuses any outside its bounds:
// access 5 min to 1 h, grant 1 h to MaxGrantLifetime, idle from the access lifetime to the grant's,
// each in whole minutes.
func withLifetimes(cfg *Config) error {
	for _, l := range []struct {
		d   *time.Duration
		def time.Duration
	}{{&cfg.AccessLifetime, DefaultAccessLifetime}, {&cfg.GrantLifetime, DefaultGrantLifetime}, {&cfg.RefreshIdleLifetime, DefaultRefreshIdleLifetime}} {
		if *l.d == 0 {
			*l.d = l.def
		}
		if *l.d%time.Minute != 0 {
			return fmt.Errorf("broker: lifetime %v is not a whole number of minutes", *l.d)
		}
	}
	switch {
	case cfg.AccessLifetime < MinAccessLifetime || cfg.AccessLifetime > MaxAccessLifetime:
		return fmt.Errorf("broker: the access-token lifetime %v is not between %v and %v", cfg.AccessLifetime, MinAccessLifetime, MaxAccessLifetime)
	case cfg.GrantLifetime < MinGrantLifetime || cfg.GrantLifetime > MaxGrantLifetime:
		return fmt.Errorf("broker: the refresh-token lifetime %v is not between %v and %v", cfg.GrantLifetime, MinGrantLifetime, MaxGrantLifetime)
	case cfg.RefreshIdleLifetime < cfg.AccessLifetime || cfg.RefreshIdleLifetime > cfg.GrantLifetime:
		return fmt.Errorf("broker: the refresh-token idle lifetime %v is not between the access-token lifetime %v and the refresh-token lifetime %v", cfg.RefreshIdleLifetime, cfg.AccessLifetime, cfg.GrantLifetime)
	}
	return nil
}

// upTo is how the consent page words a lifetime: whole days when it is a multiple of a day,
// otherwise hours, or minutes under an hour, rounded up so the page never understates it.
func upTo(d time.Duration) string {
	n, unit := int64(d/time.Minute), "minute"
	switch {
	case d%(24*time.Hour) == 0:
		n, unit = int64(d/(24*time.Hour)), "day"
	case d >= time.Hour:
		n, unit = int64((d+time.Hour-1)/time.Hour), "hour"
	case d%time.Minute != 0:
		n++
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("up to %d %s", n, unit)
}

// GrantLifetime is the grant's absolute lifetime this broker gives new grants, the default when
// none was configured; what else lasts as long as a grant (an MCP session's binding) takes it.
func (b *Broker) GrantLifetime() time.Duration { return b.cfg.GrantLifetime }
