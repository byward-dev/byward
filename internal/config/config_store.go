package config

import (
	"strings"
	"time"
)

// storeBackend selects the store (ADR-0007 §2, amended for #227): SQLite in the state directory,
// or PostgreSQL when BYWARD_STORE_POSTGRES_DSN_FILE names a connection string. A named file selects
// PostgreSQL even when it is empty, and an empty one is refused, never read as SQLite. PostgreSQL is
// for several replicas, so it cannot serve a stdio upstream, whose processes live on one replica
// (ADR-0007 §4); and a state directory or counter file set beside it would be ignored, so that is an
// error too. Without PostgreSQL, a setting only it reads (EnabledBy "store-postgres-dsn") is refused.
func (c *Config) storeBackend(v *Values) []error {
	c.StorePostgresDSN = parseText(v.value("store-postgres-dsn"))
	if !v.given("store-postgres-dsn") { // refused beside stdio (StdioHint), it is not given
		var set []string
		for _, n := range v.familyOf("store-postgres-dsn") { // a new one is refused with no edit (#658); appTokens' loop, a second copy
			if v.isSet(n) {
				set = append(set, v.NameAsGiven(n))
			}
		}
		if len(set) > 0 {
			return []error{errorf("%s set without %s: only the PostgreSQL store reads them; remove them, or give the PostgreSQL store", strings.Join(set, ", "), v.NameAsGiven("store-postgres-dsn"))}
		}
		return nil
	}
	var errs []error
	if err := v.emptySecretFile("store-postgres-dsn"); err != nil { // never SQLite in its place
		errs = append(errs, err)
	}
	if v.byKey["store-dir"].Source != SourceDefault {
		errs = append(errs, errorf("%s and %s: give one store, PostgreSQL or a SQLite state directory, not both", v.NameAsGiven("store-postgres-dsn"), v.NameAsGiven("store-dir")))
	}
	if v.byKey["store-counter-file"].Source != SourceDefault {
		errs = append(errs, errorf("%s and %s: the counter file belongs to the SQLite store; the PostgreSQL store finds a restore from the database itself (docs/how-to/postgres.md)", v.NameAsGiven("store-postgres-dsn"), v.NameAsGiven("store-counter-file")))
	}
	if c.Dev {
		c.Relaxations = append(c.Relaxations, "the PostgreSQL store accepts a connection without verify-full TLS")
	}
	return errs
}

// The bounds of BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT (#902). Below 10ms a healthy store on the same
// network misses its answer; above 2s a stalled store holds every OAuth request that long. The
// peers checked (Envoy 20ms, Kong 2s, Traefik 3s) fall in or at these bounds (research report
// 902-store-timeout-peers-2026-12-13).
const (
	minRateLimitStoreTimeout = 10 * time.Millisecond
	maxRateLimitStoreTimeout = 2 * time.Second
)

// rateLimitStoreTimeout parses how long a request waits for the PostgreSQL store's shared
// rate-limit count; storeBackend refuses it beside SQLite.
func (c *Config) rateLimitStoreTimeout(v *Values) []error {
	timeout, err := parseDuration(v.value("oauth-rate-limit-store-timeout"), "a duration from 10ms to 2s, such as 200ms",
		func(d time.Duration) bool { return d >= minRateLimitStoreTimeout && d <= maxRateLimitStoreTimeout })
	if err != nil {
		return []error{err}
	}
	c.RateLimitStoreTimeout = timeout
	return nil
}
