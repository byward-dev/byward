package postgres

import (
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckDSN is what Open checks of the DSN before connecting, for `byward check --offline`: that it
// parses, and that it asks for verify-full TLS unless allowPlaintext.
func CheckDSN(dsn string, allowPlaintext bool) error {
	_, err := parseDSN(dsn, allowPlaintext)
	return err
}

// parseDSN parses the DSN as pgx does (PG* environment variables, a service file and ~/.pgpass
// included) and checks the parsed result, so none of them can weaken TLS.
//
// The error never quotes the DSN. pgx masks passwords in its own message only on a best-effort
// basis (pgconn/errors.go, ParseConfigError.Error, v5.12.0 L147-158), and the errors it wraps can
// quote the string (a URL parse error does): only a file error, which names a path, is kept.
func parseDSN(dsn string, allowPlaintext bool) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		msg := "postgres store: the DSN does not parse (it is not shown: it may hold a password)"
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			return nil, fmt.Errorf("%s: %w", msg, pathErr)
		}
		return nil, errors.New(msg)
	}
	if !allowPlaintext {
		if err := requireVerifyFull(&cfg.ConnConfig.Config); err != nil {
			return nil, err
		}
	}
	if cfg.ConnConfig.RuntimeParams["application_name"] == "" {
		cfg.ConnConfig.RuntimeParams["application_name"] = "byward"
	}
	if cfg.PingTimeout == 0 { // pool_ping_timeout not given, or 0
		cfg.PingTimeout = pingTimeout
	}
	return cfg, nil
}

// pingTimeout is how long the pool waits for the ping it sends a connection idle for over a second
// (a new one included, its handshake counting as idle) before handing it out, unless the DSN gives
// a non-zero pool_ping_timeout; a negative one means none. pgx's default, none, lets the ping on a
// silent connection take the caller's whole bound, so one call gives up one silent connection:
// after a failover a pool of many idle connections then outlasts the deny list's MaxStaleness, and
// every token is refused. With it, one call gives up two or three (#1180). The price: a database
// whose ping takes longer fails every acquire, at startup too, instead of answering slowly; 2 s
// leaves a database that is slow, not failing, its connections.
const pingTimeout = 2 * time.Second

// requireVerifyFull accepts only sslmode=verify-full, for the first host and every fallback. pgx
// v5.12.0 (pgconn/config.go, configTLS L904-1097, and its caller L600-618) turns each sslmode into
// TLS configs this way:
//
//   - disable: one nil config (plaintext);
//   - allow: nil, then a config with InsecureSkipVerify; prefer, the default: that config, then nil;
//   - require: InsecureSkipVerify, and with sslrootcert it acts as verify-ca;
//   - verify-ca: InsecureSkipVerify, with the chain checked in VerifyPeerCertificate but not the
//     host name;
//   - verify-full: InsecureSkipVerify false and ServerName set to the host, so Go checks both; with
//     no sslrootcert, RootCAs stays nil and the system roots apply; sslrootcert=system forces it;
//   - a Unix-socket host gets a nil config whatever the sslmode (L603).
//
// So a nil config or InsecureSkipVerify anywhere means something less than verify-full.
func requireVerifyFull(c *pgconn.Config) error {
	tlsConfigs := []*pgconn.FallbackConfig{{Host: c.Host, Port: c.Port, TLSConfig: c.TLSConfig}}
	tlsConfigs = append(tlsConfigs, c.Fallbacks...)
	for _, f := range tlsConfigs {
		if f.TLSConfig == nil || f.TLSConfig.InsecureSkipVerify {
			return errors.New("postgres store: the DSN must use sslmode=verify-full (plaintext, a Unix socket and the weaker sslmodes are refused outside development mode)")
		}
	}
	return nil
}
