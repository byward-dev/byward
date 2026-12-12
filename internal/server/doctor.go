package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/store/sqlite"
)

var secretExpirySetting = config.Setting{Name: "entra-client-secret-expires-at"}.Env()

func secretExpiry(cfg *config.Config, now time.Time) doctor.Result {
	return doctor.SecretExpiry(secretExpirySetting, cfg.EntraClientSecretExpiresAt, now)
}

// expiryWarning is the startup warning for a client secret that expires within 30 days or has
// expired; doctor reports the same check as a result of its own.
func expiryWarning(cfg *config.Config, now time.Time) (Warning, bool) {
	return warningOf(secretExpiry(cfg, now), secretExpirySetting)
}

// OfflineReport is what check --offline found: the startup warnings, and a description of the
// IdP's client credential when the IdP has one to name ("" otherwise), never the secret itself.
type OfflineReport struct {
	Warnings             []Warning
	ClientCredentialDesc string
}

// CheckOfflineReport is `byward check --offline` (ADR-0020 §7): everything the proxy validates at
// startup that needs no network and writes nothing. It reads the sealing keys and the static
// clients, validates the IdP and gate settings, checks the store without opening or creating it, and
// checks the TLS certificate as startup does. The error is a configuration error; the warnings are
// what the proxy would log at startup, and the report also describes the client credential the
// proxy would use (#306), naming no secret.
func CheckOfflineReport(cfg *config.Config) (OfflineReport, error) {
	for i := range cfg.Resources {
		if err := checkUpstream(cfg, &cfg.Resources[i]); err != nil {
			return OfflineReport{}, err
		}
	}
	if cfg.NoAuth {
		if err := errors.Join(looseSecretFiles(cfg)...); err != nil {
			return OfflineReport{}, err
		}
		pair, err := servableCert(cfg, time.Now())
		if err != nil {
			return OfflineReport{}, err
		}
		tlsWarnings := servingCertWarnings(cfg, pair, time.Now())
		cfgWarnings, _ := configWarnings(cfg, nil)
		return OfflineReport{Warnings: append(append(append([]Warning{{Message: "authentication is off (BYWARD_INSECURE_NO_AUTH); only the settings, the secret files, the TLS certificate and the upstream were checked"}}, tlsWarnings...), upstreamWarnings(cfg)...), cfgWarnings...)}, nil
	}
	parts, err := loadAuthParts(cfg, nil)
	if err != nil {
		return OfflineReport{}, err
	}
	if err := parts.idp.refusal(time.Now()); err != nil {
		return OfflineReport{}, err
	}
	cfgWarnings, err := configWarnings(cfg, parts)
	if err != nil {
		return OfflineReport{}, err
	}
	pair, err := servableCert(cfg, time.Now())
	if err != nil {
		return OfflineReport{}, err
	}
	tlsWarnings := servingCertWarnings(cfg, pair, time.Now())
	return OfflineReport{Warnings: append(append(append(cfgWarnings, parts.idp.startWarningsAt(time.Now())...), tlsWarnings...), upstreamWarnings(cfg)...),
		ClientCredentialDesc: parts.idp.credentialDesc}, nil
}

// upstreamWarnings are each resource's upstream warnings without the network: the plain-http hop and
// the stdio isolation's.
func upstreamWarnings(cfg *config.Config) []Warning {
	var w []Warning
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		w = append(append(w, offlineHop(cfg, r)...), isolationWarnings(cfg, r)...)
	}
	return w
}

// offlineHop is the plain-http upstream warning without the network: only an upstream given as an
// address is judged.
func offlineHop(cfg *config.Config, r *config.Resource) []Warning {
	w, ok := plainHTTPUpstream(context.Background(), cfg, r, func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("offline") })
	if !ok {
		return nil
	}
	return []Warning{w}
}

// checkStore checks the configured store without opening it: the PostgreSQL DSN as Open would
// parse it, with what several replicas need, or the SQLite paths. Its errors name the settings,
// as openStore's do.
func checkStore(cfg *config.Config) ([]Warning, error) {
	if cfg.StorePostgresDSN == "" {
		if err := sqlite.CheckPaths(sqlite.Options{Dir: cfg.StoreDir, CounterFile: cfg.StoreCounterFile}); err != nil {
			return nil, fmt.Errorf("%s / %s: %w (see docs/how-to/state.md)", cfg.Values.NameAsGiven("store-dir"), cfg.Values.NameAsGiven("store-counter-file"), err)
		}
		return nil, nil
	}
	if err := postgres.CheckDSN(cfg.StorePostgresDSN, cfg.Dev); err != nil {
		return nil, fmt.Errorf("%s: %w (see docs/how-to/postgres.md)", cfg.Values.NameAsGiven("store-postgres-dsn"), err)
	}
	return []Warning{replicaKeys}, nil
}

// replicaKeys is what the PostgreSQL store implies for every replica (ADR-0007 §5 and its #227
// amendment): the keys are not in the store, so each replica needs the same ones.
var replicaKeys = Warning{Setting: "BYWARD_STORE_POSTGRES_DSN_FILE",
	Message: "the PostgreSQL store serves several replicas, and keys never live in the store: a token sealed or an assertion signed by one replica is refused by another without the same keys; the per-address rate limits apply per replica",
	Fix:     "give every replica the same BYWARD_KEYS_DIR and BYWARD_ASSERTION_KEYS_DIR contents (docs/how-to/postgres.md)"}

// DoctorOptions are the HTTP clients doctor uses; nil means the default for each. Tests point
// them at fakes.
type DoctorOptions struct {
	// IdP reaches the IdP (Entra's endpoints are fixed; a fake is reached through a transport).
	IdP *http.Client
	// Proxy reaches the proxy at its public URL; redirects are reported, never followed.
	Proxy *http.Client
	Now   func() time.Time
	// Resolve looks up the upstream's host for the plain identity headers and upstream hop checks; nil is the
	// system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// UpstreamProxy is the HTTP proxy the relay would use for a request; nil is envproxy.Proxy, as the relay's.
	UpstreamProxy func(*http.Request) (*url.URL, error)
}

// lookupNetIP is the system resolver, for startup and doctor; the package's tests replace it.
var lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dialSelfProbe dials for doctor's default self-probe, as http.DefaultTransport does (it resolves the
// public URL's host too); the package's tests replace it, as they do lookupNetIP (#570).
var dialSelfProbe = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// probeTimeout bounds one doctor request (the discovery budget in docs/quality-lenses.md).
const probeTimeout = 10 * time.Second

// relaxationFix is doctor's fix for a relaxation, which only --dev and --insecure-no-auth make.
const relaxationFix = "for trying byward out only: run production without BYWARD_DEV and BYWARD_INSECURE_NO_AUTH"

// Doctor is `byward doctor` (ADR-0021 §11): the offline checks, a self-probe of the running proxy
// at its public URL, and the IdP's checks. The error is a configuration error, before any check.
func Doctor(ctx context.Context, cfg *config.Config, o DoctorOptions) (doctor.Report, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Proxy == nil {
		// Through a proxy setting Go misread, an error says only envproxy.Cause, never the address.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSelfProbe(ctx, network, addr)
		}
		o.Proxy = &http.Client{Timeout: probeTimeout, Transport: envproxy.Redact(tr)}
	}
	if o.Resolve == nil {
		o.Resolve = lookupNetIP
	}
	if o.UpstreamProxy == nil {
		o.UpstreamProxy = envproxy.Proxy
	}
	// Configuration errors first: they stop doctor before any check (exit code 2).
	var r doctor.Report
	for i := range cfg.Resources { // as CheckOfflineReport checks each resource's upstream
		if err := checkUpstream(cfg, &cfg.Resources[i]); err != nil {
			return r, err
		}
	}
	// eachResource is check's results for every resource, each named by its resource (ADR-0035 §9).
	eachResource := func(check func(res *config.Resource) []doctor.Result) []doctor.Result {
		var out []doctor.Result
		for i := range cfg.Resources {
			res := &cfg.Resources[i]
			for _, c := range check(res) {
				out = append(out, c.For(res.Name))
			}
		}
		return out
	}
	upstreams := func(res *config.Resource) []doctor.Result {
		return append([]doctor.Result{upstreamResult(cfg, res, o.UpstreamProxy)}, stdioIsolationResults(cfg, res)...)
	}
	if cfg.NoAuth {
		if err := errors.Join(looseSecretFiles(cfg)...); err != nil {
			return r, err
		}
		pair, err := diskCert(cfg)
		if err != nil {
			return r, err
		}
		r.Checks = append(r.Checks, servingCertChecks(cfg, pair, o.Now())...)
		cfgWarnings, _ := configWarnings(cfg, nil)
		for _, x := range cfg.Relaxations { // as startup and check list them (security invariant 12)
			r.Checks = append(r.Checks, doctor.CheckConfiguration.Result(doctor.Warn, "relaxation: "+x, relaxationFix))
		}
		for _, w := range cfgWarnings {
			r.Checks = append(r.Checks, w.result(doctor.CheckConfiguration))
		}
		r.Checks = append(r.Checks, eachResource(upstreams)...)
		r.Checks = append(r.Checks, doctor.TrustStore(doctor.SystemTrustSettings(), os.ReadFile, doctor.CertDirEntries), doctor.KeyExchange(os.Getenv("GODEBUG")))
		r.Checks = append(r.Checks, eachResource(func(res *config.Resource) []doctor.Result { return upstreamHopResult(ctx, cfg, res, o.Resolve) })...)
		r.Checks = append(r.Checks, doctor.CheckAuthentication.Result(doctor.Warn, "authentication is off (BYWARD_INSECURE_NO_AUTH): there is no discovery and no IdP to check", "configure an IdP and remove BYWARD_INSECURE_NO_AUTH before exposing the proxy"))
		return r, nil
	}
	parts, err := loadAuthParts(cfg, o.IdP)
	if err != nil {
		return r, err
	}
	cfgWarnings, err := configWarnings(cfg, parts)
	if err != nil {
		return r, err
	}
	pair, err := diskCert(cfg)
	if err != nil {
		return r, err
	}
	r.Checks = append(r.Checks, servingCertChecks(cfg, pair, o.Now())...)
	r.Checks = append(r.Checks, eachResource(upstreams)...)
	r.Checks = append(r.Checks, doctor.TrustStore(doctor.SystemTrustSettings(), os.ReadFile, doctor.CertDirEntries), doctor.KeyExchange(os.Getenv("GODEBUG")))
	r.Checks = append(r.Checks, eachResource(func(res *config.Resource) []doctor.Result {
		hop := upstreamHopResult(ctx, cfg, res, o.Resolve)
		if res.Upstream.IdentityHeaders && res.Upstream.Command == nil {
			hop = append(hop, identityHeadersResult(ctx, res.Upstream.URL.Hostname(), o.Resolve))
		}
		return hop
	})...)
	for _, x := range cfg.Relaxations { // as startup and check list them (security invariant 12)
		r.Checks = append(r.Checks, doctor.CheckConfiguration.Result(doctor.Warn, "relaxation: "+x, relaxationFix))
	}
	for _, w := range cfgWarnings {
		r.Checks = append(r.Checks, w.result(doctor.CheckConfiguration))
	}
	target := doctor.Target{Issuer: cfg.Issuer(), HostsSetting: config.Setting{Name: "allowed-hosts"}.Env()}
	if cfg.DefaultResource != nil {
		target.Resource = cfg.PublicURL
	}
	for i := range cfg.Resources {
		if res := &cfg.Resources[i]; res != cfg.DefaultResource {
			target.Resources = append(target.Resources, doctor.NamedResource{Name: res.Name, URL: cfg.URL(res)})
		}
	}
	if parts.assertionKeys != nil {
		target.AssertionKeyID = parts.assertionKeys.SigningKeyID()
	}
	r.Checks = append(r.Checks, doctor.SelfProbe(ctx, o.Proxy, target)...)
	r.Checks = append(r.Checks, parts.idp.diagnose(ctx, o.Now())...)
	return r, nil
}
