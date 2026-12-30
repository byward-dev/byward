package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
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

// OfflineReport is what check --offline found: the startup warnings, a description of the IdP's
// client credential when the IdP has one to name ("" otherwise), never the secret itself, and the
// stdio processes' sizing (stdioSizing).
type OfflineReport struct {
	Warnings             []Warning
	ClientCredentialDesc string
	// AppUnreachable says, per gateway resource that admits app-only callers, which of its upstreams
	// they never reach (ADR-0036 §7): those that need On-Behalf-Of.
	AppUnreachable []string
	Sizing         []string
}

// CheckOfflineReport is `byward check --offline` (ADR-0020 §7): everything the proxy validates at
// startup that needs no network and writes nothing. It reads the sealing keys and the static
// clients, validates the IdP and gate settings, checks the store without opening or creating it, and
// checks the TLS certificate as startup does. The error is a configuration error; the warnings are
// what the proxy would log at startup, and the report also describes the client credential the
// proxy would use (#306), naming no secret.
func CheckOfflineReport(cfg *config.Config) (OfflineReport, error) {
	for _, u := range cfg.Upstreams() {
		if err := checkUpstream(cfg, u); err != nil {
			return OfflineReport{}, err
		}
	}
	now := time.Now()
	var parts *authParts // nil without authentication
	if cfg.NoAuth {
		if err := errors.Join(looseSecretFiles(cfg)...); err != nil {
			return OfflineReport{}, err
		}
	} else {
		var err error
		if parts, err = loadAuthParts(cfg, nil); err != nil {
			return OfflineReport{}, err
		}
		if err := parts.idp.refusal(now); err != nil {
			return OfflineReport{}, err
		}
	}
	cfgWarnings, err := configWarnings(cfg, parts)
	if err != nil {
		return OfflineReport{}, err
	}
	pair, err := servableCert(cfg, now)
	if err != nil {
		return OfflineReport{}, err
	}
	for _, u := range cfg.Upstreams() { // each upstream's client certificate, at now as startup loads it
		if u.Command == nil {
			if _, err := upstreamTLS(cfg, u, slog.New(slog.DiscardHandler), func() time.Time { return now }); err != nil {
				return OfflineReport{}, err
			}
		}
	}
	common := append(servingCertWarnings(cfg, pair, now), upstreamWarnings(cfg)...)
	if cfg.NoAuth {
		authOff := Warning{Message: "authentication is off (BYWARD_INSECURE_NO_AUTH); only the settings, the secret files, the TLS certificate and the upstream were checked"}
		return OfflineReport{Warnings: append(append([]Warning{authOff}, common...), cfgWarnings...), Sizing: stdioSizing(cfg)}, nil
	}
	return OfflineReport{Warnings: append(append(cfgWarnings, parts.idp.startWarningsAt(now)...), common...), ClientCredentialDesc: parts.idp.credentialDesc,
		AppUnreachable: appUnreachable(cfg), Sizing: stdioSizing(cfg)}, nil
}

// stdioSizing is the sizing of stdio-max-processes beside a gateway resource with a stdio upstream
// (ADR-0036 §14): a user who reaches every stdio upstream holds a process of each, so the cap serves
// about itself divided by their number of users at once. A user holds a process of each legacy-era
// stdio upstream per elicitation variant their clients declare (none, form, form+url), which no
// check can count.
// None without a gateway resource's stdio upstream.
func stdioSizing(cfg *config.Config) []string {
	stdio, inGateway := 0, false
	for r, u := range cfg.Upstreams() {
		if u.Command != nil {
			stdio++
			inGateway = inGateway || r.IsGateway()
		}
	}
	if !inGateway {
		return nil
	}
	name := cfg.Values.NameAsGiven("stdio-max-processes")
	users := fmt.Sprintf("serves about %d users at once, each with a process of every one", cfg.StdioMaxProcesses/stdio)
	if cfg.StdioMaxProcesses < stdio {
		users = "is fewer, so no user holds a process of every one at once"
	}
	return []string{
		fmt.Sprintf("%d stdio upstreams: %s (%d) %s (ADR-0036 §14)", stdio, name, cfg.StdioMaxProcesses, users),
		"a user can hold a process of each legacy-era stdio upstream per elicitation variant their clients declare (none, form, form+url), so fewer users fit",
	}
}

// appUnreachable is OfflineReport.AppUnreachable: for each resource whose gate-app-callers names a
// set, the upstreams servesApps hides from app-only callers (Resource.UsersOnly), in the file's order.
func appUnreachable(cfg *config.Config) []string {
	var out []string
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		if len(r.AppCallers) == 0 {
			continue
		}
		for _, u := range r.UsersOnly() {
			out = append(out, fmt.Sprintf("resource %s: app-only callers (%s) never reach upstream %s, which needs On-Behalf-Of, which acts for a user (ADR-0036 §7)",
				r.Name, strings.Join(r.AppCallers, ", "), u))
		}
	}
	return out
}

// upstreamWarnings are each resource's upstream warnings without the network: the plain-http hop and
// the stdio isolation's.
func upstreamWarnings(cfg *config.Config) []Warning {
	var w []Warning
	for _, u := range cfg.Upstreams() {
		w = append(append(w, offlineHop(cfg, u)...), isolationWarnings(cfg, u)...)
	}
	return w
}

// offlineHop is the plain-http upstream warning without the network: only an upstream given as an
// address is judged.
func offlineHop(cfg *config.Config, u *config.Upstream) []Warning {
	w, ok := plainHTTPUpstream(context.Background(), cfg, u, func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("offline") })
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
	w := replicaKeys
	w.Setting = cfg.Values.NameAsGiven("store-postgres-dsn")
	return []Warning{w}, nil
}

// replicaKeys is what the PostgreSQL store implies for every replica (ADR-0007 §5 and its #227
// amendment): the keys are not in the store, so each replica needs the same ones. checkStore names
// the DSN's setting as given.
var replicaKeys = Warning{
	Message: "the PostgreSQL store serves several replicas, and keys never live in the store: a token sealed or an assertion signed by one replica is refused by another without the same keys",
	Fix:     "give every replica the same BYWARD_KEYS_DIR and BYWARD_ASSERTION_KEYS_DIR contents (docs/how-to/postgres.md)"}

// rateLimitsResult says where the per-address OAuth budgets are counted, from the settings alone:
// doctor never opens the store. It warns when every user must share one budget: with an https public
// URL and no TLS at byward, something in front ends TLS, and no trusted proxy is set (#1303).
func rateLimitsResult(cfg *config.Config) doctor.Result {
	counted, name := budgetsCounted(cfg), cfg.Values.NameAsGiven("trusted-proxies")
	switch {
	case len(cfg.TrustedProxies) > 0:
		return doctor.CheckRateLimits.Result(doctor.Pass, counted, "")
	case cfg.PublicURL.Scheme == "https" && cfg.TLSCertFile == "":
		return doctor.CheckRateLimits.Result(doctor.Warn, counted+"; the public URL is https and byward serves no TLS, so a reverse proxy is in front of it, and with no trusted proxy set all users share that proxy's address, and so one budget",
			"have the reverse proxy append the client's address to X-Forwarded-For or, if it is the only proxy, replace that header, then set "+name+" to the addresses it connects from (docs/how-to/deploy.md, section 5)")
	}
	return doctor.CheckRateLimits.Result(doctor.Pass, counted+"; no trusted proxy is set: behind a reverse proxy, all users share one budget until "+name+" lists it (docs/how-to/deploy.md, section 5, says what the proxy must send first)", "")
}

// budgetsCounted says where the per-address OAuth budgets are counted.
func budgetsCounted(cfg *config.Config) string {
	if cfg.StorePostgresDSN == "" {
		return "the per-address OAuth budgets are counted in this proxy's memory (the SQLite store serves one replica)"
	}
	return "the per-address OAuth budgets are shared by every replica through the PostgreSQL store; when it does not answer within " +
		cfg.RateLimitStoreTimeout.String() + " (BYWARD_OAUTH_RATE_LIMIT_STORE_TIMEOUT), each replica applies its own budget alone (byward_rate_limit_degraded_total, audit event rate_limit_degraded)"
}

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
	// Internal reaches the proxy's internal listener, for the hidden names (#1004).
	Internal *http.Client
}

// lookupNetIP is the system resolver, for startup and doctor; the package's tests replace it.
var lookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dialSelfProbe dials for doctor's default self-probe, as http.DefaultTransport does (it resolves the
// public URL's host too); the package's tests replace it, as they do lookupNetIP (#570).
var dialSelfProbe = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// dialInternal dials for doctor's default read of the internal listener; the package's tests refuse
// it, so that no test reads a proxy running on this machine.
var dialInternal = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// probeTimeout bounds one doctor request (the discovery budget in docs/quality-lenses.md).
const probeTimeout = 10 * time.Second

// relaxationFix is doctor's fix for a relaxation, which only --dev and --insecure-no-auth make.
const relaxationFix = "for trying byward out only: run production without BYWARD_DEV and BYWARD_INSECURE_NO_AUTH"

// fileFormFix is doctor's fix for a secret read from the environment: its file form, as the platforms
// that mount secrets as files give it (ADR-0036 §2).
func fileFormFix(fileForm string) string {
	return "prefer the file form, " + fileForm + ": Docker Compose secrets:, systemd LoadCredential= or a Kubernetes Secret volume (docs/reference/settings.md)"
}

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
	if o.Internal == nil {
		// As the self-probe's client above, but the internal listener is on this host: never through a
		// proxy setting.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialInternal(ctx, network, addr)
		}
		o.Internal = &http.Client{Timeout: probeTimeout, Transport: tr}
	}
	// Configuration errors first: they stop doctor before any check (exit code 2).
	var r doctor.Report
	for _, u := range cfg.Upstreams() { // as CheckOfflineReport checks each upstream
		if err := checkUpstream(cfg, u); err != nil {
			return r, err
		}
	}
	// As CheckOfflineReport, but the IdP's refusal and a serving certificate that cannot be served
	// now (expired or not valid yet) are reported as checks (diagnose, servingCertChecks) instead of
	// stopping doctor.
	var parts *authParts // nil without authentication
	if cfg.NoAuth {
		if err := errors.Join(looseSecretFiles(cfg)...); err != nil {
			return r, err
		}
	} else {
		var err error
		if parts, err = loadAuthParts(cfg, o.IdP); err != nil {
			return r, err
		}
	}
	cfgWarnings, err := configWarnings(cfg, parts)
	if err != nil {
		return r, err
	}
	pair, err := diskCert(cfg)
	if err != nil {
		return r, err
	}
	// The checks both modes run, built once; each mode below only places them.
	certificate := servingCertChecks(cfg, pair, o.Now())
	var configuration []doctor.Result
	for _, x := range cfg.Relaxations { // as startup and check list them (security invariant 12)
		configuration = append(configuration, doctor.CheckConfiguration.Result(doctor.Warn, "relaxation: "+x, relaxationFix))
	}
	for _, s := range cfg.SecretsFromEnvironment() { // allowed in any mode, but files are the default (ADR-0036 §2)
		configuration = append(configuration, doctor.CheckConfiguration.Result(doctor.Warn, "secret read from the environment: "+s.String(), fileFormFix(s.FileForm)))
	}
	for _, w := range cfgWarnings {
		configuration = append(configuration, w.result(doctor.CheckConfiguration))
	}
	// eachUpstream is check's results for every upstream, each named by its resource (ADR-0035 §9)
	// and, in a gateway resource, by its upstream (ADR-0036, #1006).
	eachUpstream := func(check func(u *config.Upstream) []doctor.Result) []doctor.Result {
		var out []doctor.Result
		for res, u := range cfg.Upstreams() {
			for _, c := range check(u) {
				c = c.For(res.Name)
				c.Upstream = u.Name
				out = append(out, c)
			}
		}
		return out
	}
	environment := eachUpstream(func(u *config.Upstream) []doctor.Result {
		return slices.Concat([]doctor.Result{upstreamResult(cfg, u, o.UpstreamProxy)}, upstreamTLSChecks(u, o.Now()), stdioIsolationResults(cfg, u))
	})
	environment = append(environment, doctor.TrustStore(doctor.SystemTrustSettings(), os.ReadFile, doctor.CertDirEntries), doctor.KeyExchange(os.Getenv("GODEBUG")), doctor.FIPS(doctor.SystemFIPSMode()))
	environment = append(environment, eachUpstream(func(u *config.Upstream) []doctor.Result {
		hop := upstreamHopResult(ctx, cfg, u, o.Resolve)
		if u.IdentityHeaders && u.Command == nil {
			hop = append(hop, identityHeadersResult(ctx, u.URL.Hostname(), o.Resolve))
		}
		return hop
	})...)
	if cfg.NoAuth {
		r.Checks = slices.Concat(certificate, configuration, environment, hiddenNamesResults(ctx, cfg, o.Internal), unservedNamesResults(ctx, cfg, o.Internal))
		r.Checks = append(r.Checks, doctor.CheckAuthentication.Result(doctor.Warn, "authentication is off (BYWARD_INSECURE_NO_AUTH): there is no discovery and no IdP to check", "configure an IdP and remove BYWARD_INSECURE_NO_AUTH before exposing the proxy"))
		return r, nil
	}
	r.Checks = slices.Concat(certificate, environment, []doctor.Result{rateLimitsResult(cfg)}, configuration)
	target := doctor.Target{Issuer: cfg.Issuer(), HostsSetting: config.Setting{Name: "allowed-hosts"}.Env()}
	if cfg.DefaultResource != nil {
		target.Resource = cfg.PublicURL
	}
	for i := range cfg.Resources {
		if res := &cfg.Resources[i]; res != cfg.DefaultResource {
			target.Resources = append(target.Resources, doctor.NamedResource{Name: res.Name, URL: cfg.URL(res)})
		}
	}
	if k := parts.assertionKeys; k != nil {
		target.AssertionKeyID, target.AssertionAlg = k.SigningKeyID(), string(k.SigningAlgorithm())
		for _, d := range jwksDocs(k) {
			target.AssertionJWKS = append(target.AssertionJWKS, d.path)
		}
	}
	r.Checks = append(r.Checks, doctor.SelfProbe(ctx, o.Proxy, target)...)
	r.Checks = slices.Concat(r.Checks, hiddenNamesResults(ctx, cfg, o.Internal), unservedNamesResults(ctx, cfg, o.Internal))
	r.Checks = append(r.Checks, parts.idp.diagnose(ctx, o.Now())...)
	return r, nil
}
