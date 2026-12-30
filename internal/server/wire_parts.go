package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"slices"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/secretfile"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/tracing"
)

// authParts is what authenticated mode builds from configuration alone, with no network access and
// no writes; check --offline stops here (ADR-0020 §7).
type authParts struct {
	ring *token.KeyRing
	// sealers seal each resource's proxy tokens and codes, bound to its URL (invariant 6), by
	// that URL.
	sealers                               map[string]*token.Sealer
	loginBox, idpBox, consentBox, hintBox *token.Box
	sessionBox                            *token.Box
	gatewayBox                            *token.Box // a gateway resource's 2025-11-25 client sessions (ADR-0036 §10)
	requestStateBox                       *token.Box // a gateway resource's parked calls' requestState (§3 as amended)
	relayBox                              *token.Box // what the store relay carries for a parked call (§3 as amended)
	static                                *registration.StaticRegistry
	// jti is the private_key_jwt replay cache, shared by static, CIMD and DCR clients. It keeps its
	// IDs in the store, which buildAuth binds once it is open.
	jti *registration.StoreJTICache
	// clientDeny is BYWARD_CLIENT_DENYLIST, applied to CIMD and DCR clients.
	clientDeny *registration.Denylist
	// assertionKeys sign the identity assertion for an HTTP upstream; nil for a stdio upstream.
	assertionKeys *assertion.Keys
	idp           *identityProvider
	gate          *gate.Gate
	// gates are each resource's access gate, by its URL: the proxy's gate, narrowed by the resource's
	// own rules (ADR-0035 §6).
	gates map[string]*gate.Gate
	// appGate admits app-only callers; nil while BYWARD_APP_TOKENS is off.
	appGate *gate.AppGate
	// warnings are logged at every start and reported by check and doctor.
	warnings []Warning
}

// Warning is a configuration that works but that the operator should look at. Setting and Fix are
// empty for warnings that come from a package with its own wording (the access gate's).
type Warning struct {
	Message string
	// Setting is the setting at fault, or empty. A certificate, the serving certificate or the Entra
	// client certificate, is named as the operator gave it, by its flag too, in the log as well (#619),
	// and so is a host list in its duplicate warnings, and a setting a warning names in its message
	// (config.ListWarning, ADR-0032 R7); other settings are named by their variable (#623).
	Setting string
	Fix     string
}

func (w Warning) log(log *slog.Logger) {
	if w.Setting == "" {
		log.Warn(w.Message)
		return
	}
	log.Warn(w.Message, "setting", w.Setting, "reason", w.Fix)
}

// warningOf is the startup warning for a check result that warns or fails, naming setting; ok is
// false for any other result.
func warningOf(r doctor.Result, setting string) (w Warning, ok bool) {
	if r.Status != doctor.Warn && r.Status != doctor.Fail {
		return Warning{}, false
	}
	return Warning{Message: r.Message, Setting: setting, Fix: r.Fix}, true
}

// result is the warning as doctor reports it, under check c: a Warn whose fix names the setting.
// warningOf goes the other way.
func (w Warning) result(c doctor.Check) doctor.Result {
	return c.Result(doctor.Warn, w.Message, warningFix(w))
}

// warningFix is the warning's fix naming its setting, as check and doctor show it; empty for a
// warning without a setting.
func warningFix(w Warning) string {
	if w.Setting == "" {
		return ""
	}
	return w.Setting + ": " + w.Fix
}

// configWarnings are the configuration's warnings that startup logs, check prints and doctor
// reports alike: those of the settings and the store (with authentication, parts not nil) and of the
// upstream's strip list. The error is the store's configuration error.
func configWarnings(cfg *config.Config, parts *authParts) ([]Warning, error) {
	if parts == nil {
		return append(append(viewsRedundantStrips(cfg), listWarnings(cfg)...), gatewayWarnings(cfg)...), nil
	}
	store, err := checkStore(cfg)
	if err != nil {
		return nil, err
	}
	return append(append(append(append(slices.Clone(parts.warnings), store...), viewsRedundantStrips(cfg)...), listWarnings(cfg)...), gatewayWarnings(cfg)...), nil
}

// viewsRedundantStrips are redundantStrips for each resource.
func viewsRedundantStrips(cfg *config.Config) []Warning {
	var w []Warning
	for _, u := range cfg.Upstreams() {
		w = append(w, redundantStrips(cfg, u)...)
	}
	return w
}

// listWarnings are the host lists' entries their checks cannot tell apart once folded (ADR-0032 R7).
func listWarnings(cfg *config.Config) []Warning {
	var out []Warning
	for _, w := range append(slices.Clone(cfg.ListWarnings), cfg.DenylistWarnings(registration.DenylistKey)...) {
		out = append(out, Warning{Message: w.Message, Setting: w.Setting, Fix: w.Fix})
	}
	return out
}

// String is the warning on one line, for check and doctor.
func (w Warning) String() string {
	if w.Setting == "" {
		return w.Message
	}
	return w.Message + " (" + warningFix(w) + ")"
}

// loadAuthParts reads the sealing keys and the static clients and validates the IdP and gate
// settings. Errors name the file or setting at fault. idpHTTP reaches the IdP; nil is the default
// client (tests give a fake's).
func loadAuthParts(cfg *config.Config, idpHTTP *http.Client) (*authParts, error) {
	ring, err := token.LoadKeyRing(cfg.KeysDir, secretCheck(cfg))
	if err != nil {
		// No key generation (ADR-0007 §5): the operator creates the first key.
		return nil, fmt.Errorf("%s: %w (see docs/how-to/sealing-keys.md)", cfg.Values.NameAsGiven("keys-dir"), err)
	}
	p := &authParts{ring: ring, sealers: map[string]*token.Sealer{}}
	for i := range cfg.Resources {
		u := cfg.URL(&cfg.Resources[i]).String()
		if p.sealers[u], err = token.NewSealer(ring, u); err != nil {
			return nil, err
		}
	}
	for _, b := range []struct {
		box     **token.Box
		purpose token.Purpose
	}{{&p.loginBox, token.PurposeLogin}, {&p.idpBox, token.PurposeIdPTokens}, {&p.consentBox, token.PurposeConsent}, {&p.hintBox, token.PurposeConsentHint}, {&p.sessionBox, token.PurposeMCPSession}, {&p.gatewayBox, token.PurposeGatewaySession}, {&p.requestStateBox, token.PurposeRequestState}, {&p.relayBox, token.PurposeRelay}} {
		if *b.box, err = token.NewBox(ring, b.purpose, nil); err != nil {
			return nil, err
		}
	}
	checkSecret := secretCheck(cfg)
	loose := looseSecretFiles(cfg) // with the static clients' error below, reported at once
	p.jti = registration.NewStoreJTICache(nil)
	opts := append([]registration.LoadOption{registration.WithSecretCheck(checkSecret)}, staticClientsOptions(cfg)...)
	p.static, err = registration.LoadStatic(cfg.StaticClientsFile, os.ReadFile, p.jti, opts...)
	if err != nil {
		loose = append(loose, staticClientsError(cfg, err))
	}
	if err := errors.Join(loose...); err != nil {
		return nil, err
	}
	if p.clientDeny, err = registration.NewDenylist(cfg.ClientDenylist); err != nil {
		if ee := (*registration.EntryError)(nil); errors.As(err, &ee) {
			return nil, cfg.RefusedDenylistEntry(ee.Index, ee.Reason)
		}
		return nil, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven("client-denylist"), err) // defensive: NewDenylist returns only *EntryError
	}
	for _, id := range p.static.IDs() {
		if p.clientDeny.DeniesClient(id) { // the denylist never refuses a static client (#338)
			return nil, fmt.Errorf("%s: %q is a static client, which the denylist never refuses; remove it from %s instead",
				cfg.Values.NameAsGiven("client-denylist"), id, cfg.Values.NameAsGiven("static-clients-file"))
		}
	}
	if p.assertionKeys, err = assertionKeys(cfg); err != nil {
		return nil, err
	}
	p.warnings = append(p.warnings, assertionKeyWarnings(cfg, p.assertionKeys)...)
	if p.idp, err = newIdentityProvider(cfg, idpHTTP); err != nil {
		return nil, err
	}
	p.warnings = append(p.warnings, p.idp.warnings...)
	var gateWarnings []string
	p.gate, gateWarnings, err = gate.New(gate.Rules{Tenants: cfg.GateTenants, Roles: cfg.GateRoles, Groups: cfg.GateGroups,
		EmailDomains: cfg.GateEmailDomains, HostedDomains: cfg.GateHostedDomains},
		gate.Options{IdP: p.idp.gateIdP, Tenant: cfg.EntraTenant, AllowEmpty: cfg.GateAllowEmpty, Resources: gateResources(cfg)})
	if err != nil {
		return nil, gateError(cfg, err)
	}
	for _, w := range gateWarnings {
		p.warnings = append(p.warnings, Warning{Message: w})
	}
	if p.gates, err = resourceGates(cfg, p.gate, gate.Options{IdP: p.idp.gateIdP, Tenant: cfg.EntraTenant}); err != nil {
		return nil, err
	}
	for i := range cfg.Resources {
		p.warnings = append(p.warnings, resourceWarnings(cfg, &cfg.Resources[i], p.idp.gateIdP == gate.Entra)...)
	}
	if p.idp.gateIdP == gate.Google {
		p.warnings = append(p.warnings, googleEmailWarnings(cfg)...)
	}
	if cfg.AppTokens == "entra" {
		if p.idp.appTokens == nil {
			return nil, fmt.Errorf("%s=entra needs %s=entra", cfg.Values.NameAsGiven("app-tokens"), cfg.Values.NameAsGiven("idp")) // defensive: config refuses it first
		}
		if cfg.ResourcesFile == "" { // beside a resources file each resource has its own (resourceAppValidator)
			if p.appGate, err = gate.NewApp(gate.AppRules{Roles: cfg.AppRoles, ClientIDs: cfg.AppClientIDs, Tenants: cfg.GateTenants}); err != nil {
				return nil, gateError(cfg, err)
			}
		}
	}
	return p, nil
}

// resourceWarnings are the startup warnings about resource r's settings: the emails and plain
// headers each upstream's assertion carries, its stdio processes' memory, and its consent wording.
func resourceWarnings(cfg *config.Config, r *config.Resource, entra bool) []Warning {
	var w []Warning
	for _, u := range r.Upstreams() {
		if u.Command == nil { // a stdio upstream gets no assertion and no email (ADR-0016 §6)
			w = append(w, emailWarnings(cfg, u, entra)...)
			if u.IdentityHeaders { // they ride on the assertion (ADR-0016 §5); config refuses them otherwise
				named := identityHeadersWarning
				named.Setting = cfg.ValuesOfUpstream(u).Named("identity-headers")
				w = append(w, named)
			}
		}
		// Landlock isolation closes another process's memory too (a tracee must be in its tracer's
		// domain), so the host's ptrace setting matters only for processes byward does not isolate.
		if p := isolationWarning(cfg, u, hostPtraceWarning); p != nil && !landlockIsolates(cfg, u) {
			w = append(w, *p)
		}
	}
	if r.ScopeDescription == "" {
		w = append(w, Warning{Message: "consent page uses generic wording", Setting: cfg.ValuesOf(r).Named("scope-description"),
			Fix: "set it to say in plain words what the " + r.Scope + " scope lets an app do (ADR-0010 §4)"})
	}
	return w
}

// staticClientsOptions are the options the static clients file is read with, for the clients and for
// stdio isolation's own paths alike.
func staticClientsOptions(cfg *config.Config) []registration.LoadOption {
	if !cfg.CIMD && !cfg.DCR {
		return nil
	}
	opts := []registration.LoadOption{registration.AllowNoClients()} // apps can register themselves, so no static client is needed
	// A file the operator named must exist, so a typo fails here. At the default path only nothing
	// at all counts as absent: a dangling symlink (a broken mount) still fails.
	if _, err := os.Lstat(cfg.StaticClientsFile); !cfg.StaticClientsFileNamed && errors.Is(err, fs.ErrNotExist) {
		opts = append(opts, registration.AllowMissingFile())
	}
	return opts
}

// staticClientsError is err, from reading the static clients file, named by its setting.
func staticClientsError(cfg *config.Config, err error) error {
	return fmt.Errorf("%s: %w (see docs/reference/static-clients.md)", cfg.Values.NameAsGiven("static-clients-file"), err)
}

// secretCheck is the permission check for secret files (ADR-0018 §11); --dev turns it off.
func secretCheck(cfg *config.Config) func(string) error {
	if cfg.Dev {
		return func(string) error { return nil }
	}
	return secretfile.Check
}

// looseSecretFiles is one error per secret file that secretCheck refuses (the TLS key's, the trace
// exporter's client key and the PostgreSQL driver's files included), named by its setting or
// variable, and for the federated token file (read at each request, not at start) one if it is
// missing.
func looseSecretFiles(cfg *config.Config) []error {
	check := secretCheck(cfg)
	var loose []error
	for _, f := range cfg.SecretFiles() {
		if err := check(f.Path); err != nil { // no path: a secret pasted where its file's path belongs would show (#461)
			loose = append(loose, fmt.Errorf("%s: %w", f.From, logging.FileError(err)))
		}
	}
	if f := cfg.TLSKeyFile; f != "" {
		if err := check(f); err != nil {
			loose = append(loose, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven("tls-key-file"), logging.FileError(err)))
		}
	}
	// The trace exporter's client key, named by an OTEL_ variable, not a setting; autoexport reads it
	// from the process environment.
	for _, k := range tracing.ClientKeyFiles(os.LookupEnv) {
		if err := check(k.Path); err != nil {
			loose = append(loose, fmt.Errorf("%s: %w", k.Variable, logging.FileError(err)))
		}
	}
	// The secret files the PostgreSQL driver reads, named by the DSN, a PG* variable, a service's
	// section or the default under HOME (#851). Their paths are shown: they are where the operator
	// keeps them, never a value pasted where a path belongs. A service file the driver cannot read
	// is left to the store's own DSN check, which fails on it as pgx does.
	if cfg.StorePostgresDSN != "" {
		files, _ := postgres.SecretFiles(cfg.StorePostgresDSN, os.LookupEnv, os.UserHomeDir)
		for _, f := range files {
			if err := check(f.Path); err != nil {
				loose = append(loose, fmt.Errorf("%s: %w", storeSecretName(cfg, f), logging.FileError(err)))
			}
		}
	}
	// A federated token is a credential too, though it is read at each request, not at start.
	if f := cfg.EntraFederatedTokenFile; f != "" {
		// It must exist even in --dev, as every other secret file must to be read at start.
		if _, err := os.Stat(f); err != nil {
			loose = append(loose, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven("entra-federated-token-file"), logging.FileError(err)))
		} else if err := check(f); err != nil {
			loose = append(loose, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven("entra-federated-token-file"), logging.FileError(err)))
		}
	}
	return loose
}

// storeSecretName names a secret file of the PostgreSQL driver by what it is, its path and where
// its setting came from, such as "the PostgreSQL password file /home/b/.pgpass (passfile, the
// default under HOME)".
func storeSecretName(cfg *config.Config, f postgres.SecretFile) string {
	what := "the PostgreSQL " + f.Setting
	switch f.Setting {
	case "sslkey":
		what = "the PostgreSQL client key"
	case "passfile":
		what = "the PostgreSQL password file"
	case "servicefile":
		what = "the PostgreSQL service file"
	}
	from := "from " + f.Source
	switch f.Source {
	case "the DSN":
		from = "from the DSN, " + cfg.Values.NameAsGiven("store-postgres-dsn")
	case "the default":
		from = "the default under HOME"
	}
	return fmt.Sprintf("%s %s (%s, %s)", what, f.Path, f.Setting, from)
}
