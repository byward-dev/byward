package config

import (
	"flag"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/permission"
)

// Config is the validated configuration.
type Config struct {
	PublicURL *url.URL
	// StdioMaxProcesses and StdioMaxPerUser cap the stdio upstream processes of every resource
	// (ADR-0003 §5, ADR-0035 §7).
	StdioMaxProcesses, StdioMaxPerUser int
	Listen                             string
	InternalListen                     string // "" when the internal listener is off
	// AllowedOrigins are origins as browsers serialize them (browserOrigin, host.Origin), the form
	// origin.Origins compares a browser's Origin header in once folded the same way (ADR-0032 A3).
	AllowedOrigins []string
	AllowedHosts   []string
	// TrustedProxies are masked, with IPv4-mapped prefixes unmapped, since logging.ClientAddress
	// compares unmapped peers.
	TrustedProxies []netip.Prefix

	// TLSCertFile and TLSKeyFile serve TLS on the public listener (#183); both "" when it is plain
	// HTTP, as behind an ingress that terminates TLS.
	TLSCertFile, TLSKeyFile string

	// OAuthRateLimits is requests per minute per client address, by endpoint name.
	OAuthRateLimits map[string]int
	LogFormat       string
	Dev             bool
	// NoAuth serves the upstream with no authentication (ADR-0027).
	NoAuth bool
	// The broker (slice 1.2): Entra as the IdP, static clients.
	EntraTenant       string
	EntraClientID     string
	EntraClientSecret string
	// EntraFederatedTokenFile replaces the client secret with a federated token, re-read on every
	// token request (ADR-0012 §5); exactly one of it, the client secret and EntraClientCertificate is
	// set.
	EntraFederatedTokenFile string
	// EntraClientCertificate is the PEM of the app's certificate and its key, the third credential
	// form; Load checks only that it is the one set, the IdP adapter parses it.
	EntraClientCertificate string
	// EntraClientSecretExpiresAt is zero when the operator did not say.
	EntraClientSecretExpiresAt time.Time
	// IdP is the IdP adapter: "entra", "oidc" or an OIDC preset (OIDCPresets); it also names the
	// callback path (/callback/<IdP>), audit records and metrics.
	IdP string
	// The generic OIDC adapter (IdP other than entra; ADR-0011 §2).
	OIDCIssuer string
	// OIDCLoopbackHTTP lets the oidc adapter use the http issuer on a loopback host, and http
	// endpoints on loopback with it: --dev only, and set together with its relaxation, so the
	// adapter is relaxed exactly when the startup log says so (security invariant 12, #355).
	OIDCLoopbackHTTP bool
	OIDCClientID     string
	OIDCClientSecret string
	OIDCClientKey    string // PEM, for private_key_jwt
	OIDCClientKeyID  string
	// OIDCClientKeyAlg is the client assertion's algorithm; "" means the key type's default (PS256 for
	// RSA, ES256 for EC P-256) (#306).
	OIDCClientKeyAlg string
	OIDCScopes       []string
	// OIDCAudience is sent as audience at /authorize (ADR-0033 §4); Auth0's token exchange needs it.
	OIDCAudience     string
	OIDCSubjectClaim string
	// OIDCRolesClaim and OIDCGroupsClaim are the ID token claims roles and groups are read from;
	// default `roles` and `groups` for every preset (#286).
	OIDCRolesClaim, OIDCGroupsClaim string
	OIDCName                        string
	KeysDir                         string
	// AssertionKeysDir holds the identity assertion's signing keys (ADR-0016); each resource has its
	// own header and claims.
	AssertionKeysDir string
	// AuditAllMCPMethods records every MCP request as mcp_request_handled; otherwise only those whose
	// method, as their record gives it (server's auditRequests), is in AuditMCPMethods, none when it is
	// empty (BYWARD_AUDIT_MCP_METHODS).
	AuditAllMCPMethods bool
	AuditMCPMethods    []string
	// OBOClientID and OBOClientSecret are the exchange client, when it is not the sign-in client
	// (ADR-0033 §4); set together, and only with OBOAudience. OBOClientKey (PEM), with OBOClientKeyID
	// and OBOClientKeyAlg, is its private_key_jwt credential instead of the secret (#775), read as
	// OIDCClientKey is.
	OBOClientID, OBOClientSecret                  string
	OBOClientKey, OBOClientKeyID, OBOClientKeyAlg string
	StaticClientsFile                             string
	// StaticClientsFileNamed: the operator set the path, so the file must exist; the default may be
	// absent when CIMD or DCR is on.
	StaticClientsFileNamed bool
	// The access gate (slice 1.5, ADR-0015); validated by gate.New when the broker is wired.
	GateTenants, GateRoles, GateGroups, GateEmailDomains, GateHostedDomains []string
	// AppTokens is "entra" when the MCP endpoint accepts Entra app-only tokens, else "off"
	// (ADR-0022); AppRoles and AppClientIDs are the app gate.
	AppTokens              string
	AppRoles, AppClientIDs []string
	GateAllowEmpty         bool
	// Consent page wording (ADR-0010 §4).
	OperatorName string
	// The store (slice 1.3): SQLite in StoreDir, its restore counter in StoreCounterFile. The
	// key, client and store paths default to paths in DataDir.
	DataDir          string
	StoreDir         string
	StoreCounterFile string
	// StorePostgresDSN selects the PostgreSQL store instead of SQLite (#227): the connection
	// string, read from its secret file. It holds a password: never log it.
	StorePostgresDSN string
	// RateLimitStoreTimeout bounds one call to the PostgreSQL store's shared rate-limit count
	// (#902); past it the replica applies its own budget alone.
	RateLimitStoreTimeout time.Duration
	RefreshGrace          time.Duration
	// Token lifetimes (ADR-0006 §5): the access token's, the grant's absolute one (its refresh
	// tokens') and a refresh token's idle one.
	AccessTokenLifetime, RefreshTokenLifetime, RefreshTokenIdleLifetime time.Duration
	// Client ID Metadata Documents (slice 2.1, ADR-0008 §4, §8).
	CIMD                               bool
	CIMDTrustedHosts, CIMDAllowedHosts []string
	// Dynamic client registration (slice 2.2, ADR-0008 §2-3) and the client denylist (§9).
	DCR            bool
	ClientDenylist []string
	// IDJAG: /token redeems ID-JAGs with the jwt-bearer grant (ADR-0034).
	IDJAG bool
	// InContainer is set when the proxy runs in a container (/.dockerenv or /run/.containerenv)
	// with its own network namespace; host networking does not count (see ownNetwork).
	InContainer bool

	// Resources are the protected resources the proxy serves (ADR-0035), never none: the flat settings
	// make one, named "", at the public URL's path; a resources file makes one per entry. ResourcesFile
	// is that file's path, "" without one. Every per-resource setting is read from Resources: Config
	// has no field of a resource's (TestTheFlatSettingsFillTheOneResourceAndNoConfigField).
	Resources     []Resource
	ResourcesFile string
	// Callers are the resources file's caller sets by name (ADR-0036 §4), which gateway upstreams' tool
	// permissions name; nil without any.
	Callers map[string]permission.CallerSet
	// DefaultResource is the flat settings' one resource, Resources[0], and nil with a resources file,
	// even a one-entry one (ADR-0035 §11): the resource a request that names none gets, and the one
	// whose metadata is also served at the root. Code outside config reads it, never ResourcesFile, to
	// tell the two forms apart.
	DefaultResource *Resource

	Values *Values
	// ListWarnings are the list settings' entries that their check cannot tell apart once folded
	// (ADR-0032 R7, #1104): two that name the same host or origin, or one that names a host always
	// allowed anyway (the public URL's own; a trusted CIMD host in the allowed list); two of any other
	// multi-entry setting with one key (duplicateWarnings); and a trusted proxy range that trusts every
	// client (trustAllWarnings). They load, as a warning. The client denylist's warnings are
	// DenylistWarnings, which take registration's key.
	ListWarnings []ListWarning
	// Relaxations lists every relaxation in effect (--dev, --insecure-no-auth), for the startup log
	// and check --offline (security invariant 12).
	Relaxations []string
}

// Actions are command-line-only flags that do something instead of running the proxy.
type Actions struct {
	Version     bool
	JSON        bool
	PrintConfig bool
}

// Load resolves and validates the configuration.
func Load(args, environ []string, readFile readFileFunc) (*Config, Actions, error) {
	var act Actions
	vals, err := resolve(registry, args, environ, readFile, func(fs *flag.FlagSet) {
		fs.BoolVar(&act.Version, "version", false, "print version and build information")
		fs.BoolVar(&act.JSON, "json", false, "with --version: print JSON")
		fs.BoolVar(&act.PrintConfig, "print-config", false, "print the effective configuration and exit")
	})
	if err != nil {
		return nil, act, err
	}
	if act.Version {
		return nil, act, nil
	}
	c, err := validate(vals, readFile, inContainer(readFile), true)
	return c, act, err
}

// LoadEnvironment resolves and validates the configuration of a command that takes no arguments,
// such as `byward jwks`: settings come from the environment only, so its errors never suggest a stdio
// upstream command after -- (#499).
func LoadEnvironment(environ []string, readFile readFileFunc) (*Config, error) {
	vals, err := resolve(registry, nil, environ, readFile, nil)
	if err != nil {
		return nil, err
	}
	return validate(vals, readFile, inContainer(readFile), false)
}

// authSettings validate authenticated mode's settings, in this order; a feature with settings of its
// own adds its check here. A check of the proxy's own settings ignores the Resource; one of a
// resource's fills it, and one of its upstream's fills that.
var authSettings = []func(*Config, *Resource, *Values) []error{
	(*Config).consent,
	proxyOwn((*Config).idp),
	proxyOwn((*Config).gate),
	proxyOwn((*Config).appTokens),
	proxyOwn((*Config).idJAG),
	proxyOwn((*Config).paths),
	proxyOwn((*Config).storeBackend),
	proxyOwn((*Config).rateLimitStoreTimeout),
	proxyOwn((*Config).refreshGrace),
	proxyOwn((*Config).lifetimes),
	ofUpstream((*Config).assertion),
	proxyOwn((*Config).clientSources),
}

// proxyOwn is a check of the proxy's own settings as an authSettings entry.
func proxyOwn(check func(*Config, *Values) []error) func(*Config, *Resource, *Values) []error {
	return func(c *Config, _ *Resource, v *Values) []error { return check(c, v) }
}

// ofUpstream is a check of a resource's upstream's settings as an authSettings entry.
func ofUpstream(check func(*Config, *Upstream, *Values) []error) func(*Config, *Resource, *Values) []error {
	return func(c *Config, r *Resource, v *Values) []error { return check(c, &r.Upstream, v) }
}

// dependentAuthSettings run after every header setting, the upstream credential's included, for
// checks of the upstream's settings that compare against them.
var dependentAuthSettings = []func(*Config, *Upstream, *Values) []error{
	(*Config).onBehalfOf,
}

// validate checks the resolved settings. readFile reads the resources file and its secret files;
// container says byward runs in a container; dashes says the command takes a stdio upstream command
// after --, so an error may suggest one. With a resources file, every per-resource setting is read for
// each resource there (Config.resources), and the flat ones, all at their defaults, are not checked.
func validate(v *Values, readFile readFileFunc, container, dashes bool) (*Config, error) {
	withFile := !v.empty("resources-file")
	if errs := parseSecretKinds(v); len(errs) > 0 { // before any parser reads the value, or anything shows it
		return nil, joinErrors(errs)
	}
	c := &Config{Values: v, InContainer: container}
	// The flat settings' resource: served without a resources file; beside one, its settings are all
	// at their defaults and only checked, as before, and each resource of the file is read for itself.
	flat := &Resource{}
	var errs []error
	var errWord error
	if flat.ResourceName, errWord = parseName(v.value("resource-name"), "a name"); errWord != nil {
		errs = append(errs, errWord)
	}
	if c.LogFormat, errWord = parseWord(v.value("log-format"), "json", "text"); errWord != nil {
		errs = append(errs, errWord)
	}
	if flat.Scope, errWord = parseScope(v.value("scope")); errWord != nil {
		errs = append(errs, errWord)
	}
	// Parsed straight into the field: --dev is read only as Config.Dev, where the guard test counts
	// every reader (#355).
	var err error
	if c.Dev, err = v.boolean("dev"); err != nil {
		errs = append(errs, err)
	}
	noAuth, err := v.boolean("insecure-no-auth")
	if err != nil {
		errs = append(errs, err)
	}
	c.NoAuth = noAuth
	if c.Dev {
		// The server skips its check of secret file permissions in development mode (ADR-0018 §11).
		c.Relaxations = append(c.Relaxations, "secret file permissions are not checked")
	}

	if relaxed, err := checkInlineSecrets(v, c.Dev); err != nil {
		errs = append(errs, err)
	} else if relaxed != "" {
		c.Relaxations = append(c.Relaxations, relaxed)
	}

	c.PublicURL, err = parsePublicURLAs(v.value("public-url"), withFile)
	if err != nil {
		errs = append(errs, err)
	} else {
		if c.PublicURL.Scheme == "http" {
			switch {
			case !c.Dev && !c.NoAuth:
				errs = append(errs, errorf("%s: http on loopback needs --dev", v.NameAsGiven("public-url")))
			default:
				c.Relaxations = append(c.Relaxations, "http public URL on loopback")
			}
		}
	}
	if !withFile {
		errs = append(errs, c.upstream(&flat.Upstream, v, dashes)...)
		errs = append(errs, c.resourceProcessCap(flat, v)...)
	}
	errs = append(errs, c.tls(v)...)

	if c.Listen, err = parseListen(v.value("listen"), "host:port such as 127.0.0.1:8080"); err != nil {
		errs = append(errs, err)
	}
	if !v.empty("internal-listen") {
		if c.InternalListen, err = parseListen(v.value("internal-listen"), "host:port such as 127.0.0.1:9090, or empty"); err != nil {
			errs = append(errs, err)
		} else if c.InternalListen == c.Listen && !strings.HasSuffix(c.Listen, ":0") {
			errs = append(errs, errorf("%s: must differ from %s; metrics and probes never share the public listener", v.NameAsGiven("internal-listen"), v.NameAsGiven("listen")))
		}
	}
	var originErrs []error
	c.AllowedOrigins, originErrs = parseOrigins(v.value("allowed-origins"))
	errs = append(errs, originErrs...)
	if c.TrustedProxies, err = parseProxies(v.value("trusted-proxies")); err != nil {
		errs = append(errs, err)
	}
	var rateErrs []error
	c.OAuthRateLimits, rateErrs = parseRateLimits(v.value("oauth-rate-limits"))
	errs = append(errs, rateErrs...)
	var auditErrs []error
	c.AuditAllMCPMethods, c.AuditMCPMethods, auditErrs = parseAuditMCPMethods(v.value("audit-mcp-methods"))
	errs = append(errs, auditErrs...)
	var hostErrs []error
	c.AllowedHosts, hostErrs = parseAllowedHosts(v.value("allowed-hosts"))
	errs = append(errs, hostErrs...)
	if c.PublicURL != nil { // a refused entry makes validate return no Config, so no place is ever wrong
		c.ListWarnings = append(c.ListWarnings, c.browserListWarnings()...)
	}
	if flat.ResourceDocumentation, err = parseResourceDocumentation(v.value("resource-documentation")); err != nil {
		errs = append(errs, err)
	}
	if c.NoAuth && c.PublicURL != nil {
		errs = append(errs, checkNoAuth(c, v)...)
	}
	if c.NoAuth && v.stdioUpstream() { // with a resources file, Config.resources says it for any stdio resource
		c.Relaxations = append(c.Relaxations, "stdio upstream without authentication: anyone who can reach the proxy starts upstream processes, bounded only by "+
			v.NameAsGiven("stdio-max-processes")+", and every process runs as the same anonymous user")
	}
	if !c.NoAuth {
		for _, check := range authSettings {
			errs = append(errs, check(c, flat, v)...)
		}
		c.ListWarnings = append(c.ListWarnings, c.serverListWarnings()...) // a refused entry makes validate return no Config
	}
	errs = append(errs, c.upstreamCredential(&flat.Upstream, v)...)
	if !c.NoAuth && !withFile {
		for _, check := range dependentAuthSettings {
			errs = append(errs, check(c, &flat.Upstream, v)...)
		}
	}
	errs = append(errs, c.headerClashes(&flat.Upstream, v)...)
	if withFile {
		errs = append(errs, uniqueErrors(c.resources(v, readFile))...)
	} else if c.PublicURL != nil {
		flat.Path = c.PublicURL.Path
		c.Resources = []Resource{*flat}
		c.DefaultResource = &c.Resources[0]
	}
	// The environment was read once, for the secrets a resource's EnvKey names; a loaded Config keeps no
	// copy of it (ADR-0036 §2).
	v.environ = nil
	for _, u := range c.Upstreams() { // each upstream's; a gateway resource's own are cleared below
		if u.values != nil {
			u.values.environ = nil
		}
	}
	for i := range c.Resources {
		if rv := c.Resources[i].values; rv != nil {
			rv.environ = nil
		}
	}
	if len(errs) > 0 {
		return nil, joinErrors(errs)
	}
	c.ListWarnings = append(append(c.ListWarnings, c.duplicateWarnings()...), c.trustAllWarnings()...)
	return c, nil
}

// uniqueErrors is errs without a refusal said twice: a setting of the proxy's own that each resource's
// checks read, such as an exchange client's, is refused once per resource (Config.resources).
func uniqueErrors(errs []error) []error {
	seen := map[string]bool{}
	out := errs[:0:0]
	for _, e := range errs {
		if !seen[e.Error()] {
			seen[e.Error()] = true
			out = append(out, e)
		}
	}
	return out
}

// Origin is the public URL's origin as browsers send it (browserOrigin).
func (c *Config) Origin() string { return browserOrigin(c.PublicURL) }

// ShownUpstreamURL is u's HTTP upstream URL as doctor names it: through BYWARD_UPSTREAM_URL's
// shape, as the proxy parsed it, not as given (Values.display), so it is the URL the identity
// assertion's aud names. A Config built by hand, without Values, shows it as Hidden.
func (c *Config) ShownUpstreamURL(u *Upstream) string {
	if !c.ValuesOfUpstream(u).holds("upstream-url") || u.URL == nil {
		return logging.Hidden
	}
	return lookup("upstream-url").shape.display(u.URL.String())
}

// ShownIssuer is the oidc IdP's issuer as doctor names it: through BYWARD_OIDC_ISSUER's shape, or,
// when that is unset, the preset's own issuer (OIDCDefaultIssuers), which is byward's.
func (c *Config) ShownIssuer() string {
	switch {
	case !c.Values.holds("oidc-issuer"):
		return logging.Hidden
	case !c.Values.empty("oidc-issuer"):
		return c.Values.display("oidc-issuer")
	}
	return c.OIDCIssuer
}

// Issuer is the broker's issuer, derived once from the public URL: its scheme, host and port.
func (c *Config) Issuer() string { return c.PublicURL.Scheme + "://" + c.PublicURL.Host }
