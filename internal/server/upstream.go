package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/tokensocket"
	"github.com/byward-dev/byward/internal/tracing"
	"github.com/byward-dev/byward/internal/upstream/answer"
	"github.com/byward-dev/byward/internal/upstream/relay"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// noAuthIdentity is the one user every stdio process acts for without authentication (ADR-0027).
var noAuthIdentity = stdio.Identity{Subject: "anonymous", Issuer: "urn:byward:no-auth"}

// upstream is the configured upstream adapter (ADR-0003).
type upstream struct {
	handler http.Handler
	// drain ends the adapter's open subscriptions before the requests are cancelled; shutdown stops
	// what the adapter runs, and kill ends it at once. All nil for an HTTP upstream.
	drain    func()
	shutdown func(context.Context) error
	kill     func()
}

// newUpstream builds the HTTP relay, or the stdio bridge when a command is configured. A stdio
// command that does not exist fails here, at startup. With minter (authentication on), every
// request to an HTTP upstream carries the identity assertion (ADR-0016); with down, a downstream
// API token too, which a stdio process asks its token socket for instead (ADR-0017).
// pool is the process caps every stdio upstream shares. ends ends the upstream's streams with their
// tokens; nil for a gateway resource's upstream, whose core does, and without authentication.
func newUpstream(cfg *config.Config, u *config.Upstream, pool *stdio.Pool, log *slog.Logger, o Observability, minter *assertion.Minter, down *downstreamTokens, ends *resource.TokenEnd) (*upstream, error) {
	if u.Command == nil {
		opts := []relay.Option{relay.WithRefusalObserver(func(status int) {
			o.Metrics.UpstreamRefused(metrics.Upstream{Resource: u.Resource, Name: u.Name}, status)
		}), relay.WithTokenEnd(ends)}
		tc, err := upstreamTLS(cfg, u, log, time.Now)
		if err != nil {
			return nil, err
		}
		if tc != nil {
			opts = append(opts, relay.WithTLS(tc))
		}
		if minter != nil {
			return &upstream{handler: assertingUpstream(u, log, minter, down, opts...)}, nil
		}
		return &upstream{handler: httpUpstream(u, log, opts...)}, nil
	}
	name := stdioName(u)
	sc := stdioConfig(u, pool, name, log, o)
	if down != nil {
		sc.DownstreamToken = down.forProcess
	}
	host := hostIsolation()
	iso, findings, err := planIsolation(cfg, u, host)
	if err != nil {
		return nil, fmt.Errorf("stdio upstream: %w", err)
	}
	for _, f := range findings {
		f.log(log)
	}
	sc.Isolation, sc.TempDir = iso, host.tempDir // the plan checked the session directories' parent
	sc.Reaper = processReaper()
	m, err := newStdioManager(cfg, u, sc)
	if err != nil {
		return nil, err
	}
	bc := stdioBridgeConfig(cfg, u, m, log.With("upstream", name))
	bc.TokenEnd = ends
	b := newStdioBridge(bc)
	var h http.Handler = b
	if down != nil {
		// The same check as for an HTTP upstream: a request whose user has no downstream token is
		// answered in the proxy's name (ADR-0025 shapes) before it reaches the process, and the
		// token it gets is cached for the process to ask for.
		h = down.middleware(h)
	}
	return &upstream{handler: h, drain: b.Drain, shutdown: m.Shutdown, kill: m.Kill}, nil
}

// stdioConfig is stdio upstream u's settings, in pool, with each eviction audited.
func stdioConfig(u *config.Upstream, pool *stdio.Pool, name string, log *slog.Logger, o Observability) stdio.Config {
	return stdio.Config{Name: name, Command: u.Command, Env: u.Env, Pool: pool, Resource: u.Resource,
		StreamIdleTimeout: u.StdioStreamIdleTimeout, Log: log,
		Evicted: func(ev stdio.Eviction) {
			o.Audit.Record(nil, audit.Event{Name: audit.ProcessEvicted, Outcome: audit.Success, Reason: ev.Reason, UserKey: ev.ID.Subject,
				OpenStreams: ev.OpenStreams, Resource: u.Resource, Upstream: u.Name}) // the evicted process's resource and gateway upstream: Evicted is the victim's own
		}}
}

// stdioBridgeConfig is the bridge that serves m's processes over MCP, with the request timeout
// (stdio-request-timeout). It answers the pings of a gateway resource's upstream, the only kind with a
// name; a direct one tells the request's audit record what the body asks, as the gateway does for its own.
func stdioBridgeConfig(cfg *config.Config, u *config.Upstream, m *stdio.Manager, log *slog.Logger) stdio.BridgeConfig {
	c := stdio.BridgeConfig{Manager: m, Identity: stdioIdentity(cfg), Log: log, RequestTimeout: u.StdioRequestTimeout, AnswerPings: u.Name != ""}
	if u.Name == "" {
		c.Read = recordRead
	}
	return c
}

// processReaper is the Reaper every stdio upstream of the process shares (#1183), once byward's
// main has made the process a child subreaper; nil otherwise, as in a test binary.
var processReaper = sync.OnceValue(func() *stdio.Reaper {
	if !isolation.IsChildSubreaper() {
		return nil
	}
	return stdio.NewReaper()
})

// newStdio and newStdioBridge are stdio.New and stdio.NewBridge; tests replace them to see the wired
// configuration.
var (
	newStdio       = stdio.New
	newStdioBridge = stdio.NewBridge
)

// newStdioManager is stdio.New with the settings named in its error. It finds the command and
// starts nothing; processes start per user (ADR-0003).
func newStdioManager(cfg *config.Config, u *config.Upstream, sc stdio.Config) (*stdio.Manager, error) {
	m, err := newStdio(sc)
	switch {
	case errors.Is(err, stdio.ErrTempDirTooLong): // its fix is TMPDIR, which it names
		return nil, fmt.Errorf("stdio upstream (%s): %w", cfg.ValuesOfUpstream(u).NameAsGiven(downstreamTokenSetting(u)), err)
	case err != nil:
		return nil, fmt.Errorf("stdio upstream (%s): %w", stdioSettingNames(cfg, u), err)
	}
	return m, nil
}

// stdioSettingNames names the settings the stdio upstream's command is found by, as the operator gave
// them (#623): the command, and its environment file when one is given with any line, as it can set
// the PATH the command is looked up on.
func stdioSettingNames(cfg *config.Config, u *config.Upstream) string {
	if u.Env == nil {
		return cfg.ValuesOfUpstream(u).CommandNameAsGiven()
	}
	return cfg.ValuesOfUpstream(u).CommandNameAsGiven() + ", " + cfg.ValuesOfUpstream(u).NameAsGiven("upstream-env")
}

// checkUpstream is what check --offline and doctor ask of the upstream without reaching it: a stdio
// command that can be found and, with On-Behalf-Of, a temporary directory short enough for the
// token socket, with the same checks startup makes. Of an HTTP upstream, its TLS files must read as
// startup reads them (readUpstreamTLS, #189).
func checkUpstream(cfg *config.Config, u *config.Upstream) error {
	if u.Command == nil {
		return readUpstreamTLS(cfg, u)
	}
	_, err := offlineStdioManager(cfg, u)
	return err
}

// offlineStdioManager is the stdio upstream's manager as startup makes it, for the checks that start
// no process.
func offlineStdioManager(cfg *config.Config, u *config.Upstream) (*stdio.Manager, error) {
	host := hostIsolation()
	iso, _, err := planIsolation(cfg, u, host)
	if err != nil {
		return nil, fmt.Errorf("stdio upstream: %w", err)
	}
	// With the plan's Isolation, as at startup: the manager then refuses an env that sets HOME or TMPDIR.
	sc := stdio.Config{Name: stdioName(u), Command: u.Command, Env: u.Env, Isolation: iso, TempDir: host.tempDir}
	if u.DownstreamTokens() {
		sc.DownstreamToken = offlineDownstreamToken
	}
	return newStdioManager(cfg, u, sc)
}

// failWithoutSessionDir makes doctor's upstream result a failure when byward cannot make a stdio process's
// session directory (#1292), as on a read-only root without a volume at the temporary directory: no
// process of it starts then, and every request to it fails. Only doctor asks: check --offline writes
// nothing, and may run on another machine. checkUpstream has already refused a manager that startup
// would refuse.
func failWithoutSessionDir(cfg *config.Config, u *config.Upstream, res *doctor.Result) {
	m, err := offlineStdioManager(cfg, u)
	if err != nil {
		return
	}
	if err := m.CheckSessionDir(); err != nil {
		dir := hostIsolation().tempDir
		res.Status = doctor.Fail
		res.Message += fmt.Sprintf("; but byward cannot create a session directory in its temporary directory %s, so no process of this upstream can start and every request to it fails: %v", dir, logging.FileError(err))
		res.Fix = "make " + dir + " writable for byward's user, such as with a volume mounted there, or set TMPDIR to a directory that is (docs/how-to/stdio-upstream.md)"
	}
}

// stdioIsolationResults are doctor's stdio isolation results; none for an HTTP upstream. checkUpstream
// has already refused a plan that refuses startup.
func stdioIsolationResults(cfg *config.Config, u *config.Upstream) []doctor.Result {
	if u.Command == nil {
		return nil
	}
	_, findings, _ := planIsolation(cfg, u, hostIsolation())
	return isolationResults(findings)
}

// offlineDownstreamToken turns the token socket on for offlineStdioManager, so its path is checked as at
// startup; offlineStdioManager starts no process, so nothing asks it.
func offlineDownstreamToken(context.Context, stdio.Identity) tokensocket.DownstreamToken {
	return tokensocket.DownstreamToken{Error: downstream.Unavailable}
}

// upstreamResult tells doctor's reader which upstream is configured; doctor checks the proxy in front
// of it and never reaches the upstream itself. proxy is the relay's: an HTTP proxy from the
// environment that the upstream's requests go through is named by its scheme and host alone. A
// setting whose credentials hold an unescaped character comes back with them split between the
// host and the path, query or fragment, or as an opaque URL with no host, so such a proxy is not
// named at all.
func upstreamResult(cfg *config.Config, u *config.Upstream, proxy func(*http.Request) (*url.URL, error)) doctor.Result {
	res := doctor.CheckUpstream.Result(doctor.Pass, "", "")
	if u.Command == nil {
		shown := cfg.ShownUpstreamURL(u) // through its shape: a query can hold an API key (#458)
		res.Message = "HTTP upstream " + shown + "; doctor checks the proxy in front of it, not the upstream itself"
		switch via, err := proxy(&http.Request{URL: u.URL}); {
		case err != nil: // Go's one refusal: HTTP_PROXY while REQUEST_METHOD is set, as under CGI
			res.Status = doctor.Warn
			res.Message += "; Go refuses HTTP_PROXY because REQUEST_METHOD is set in the environment, so every request to the upstream fails"
			res.Fix = "unset REQUEST_METHOD or HTTP_PROXY in the proxy's environment; NO_PROXY does not help, since Go refuses HTTP_PROXY under CGI before it reads NO_PROXY"
		case envproxy.Malformed(via):
			res.Status = doctor.Warn
			res.Message += "; the environment's HTTP proxy setting has an unescaped character in its credentials (such as /, ? or #), so Go cannot read the host it dials and may read part of the credentials as that host"
			res.Fix = "percent-encode the credentials in HTTPS_PROXY or HTTP_PROXY (/ as %2F, ? as %3F, # as %23, and so on)"
		case via != nil:
			res.Message += "; requests to it go through the HTTP proxy " + (&url.URL{Scheme: via.Scheme, Host: via.Host}).String() +
				" from the environment (list the upstream's host in NO_PROXY to reach it directly)"
			if via.Scheme == "https" {
				httpsProxyTLS(cfg, u, &res)
			}
		}
		if !cfg.NoAuth {
			res.Message += "; requests carry the identity assertion in " + u.AssertionHeader + ", with aud " + shown
		}
		if u.Credential != "" {
			res.Message += "; the operator's upstream credential is set and sent in " + u.CredentialHeader
		}
		if u.DownstreamTokens() {
			res.Message += "; and " + downstreamTokenDesc(u) + " in " + u.OBOHeader + " (" + downstreamTokenFix(u) + ")"
		}
		return res
	}
	res.Message = "stdio upstream " + stdioName(u) + ": the command was found; doctor does not start it (a process starts per user at their first MCP request)"
	if u.DownstreamTokens() {
		res.Message += "; each process can ask its token socket (BYWARD_DOWNSTREAM_TOKEN_SOCKET) for " + downstreamTokenDesc(u) + " (" + downstreamTokenFix(u) + ")"
	}
	failWithoutSessionDir(cfg, u, &res)
	return res
}

// httpsProxyTLS warns when an upstream's TLS settings also apply to the https proxy in front of it:
// Go's transport speaks TLS to an https proxy with the same configuration as to the upstream
// (net/http's addTLS), so the proxy must chain to the upstream's CA bundle, and is offered its client
// certificate if it asks for one (#189).
func httpsProxyTLS(cfg *config.Config, u *config.Upstream, res *doctor.Result) {
	v := cfg.ValuesOfUpstream(u)
	switch {
	case u.TLSCAFile != "":
		res.Status = doctor.Warn
		res.Message += "; that proxy is reached over https and verified only through " + v.NameAsGiven("upstream-tls-ca-file") + ", as the upstream is"
		res.Fix = "add the proxy's CA certificate to that bundle, give the proxy an http:// URL, or list the upstream's host in NO_PROXY"
		if u.TLSClientCertFile != "" {
			res.Message += ", and is offered the certificate in " + v.NameAsGiven("upstream-tls-client-cert")
		}
	case u.TLSClientCertFile != "":
		res.Status = doctor.Warn
		res.Message += "; that proxy is reached over https and is offered the certificate in " + v.NameAsGiven("upstream-tls-client-cert") + " if it asks for one"
		res.Fix = "give the proxy an http:// URL, or list the upstream's host in NO_PROXY, if the proxy should not see that certificate"
	}
}

// downstreamTokenSetting is the setting that turns cfg's downstream tokens on: obo-scopes for
// On-Behalf-Of, obo-audience for a token exchange.
func downstreamTokenSetting(u *config.Upstream) string {
	if u.OBOAudience == "" {
		return "obo-scopes"
	}
	return "obo-audience"
}

// downstreamTokenDesc names the downstream token doctor's upstream check reports: On-Behalf-Of for
// Entra's scopes, or a token exchange for an oidc IdP's audience.
func downstreamTokenDesc(u *config.Upstream) string {
	if u.OBOAudience == "" {
		return "an On-Behalf-Of token for " + strings.Join(u.OBOScopes, " ")
	}
	return "a token-exchange token for " + u.OBOAudience
}

// downstreamTokenFix is what the operator sets up at the IdP for downstreamTokenDesc's token.
func downstreamTokenFix(u *config.Upstream) string {
	if u.OBOAudience == "" {
		return "grant admin consent for these permissions; docs/how-to/downstream-apis.md"
	}
	return "set up the IdP for the token exchange; docs/how-to/downstream-apis.md"
}

// anyUpstream reports whether any upstream of cfg is one that is.
func anyUpstream(cfg *config.Config, is func(*config.Upstream) bool) bool {
	for _, u := range cfg.Upstreams() {
		if is(u) {
			return true
		}
	}
	return false
}

// upstreamID names the upstream in sealed session IDs, so one cannot be replayed against another;
// a named resource's names the resource too (Upstream.Label), so a session is never accepted at
// another resource that fronts the same upstream (ADR-0035 §4). The flat settings' unnamed resource
// keeps the ID it had, so its sessions outlive an upgrade.
func upstreamID(u *config.Upstream) string {
	var id string
	if u.Command != nil {
		id = "stdio:" + stdioName(u)
	} else {
		id = u.URL.String()
	}
	if label := u.Label(); label != "" {
		id = label + ": " + id
	}
	return id
}

// resourceUpstreamID is upstreamID for resource r's session IDs: its upstream's, or for a gateway
// resource, which has several, the resource's own name (#917 G6). A direct resource's is unchanged.
func resourceUpstreamID(r *config.Resource) string {
	if r.IsGateway() {
		return "gateway: resource " + r.Name
	}
	return upstreamID(&r.Upstream)
}

// stdioName names a stdio upstream in logs: a gateway upstream's own name, so two of one resource
// that run the same program are told apart (ADR-0036 §14); else its program's file name.
func stdioName(u *config.Upstream) string {
	if u.Name != "" {
		return u.Name
	}
	return filepath.Base(u.Command[0])
}

// httpUpstream is the relay to the HTTP upstream. The assertion's header and the plain identity
// headers are stripped from every inbound request even when nothing is asserted, so a client can
// never supply them; so is the operator credential's, which the relay then sets (ADR-0016 §5, §7),
// and the On-Behalf-Of header's (ADR-0017 §3).
func httpUpstream(u *config.Upstream, log *slog.Logger, opts ...relay.Option) http.Handler {
	base := []relay.Option{relay.WithInject(tracing.Inject), relay.WithResponseHeaderTimeout(u.HeaderTimeout),
		relay.WithStripped(proxySetHeaders(u)...), relay.WithStripped(u.StripHeaders...), relay.WithoutCookies(broker.CookieNames()...)}
	if cred := u.Credential; cred != "" {
		header := u.CredentialHeader
		base = append(base, relay.WithInject(func(_ context.Context, h http.Header) { h.Set(header, cred) }))
	}
	return relay.New(log, u.URL, append(base, opts...)...)
}

// proxySetHeaders are the headers the proxy sets on upstream requests, or may: the assertion's, the
// plain identity headers, the On-Behalf-Of token's (set with authentication, whether or not
// On-Behalf-Of is on) and the operator credential's.
func proxySetHeaders(u *config.Upstream) []string {
	names := append([]string{u.AssertionHeader}, config.IdentityHeaderNames...)
	if u.OBOHeader != "" {
		names = append(names, u.OBOHeader)
	}
	if u.Credential != "" {
		names = append(names, u.CredentialHeader)
	}
	return names
}

// redundantStrips warns of each BYWARD_UPSTREAM_STRIP_HEADERS entry the relay removes anyway, so
// the operator does not take it for the reason the header is gone.
func redundantStrips(cfg *config.Config, u *config.Upstream) []Warning {
	var out []Warning
	for _, n := range u.StripHeaders {
		if relay.Strips(n, proxySetHeaders(u)...) {
			out = append(out, Warning{Message: n + " is stripped from every upstream request already; the entry changes nothing",
				Setting: cfg.ValuesOfUpstream(u).Named("upstream-strip-headers"), Fix: "remove " + n + " from the list"})
		}
	}
	return out
}

// assertionKey carries a request's minted assertion from withAssertion to the relay.
type assertionKey struct{}

// assertingUpstream is the relay that sends every request with the identity assertion in
// BYWARD_ASSERTION_HEADER, after the inbound copies are gone (ADR-0016 §2, §4).
func assertingUpstream(u *config.Upstream, log *slog.Logger, m *assertion.Minter, down *downstreamTokens, extra ...relay.Option) http.Handler {
	header := u.AssertionHeader
	opts := append([]relay.Option{relay.WithInject(func(ctx context.Context, h http.Header) {
		if tok, ok := ctx.Value(assertionKey{}).(string); ok {
			h.Set(header, "Bearer "+tok)
		}
	})}, extra...)
	if u.IdentityHeaders {
		opts = append(opts, relay.WithInject(identityHeaders(assertedClaims(u))))
	}
	if down == nil {
		return withAssertion(m, log, httpUpstream(u, log, opts...))
	}
	// The downstream token is fetched first: a request refused for want of one gets no assertion.
	return down.middleware(withAssertion(m, log, httpUpstream(u, log, append(opts, relay.WithInject(down.inject))...)))
}

// withAssertion mints the assertion for the user Guard admitted. A request it cannot mint one for
// fails here and never reaches the upstream without it.
func withAssertion(m *assertion.Minter, log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := resource.IdentityFrom(r.Context())
		var tok, jti string
		var err error
		if ok {
			tok, jti, err = m.Mint(id)
		}
		if !ok || err != nil {
			log.ErrorContext(r.Context(), "the identity assertion could not be minted; request refused", "error", err)
			answer.MarkNotRun(r.Context())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !gateway.Own(r.Context()) { // the gateway's own message is not the request the record is of
			recordMinted(r.Context(), jti)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), assertionKey{}, tok)))
	})
}

// stdioIdentity is who a stdio process acts for: the access token's subject under the proxy's
// issuer (ADR-0016 §1, §6), or the anonymous user without authentication.
func stdioIdentity(cfg *config.Config) func(*http.Request) (stdio.Identity, bool) {
	if cfg.NoAuth {
		return func(*http.Request) (stdio.Identity, bool) { return noAuthIdentity, true }
	}
	issuer := cfg.Issuer()
	return func(r *http.Request) (stdio.Identity, bool) {
		id, ok := resource.IdentityFrom(r.Context())
		return stdio.Identity{Subject: id.Subject, Issuer: issuer, PrincipalType: id.PrincipalType, Grant: id.GrantID, Client: id.ClientID},
			ok && id.Subject != ""
	}
}
