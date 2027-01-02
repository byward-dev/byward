package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/ssrfguard"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// auth is the authorization server, which every resource shares (ADR-0035 §11): the broker's routes,
// the readiness checks for its keys and store, and what buildResource builds each resource from.
type auth struct {
	register func(*http.ServeMux)
	checks   []health.Check
	// background runs until ctx ends: it keeps the revocation list fresh (ADR-0006 §3), removes
	// expired store rows (ADR-0007 §1), retries failed revocations (#1319) and runs each of jobs that
	// is not nil (runBackground).
	background func(ctx context.Context, jobs ...func(context.Context))
	// lastRevocations tries the revocations the store failed to save a last time (#1319); Run calls it
	// once every handler has returned, before closeStore.
	lastRevocations func(context.Context)
	// closeStore releases the store; Run calls it after the background work has stopped.
	closeStore func() error
	// events carries the gateway resources' list changes between replicas (ADR-0036 §10).
	events store.Events
	// jwks are the identity assertion's JWKS documents; nil when no resource's upstream is HTTP.
	jwks []jwksDoc
	w    *wiring
	deny *denylist.List
	// app validates app-only tokens (ADR-0022); nil while they are off.
	app resource.Validator
}

// unit is what one resource adds to the authorization server (ADR-0035 §11): its access-token
// validator, with its own sealer, its MCP session binder, and what its upstream presents.
type unit struct {
	validator resource.Validator
	// sessions binds legacy-era MCP sessions to the user (ADR-0004 §2, invariant 13); nil for a gateway
	// resource, which seals its own (gateway).
	sessions func(http.Handler) http.Handler
	// gateway seals a gateway resource's 2025-11-25 client sessions (ADR-0036 §10) and its parked
	// calls' requestState (§3 as amended).
	gateway gatewaySeals
	// upstreams are what each of the resource's upstreams presents, in Resource.Upstreams' order.
	upstreams []upstreamUnit
	// revoked reports whether an identity's token is revoked by now, by the deny list's own check
	// on the token's issue time, as the validator makes it: the resource's streams then end, and a
	// gateway's retry stops acting for it (ADR-0036 §5).
	revoked func(id resource.Identity) bool
}

// upstreamUnit is what one upstream presents to it, on top of its resource's unit.
type upstreamUnit struct {
	// minter signs the identity assertion, with the upstream as aud; nil for a stdio upstream.
	minter *assertion.Minter
	// downstream is On-Behalf-Of (ADR-0017); nil when it is off.
	downstream *downstreamTokens
}

// buildAuth wires the authorization server: sealing keys, the IdP, client registration, the access
// gate, the store and the broker. Errors name the file or setting at fault.
func buildAuth(ctx context.Context, cfg *config.Config, log *slog.Logger, o Observability) (_ *auth, err error) {
	logPaths(cfg, log)
	parts, err := loadAuthParts(cfg, idpHTTPClient)
	if err != nil {
		return nil, err
	}
	if err := parts.idp.refusal(time.Now()); err != nil {
		return nil, err
	}
	ring, ip, static, g := parts.ring, parts.idp, parts.static, parts.gate
	ip.logFailedKeyReloads(log)
	auditStartup(o.Audit, ring, static.IDs())
	log.Info("client sources", "static_clients", len(static.IDs()), "cimd", cfg.CIMD, "dcr", cfg.DCR)
	// What check and doctor report too, the PostgreSQL store's need for the same keys included.
	cfgWarnings, err := configWarnings(cfg, parts)
	if err != nil {
		return nil, err
	}
	for _, w := range cfgWarnings {
		w.log(log)
	}
	log.Info("IdP", "idp", ip.name, "reason", "register this redirect URI with the IdP app: "+ip.redirect)
	for _, w := range ip.startWarningsAt(time.Now()) {
		w.log(log)
	}
	if err := refusedIsolation(cfg); err != nil {
		return nil, err
	}
	st, err := wireStore(ctx, cfg, log, o.Audit)
	if err != nil {
		return nil, err
	}
	// What OAuth requests wait on, each call bounded so a hung store answers them within seconds
	// (#1109); background jobs, the relay and readiness use st itself.
	oauthStore := store.Bounded(st, broker.StoreCallTimeout)
	parts.jti.Bind(oauthStore) // before any client authenticates
	defer func() {             // every later failure closes the store it opened
		if err != nil {
			_ = st.Close()
		}
	}()
	relay, err := storeRelay(cfg, st)
	if err != nil {
		return nil, err
	}
	w := &wiring{cfg: cfg, log: log, o: o, parts: parts, store: oauthStore, relay: relay, resources: brokerResources(cfg, parts),
		guard: ssrfguard.New(ssrfguard.Config{})} // every client-supplied URL (CIMD documents, jwks_uri) goes through it
	w.clientKeys = newClientKeys(w.guard)
	clients := registration.Chain{static}
	var registrar broker.Registrar
	for _, source := range clientSources {
		c, r, err := source(w)
		if err != nil {
			return nil, err
		}
		if c != nil {
			clients = append(clients, c)
		}
		if r != nil {
			registrar = r
		}
	}
	ops := broker.IdPOperations
	if anyUpstream(cfg, (*config.Upstream).DownstreamTokens) {
		ops = append(slices.Clone(ops), opOnBehalfOf)
	}
	o.Metrics.SeedIdPAlerts(ip.name, ops, alertReasons())
	if registrar != nil {
		o.Metrics.SeedDCRRegistrations(broker.RegistrationOutcomes)
	}
	jwksURI, jwksAlgs := assertionJWKSURI(cfg, parts)
	b, err := newBroker(broker.Config{Issuer: cfg.Issuer(), Origin: cfg.Origin(), Resources: w.resources,
		IdPName: ip.name, IdPLabel: ip.label, IdPScopes: ip.scope, IdP: ip.adapter, Clients: clients, CIMD: cfg.CIMD, StaticSecrets: parts.static.HasSecretClient(), Registrar: registrar, ObserveRegistration: o.Metrics.DCRRegistration, ObserveClientEviction: o.Metrics.ClientEvicted, ObserveEviction: o.Metrics.GrantEvicted,
		Store: oauthStore, LoginBox: parts.loginBox, IdPTokenBox: parts.idpBox, ConsentBox: parts.consentBox, ConsentHintBox: parts.hintBox, ObserveConsent: o.Metrics.Consent, ObserveAssertionAud: o.Metrics.ClientAssertionAud, Gate: g,
		OperatorName:  cfg.OperatorName,
		SecureCookies: cfg.PublicURL.Scheme == "https", Log: log,
		Audit: o.Audit, Limiter: rateLimiter(cfg, st, o.Metrics, o.Audit, time.Now),
		ObserveIdP:      func(op, outcome string, d time.Duration) { o.Metrics.IdP(ip.name, op, outcome, d) },
		ObserveIdPAlert: func(op, reason string) { o.Metrics.IdPAlert(ip.name, op, reason) },
		RefreshGrace:    cfg.RefreshGrace, AccessLifetime: cfg.AccessTokenLifetime, GrantLifetime: cfg.RefreshTokenLifetime, RefreshIdleLifetime: cfg.RefreshTokenIdleLifetime, JWKSURI: jwksURI, JWKSAlgs: jwksAlgs, IDJAG: idJAGVerifier(cfg, ip)})
	if err != nil {
		return nil, err
	}
	deny := b.Deny()
	// An operator revocation reaches this proxy's audit stream too, not only the command's output.
	deny.OnOperatorRevocation(func(r store.Revocation) {
		if e, ok := operatorRevocationEvent(r); ok {
			o.Audit.Record(nil, e)
		}
	})
	// The list refuses every token until its first sync, so sync before serving.
	syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := deny.Sync(syncCtx); err != nil {
		return nil, fmt.Errorf("loading the revocation list: %w", err)
	}
	app, err := wireAppTokens(w, deny)
	if err != nil {
		return nil, err
	}
	log.Info("broker ready", "reason", "keys "+fmt.Sprint(len(ring.KeyIDs()))+", signing with "+ring.SigningKeyID()+"")
	w.broker = b
	retryRevocations := func(ctx context.Context) {
		repeat(ctx, broker.RetryRevocationsEvery, log, "retrying the revocations that failed before failed; trying on", b.RetryRevocations)
	}
	a := &auth{register: b.Register, checks: readiness(ring, st), background: func(ctx context.Context, jobs ...func(context.Context)) {
		runBackground(ctx, st, deny, log, append(jobs, restoreWatch(cfg, st, log, o.Audit), rateLimitSweep(st, log), retryRevocations)...)
	}, lastRevocations: b.LastRevocations, closeStore: st.Close, events: st,
		w: w, deny: deny, app: app}
	a.jwks = jwksDocs(parts.assertionKeys)
	return a, nil
}

// brokerResources are the resources the broker issues tokens for, each with its own sealer.
func brokerResources(cfg *config.Config, parts *authParts) []broker.Resource {
	rs := make([]broker.Resource, len(cfg.Resources))
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		u := cfg.URL(r)
		rs[i] = broker.Resource{Name: r.Name, URL: u, Scope: r.Scope, Sealer: parts.sealers[u.String()], Assert: resourceAsserted(r),
			UpstreamName: r.ResourceName, ScopeText: r.ScopeDescription, CapAccessToIdPToken: slices.ContainsFunc(r.Upstreams(), (*config.Upstream).DownstreamTokens),
			Default: r == cfg.DefaultResource}
		if g, ok := parts.gates[u.String()]; ok && g != nil { // never a typed nil, which would not fall back to Config.Gate
			rs[i].Gate = g
		}
		if !r.Permissions.Empty() { // the caller sets' roles and groups go into its tokens (ADR-0036 §11)
			rs[i].CallerClaims = r.Permissions.Keep
		}
	}
	return rs
}

// buildResource wires what resource r adds to the authorization server a (ADR-0035 §11): a
// validator that opens only r's tokens and the MCP session binder; and, for each of its upstreams
// (upstreamFeatures), the identity assertion's minter and On-Behalf-Of (ADR-0036 §15: per upstream).
func buildResource(r *config.Resource, a *auth) (*unit, error) {
	w := a.w
	sealed, err := token.NewValidator(w.parts.sealers[w.cfg.URL(r).String()], a.deny, w.parts.clientDeny, nil)
	if err != nil {
		return nil, err
	}
	app := a.app
	if w.cfg.ResourcesFile != "" {
		if app, err = resourceAppValidator(w, r, a.deny); err != nil {
			return nil, err
		}
	}
	u := &unit{validator: resource.Dispatch(token.Prefix, sealed, app)}
	if r.IsGateway() { // its session state is its own, sealed as raw JSON, not inside a binding (§17, P5-4)
		u.gateway = gatewaySeals{sessions: gateway.Sessions{Box: w.parts.gatewayBox, Lifetime: w.broker.GrantLifetime(), Rejected: sessionRejected(w.o.Audit)},
			parks: gateway.Parks{Box: w.parts.requestStateBox, Relay: w.parts.relayBox, PerCaller: MaxParkedPerCaller}, relay: w.relay}
	} else {
		u.sessions = func(next http.Handler) http.Handler {
			return mcpsession.Bind(mcpsession.Config{Box: w.parts.sessionBox, Upstream: resourceUpstreamID(r), User: signedInUser,
				Lifetime: w.broker.GrantLifetime(), Rejected: sessionRejected(w.o.Audit), Log: w.log}, next)
		}
	}
	u.revoked = func(id resource.Identity) bool {
		denied, err := a.deny.Denied(id.GrantID, id.Subject, id.IssuedAt) // as token.Validator checks it
		return denied || err != nil                                       // a stale deny list: no longer sure, so stop
	}
	ups := r.Upstreams()
	u.upstreams = make([]upstreamUnit, len(ups))
	for j, up := range ups {
		for _, feature := range upstreamFeatures {
			if err := feature(w, up, &u.upstreams[j]); err != nil {
				return nil, err
			}
		}
	}
	return u, nil
}

// wiring is what buildAuth has built so far, for the feature files' wiring steps.
type wiring struct {
	cfg   *config.Config
	log   *slog.Logger
	o     Observability
	parts *authParts
	store store.Store // what OAuth requests wait on, each call bounded (store.Bounded, #1109)
	relay store.Relay // the store's relay for parked calls; nil on a store one replica holds (storeRelay)
	guard *ssrfguard.Fetcher
	// clientKeys are the key sets at the jwks_uris of every client, registered or CIMD, whose fetches are
	// bounded together.
	clientKeys *registration.KeySets
	// resources are what the broker knows of each resource.
	resources []broker.Resource
	broker    *broker.Broker // set once the broker is built, before any resource is
}

// clientSources add client registries after the static clients, in this order; each returns nil
// when its feature is off, and the registry that also registers clients (DCR) as the Registrar.
var clientSources = []func(*wiring) (registration.Registry, broker.Registrar, error){wireCIMD, wireDCR}

// upstreamFeatures complete what an upstream presents, in this order.
var upstreamFeatures = []func(*wiring, *config.Upstream, *upstreamUnit) error{wireAssertion, wireOBO}

// auditStartup records the keys and static clients the proxy starts with (ADR-0021 §3).
func auditStartup(rec *audit.Log, ring *token.KeyRing, staticClients []string) {
	for _, id := range ring.KeyIDs() {
		use := "verification"
		if id == ring.SigningKeyID() {
			use = "signing"
		}
		rec.Record(nil, audit.Event{Name: audit.KeyLoaded, Outcome: audit.Success, Reason: use, KeyID: id})
	}
	for _, id := range staticClients {
		rec.Record(nil, audit.Event{Name: audit.ClientRegistered, Outcome: audit.Success, Reason: "static", ClientID: id})
	}
}

// signedInUser is the subject Guard attached to the request, which MCP sessions are bound to. Any
// principal other than a user is marked with its type, so a user's session is never an app's
// (invariant 13); users' keys stay as they were. The mark is for the binding only: an audit record's
// user_key is the identity's subject itself, which revoke-user takes (#1338).
func signedInUser(r *http.Request) (string, bool) {
	id, ok := resource.IdentityFrom(r.Context())
	ok = ok && id.Subject != ""
	if id.PrincipalType != resource.PrincipalUser && id.PrincipalType != "" {
		return id.PrincipalType + ":" + id.Subject, ok
	}
	return id.Subject, ok
}

// idpHTTPClient reaches the IdP for the serving proxy; nil is the default client. Tests point it at
// a fake IdP.
var idpHTTPClient *http.Client

// newBroker is broker.New; tests replace it to see the wired configuration.
var newBroker = broker.New

// logPaths logs the absolute paths the proxy uses, defaults resolved (ADR-0007 §6); the assertion
// keys' only when a resource's upstream is HTTP, and the SQLite store's only when it is the store.
func logPaths(cfg *config.Config, log *slog.Logger) {
	paths := []struct{ setting, value string }{
		{"BYWARD_DATA_DIR", cfg.DataDir}, {"BYWARD_KEYS_DIR", cfg.KeysDir}, {"BYWARD_STATIC_CLIENTS_FILE", cfg.StaticClientsFile},
	}
	if anyUpstream(cfg, func(u *config.Upstream) bool { return u.Command == nil }) { // as assertionKeys decides
		paths = append(paths, struct{ setting, value string }{"BYWARD_ASSERTION_KEYS_DIR", cfg.AssertionKeysDir})
	}
	if cfg.StorePostgresDSN == "" {
		paths = append(paths, struct{ setting, value string }{"BYWARD_STORE_DIR", cfg.StoreDir},
			struct{ setting, value string }{"BYWARD_STORE_COUNTER_FILE", cfg.StoreCounterFile})
	}
	for _, p := range paths {
		log.Info("path", "setting", p.setting, "value", p.value)
	}
}

// alertReasons is every IdP alert reason as a metric label.
func alertReasons() []string {
	r := make([]string, len(idp.Alerts))
	for i, a := range idp.Alerts {
		r[i] = string(a)
	}
	return r
}

// idJAGVerifier is the OIDC adapter when BYWARD_ID_JAG is on (ADR-0034), else nil, which leaves the
// jwt-bearer grant unsupported. Config refuses the setting with Entra, which issues no ID-JAGs.
func idJAGVerifier(cfg *config.Config, ip *identityProvider) broker.IDJAGVerifier {
	if !cfg.IDJAG || ip.oidc == nil {
		return nil
	}
	return ip.oidc
}
