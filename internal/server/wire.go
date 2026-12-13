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
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/ssrfguard"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/postgres"
	"github.com/byward-dev/byward/internal/token"
)

// auth is the authorization server, which every resource shares (ADR-0035 §11): the broker's routes,
// the readiness checks for its keys and store, and what buildResource builds each resource from.
type auth struct {
	register func(*http.ServeMux)
	checks   []health.Check
	// background runs until ctx ends: it keeps the revocation list fresh (ADR-0006 §3) and removes
	// expired store rows (ADR-0007 §1).
	background func(ctx context.Context)
	// closeStore releases the store; Run calls it after the background work has stopped.
	closeStore func() error
	// jwks serves the identity assertion's keys; nil when no resource's upstream is HTTP.
	jwks http.Handler
	w    *wiring
	deny *denylist.List
	// app validates app-only tokens (ADR-0022); nil while they are off.
	app resource.Validator
	// relay is the gateway relay on a PostgreSQL store, opened for the first gateway resource;
	// closeRelay stops it. SPIKE (#907).
	relay      gateway.Relay
	closeRelay func()
}

// gatewayListen is whether the gateway relay listens for notifications; false polls only. A test
// knob of the spike (#907): production has no such setting.
var gatewayListen = true

// gatewayRelay is the relay gateway resources share: on a PostgreSQL store, opened once; nil on
// SQLite, which runs one replica.
func (a *auth) gatewayRelay() (gateway.Relay, error) {
	if a.relay != nil {
		return a.relay, nil
	}
	pg, ok := a.w.store.(interface {
		GatewayRelay(ctx context.Context, listen bool) (*postgres.Relay, error)
	})
	if !ok {
		return nil, nil
	}
	r, err := pg.GatewayRelay(context.Background(), gatewayListen)
	if err != nil {
		return nil, err
	}
	a.relay, a.closeRelay = r, r.Close
	return r, nil
}

// unit is what one resource adds to the authorization server (ADR-0035 §11): its access-token
// validator, with its own sealer, its MCP session binder, and what its upstream presents.
type unit struct {
	validator resource.Validator
	// sessions binds legacy-era MCP sessions to the user (ADR-0004 §2, invariant 13).
	sessions func(http.Handler) http.Handler
	// minter signs the identity assertion, with the resource's upstream as aud; nil for a stdio
	// upstream.
	minter *assertion.Minter
	// downstream is On-Behalf-Of (ADR-0017); nil when it is off.
	downstream *downstreamTokens
	// gateway are what each upstream of a gateway resource presents, in its order (ADR-0036 §15):
	// its own minter and On-Behalf-Of. SPIKE (#907).
	gateway []*unit
	// permissions are a gateway upstream's tool permissions; nil allows everything. SPIKE (#907).
	permissions *gate.Permissions
	// gatewayBox seals a gateway resource's parked calls and relay rows, and gatewayRelay carries
	// them between replicas: nil on SQLite, one replica (ADR-0036 §3, §10). SPIKE (#907).
	gatewayBox   *token.Box
	gatewayRelay gateway.Relay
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
	st, err := wireStore(ctx, cfg, log, o.Audit)
	if err != nil {
		return nil, err
	}
	parts.jti.Bind(st) // before any client authenticates
	defer func() {     // every later failure closes the store it opened
		if err != nil {
			_ = st.Close()
		}
	}()
	w := &wiring{cfg: cfg, log: log, o: o, parts: parts, store: st, resources: brokerResources(cfg, parts),
		guard: ssrfguard.New(ssrfguard.Config{})} // every client-supplied URL (CIMD documents, jwks_uri) goes through it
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
	if slices.ContainsFunc(cfg.Resources, func(r config.Resource) bool { return r.Upstream.DownstreamTokens() }) {
		ops = append(slices.Clone(ops), opOnBehalfOf)
	}
	o.Metrics.SeedIdPAlerts(ip.name, ops, alertReasons())
	b, err := newBroker(broker.Config{Issuer: cfg.Issuer(), Origin: cfg.Origin(), Resources: w.resources,
		IdPName: ip.name, IdPLabel: ip.label, IdPScopes: ip.scope, IdP: ip.adapter, Clients: clients, CIMD: cfg.CIMD, StaticSecrets: parts.static.HasSecretClient(), Registrar: registrar, ObserveRegistration: o.Metrics.DCRRegistration,
		Store: st, LoginBox: parts.loginBox, IdPTokenBox: parts.idpBox, ConsentBox: parts.consentBox, ConsentHintBox: parts.hintBox, ObserveConsent: o.Metrics.Consent, Gate: g,
		OperatorName:  cfg.OperatorName,
		SecureCookies: cfg.PublicURL.Scheme == "https", Log: log,
		Audit: o.Audit, Limiter: rateLimiter(cfg, st, o.Metrics, o.Audit, time.Now),
		ObserveIdP:      func(op, outcome string, d time.Duration) { o.Metrics.IdP(ip.name, op, outcome, d) },
		ObserveIdPAlert: func(op, reason string) { o.Metrics.IdPAlert(ip.name, op, reason) },
		RefreshGrace:    cfg.RefreshGrace, AccessLifetime: cfg.AccessTokenLifetime, GrantLifetime: cfg.RefreshTokenLifetime, RefreshIdleLifetime: cfg.RefreshTokenIdleLifetime, JWKSURI: assertionJWKSURI(cfg, parts), IDJAG: idJAGVerifier(cfg, ip)})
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
	a := &auth{register: b.Register, checks: readiness(ring, st), background: func(ctx context.Context) {
		runBackground(ctx, st, deny, log, restoreWatch(st, log, o.Audit), rateLimitSweep(st, log))
	}, w: w, deny: deny, app: app, closeRelay: func() {}}
	a.closeStore = func() error { a.closeRelay(); return st.Close() }
	if k := parts.assertionKeys; k != nil {
		a.jwks = k.JWKSHandler()
	}
	return a, nil
}

// brokerResources are the resources the broker issues tokens for, each with its own sealer.
func brokerResources(cfg *config.Config, parts *authParts) []broker.Resource {
	rs := make([]broker.Resource, len(cfg.Resources))
	for i := range cfg.Resources {
		r := &cfg.Resources[i]
		u := cfg.URL(r)
		rs[i] = broker.Resource{Name: r.Name, URL: u, Scope: r.Scope, Sealer: parts.sealers[u.String()], Assert: assertedClaims(r),
			UpstreamName: r.ResourceName, ScopeText: r.ScopeDescription, CapAccessToIdPToken: r.Upstream.DownstreamTokens(), Default: r == cfg.DefaultResource}
		if g, ok := parts.gates[u.String()]; ok && g != nil { // never a typed nil, which would not fall back to Config.Gate
			rs[i].Gate = g
		}
	}
	return rs
}

// buildResource wires what resource r adds to the authorization server a (ADR-0035 §11): a
// validator that opens only r's tokens, the MCP session binder, and, for its upstream, the
// identity assertion's minter and On-Behalf-Of.
func buildResource(r *config.Resource, a *auth) (*unit, error) {
	w := a.w
	sealed, err := token.NewValidator(w.parts.sealers[w.cfg.URL(r).String()], a.deny, w.parts.clientDeny, nil)
	if err != nil {
		return nil, err
	}
	u := &unit{validator: resource.Dispatch(token.Prefix, sealed, a.app),
		sessions: func(next http.Handler) http.Handler {
			return mcpsession.Bind(mcpsession.Config{Box: w.parts.sessionBox, Upstream: upstreamID(r), User: signedInUser,
				Lifetime: w.broker.GrantLifetime(), Audit: w.o.Audit, Log: w.log}, next)
		}}
	for _, feature := range resourceFeatures {
		if err := feature(w, r, u); err != nil {
			return nil, err
		}
	}
	for i := range r.Gateway { // SPIKE (#907): each upstream's own assertion audience and downstream token
		sub := &unit{permissions: w.parts.permissions[permissionKey(r.Name, r.Gateway[i].Name)]}
		for _, feature := range resourceFeatures {
			if err := feature(w, &r.Gateway[i], sub); err != nil {
				return nil, err
			}
		}
		u.gateway = append(u.gateway, sub)
	}
	if len(r.Gateway) > 0 {
		if u.gatewayBox, err = token.NewBox(w.parts.ring, "gateway", nil); err != nil {
			return nil, err
		}
		if u.gatewayRelay, err = a.gatewayRelay(); err != nil {
			return nil, err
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
	store openedStore
	guard *ssrfguard.Fetcher
	// resources are what the broker knows of each resource.
	resources []broker.Resource
	broker    *broker.Broker // set once the broker is built, before any resource is
}

// clientSources add client registries after the static clients, in this order; each returns nil
// when its feature is off, and the registry that also registers clients (DCR) as the Registrar.
var clientSources = []func(*wiring) (registration.Registry, broker.Registrar, error){wireCIMD, wireDCR}

// resourceFeatures complete a resource's unit, in this order.
var resourceFeatures = []func(*wiring, *config.Resource, *unit) error{wireAssertion, wireOBO}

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
// (invariant 13); users' keys stay as they were.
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
	if slices.ContainsFunc(cfg.Resources, func(r config.Resource) bool { return r.Upstream.Command == nil }) { // as assertionKeys decides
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
