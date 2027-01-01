// Package broker is the proxy's authorization-server role toward MCP clients (CONTEXT.md
// "Broker"): it serves authorization-server metadata, runs /authorize, receives the IdP's callback,
// and issues proxy tokens at /token, acting itself as an OAuth client of the IdP (ADR-0005).
//
// Scope so far: static clients, a consent page before every IdP login (slice 1.4), the access
// gate as a Gate (slice 1.5); refresh, rotation and /revoke since slice 1.6.
package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// Lifetimes (ADR-0006 §5). The access-token, grant and refresh-idle lifetimes are settings: see
// Config and lifetime.go for their defaults and bounds.
const (
	CodeLifetime = 60 * time.Second
	// IdPTokenMargin: with CapAccessToIdPToken, an access token expires this long before the IdP
	// access token it rides on (the downstream cache's margin, ADR-0017 §4).
	IdPTokenMargin = 60 * time.Second
	// MinCappedLifetime: a cap that would leave an access token less than this is not applied; a
	// client given expires_in 0 would refresh in a loop.
	MinCappedLifetime = 30 * time.Second
	LoginLifetime     = 10 * time.Minute
	// ConsentLifetime is how long a remembered consent counts, from its Allow (ADR-0010 §3); it does
	// not slide with use.
	ConsentLifetime = 30 * 24 * time.Hour
	// MaxRefreshGrace bounds the reuse grace window (ADR-0006 §4); its default is the
	// refresh-grace setting's.
	MaxRefreshGrace = 60 * time.Second
	// MaxGrantsPerSubject caps a user's live redeemed sign-in grants, those holding IdP tokens whose
	// code was redeemed (ADR-0006, amendments 2026-12-18 and 2026-12-27): a redemption past it ends
	// the user's oldest, never the redemption.
	MaxGrantsPerSubject = 100
	// MaxPendingGrantsPerSubject caps a user's live sign-in grants whose code is not yet redeemed
	// (#1179): a sign-in past it ends the user's oldest unredeemed one, never a redeemed one, so
	// sign-ins a third-party page forces (a silent sign-in it starts, whose code goes to the real
	// client's redirect URI) never sign the user out. A code lives CodeLifetime, so a user rarely
	// has more than a few in flight.
	MaxPendingGrantsPerSubject = 20
	// MaxRotationsPerGrant ends a grant whose refresh token was rotated this often within its idle
	// lifetime (#1319): the rotated tokens are kept that long to recognise a reuse, and a grant is
	// revoked with all of them in one transaction, which must fit StoreCallTimeout. A client that
	// refreshes as each token expires stays at about half, at the settings' limits: 5-minute access
	// tokens and 89 days idle make 25,632.
	MaxRotationsPerGrant = 50000
)

// ReasonGrantCap is grant_revoked's reason for a grant ended by MaxGrantsPerSubject or
// MaxPendingGrantsPerSubject.
const ReasonGrantCap = "grant_cap"

// IdP is what the broker needs from the IdP adapter: sign-in, and refresh on every token refresh
// so a grant never outlives the IdP session (ADR-0006 §5). Every adapter implements both.
type IdP interface {
	idp.Authenticator
	idp.Refresher
}

// IDJAGVerifier verifies an ID-JAG for the broker (ADR-0034): typ, signature, issuer and claims are
// the IdP adapter's, and it maps the user as at sign-in. The OIDC adapter implements it; Entra issues
// no ID-JAGs and does not. An error of class idp.Unavailable answers 503; any other refuses the
// ID-JAG with invalid_grant.
type IDJAGVerifier interface {
	VerifyIDJAG(ctx context.Context, raw, audience string) (idp.Identity, idp.IDJAG, error)
}

// Gate is the access gate (ADR-0015), checked before a grant is created and again on every
// refresh. A refusal is an error implementing Denial; any other error is a failure to decide
// (500), never shown as a denial.
type Gate interface {
	Allow(ctx context.Context, id idp.Identity) error
}

// Denial is a Gate refusal; DeniedRule names the rule, for the audit log.
type Denial interface {
	error
	DeniedRule() string
}

// AllowAll lets every signed-in user through; New uses it when Config.Gate is nil. The proxy wires
// the access gate built by gate.New.
type AllowAll struct{}

// Allow implements Gate.
func (AllowAll) Allow(context.Context, idp.Identity) error { return nil }

// Config wires a Broker.
type Config struct {
	Issuer string // derived once from the public URL (ADR-0013 §2)
	Origin string // the public URL's origin; consent answers must carry exactly this Origin
	// Resources are the protected resources the broker issues tokens for (ADR-0035): at least one,
	// each URL once.
	Resources []Resource
	IdPName   string // "entra": the callback path is /callback/{IdPName}
	IdPLabel  string // "Microsoft Entra", for pages
	IdPScopes string // the scopes asked of the IdP, listed on the consent page
	// CIMD advertises client_id_metadata_document_supported; Clients then resolves CIMD URLs.
	CIMD bool
	// StaticSecrets advertises client_secret_basic and client_secret_post for the token and
	// revocation endpoints: a static client authenticates with a secret (ADR-0008 §1, amended for
	// #804). DCR still refuses a secret method.
	StaticSecrets bool
	// Registrar, when set, serves POST /register and advertises registration_endpoint (DCR,
	// ADR-0008 §2-3); Clients then resolves the clients it registers.
	Registrar Registrar
	// JWKSURI is the identity assertion's JWKS (ADR-0016 §3), advertised as jwks_uri so a verifier
	// that only uses OIDC discovery finds the keys (ADR-0016 amendment, #207); "" without assertion
	// keys (a stdio upstream).
	JWKSURI string
	// JWKSAlgs are the algorithms of the keys at JWKSURI, advertised beside it (#817).
	JWKSAlgs []string
	// ObserveRegistration is told every /register outcome (one of the Registration*); nil ignores them.
	ObserveRegistration func(outcome string)
	// ObserveClientEviction is told of each unused registration deleted at the cap to make room for a
	// new one; nil ignores them.
	ObserveClientEviction func()
	// ObserveEviction is told of each grant MaxGrantsPerSubject or MaxPendingGrantsPerSubject ended;
	// nil ignores them.
	ObserveEviction func()
	IdP             IdP
	Clients         registration.Registry
	Store           store.Store
	LoginBox        *token.Box // the login-in-progress cookie
	ConsentBox      *token.Box // the consent flow in the consent page's form
	IdPTokenBox     *token.Box // IdP tokens at rest
	// ConsentHintBox seals the remembered-consent hint cookie (ADR-0010 §3); nil asks every client
	// every time.
	ConsentHintBox *token.Box
	// ObserveConsent is told each consent outcome (shown, granted, denied, remembered) with the
	// client's trust level, for metrics (ADR-0010 §12); nil ignores them.
	ObserveConsent func(trust, outcome string)
	// ObserveAssertionAud is told the aud form of each accepted client assertion, at /token and
	// /revoke (registration.AudForm, #1061); nil ignores them.
	ObserveAssertionAud func(form string)
	// Gate is the access gate of a resource that has none of its own (Resource.Gate); nil allows
	// every signed-in user.
	Gate Gate
	// OperatorName is who runs the proxy, for the consent page (ADR-0010 §4); optional.
	OperatorName string
	// RefreshGrace is how long the previous refresh token may be presented again after a rotation
	// (a lost response); 0 disables it. At most MaxRefreshGrace.
	RefreshGrace time.Duration
	// AccessLifetime, GrantLifetime and RefreshIdleLifetime are the access token's lifetime, the
	// grant's absolute lifetime (its refresh tokens') and a refresh token's idle lifetime (ADR-0006
	// §5). Zero takes the default; New refuses one out of bounds (lifetime.go). A grant keeps the
	// expiry it was given: a new setting applies to new grants, and the idle lifetime to the next
	// rotation, never past the grant's expiry.
	AccessLifetime      time.Duration
	GrantLifetime       time.Duration
	RefreshIdleLifetime time.Duration
	// SecureCookies is false only in development mode on loopback http (ADR-0010 §10).
	SecureCookies bool
	Log           *slog.Logger
	// Audit receives the security events (ADR-0021 §3); nil discards them.
	Audit *audit.Log
	// Limiter rate-limits the OAuth endpoints per client address (ADR-0018 §8); nil limits nothing.
	Limiter Limiter
	// ObserveIdP is told each IdP call's operation, outcome (success, rejected, unavailable, unconfirmed) and
	// duration, for metrics; nil ignores them.
	ObserveIdP func(operation, outcome string, d time.Duration)
	// ObserveIdPAlert is told each IdP error that needs the operator, by operation and reason
	// (idp.Alert), for metrics; nil ignores them.
	ObserveIdPAlert func(operation, reason string)
	// IDJAG, when set, redeems ID-JAGs at /token with the jwt-bearer grant and advertises it
	// (ADR-0034); nil, the setting off, leaves the grant unsupported.
	IDJAG IDJAGVerifier
	Now   func() time.Time
}

// The IdP calls the broker observes, as metric labels.
const (
	OpAuthorize = "authorize"
	OpCallback  = "callback"
	OpRefresh   = "refresh"
)

// IdPOperations is every IdP call the broker observes, for metrics that export each at 0.
var IdPOperations = []string{OpAuthorize, OpCallback, OpRefresh}

// Limiter decides whether a request to an OAuth endpoint (authorize, consent, callback, token,
// revoke, register) from a client address may proceed, and if not, when it may retry. An error
// says the decision was made without the budget the replicas share (its store was slow or down,
// #902): ok and retryAfter are still the decision to apply, the replica's own, never an opening.
type Limiter interface {
	Allow(ctx context.Context, endpoint, ip string) (ok bool, retryAfter time.Duration, err error)
}

// Broker is the authorization server.
type Broker struct {
	cfg  Config
	deny *denylist.List
	// refreshing is held per grant for the length of a refresh.
	refreshing grantLocks
	// audWarned holds the clients this replica warned about for their client assertion's aud form
	// (observeAssertionAud): bounded.
	audWarned *logging.Limiter
	// unsaved holds the revocations the store failed to save, for RetryRevocations: bounded.
	unsaved unsavedRevocations
}

// New checks cfg.
func New(cfg Config) (*Broker, error) {
	if cfg.Issuer == "" || !validResources(cfg.Resources) || cfg.IdPName == "" || cfg.IdP == nil ||
		cfg.Clients == nil || cfg.Store == nil || cfg.LoginBox == nil || cfg.IdPTokenBox == nil || cfg.ConsentBox == nil || cfg.Origin == "" || cfg.Log == nil {
		return nil, errors.New("broker: incomplete configuration")
	}
	if cfg.Gate == nil {
		cfg.Gate = AllowAll{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ObserveIdP == nil {
		cfg.ObserveIdP = func(string, string, time.Duration) {}
	}
	if cfg.ObserveIdPAlert == nil {
		cfg.ObserveIdPAlert = func(string, string) {}
	}
	if cfg.ObserveConsent == nil {
		cfg.ObserveConsent = func(string, string) {}
	}
	if cfg.ObserveRegistration == nil {
		cfg.ObserveRegistration = func(string) {}
	}
	if cfg.ObserveClientEviction == nil {
		cfg.ObserveClientEviction = func() {}
	}
	if cfg.ObserveAssertionAud == nil {
		cfg.ObserveAssertionAud = func(string) {}
	}
	if cfg.ObserveEviction == nil {
		cfg.ObserveEviction = func() {}
	}
	if cfg.RefreshGrace < 0 || cfg.RefreshGrace > MaxRefreshGrace {
		return nil, errors.New("broker: the refresh grace window must be between 0 and 60 s")
	}
	if err := withLifetimes(&cfg); err != nil {
		return nil, err
	}
	return &Broker{cfg: cfg, deny: denylist.New(cfg.Store, cfg.Now), audWarned: newAudWarnings(cfg.Now)}, nil
}

// Paths the broker serves.
func (b *Broker) callbackPath() string  { return "/callback/" + b.cfg.IdPName }
func (b *Broker) tokenEndpoint() string { return b.cfg.Issuer + "/token" }

// audience is what a client assertion may name as its aud: the token endpoint anywhere in it, or
// the issuer alone.
func (b *Broker) audience() registration.Audience {
	return registration.Audience{Issuer: b.cfg.Issuer, TokenEndpoint: b.tokenEndpoint()}
}

// Register adds the broker's routes to mux.
func (b *Broker) Register(mux *http.ServeMux) {
	md := b.metadataHandler()
	mux.Handle("/.well-known/oauth-authorization-server", md)
	mux.Handle("/.well-known/openid-configuration", md)
	mux.HandleFunc("/authorize", b.authorize)
	mux.Handle("/consent", http.MaxBytesHandler(http.HandlerFunc(b.consent), 16<<10))
	mux.HandleFunc(StylesheetPath, stylesheet)
	mux.HandleFunc(b.callbackPath(), b.callback)
	mux.Handle("/token", http.MaxBytesHandler(http.HandlerFunc(b.token), 64<<10))
	mux.Handle("/revoke", http.MaxBytesHandler(http.HandlerFunc(b.revokeEndpoint), 64<<10))
	if b.cfg.Registrar != nil {
		mux.Handle("/register", http.MaxBytesHandler(http.HandlerFunc(b.register), 64<<10))
	}
}

// Deny is the deny list for the access-token validator. The caller syncs it before serving and
// keeps it fresh with Run (ADR-0006 §3).
func (b *Broker) Deny() *denylist.List { return b.deny }

func randomID() string {
	r := make([]byte, 16)
	_, _ = rand.Read(r)
	return hex.EncodeToString(r)
}

// throttled reports whether r is over endpoint's budget; if so it records the audit event (rate-
// limited itself, the sender is not authenticated), sets Retry-After and returns its seconds. The
// caller writes the response its endpoint calls for.
func (b *Broker) throttled(w http.ResponseWriter, r *http.Request, endpoint string) (retry int, limited bool) {
	if b.cfg.Limiter == nil {
		return 0, false
	}
	// An error is reported by the Limiter's wiring (metric and audit); its decision stands either way.
	ok, wait, _ := b.cfg.Limiter.Allow(r.Context(), endpoint, logging.RemoteIP(r))
	if ok {
		return 0, false
	}
	b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.RateLimited, Outcome: audit.Failure, Reason: endpoint})
	retry = retrySeconds(wait)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	return retry, true
}

// methodNotAllowed answers 405 to a method the endpoint does not serve, with allow, the methods it
// does, in the Allow header (RFC 9110 §15.5.6).
func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// retrySeconds rounds wait up to whole seconds, at least 1 (RFC 9110 §10.2.3 delay-seconds).
func retrySeconds(wait time.Duration) int {
	s := int((wait + time.Second - 1) / time.Second)
	if s < 1 {
		return 1
	}
	return s
}

const tooManyTitle = "Too many sign-in attempts from your network."

func tooManyHint(retry int) string {
	return "Wait " + strconv.Itoa(retry) + " seconds and start again from your app."
}
