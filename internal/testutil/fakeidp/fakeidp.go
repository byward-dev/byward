// Package fakeidp is an in-process OIDC identity provider for tests.
//
// The entra profile reproduces the Microsoft Entra ID v2 behaviour the proxy depends on
// (ADR-0012, ADR-0017, ADR-0022, ADR-0024 §5): the v2 issuer per tenant, `aud` = the client ID,
// a pairwise `sub`, `tid`/`oid`, roles, groups overage, AADSTS-shaped errors, app-only tokens and
// On-Behalf-Of. The generic profile is a plain OIDC provider with RFC 9207 `iss` support.
//
// Login is automatic: the authorization endpoint signs in the configured user and redirects
// straight back to the redirect URI, so tests need no browser. Quirks and failures are options,
// applied at construction with New or later with Set.
package fakeidp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Profile selects which IdP the fake behaves like.
type Profile string

// Profiles.
const (
	Entra   Profile = "entra"
	Generic Profile = "generic"
)

// Grant types accepted at the token endpoint.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	GrantJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer" //nolint:gosec // G101: a grant-type URN, not a credential
)

// DefaultAuthority is the host of the Entra v2 issuer.
const DefaultAuthority = "https://login.microsoftonline.com"

// User is the person the fake signs in.
type User struct {
	// TenantID is the user's home tenant (Entra); empty means the IdP's tenant.
	TenantID string
	// OID is the Entra object ID; empty means a generated GUID.
	OID string
	// Subject is the generic profile's `sub`; empty means a generated GUID. Entra derives a
	// pairwise `sub` per app instead.
	Subject           string
	Name              string
	PreferredUsername string
	Email             string
	// EmailVerified is used by the generic profile only.
	EmailVerified bool
	// HostedDomain is the generic profile's `hd` claim (Google Workspace).
	HostedDomain string
	// Roles are the user's app roles (Entra only).
	Roles  []string
	Groups []string
	// GroupsOverage replaces `groups` with the overage claims, as Entra does above 200 groups
	// (Entra only).
	GroupsOverage bool
	// Claims are set in the ID token as they are, overriding the profile's claim of the same name:
	// a `roles` claim a Keycloak mapper sends, or a namespaced one set by an Auth0 Action.
	Claims map[string]any
}

// Client is an app registration at the fake IdP: the proxy's IdP app, a headless caller, or a
// resource (API) that tokens are issued for.
type Client struct {
	ID string
	// Secrets lists accepted client secrets; more than one models a rollover.
	Secrets []string
	// Certificates lists accepted private_key_jwt keys; more than one models a rollover.
	Certificates []*Certificate
	// Federated lists the client's federated identity credentials (Entra workload identity
	// federation): a token from another issuer accepted as its client assertion.
	Federated    []FederatedCredential
	RedirectURIs []string
	// ServicePrincipalID is the `oid` of app-only tokens (Entra only); empty means a generated GUID.
	ServicePrincipalID string
	// AppRoles maps a resource client ID to the app roles assigned to this client on it (Entra
	// only).
	AppRoles map[string][]string
	// AssignmentRequired, on a resource, refuses client-credential tokens to callers without a
	// role (AADSTS501051; Entra only).
	AssignmentRequired bool
	// AccessTokenVersion is a resource's api.requestedAccessTokenVersion: 0 or 2 issue v2 tokens,
	// 1 issues v1 tokens (issuer sts.windows.net, aud the Application ID URI; Entra only). 0 models
	// the documented setup (step 1.2 of the quickstart sets 2); in Entra itself an unset (null) value
	// means 1, which AccessTokenVersion 1 reproduces.
	AccessTokenVersion int
	// NoIdentifierURI, on a resource, leaves its Application ID URI unset, so api://<id>/ scopes
	// fail with AADSTS500011 (Entra only).
	NoIdentifierURI bool
	// TokenExchange is Keycloak's "Standard token exchange" switch on the client (generic only).
	TokenExchange bool
	// ExchangeScopes maps each client scope the client may request in a token exchange to the
	// audience its Audience mapper adds, "" for one without the mapper (generic only): an exchange's
	// audience is available only through one of them, requested in scope.
	ExchangeScopes map[string]string
	// ResourceServer makes the client an Auth0 Custom API client of that API (its identifier): it
	// exchanges a subject token whose aud holds the API, as Auth0's On-Behalf-Of token exchange
	// (measured #747), with TokenExchange as its On-Behalf-Of switch (generic only).
	ResourceServer string
	// ExchangeAudiences are the APIs an Auth0 Custom API client may ask for: true with a client grant
	// (or an API that needs none), false for an API that requires one the client lacks; an API not
	// listed does not exist.
	ExchangeAudiences map[string]bool
	// IDJAG lets the client exchange an ID token for an ID-JAG (ADR-0034; Janssen's
	// identity_assertion_authz_grant feature, generic only).
	IDJAG bool
	// IDJAGClientID is the client_id the ID-JAGs issued to the client name: its client ID at the
	// resource's authorization server. Empty means its own ID.
	IDJAGClientID string
}

// FederatedCredential is a federated identity credential on an app registration: a client
// assertion whose iss, sub and aud match exactly, case-sensitively, and that Signer signed, is
// accepted for the client (Microsoft Learn, workload identity federation).
type FederatedCredential struct {
	Issuer, Subject, Audience string
	// Signer is the other issuer's key (GitHub's, say), standing in for its JWKS.
	Signer *Certificate
}

func (c Client) confidential() bool {
	return len(c.Secrets) > 0 || len(c.Certificates) > 0 || len(c.Federated) > 0
}

// IdP is a running fake identity provider.
type IdP struct {
	srv     *httptest.Server
	profile Profile

	mu      sync.Mutex
	cfg     settings
	keys    []*signingKey // the last one signs
	forger  *signingKey   // signs instead under WithSignatureMismatch; made at first use
	codes   map[string]*authCode
	refresh map[string]*refreshGrant
	// exchanges records every token-exchange request; sessionsEndedAt, when set, refuses subject
	// tokens issued up to then (EndSessions).
	exchanges       []url.Values
	sessionsEndedAt time.Time
}

type settings struct {
	// assertionAlgs are the client assertion algorithms the token endpoint accepts; nil means RS256
	// and PS256.
	assertionAlgs   []string
	clock           func() time.Time
	tenantID        string
	authority       string
	issuer          string
	user            User
	userTenantSet   bool
	clients         map[string]Client
	tokenLifetime   time.Duration
	refreshLifetime time.Duration
	codeLifetime    time.Duration
	issParam        bool
	requirePKCE     bool
	rotateRefresh   bool
	singleUseRT     bool
	idtyp           bool
	strictTenants   bool
	emailAsString   bool
	noEmailVerified bool
	authorizeFail   *Failure
	// prompt=none: with silentFail set it answers that error; otherwise silentSession signs the user
	// in without a page, and without it the answer is login_required (failing closed).
	silentSession bool
	silentFail    *Failure
	jwksDown      bool
	jwksEmpty     bool
	// discoveryMembers replace the generic discovery's members of the same name; a nil value
	// leaves the member out.
	discoveryMembers map[string]any
	jwksUnusable     bool
	jwksNotASet      bool
	badSignature     bool
	tokenFail        map[string]Failure
	// exchangeUnadvertised leaves the token-exchange grant out of the generic discovery document.
	exchangeUnadvertised bool
	tls                  bool // read at New only
}

// Option configures the fake. Options apply at New and at Set.
type Option func(*settings)

// New starts a fake IdP with the given profile and stops it when the test ends.
func New(t testing.TB, profile Profile, opts ...Option) *IdP {
	t.Helper()
	if profile != Entra && profile != Generic {
		t.Fatalf("fakeidp: unknown profile %q", profile)
	}
	p := &IdP{
		profile: profile,
		cfg: settings{
			clock:           time.Now,
			tenantID:        NewGUID(),
			authority:       DefaultAuthority,
			clients:         map[string]Client{},
			tokenLifetime:   time.Hour,
			refreshLifetime: 90 * 24 * time.Hour,
			codeLifetime:    10 * time.Minute,
			issParam:        profile == Generic,
			rotateRefresh:   true,
			idtyp:           true,
			tokenFail:       map[string]Failure{},
		},
		codes:   map[string]*authCode{},
		refresh: map[string]*refreshGrant{},
	}
	for _, o := range opts {
		o(&p.cfg)
	}
	p.cfg.user = p.completeUser(p.cfg.user)
	key, err := newSigningKey(p.cfg.clock())
	if err != nil {
		t.Fatalf("fakeidp: signing key: %v", err)
	}
	p.keys = []*signingKey{key}
	p.srv = httptest.NewUnstartedServer(p.routes())
	if p.cfg.tls {
		p.srv.StartTLS()
	} else {
		p.srv.Start()
	}
	t.Cleanup(p.srv.Close)
	return p
}

// ChangeClient applies change to the registration of the client id, atomically, as a test changes a
// client's setup between requests; an unknown id starts from an empty Client with that ID.
func (p *IdP) ChangeClient(id string, change func(c *Client)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.cfg.clients[id]
	if !ok {
		c = Client{ID: id}
	}
	change(&c)
	WithClient(c)(&p.cfg)
}

// Set applies options to a running fake, e.g. to make the next refresh fail.
func (p *IdP) Set(opts ...Option) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, o := range opts {
		o(&p.cfg)
	}
	// A user without an explicit tenant follows a WithTenantID change.
	if !p.cfg.userTenantSet {
		p.cfg.user.TenantID = p.cfg.tenantID
	}
	p.cfg.user = p.completeUser(p.cfg.user)
}

func (p *IdP) completeUser(u User) User {
	if u.TenantID == "" {
		u.TenantID = p.cfg.tenantID
	}
	if u.OID == "" {
		u.OID = NewGUID()
	}
	if u.Subject == "" {
		u.Subject = NewGUID()
	}
	if u.Name == "" {
		u.Name = "Test User"
	}
	if u.PreferredUsername == "" {
		u.PreferredUsername = "test.user@contoso.example"
	}
	return u
}

// WithClock sets the time source for every issued and checked timestamp.
func WithClock(now func() time.Time) Option { return func(s *settings) { s.clock = now } }

// WithTenantID sets the IdP's (home) tenant; the default is a generated GUID.
func WithTenantID(tid string) Option { return func(s *settings) { s.tenantID = tid } }

// WithAuthority sets the host of the Entra issuer; the default is DefaultAuthority. Endpoints are
// always served by the fake itself.
func WithAuthority(url string) Option {
	return func(s *settings) { s.authority = strings.TrimSuffix(url, "/") }
}

// WithIssuer sets the generic profile's issuer; the default is the fake's URL.
func WithIssuer(iss string) Option { return func(s *settings) { s.issuer = iss } }

// WithUser sets the user the authorization endpoint signs in.
func WithUser(u User) Option {
	return func(s *settings) { s.user, s.userTenantSet = u, u.TenantID != "" }
}

// WithClient registers or replaces an app registration.
func WithClient(c Client) Option {
	return func(s *settings) {
		if c.ServicePrincipalID == "" {
			if old, ok := s.clients[c.ID]; ok {
				c.ServicePrincipalID = old.ServicePrincipalID
			} else {
				c.ServicePrincipalID = NewGUID()
			}
		}
		s.clients[c.ID] = c
	}
}

// WithTokenLifetime sets the lifetime of ID and access tokens (default 1 h).
func WithTokenLifetime(d time.Duration) Option { return func(s *settings) { s.tokenLifetime = d } }

// WithRefreshTokenLifetime sets the lifetime of refresh tokens (default 90 days).
func WithRefreshTokenLifetime(d time.Duration) Option {
	return func(s *settings) { s.refreshLifetime = d }
}

// WithCodeLifetime sets the lifetime of authorization codes (default 10 min).
func WithCodeLifetime(d time.Duration) Option { return func(s *settings) { s.codeLifetime = d } }

// WithIssParameter switches the RFC 9207 `iss` authorization-response parameter and its metadata
// flag. Default: on for generic, off for Entra (Entra never sends it).
func WithIssParameter(on bool) Option { return func(s *settings) { s.issParam = on } }

// WithRequirePKCE refuses authorization requests without a code challenge.
func WithRequirePKCE(on bool) Option { return func(s *settings) { s.requirePKCE = on } }

// WithRefreshTokenRotation switches returning a new refresh token on refresh (default on).
func WithRefreshTokenRotation(on bool) Option { return func(s *settings) { s.rotateRefresh = on } }

// WithSingleUseRefreshTokens makes a rotated refresh token invalid once it has been redeemed
// (default off: the old token stays valid until it expires).
func WithSingleUseRefreshTokens(on bool) Option { return func(s *settings) { s.singleUseRT = on } }

// WithSilentSession lets prompt=none sign the user in without a page, as when the IdP holds a
// session for them. Without it prompt=none answers login_required.
func WithSilentSession() Option {
	return func(s *settings) { s.silentSession, s.silentFail = true, nil }
}

// WithSilentError makes prompt=none answer this OIDC error, e.g. interaction_required.
func WithSilentError(code string) Option {
	return func(s *settings) { s.silentSession, s.silentFail = false, &Failure{Error: code} }
}

// WithIDTypClaim switches `idtyp: app` on app-only tokens, i.e. whether the resource app has the
// optional claim configured (default on).
func WithIDTypClaim(on bool) Option { return func(s *settings) { s.idtyp = on } }

// WithUnknownTenantsRefused makes tenant GUIDs other than the IdP's own tenant fail with
// AADSTS90002, as Entra does for a tenant that does not exist (default off: any GUID is served).
func WithUnknownTenantsRefused(on bool) Option { return func(s *settings) { s.strictTenants = on } }

// WithEmailVerifiedAsString makes the generic profile send `email_verified` as "true"/"false"
// (a Google quirk).
func WithEmailVerifiedAsString(on bool) Option { return func(s *settings) { s.emailAsString = on } }

// WithoutEmailVerified makes the generic profile send `email` with no `email_verified` claim at
// all, as some IdPs do.
func WithoutEmailVerified(on bool) Option { return func(s *settings) { s.noEmailVerified = on } }

// WithTLS serves the fake over https, with a certificate for 127.0.0.1 that Certificate returns,
// for a proxy that refuses an http issuer (one outside development mode). It applies at New only.
func WithTLS() Option { return func(s *settings) { s.tls = true } }

// WithJWKSUnavailable makes the JWKS endpoint answer 503, as during an IdP outage.
func WithJWKSUnavailable(on bool) Option { return func(s *settings) { s.jwksDown = on } }

// WithClientAssertionAlgs limits the client assertion algorithms the token endpoint accepts, as Okta
// accepts RS256 but refuses PS256 (#306); none accepts no assertion. Without the option the token
// endpoint accepts RS256 and PS256.
func WithClientAssertionAlgs(algs ...string) Option {
	return func(s *settings) { s.assertionAlgs = append([]string{}, algs...) }
}

// WithDiscoveryMember sets the generic discovery document's member name to value (any JSON value
// an IdP might send, json.RawMessage("null") for null), or leaves it out with nil. Only the document
// changes: the endpoints still accept every method and grant, and the `iss` callback parameter
// follows WithIssParameter.
func WithDiscoveryMember(name string, value any) Option {
	return func(s *settings) {
		if s.discoveryMembers == nil {
			s.discoveryMembers = map[string]any{}
		}
		s.discoveryMembers[name] = value
	}
}

// WithEmptyJWKS makes the JWKS endpoint answer 200 with no keys, as a proxy that rewrites
// responses might.
func WithEmptyJWKS(on bool) Option { return func(s *settings) { s.jwksEmpty = on } }

// WithUnusableJWKs adds to the JWKS two keys the proxy cannot verify a signature with, as an IdP that
// publishes more than its signing keys might (RFC 7517 §5): an X448 OKP key, which go-jose cannot
// parse, and an RSA key for encryption (use "enc"), which parses but signs nothing.
func WithUnusableJWKs(on bool) Option { return func(s *settings) { s.jwksUnusable = on } }

// WithJWKSNotAKeySet makes the JWKS endpoint answer 200 with JSON that is not a JWK Set (keys is a
// string), as a proxy that rewrites responses might.
func WithJWKSNotAKeySet(on bool) Option { return func(s *settings) { s.jwksNotASet = on } }

// WithSignatureMismatch makes every token the fake signs (Mint included, MintWithHeader not) carry
// the current key's kid but a signature by another key, which the JWKS never lists, so the token
// does not verify with the published keys.
func WithSignatureMismatch(on bool) Option { return func(s *settings) { s.badSignature = on } }

// FailAuthorize makes every authorization request redirect back with f; nil clears it.
func FailAuthorize(f *Failure) Option {
	return func(s *settings) {
		if f == nil {
			s.authorizeFail = nil
			return
		}
		c := *f
		s.authorizeFail = &c
	}
}

// FailToken makes every token request of the grant type fail with f, after client
// authentication; nil clears it.
func FailToken(grantType string, f *Failure) Option {
	return func(s *settings) {
		if f == nil {
			delete(s.tokenFail, grantType)
			return
		}
		s.tokenFail[grantType] = *f
	}
}

// URL is the base URL the fake listens on.
func (p *IdP) URL() string { return p.srv.URL }

// TenantID is the IdP's home tenant.
func (p *IdP) TenantID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.tenantID
}

// User returns the user the fake signs in, with generated fields filled.
func (p *IdP) User() User {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.user
}

// Client returns a registered client, with generated fields filled.
func (p *IdP) Client(id string) (Client, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.cfg.clients[id]
	return c, ok
}

// Issuer is the issuer of tokens for the home tenant.
func (p *IdP) Issuer() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.issuerFor(p.cfg.tenantID)
}

func (p *IdP) issuerFor(tid string) string {
	if p.profile == Generic {
		if p.cfg.issuer != "" {
			return p.cfg.issuer
		}
		return p.srv.URL
	}
	return p.cfg.authority + "/" + tid + "/v2.0"
}

// endpointBase is where a tenant's endpoints live on the fake ("" for generic).
func (p *IdP) endpointBase(tenant string) string {
	if p.profile == Generic {
		return p.srv.URL
	}
	return p.srv.URL + "/" + tenant
}

// DiscoveryURL is the OpenID configuration URL for a tenant path segment (Entra: a tenant GUID,
// "organizations" or "common"; ignored for generic).
func (p *IdP) DiscoveryURL(tenant string) string {
	if p.profile == Generic {
		return p.srv.URL + "/.well-known/openid-configuration"
	}
	return p.endpointBase(tenant) + "/v2.0/.well-known/openid-configuration"
}

// AuthorizeURL is the authorization endpoint for a tenant path segment.
func (p *IdP) AuthorizeURL(tenant string) string {
	if p.profile == Generic {
		return p.srv.URL + "/authorize"
	}
	return p.endpointBase(tenant) + "/oauth2/v2.0/authorize"
}

// TokenURL is the token endpoint for a tenant path segment.
func (p *IdP) TokenURL(tenant string) string {
	if p.profile == Generic {
		return p.srv.URL + "/token"
	}
	return p.endpointBase(tenant) + "/oauth2/v2.0/token"
}

// JWKSURL is the key set URL for a tenant path segment.
func (p *IdP) JWKSURL(tenant string) string {
	if p.profile == Generic {
		return p.srv.URL + "/keys"
	}
	return p.endpointBase(tenant) + "/discovery/v2.0/keys"
}

// RotateKeys adds a new signing key; earlier keys stay in the JWKS until RetireOldKeys.
func (p *IdP) RotateKeys(t testing.TB) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	key, err := newSigningKey(p.cfg.clock())
	if err != nil {
		t.Fatalf("fakeidp: signing key: %v", err)
	}
	p.keys = append(p.keys, key)
}

// RetireOldKeys removes every key but the current one from the JWKS.
func (p *IdP) RetireOldKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = p.keys[len(p.keys)-1:]
}

// RevokeRefreshTokens makes every refresh token issued so far fail (AADSTS50173 for Entra).
func (p *IdP) RevokeRefreshTokens() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range p.refresh {
		g.revoked = true
	}
}

// Mint signs arbitrary claims with the current key, for tests that need a crafted token.
func (p *IdP) Mint(claims map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sign(claims)
}

// MintWithHeader signs claims with the current key under a crafted JOSE header: alg (RS256 or
// PS256) and typ as given; kid is the current key's. An empty typ leaves it out.
func (p *IdP) MintWithHeader(alg, typ string, claims map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.signWithHeader(alg, typ, claims)
}

// signWithHeader is MintWithHeader for a caller that holds p.mu.
func (p *IdP) signWithHeader(alg, typ string, claims map[string]any) string {
	k := p.keys[len(p.keys)-1]
	h := map[string]any{"alg": alg, "kid": k.kid}
	if typ != "" {
		h["typ"] = typ
	}
	s, err := signRSA(k.cert.Key, alg, h, claims)
	if err != nil {
		panic(fmt.Sprintf("fakeidp: sign: %v", err)) // only an unsupported alg
	}
	return s
}

func (p *IdP) sign(claims map[string]any) string {
	k := p.keys[len(p.keys)-1]
	if p.cfg.badSignature {
		if p.forger == nil {
			f, err := newSigningKey(p.cfg.clock())
			if err != nil {
				panic(fmt.Sprintf("fakeidp: signing key: %v", err))
			}
			p.forger = f
		}
		k = &signingKey{cert: p.forger.cert, kid: k.kid}
	}
	return k.sign(claims)
}

func (p *IdP) routes() http.Handler {
	mux := http.NewServeMux()
	if p.profile == Generic {
		mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
		mux.HandleFunc("GET /keys", p.jwks)
		mux.HandleFunc("GET /authorize", p.authorize)
		mux.HandleFunc("POST /token", p.token)
		// An issuer with a path, as a preset requires (Keycloak /realms/{realm}, Okta /oauth2/{id}),
		// is discovered under exactly that path; set it with WithIssuer. Any other path is not found.
		mux.HandleFunc("GET /{path...}", func(w http.ResponseWriter, r *http.Request) {
			issuer, err := url.Parse(p.Issuer())
			if err != nil || r.URL.Path != strings.TrimSuffix(issuer.Path, "/")+"/.well-known/openid-configuration" {
				http.NotFound(w, r)
				return
			}
			p.discovery(w, r)
		})
		return mux
	}
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /{tenant}/discovery/v2.0/keys", p.jwks)
	mux.HandleFunc("GET /{tenant}/oauth2/v2.0/authorize", p.authorize)
	mux.HandleFunc("POST /{tenant}/oauth2/v2.0/token", p.token)
	return mux
}

func (p *IdP) keyByID(kid string) *signingKey {
	for _, k := range p.keys {
		if k.kid == kid {
			return k
		}
	}
	return nil
}

// signedHere reports whether j is signed with one of this IdP's RS256 keys, named by its kid.
func (p *IdP) signedHere(j *jws) bool {
	key := p.keyByID(j.str("kid"))
	return key != nil && j.verify(&key.cert.Key.PublicKey, "RS256") == nil
}

// liveHere reports whether j is a token of this IdP still live at now: signed here, issued by the
// default issuer, with an exp after now, which it returns. The subject-token check every token
// exchange starts with; each adds its own audience or session rule.
func (p *IdP) liveHere(j *jws, now time.Time) (time.Time, bool) {
	exp, hasExp := numericDate(j.claims["exp"])
	return exp, p.signedHere(j) && j.claims["iss"] == p.issuerFor("") && hasExp && now.Before(exp)
}
