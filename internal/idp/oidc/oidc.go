// Package oidc is the generic OIDC IdP adapter with presets (ADR-0011 §2): endpoints come from
// the configured issuer's discovery document, whose `issuer` must match exactly.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
)

// Config is the generic adapter's input, as plain values.
type Config struct {
	// Preset is a key of Presets ("" for plain OIDC).
	Preset   string
	Issuer   string
	ClientID string
	// ClientAuth authenticates the IdP app; nil means a public client (PKCE only).
	ClientAuth idp.ClientAuth
	// KeyAlgSetting is the setting that picks a client key's signing algorithm, named in the fix when
	// the preset refuses the key's algorithm (#306).
	KeyAlgSetting string
	// RedirectURL is our /callback/{idp} URL.
	RedirectURL string
	// Scopes are requested in addition to openid and the preset's scopes.
	Scopes []string
	// Audience, if set, is sent as audience at /authorize (BYWARD_OIDC_AUDIENCE), so the sign-in
	// access token is a JWT for that API: Auth0 issues an opaque token without it (ADR-0033 §4).
	Audience string
	// ExchangeClientID and ExchangeClientAuth are the exchange client (BYWARD_OBO_CLIENT_ID), when the
	// token exchange is not made by the sign-in client: Auth0 lets only a Custom API client exchange
	// (ADR-0033 §4, measured #747). Empty means the sign-in client.
	ExchangeClientID   string
	ExchangeClientAuth idp.ClientAuth
	// ExchangeSecretSetting is the setting holding the exchange client's secret as the operator gave
	// it (its file, its variable or its flag), named in the fix when the IdP refuses the secret.
	ExchangeSecretSetting string
	// SubjectClaim is the user key claim; default `sub`.
	SubjectClaim string
	// RolesClaim and GroupsClaim are the claims Identity.Roles and Identity.Groups are read from;
	// default `roles` and `groups`, for every preset. Auth0 drops claims with those names, so there
	// the operator names a namespaced claim (#286).
	RolesClaim, GroupsClaim string
	// HostedDomainHint, if set, is sent as the hd hint, so Google offers only that Workspace's
	// accounts. It is a hint, not a check: the access gate's hosted domains decide (ADR-0015), so a
	// user of another domain is refused and audited as every gate denial is (#1022).
	HostedDomainHint string
	// AllowLoopbackHTTP accepts an http issuer on a loopback host, and http endpoints on loopback
	// for it: development mode only. Otherwise the issuer and every discovered endpoint are https.
	// Private addresses are fine either way: the IdP is the operator's, not client-supplied.
	AllowLoopbackHTTP bool
	// HTTPClient defaults to idp.NewHTTPClient.
	HTTPClient *http.Client
	Now        func() time.Time
}

// idTokenAlgs are the signature algorithms accepted on the IdP's ID tokens, and on its ID-JAGs
// (ADR-0034 §2): asymmetric only.
var idTokenAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.PS256}

// mutableClaims are claims a user can change; using one as the subject earns a warning.
var mutableClaims = []string{"email", "preferred_username", "upn", "name"}

// Provider is a generic OIDC adapter.
type Provider struct {
	cfg      Config
	preset   Preset
	fetch    *idp.Fetcher
	warnings []string

	mu   sync.Mutex
	meta *metadata
	keys *idp.KeySet
	// idjagKeys are the ID-JAG issuer's keys when that issuer is not the configured one (ADR-0034
	// §2, the okta preset); nil until first needed.
	idjagKeys *idp.KeySet
	// keyLog is told of failed reloads of both key sets; nil for none.
	keyLog *slog.Logger
}

// metadata is the discovery document. The endpoints and issuer sign-in needs fail discovery when
// wrongly typed; every optional member has a type that reads a wrongly typed value as not listed,
// so it never fails discovery and with it every sign-in (#931, #1024).
type metadata struct {
	Issuer                   string       `json:"issuer"`
	AuthorizationEndpoint    string       `json:"authorization_endpoint"`
	TokenEndpoint            string       `json:"token_endpoint"`
	JWKSURI                  string       `json:"jwks_uri"`
	IssParameterSupported    optionalBool `json:"authorization_response_iss_parameter_supported"`
	GrantTypesSupported      optionalList `json:"grant_types_supported"`
	TokenEndpointAuthMethods optionalList `json:"token_endpoint_auth_methods_supported"` // only doctor reads it (#929)
}

// optionalBool is an optional boolean member: only the JSON boolean true is true (RFC 9207 §3:
// absent means false).
type optionalBool bool

func (b *optionalBool) UnmarshalJSON(data []byte) error {
	var v bool
	*b = optionalBool(json.Unmarshal(data, &v) == nil && v)
	return nil
}

// optionalList is an optional list of strings: absent, null or anything but an array of strings is
// nil (not listed); an empty array is listed and empty.
type optionalList []string

func (l *optionalList) UnmarshalJSON(data []byte) error {
	var v []string
	if json.Unmarshal(data, &v) != nil {
		v = nil
	}
	*l = v
	return nil
}

var _ interface {
	idp.Authenticator
	idp.Refresher
	idp.Readiness
} = (*Provider)(nil)

// New validates cfg. Discovery is lazy: the first call that needs it (or Ready) fetches it.
func New(cfg Config) (*Provider, error) {
	preset, ok := Presets[cfg.Preset]
	if !ok {
		return nil, fmt.Errorf("oidc: unknown preset %q", cfg.Preset)
	}
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidc: issuer, client ID and redirect URL are required")
	}
	if err := checkURL(cfg.Issuer, cfg.Issuer, cfg.AllowLoopbackHTTP); err != nil {
		return nil, fmt.Errorf("oidc: issuer: %w", err)
	}
	if preset.CheckIssuer != nil {
		if err := preset.CheckIssuer(cfg.Issuer); err != nil {
			return nil, err
		}
	}
	if cfg.SubjectClaim == "" {
		cfg.SubjectClaim = "sub"
	}
	if cfg.RolesClaim == "" {
		cfg.RolesClaim = "roles"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	p := &Provider{cfg: cfg, preset: preset, fetch: idp.NewFetcher(cfg.HTTPClient)}
	if slices.Contains(mutableClaims, cfg.SubjectClaim) {
		p.warnings = append(p.warnings, fmt.Sprintf("oidc: subject claim %q can be changed by users; prefer sub", cfg.SubjectClaim))
	}
	return p, nil
}

// Warnings are startup warnings for the operator log.
func (p *Provider) Warnings() []string { return p.warnings }

// AdvertisesTokenExchange reports whether the IdP's discovery document lists the RFC 8693 token
// exchange grant, fetching discovery if needed. A document may leave it out and still support it
// (RFC 8414 §2: grant_types_supported is optional).
func (p *Provider) AdvertisesTokenExchange(ctx context.Context) (bool, error) {
	m, err := p.discover(ctx)
	if err != nil {
		return false, err
	}
	return slices.Contains(m.GrantTypesSupported, GrantTokenExchange), nil
}

// Ready fetches discovery if needed and reports whether it succeeded.
func (p *Provider) Ready(ctx context.Context) error {
	_, err := p.discover(ctx)
	return err
}

func (p *Provider) discover(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	cached := p.meta
	p.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	// Fetched without the lock, so a slow IdP never queues logins behind one another's retries;
	// concurrent first calls may fetch twice, and the first stored result wins.
	m, err := p.fetchMetadata(ctx, p.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.meta == nil {
		p.meta = m
		p.keys = p.newKeySet(m.JWKSURI)
	}
	return p.meta, nil
}

// LogFailedKeyReloads has log told when the IdP's signing keys, or the ID-JAG issuer's, could not be
// loaded again. It is called before the provider is used: discovery makes the key sets.
func (p *Provider) LogFailedKeyReloads(log *slog.Logger) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keyLog = log
}

// newKeySet caches the JWKS a discovery document names. Caller holds p.mu.
func (p *Provider) newKeySet(jwksURI string) *idp.KeySet {
	k := idp.NewKeySet(p.fetch, jwksURI, p.cfg.Now)
	k.LogFailedReloads(p.keyLog, "if the IdP has moved its keys, restart byward: it reads the discovery document, which names their URL, only once")
	return k
}

// fetchMetadata fetches issuer's discovery document: its issuer must be exactly issuer, and every
// endpoint it names must pass checkURL (invariant 3). It is the configured issuer's, and the ID-JAG
// issuer's when that is another (ADR-0034 §2).
func (p *Provider) fetchMetadata(ctx context.Context, issuer string) (*metadata, error) {
	var m metadata
	wellKnown := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	if err := p.fetch.GetJSON(ctx, wellKnown, &m); err != nil {
		return nil, &idp.Error{Class: idp.Unavailable, Err: fmt.Errorf("oidc discovery: %w", err)}
	}
	if m.Issuer != issuer {
		return nil, &idp.Error{Class: idp.Fatal, OperatorHint: "set the issuer exactly as the IdP's discovery document states it",
			Err: fmt.Errorf("oidc discovery: issuer %q does not match configured %q", m.Issuer, issuer)}
	}
	for _, e := range []string{m.AuthorizationEndpoint, m.TokenEndpoint, m.JWKSURI} {
		if err := checkURL(e, issuer, p.cfg.AllowLoopbackHTTP); err != nil {
			return nil, &idp.Error{Class: idp.Fatal, Err: fmt.Errorf("oidc discovery: endpoint: %w", err)}
		}
	}
	return &m, nil
}

// checkURL holds a URL the IdP's discovery document names, or the issuer, to the one URL rule every URL
// setting takes (host.URLReason: no zone, no user information, a port from 1 to 65535, #651), refuses
// a fragment, and requires https, except, when allowed (development mode), http on a loopback host
// when the issuer itself is loopback http. The rule's reason comes before a fragment's. A query is
// kept: RFC 6749 §3.1 and §3.2 let the authorization and token endpoints carry one. A fragment is
// refused: RFC 6749 §3.1 and §3.2 forbid one on the authorization and token endpoints; on the JWKS
// URI, which those sections do not cover, refusing one is byward's own choice: a fragment is never
// sent on the wire, so one in an endpoint is a mistake, and one rule for every endpoint is simpler
// than one each.
func checkURL(raw, issuer string, allowLoopbackHTTP bool) error {
	u, reason := host.URLReason(raw)
	switch {
	case reason != "":
		return fmt.Errorf("%s %s", logging.URL(raw), reason)
	case strings.Contains(raw, "#"):
		return fmt.Errorf("%s has a fragment, which an IdP's URL never has", logging.URL(raw))
	case u.Scheme == "https":
		return nil
	}
	iu, _ := url.Parse(issuer)
	if allowLoopbackHTTP && u.Scheme == "http" && iu != nil && iu.Scheme == "http" && host.LoopbackAsWritten(u.Hostname()) && host.LoopbackAsWritten(iu.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s must use https", logging.URL(raw))
}

// Scope is the scope parameter sent to the IdP, for the consent page's technical details.
func (p *Provider) Scope() string { return strings.Join(p.scopes(), " ") }

func (p *Provider) scopes() []string {
	s := append([]string{"openid"}, p.preset.Scopes...)
	for _, extra := range p.cfg.Scopes {
		if !slices.Contains(s, extra) {
			s = append(s, extra)
		}
	}
	return s
}

// AuthCodeURL builds the IdP login URL with PKCE S256, state and nonce.
func (p *Provider) AuthCodeURL(ctx context.Context, l idp.Login) (string, error) {
	m, err := p.discover(ctx)
	if err != nil {
		return "", err
	}
	if l.State == "" || l.Nonce == "" || l.CodeVerifier == "" {
		return "", errors.New("oidc: state, nonce and code verifier are required")
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURL},
		"scope":                 {strings.Join(p.scopes(), " ")},
		"state":                 {l.State},
		"nonce":                 {l.Nonce},
		"code_challenge":        {idp.CodeChallenge(l.CodeVerifier)},
		"code_challenge_method": {"S256"},
	}
	for k, v := range p.preset.AuthParams {
		q[k] = v
	}
	if l.LoginHint != "" {
		q.Set("login_hint", l.LoginHint)
	}
	if p.cfg.Audience != "" {
		q.Set("audience", p.cfg.Audience)
	}
	if p.cfg.HostedDomainHint != "" {
		// Google shows only that Workspace's accounts; the gate checks the hd claim.
		q.Set("hd", p.cfg.HostedDomainHint)
	}
	switch {
	case l.Silent:
		// none must stand alone (OIDC Core §3.1.2.1), so it replaces the preset's prompt too: a
		// silent Google sign-in may then get no new refresh token, and its grant cannot refresh.
		q.Set("prompt", "none")
	case l.SelectAccount:
		// prompt is a space-separated list (OIDC Core §3.1.2.1): keep the preset's values.
		q.Set("prompt", strings.TrimSpace(q.Get("prompt")+" select_account"))
	}
	u, err := url.Parse(m.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	existing := u.Query()
	for k, v := range q {
		existing[k] = v
	}
	u.RawQuery = existing.Encode()
	return u.String(), nil
}

// Callback handles the IdP redirect: an error response, or a code to exchange.
func (p *Provider) Callback(ctx context.Context, query url.Values, l idp.Login) (idp.Identity, idp.Tokens, error) {
	m, err := p.discover(ctx)
	if err != nil {
		return idp.Identity{}, idp.Tokens{}, err
	}
	cb, err := idp.ReadCallback(query, l, m.Issuer, bool(m.IssParameterSupported))
	if err != nil {
		return idp.Identity{}, idp.Tokens{}, &idp.Error{Class: idp.Fatal, Err: err}
	}
	if cb.Error != "" { // the browser's, so forgeable: unconfirmed (#1311), and never an operator alert (#204)
		return idp.Identity{}, idp.Tokens{}, &idp.Error{Class: idp.GenericClass(0, cb.Error), OAuth: cb.Error, Unconfirmed: true,
			Description: cb.ErrorDescription, UserMessage: "Sign-in at the identity provider did not complete."}
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cb.Code},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {l.CodeVerifier},
	}
	tr, err := p.token(ctx, m, form)
	if err != nil {
		return idp.Identity{}, idp.Tokens{}, err
	}
	if tr.IDToken == "" {
		return idp.Identity{}, idp.Tokens{}, &idp.Error{Class: idp.Fatal, Err: errors.New("oidc: token response has no ID token")}
	}
	id, err := p.identity(ctx, tr.IDToken, l.Nonce)
	if err != nil {
		return idp.Identity{}, idp.Tokens{}, err
	}
	return id, tr.Tokens(p.cfg.Now()), nil
}

// Refresh renews tokens (idp.Refresher). Tokens.RefreshToken is empty when the IdP kept the old one.
func (p *Provider) Refresh(ctx context.Context, refreshToken string) (*idp.Identity, idp.Tokens, error) {
	if refreshToken == "" {
		return nil, idp.Tokens{}, &idp.Error{Class: idp.SignInAgain, Err: errors.New("oidc: no refresh token")}
	}
	m, err := p.discover(ctx)
	if err != nil {
		return nil, idp.Tokens{}, err
	}
	tr, err := p.token(ctx, m, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	if err != nil {
		return nil, idp.Tokens{}, err
	}
	var id *idp.Identity
	if tr.IDToken != "" {
		i, err := p.identity(ctx, tr.IDToken, "")
		if err != nil {
			return nil, idp.UncheckedTokens(err, tr.RefreshToken), err
		}
		id = &i
	}
	return id, tr.Tokens(p.cfg.Now()), nil
}

func (p *Provider) token(ctx context.Context, m *metadata, form url.Values) (*idp.TokenResponse, error) {
	return p.tokenAs(ctx, m, form, p.cfg.ClientID, p.cfg.ClientAuth)
}

// tokenAs posts form to the token endpoint as the client clientID, authenticated by auth (nil: a
// public client), and classes a refusal.
func (p *Provider) tokenAs(ctx context.Context, m *metadata, form url.Values, clientID string, auth idp.ClientAuth) (*idp.TokenResponse, error) {
	if auth != nil {
		if err := auth.Apply(form, clientID, m.TokenEndpoint, p.cfg.Now()); err != nil {
			return nil, &idp.Error{Class: idp.Unavailable, Alert: idp.AlertCredentialUnusable, Err: fmt.Errorf("%w: %w", idp.ErrCredential, err)}
		}
	} else {
		form.Set("client_id", clientID)
	}
	tr, err := p.fetch.PostToken(ctx, m.TokenEndpoint, form, nil)
	if ie := (*idp.Error)(nil); errors.As(err, &ie) {
		return nil, err // the fetcher classed it (a success without tokens)
	} else if err != nil {
		return nil, &idp.Error{Class: idp.Unavailable, Err: err} // transport: try later
	}
	if !tr.OK() {
		class := idp.GenericClass(tr.Status, tr.Error)
		e := &idp.Error{Class: class, OAuth: tr.Error, Status: tr.Status, Description: tr.ErrorDescription}
		// The IdP refused the proxy's own credential or client ID, or the grant its app is registered for
		// (RFC 6749 §5.2), or, at Auth0, the secret (access_denied 401): the operator's to fix.
		if refusesClient(e) {
			e.Alert = idp.AlertCredentialRejected
			// Only invalid_client gets the hint about the assertion: unauthorized_client is a grant the
			// client may not use (RFC 6749 §5.2), and the IdP measured to answer a wrong credential
			// with it, Keycloak, does so for a secret, refusing a wrong key with invalid_client (#288).
			if info, ok := auth.(idp.AssertionInfo); ok && tr.Error == "invalid_client" {
				e.OperatorHint = rejectedAssertionHint(info, p.preset, signInAssertion(p.cfg.KeyAlgSetting))
			}
		}
		return nil, e
	}
	return tr, nil
}

// refusesClient reports whether the IdP's token endpoint refuses the client ID or credential, for
// the sign-in path's operator alert and for doctor alike (#288, #315). Auth0 answers a wrong secret
// access_denied 401, which is otherwise a user's refusal: only with 401 is it the client's.
func refusesClient(ie *idp.Error) bool {
	return ie.OAuth == "invalid_client" || ie.OAuth == "unauthorized_client" || ie.OAuth == "access_denied" && ie.Status == 401
}

func (p *Provider) identity(ctx context.Context, raw, nonce string) (idp.Identity, error) {
	accepted := []string{p.cfg.Issuer}
	if p.preset.AlsoAcceptIssuer != nil {
		if alt := p.preset.AlsoAcceptIssuer(p.cfg.Issuer); alt != "" {
			accepted = append(accepted, alt)
		}
	}
	claims, err := idp.VerifyJWT(ctx, raw, p.keys, idp.TokenRules{
		Issuer: func(iss string, _ map[string]any) error {
			if !slices.Contains(accepted, iss) {
				return fmt.Errorf("oidc: ID token issuer %q is not %q", iss, p.cfg.Issuer)
			}
			return nil
		},
		ClientID: p.cfg.ClientID,
		Nonce:    nonce,
		Algs:     idTokenAlgs,
		Now:      p.cfg.Now,
	})
	if err != nil {
		return idp.Identity{}, idp.TokenCheckError(err, "")
	}
	return p.identityOf(claims, p.cfg.Issuer, "ID token")
}

// identityOf maps a verified token's claims to the user (ID tokens, and ID-JAGs, ADR-0034 §5):
// the subject claim, and the roles and groups claims; the hd claim is kept for the gate (#1022). issuer is the identity's
// Issuer, and kind names the token in errors.
func (p *Provider) identityOf(claims map[string]any, issuer, kind string) (idp.Identity, error) {
	subject := idp.StringClaim(claims, p.cfg.SubjectClaim)
	if subject == "" {
		return idp.Identity{}, &idp.Error{Class: idp.Fatal, Err: fmt.Errorf("oidc: %s has no %s claim", kind, p.cfg.SubjectClaim)}
	}
	// Stored only as revoke-user can name it (#594): a sub OIDC Core forbids, or any subject with
	// surrounding white space or a control character, is refused, and never shown.
	if key, ok := p.UserKey(subject); !ok || key != subject {
		return idp.Identity{}, &idp.Error{Class: idp.Fatal, Err: fmt.Errorf("oidc: the %s's %s claim %s is not a user key revoke-user could name (no white space at either end and no control character; a sub is also at most %d printable ASCII characters, OIDC Core 1.0 §2)",
			kind, p.cfg.SubjectClaim, logging.NotShown(subject), MaxSub)}
	}
	return idp.Identity{
		Subject:           subject,
		Issuer:            issuer,
		Name:              idp.StringClaim(claims, "name"),
		Email:             idp.StringClaim(claims, "email"),
		EmailVerified:     p.emailVerified(claims["email_verified"]),
		PreferredUsername: idp.StringClaim(claims, "preferred_username"),
		Roles:             idp.StringsClaim(claims, p.cfg.RolesClaim),
		Groups:            idp.StringsClaim(claims, p.cfg.GroupsClaim),
		Claims:            claims,
	}, nil
}

func (p *Provider) emailVerified(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return p.preset.EmailVerifiedAsString && b == "true"
	}
	return false
}

// assertionClient names, in a fix, the client whose private_key_jwt assertion the IdP refused: the
// sign-in client or the exchange client (#775).
type assertionClient struct {
	refused, clientID, key, app, keyAlgSetting string
}

// signInAssertion is the sign-in client, whose key's algorithm keyAlgSetting picks.
func signInAssertion(keyAlgSetting string) assertionClient {
	return assertionClient{refused: "the proxy's client ID or its", clientID: "the client ID", key: "the client key", app: "the app", keyAlgSetting: keyAlgSetting}
}

// exchangeAssertion is the exchange client (BYWARD_OBO_CLIENT_ID and its key settings).
var exchangeAssertion = assertionClient{refused: "the exchange client (BYWARD_OBO_CLIENT_ID) or its", clientID: "BYWARD_OBO_CLIENT_ID",
	key: "the key in BYWARD_OBO_CLIENT_KEY_FILE", app: "the exchange client", keyAlgSetting: "BYWARD_OBO_CLIENT_KEY_ALG"}

// rejectedAssertionHint is the operator's fix when the IdP refuses a private_key_jwt client: the
// client ID, the registered public key, or the signing algorithm, which some IdPs refuse; when the
// preset's IdP is known to refuse it, the fix leads with that refusal (refusedAlgLead, #306).
func rejectedAssertionHint(info idp.AssertionInfo, preset Preset, c assertionClient) string {
	key := c.key
	if info.KeyID() != "" {
		key += " (key ID " + info.KeyID() + ")"
	}
	alg := info.SigningAlgorithm()
	if slices.Contains(preset.RefusedAssertionAlgs, alg) { // the likely cause first (#306)
		return refusedAlgLead(alg, preset, c.keyAlgSetting) + "; otherwise check " + c.clientID + " and that the public half of " + key + " is registered on " + c.app
	}
	return "the IdP refused " + c.refused + " private_key_jwt client assertion, signed with " + alg + " by " + key +
		": check " + c.clientID + ", that the key's public half is registered on " + c.app + ", and that the IdP accepts " + alg + " for client assertions"
}

// refusedAlgLead says that preset's IdP refuses alg for client assertions and what to do instead:
// set keyAlgSetting to another algorithm the key signs with that the IdP does not refuse, or use
// another key type. It leads a fix, since it is the likely cause (#306).
func refusedAlgLead(alg string, preset Preset, keyAlgSetting string) string {
	lead := preset.Label + " refuses " + alg + " for client assertions: "
	otherAlgs, otherKeys, ok := assertionAlternatives(alg, preset)
	switch {
	case !ok:
		return lead + "use another key"
	case len(otherAlgs) == 0:
		return lead + "use " + strings.Join(otherKeys, " or ")
	}
	return lead + "set " + keyAlgSetting + "=" + strings.Join(otherAlgs, " or ") + " (or use " + strings.Join(otherKeys, " or ") + ")"
}

// RefusedAssertionAdvice is what to do when preset's IdP refuses alg for client assertions: sign
// with another algorithm the same key can use that the IdP does not refuse, or use another key type.
func RefusedAssertionAdvice(alg string, preset Preset) string {
	otherAlgs, otherKeys, ok := assertionAlternatives(alg, preset)
	if !ok {
		return "use another key"
	}
	advice := "use " + strings.Join(otherKeys, " or ")
	if len(otherAlgs) > 0 {
		advice = "sign with " + strings.Join(otherAlgs, " or ") + ", or " + advice
	}
	return advice
}

// assertionAlternatives are, for a key that signs with alg, the other algorithms it signs with that
// preset's IdP does not refuse, and the other key types ("an EC P-256 key"); ok is false for an
// algorithm no key type signs with.
func assertionAlternatives(alg string, preset Preset) (otherAlgs, otherKeys []string, ok bool) {
	types := idp.ClientKeyTypes()
	i := slices.IndexFunc(types, func(t idp.ClientKeyType) bool { return slices.Contains(t.Algs, alg) })
	if i < 0 {
		return nil, nil, false
	}
	for _, a := range types[i].Algs {
		if a != alg && !slices.Contains(preset.RefusedAssertionAlgs, a) {
			otherAlgs = append(otherAlgs, a)
		}
	}
	for j, t := range types {
		if j != i {
			otherKeys = append(otherKeys, "an "+t.Name+" key")
		}
	}
	return otherAlgs, otherKeys, true
}
