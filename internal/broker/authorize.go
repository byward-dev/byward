package broker

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/plainjson"
	"github.com/byward-dev/byward/internal/ratelimit"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// metadataHandler serves RFC 8414 metadata, identical at both well-known paths (ADR-0013 §2).
func (b *Broker) metadataHandler() http.Handler {
	// ADR-0008 §1, amended for #804: a secret method is listed only when a static client uses one, so
	// an SDK that picks its method from this list (the MCP TypeScript SDK) sends that client's secret.
	methods := registration.MetadataAuthMethods()
	if b.cfg.StaticSecrets {
		// The pair a static secret client accepts (registration's parseEntry).
		methods = append(methods, string(registration.ClientSecretBasic), string(registration.ClientSecretPost))
	}
	md := map[string]any{
		"issuer":                                           b.cfg.Issuer,
		"authorization_endpoint":                           b.cfg.Issuer + "/authorize",
		"token_endpoint":                                   b.tokenEndpoint(),
		"response_types_supported":                         []string{"code"},
		"response_modes_supported":                         []string{"query"},
		"grant_types_supported":                            b.grantTypes(),
		"revocation_endpoint":                              b.cfg.Issuer + "/revoke",
		"revocation_endpoint_auth_methods_supported":       methods, // ADR-0006 §7: as the token endpoint's
		"code_challenge_methods_supported":                 []string{"S256"},
		"token_endpoint_auth_methods_supported":            methods,
		"token_endpoint_auth_signing_alg_values_supported": registration.AssertionAlgs(),
		// offline_access: a client MAY add it when it is listed here (MCP 2026-07-28, Refresh Tokens),
		// as VS Code (since 1.142), the v2 SDKs and, per its docs, Claude Code do. byward issues a
		// refresh token to any client that registered the refresh_token grant, with or without it
		// (ADR-0006 §4, amended for #287). It is never in the challenge or the protected resource
		// metadata, which the spec advises against.
		"scopes_supported": SupportedScopes(b.cfg.Resources...),
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          b.cfg.CIMD, // ADR-0008 §1
	}
	if b.cfg.IDJAG != nil {
		md["authorization_grant_profiles_supported"] = []string{idJAGProfile} // ADR-0034 §9
	}
	if b.cfg.Registrar != nil {
		md["registration_endpoint"] = b.cfg.Issuer + "/register" // ADR-0008 §1, RFC 7591
	}
	if b.cfg.JWKSURI != "" {
		// The identity assertion's keys only: proxy tokens are opaque byw_ strings, and the assertion
		// is typ at+jwt with the upstream as aud, so the keys verify nothing an MCP client holds.
		md["jwks_uri"] = b.cfg.JWKSURI
		// The algorithms of the keys there, so a verifier that reads them from discovery, as go-oidc
		// does, accepts the assertion without being configured (#817). OpenID Connect Discovery 1.0
		// defines the field for ID Tokens, which byward never issues, and requires RS256 in it; byward
		// lists only what it signs with, since it has no RS256 key.
		md["id_token_signing_alg_values_supported"] = b.cfg.JWKSAlgs
	}
	doc, err := json.Marshal(md)
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resource.DiscoveryCORS(w, r, "GET, HEAD, OPTIONS")
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet, http.MethodHead:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=3600")
			_, _ = w.Write(doc)
		default:
			methodNotAllowed(w, "GET, HEAD, OPTIONS")
		}
	})
}

// login is the sealed login-in-progress (ADR-0007 §3), kept in a cookie per IdP state.
type login struct {
	ClientID    string   `json:"c"`
	RedirectURI string   `json:"r"`
	State       string   `json:"s,omitempty"` // the MCP client's state
	Challenge   string   `json:"p"`
	Scopes      []string `json:"o"`
	IdPState    string   `json:"is"`
	Nonce       string   `json:"n"`
	Verifier    string   `json:"v"`
	// Hint is the user a remembered consent was assumed for, from the hint cookie; the callback
	// checks it against the user who signed in (ADR-0010 §3). Empty when the user answered the page.
	Hint *hint `json:"h,omitempty"`
	// Silent is a prompt=none sign-in: the IdP is asked with prompt=none too, and anything that
	// would need the user ends in an error at the redirect URI instead of a page (#126).
	Silent bool `json:"x,omitempty"`
	// Refresh is what the page says, or would say, about the lifetime when the login starts: the grant's
	// lifetime ("up to 30 days" by default) for a client that registered the refresh_token grant. The callback grants refresh
	// tokens and remembers the consent by it, not by the registration it reads later (#287).
	Refresh bool `json:"rt,omitempty"`
	// Resource is the URL of the resource the login is for (ADR-0035); empty for the default one,
	// so the flat settings' cookie is as it was.
	Resource string `json:"rs,omitempty"`
	// expires is when the cookie the login came from stops opening, which the box says; zero before the callback.
	expires time.Time
}

func (b *Broker) cookieName(idpState string) string {
	return b.hostPrefixed(loginPrefix + idpState[:16])
}

// authorize handles the authorization request. A bad client or redirect URI gets an error page,
// never a redirect (ADR-0009 §6, ADR-0013 §4); every other error redirects with error, state and iss.
func (b *Broker) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	q := r.URL.Query()
	ctx := r.Context()
	if retry, limited := b.throttled(w, r, ratelimit.Authorize); limited {
		// RFC 6749 §4.1.2.1: with a client and redirect URI we trust, tell the MCP client at once;
		// otherwise there is nowhere safe to send it, so the user sees the page. The lookup fetches
		// no CIMD document, so the rate limit bounds the fetches too (#1173).
		if c, err := b.cfg.Clients.Client(registration.WithoutFetch(ctx), q.Get("client_id")); err == nil && c.RedirectAllowed(q.Get("redirect_uri")) == nil {
			b.redirectError(w, r, q.Get("redirect_uri"), q.Get("state"), "temporarily_unavailable",
				"too many sign-in attempts from this network; retry after "+strconv.Itoa(retry)+" s")
			return
		}
		b.page(w, r, http.StatusTooManyRequests, tooManyTitle, tooManyHint(retry))
		return
	}
	// Never a redirect: the redirect URI is not verified yet (draft-ietf-oauth-client-id-metadata-document-03 §6.1).
	redirect := q.Get("redirect_uri")
	client, refused, ok := b.loadClient(w, r, q.Get("client_id"), redirect)
	if !ok {
		if refused.Reason != "" {
			b.refuseAuthorization(r, refused)
		}
		return
	}
	// fail redirects the error code to the client, audited with reason: the code, or a finer class.
	fail := func(reason, code, desc string) {
		b.refuseAuthorization(r, audit.Event{Reason: reason, ClientID: client.ID(), ClientTrust: string(client.Trust())})
		b.redirectError(w, r, redirect, q.Get("state"), code, desc)
	}
	switch {
	case q.Get("response_type") != "code":
		fail("unsupported_response_type", "unsupported_response_type", "only response_type=code is supported")
		return
	case !validChallenge(q.Get("code_challenge")) || q.Get("code_challenge_method") != "S256":
		fail(refusedPKCE, "invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	case len(q.Get("state")) > maxState:
		fail(refusedInvalidRequest, "invalid_request", "state is longer than 512 bytes")
		return
	case !validState(q.Get("state")):
		fail(refusedInvalidRequest, "invalid_request", "state may only contain visible ASCII characters and spaces (RFC 6749 Appendix A.5)")
		return
	case len(q["prompt"]) > 1: // RFC 6749 §3.1: no parameter more than once; prompt=none&prompt=consent must not run silently
		fail(refusedInvalidRequest, "invalid_request", "prompt must be sent once")
		return
	case wantsSilent(q.Get("prompt")) && len(promptValues(q.Get("prompt"))) > 1:
		fail(refusedInvalidRequest, "invalid_request", "prompt=none cannot be combined with other prompt values (OIDC Core 1.0 §3.1.2.1)")
		return
	}
	param, desc, ok := resourceParam(q)
	var res *Resource
	if ok {
		res, desc, ok = b.requestedResource(param, q.Get("scope"))
	}
	if !ok {
		fail("invalid_target", "invalid_target", desc)
		return
	}
	r = forResource(r, res)
	scopes, ok := scopesFor(q.Get("scope"), res)
	if !ok {
		fail("invalid_scope", "invalid_scope", "supported scopes: "+strings.Join(SupportedScopes(*res), " "))
		return
	}
	l := login{ClientID: client.ID(), RedirectURI: redirect, State: q.Get("state"), Challenge: q.Get("code_challenge"),
		Scopes: scopes, IdPState: randomID() + randomID(), Nonce: randomID(), Verifier: randomID() + randomID(), Refresh: client.AllowsGrantType("refresh_token")}
	if !res.Default {
		l.Resource = res.URL.String()
	}
	// Refused now rather than lost later: a browser drops a cookie over 4 KB, which would surface
	// only at the callback as an expired sign-in.
	if _, err := encodeLogin(l); err != nil {
		fail(refusedInvalidRequest, "invalid_request", "the request is too large")
		return
	}
	if wantsSilent(q.Get("prompt")) {
		b.authorizeSilently(w, r, client, l)
		return
	}
	skip, answered := b.skipConsent(w, r, client, &l)
	switch {
	case answered:
		return
	case skip:
		b.startLogin(w, r, l, b.cfg.Now())
		return
	}
	b.showConsent(w, r, client, l)
}

// loadClient resolves a client and checks its redirect URI, answering with an error page (never a
// redirect) when either fails. refused is the authorization_refused event for a client or redirect
// URI refused by these checks, for the caller to record; its Reason is "" for any other failure
// (the store, a registry that cannot answer for now, a request that ended).
func (b *Broker) loadClient(w http.ResponseWriter, r *http.Request, clientID, redirect string) (_ registration.Client, refused audit.Event, ok bool) {
	ctx := r.Context()
	client, err := b.cfg.Clients.Client(ctx, clientID)
	if errors.Is(err, registration.ErrUnavailable) && shutdown.AnswerIfEnded(w, r) { // a lookup that waited until its request ended is answered by how it ended, and is no failed lookup (#672)
		return nil, refused, false
	}
	if errors.Is(err, registration.ErrStoreUnavailable) { // a DCR registration could not be read: the store, not the client
		if endedStoreCall(w, r, err) {
			return nil, refused, false
		}
		b.cfg.Log.ErrorContext(ctx, "loading a client registration failed", "error", err)
		b.page(w, r, http.StatusServiceUnavailable, "The proxy could not load this app's details.", "Try again in a minute.")
		return nil, refused, false
	}
	if err != nil {
		b.clientLookupFailed(ctx, clientID, nil, err)
	}
	switch {
	case errors.Is(err, registration.ErrUnknownClient):
		b.page(w, r, http.StatusBadRequest, "This app is not registered with the proxy.", "Ask your operator to register the app, or check its client ID.")
		return nil, clientRefusal(clientID, err), false
	case errors.Is(err, registration.ErrUnavailable):
		b.page(w, r, http.StatusServiceUnavailable, "The proxy could not load this app's details.", "Try again in a minute.")
		return nil, refused, false
	case err != nil:
		b.serverError(w, r, err)
		return nil, refused, false
	}
	if err := client.RedirectAllowed(redirect); err != nil {
		b.page(w, r, http.StatusBadRequest, "This app asked to return to an address the proxy does not allow.", redirectRefusal(err))
		return nil, audit.Event{Reason: refusedRedirectURI, ClientID: client.ID(), ClientTrust: string(client.Trust())}, false
	}
	return client, refused, true
}

// startLogin sends the browser to the IdP for l, keeping l in the login cookie until the callback.
func (b *Broker) startLogin(w http.ResponseWriter, r *http.Request, l login, now time.Time) {
	ctx := r.Context()
	failed := func(err error) { // a page, or an OAuth answer for prompt=none (the redirect URI is validated)
		if !l.Silent {
			b.serverError(w, r, err)
			return
		}
		b.cfg.Log.ErrorContext(ctx, "broker error", "error", err)
		b.refuseSilently(w, r, "", l, "server_error", "the proxy could not start the sign-in; try again")
	}
	plain, err := encodeLogin(l)
	if err != nil {
		failed(err)
		return
	}
	sealed, err := b.cfg.LoginBox.Seal(plain, now.Add(LoginLifetime))
	if err != nil {
		failed(err)
		return
	}
	start := time.Now()
	target, err := b.cfg.IdP.AuthCodeURL(ctx, idp.Login{State: l.IdPState, Nonce: l.Nonce, CodeVerifier: l.Verifier, Silent: l.Silent})
	b.observeIdP(ctx, OpAuthorize, start, err)
	if err != nil && shutdown.Ended(ctx) {
		// Discovery, before it is cached, ran under a request that ended (#700). An idp.Unavailable
		// failure is the ending's own: the call waited until its request ended, so it is not logged,
		// audited or counted as a failure; observeIdP still counts the attempt. Any other failure is the
		// IdP's and keeps every signal it has on a live request. Either way, the answer follows the ending.
		if idp.ClassOf(err) != idp.Unavailable { // err is not nil here
			b.noteIdPFailure(r, l.ClientID, err)
			if l.Silent { // the refusal's signals stay; only its redirect follows the ending (as refuseSilently)
				b.cfg.Audit.Record(r, audit.Event{Name: audit.ConsentSilent, Outcome: audit.Failure, Reason: "temporarily_unavailable", ClientID: l.ClientID, IdP: b.cfg.IdPName})
				b.cfg.ObserveConsent("", ConsentOutcomeSilentRefused)
			}
		}
		shutdown.AnswerIfEnded(w, r)
		return
	}
	if err != nil && l.Silent { // the IdP is not ready (discovery or keys down)
		b.noteIdPFailure(r, l.ClientID, err)
		b.refuseSilently(w, r, "", l, "temporarily_unavailable", "the identity provider is not reachable; try again")
		return
	}
	if err != nil {
		b.idpFailure(w, r, l.ClientID, err)
		return
	}
	b.expireOldLogins(w, r)
	b.setCookie(w, b.cookieName(l.IdPState), sealed, int(LoginLifetime.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	// 303: the browser follows the consent form's answer with a GET.
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// The login cookie must stay under the browsers' 4096-byte limit for name, value and attributes.
// maxState bounds the client's state; maxLoginJSON bounds the encoded login, so the sealed, base64url
// cookie value (4/3 of it plus about 100 bytes of header and tag) stays near 3.6 KB.
const (
	maxState     = 512
	maxLoginJSON = 2600
)

// validState accepts RFC 6749's state syntax: VSCHAR, printable ASCII and space. Control
// characters would each grow to six bytes in the encoded login.
func validState(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

var errLoginTooLarge = errors.New("broker: login too large for its cookie")

// encodeLogin encodes l for the login cookie, without HTML escaping (which would grow each <, >
// and & to six bytes), and refuses a login over maxLoginJSON.
func encodeLogin(l login) ([]byte, error) {
	plain, err := plainjson.Encode(l)
	if err != nil {
		return nil, err
	}
	if len(plain) > maxLoginJSON {
		return nil, errLoginTooLarge
	}
	return plain, nil
}

// validChallenge accepts an S256 challenge: the base64url (no padding) of 32 bytes, 43 characters.
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	return strings.Trim(c, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// offlineAccess is the scope that stands for a grant's refresh tokens (ADR-0006 §4).
const offlineAccess = "offline_access"

// withoutOffline returns a copy of scopes without offline_access.
func withoutOffline(scopes []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == offlineAccess })
}

// scopesFor returns the scopes requested of res, defaulting to its scope; any other scope fails,
// another resource's included.
func scopesFor(raw string, res *Resource) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return []string{res.Scope}, true
	}
	supported := SupportedScopes(*res)
	var out []string
	for _, s := range strings.Fields(raw) {
		if !slices.Contains(supported, s) {
			return nil, false
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, true
}

// callback receives the IdP's redirect, creates the grant and its single-use code, and returns the
// user to the MCP client.
func (b *Broker) callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if retry, limited := b.throttled(w, r, ratelimit.Callback); limited {
		// A silent sign-in's sealed login names a validated redirect URI: answer there, never a page.
		// Its login is spent as at any other callback: the browser is told to drop it, so it cannot
		// finish this sign-in later.
		if l, c, badLogin := b.openLogin(r); badLogin == "" && l.Silent {
			err := b.spendLogin(r, l)
			if err != nil && !errors.Is(err, store.ErrConsumed) {
				if endedStoreCall(w, r, err) {
					return
				}
				b.cfg.Log.ErrorContext(r.Context(), "recording a used login failed", "error", err)
			}
			if !errors.Is(err, store.ErrConsumed) { // a replay of a login already used gets the page
				b.expireLogin(w, c)
				b.refuseSilently(w, r, "", l, "temporarily_unavailable", "too many sign-in attempts from this network; retry after "+strconv.Itoa(retry)+" s")
				return
			}
		}
		b.page(w, r, http.StatusTooManyRequests, tooManyTitle, tooManyHint(retry))
		return
	}
	q := r.URL.Query()
	ctx := r.Context()
	if q.Has("admin_consent") && !q.Has("code") {
		b.adminConsent(w, r, q)
		return
	}
	l, c, badLogin := b.openLogin(r)
	if c != nil { // single use: spent whether or not it opens
		b.expireLogin(w, c)
	}
	spent := error(nil)
	if badLogin == "" {
		spent = b.spendLogin(r, l) // before the IdP: a login is used once, whatever the browser kept (#150)
	}
	if badLogin != "" || errors.Is(spent, store.ErrConsumed) {
		b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.Login, Outcome: audit.Failure, Reason: "sign-in state missing, invalid or expired", IdP: b.cfg.IdPName})
		b.page(w, r, http.StatusBadRequest, cmp.Or(badLogin, "This sign-in has expired."), "Start again from your app.")
		return
	}
	if spent != nil { // the store is down: no login goes on unrecorded
		if endedStoreCall(w, r, spent) {
			return
		}
		if l.Silent {
			b.cfg.Log.ErrorContext(ctx, "recording a used login failed", "error", spent)
			b.refuseSilently(w, r, "", l, "temporarily_unavailable", "the proxy could not record the sign-in; try again")
			return
		}
		b.serverError(w, r, spent)
		return
	}
	if res, ok := b.loginResource(l); ok {
		r = forResource(r, res)
		ctx = r.Context()
	}
	// The login is spent, and the IdP's code is spent once sent: no request can finish this sign-in
	// but this one. It finishes on its own context, bounded by CallbackTimeout, whether or not its
	// request ends, so a shutdown loses no sign-in (#672). A browser that went away by the time the
	// IdP exchange returns, or before the grant is created, is sent nothing and gets no grant: gone
	// checks the request it came with. One that goes away after that gets its sign-in finished, and
	// the code, which reaches no one, expires unredeemed (#714).
	r0 := r
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), CallbackTimeout)
	defer cancel()
	r, ctx = r.WithContext(finish), finish
	gone := func() bool { return shutdown.ClientWentAway(r0.Context()) && shutdown.AnswerIfEnded(w, r0) }
	start := time.Now()
	id, toks, err := b.cfg.IdP.Callback(ctx, q, idp.Login{State: l.IdPState, Nonce: l.Nonce, CodeVerifier: l.Verifier})
	b.observeIdP(ctx, OpCallback, start, err)
	if gone() {
		return
	}
	if err != nil {
		if l.Silent {
			b.refuseSilentIdPFailure(w, r, l, err)
			return
		}
		var ie *idp.Error
		// The user's refusal: not an access_denied that refuses the proxy's own credential (Auth0's
		// wrong secret, which alerts the operator: #315), nor one the IdP explains with a code byward knows
		// (Entra's assignment required or Conditional Access, #1021), which gets its page.
		if errors.As(err, &ie) && ie.OAuth == "access_denied" && ie.Alert == "" && ie.Code == 0 {
			b.cfg.Audit.Record(r, audit.Event{Name: audit.Login, Outcome: audit.Failure, Reason: "the user declined to sign in", ClientID: l.ClientID, IdP: b.cfg.IdPName, Unconfirmed: ie.Unconfirmed})
			b.redirectError(w, r, l.RedirectURI, l.State, "access_denied", "the user declined to sign in")
			return
		}
		b.idpFailure(w, r, l.ClientID, err)
		return
	}
	// failed is a broker failure after the IdP: a page, or an OAuth answer for prompt=none.
	failed := func(err error) {
		if !l.Silent {
			b.serverError(w, r, err)
			return
		}
		b.cfg.Log.ErrorContext(ctx, "broker error", "error", err)
		b.refuseSilently(w, r, "", l, "server_error", "the proxy could not finish the sign-in; try again")
	}
	// ended is an operator's revoke-user or revoke-all that landed during this sign-in, after the
	// IdP answered: the grant is refused, or gone before its code (#1117). Nothing is issued and the
	// revocation holds; the user's sign-in was ended, not failed by a store fault, as redeemCode's
	// failed answers a grant ended meanwhile (#1110). Its interactive answer is a second copy of the
	// user's decline at the IdP above.
	ended := func(what string, err error) {
		b.cfg.Log.WarnContext(ctx, what+": the sign-in was revoked meanwhile", "error", err)
		const desc = "the sign-in was ended by a revocation; sign in again"
		if l.Silent {
			b.refuseSilently(w, r, "", l, "access_denied", desc)
			return
		}
		b.cfg.Audit.Record(r, audit.Event{Name: audit.Login, Outcome: audit.Failure, Reason: "the sign-in was revoked meanwhile", ClientID: l.ClientID, IdP: b.cfg.IdPName})
		b.redirectError(w, r, l.RedirectURI, l.State, "access_denied", desc)
	}
	res, ok := b.loginResource(l)
	if !ok {
		b.refuseAuthorization(r, audit.Event{Reason: "invalid_target", ClientID: l.ClientID})
		if l.Silent {
			b.refuseSilently(w, r, "", l, "invalid_target", staleResourceTitle)
			return
		}
		b.page(w, r, http.StatusBadRequest, staleResourceTitle, staleResourceHint)
		return
	}
	if denied, err := b.admit(r, res, id, l.ClientID, ""); err != nil {
		failed(err)
		return
	} else if denied {
		if l.Silent { // a silent sign-in's browser shows no page to anyone (ADR-0015 §2, clarified for #126); never name the rule
			b.redirectError(w, r, l.RedirectURI, l.State, "access_denied", "access denied by the operator's policy")
			return
		}
		// A browser page the MCP client never parses, so 403 is right here (ADR-0015 §2).
		b.page(w, r, http.StatusForbidden, "You don't have access to this server.", "Ask your operator for access.")
		return
	}
	grantScopes := b.grantScopes(ctx, l, toks)
	// A login that skipped the page holds only if the registry agrees for the user who signed in.
	var remembered registration.Client
	if l.Hint != nil {
		c, reason, lookupErr := b.confirmRemembered(ctx, l, id)
		if reason != "" {
			b.askAfterMismatch(w, r, l, id, reason, lookupErr)
			return
		}
		remembered = c
	}
	now := b.cfg.Now()
	sealedTokens, err := b.cfg.IdPTokenBox.Seal(marshalSecrets(toks, claimsOf(res, id)), now.Add(b.cfg.GrantLifetime))
	if err != nil {
		failed(err)
		return
	}
	if gone() {
		return
	}
	g, evicted, err := b.cfg.Store.CreateGrant(ctx, store.Grant{ID: randomID(), ClientID: l.ClientID, Subject: id.Subject, Issuer: id.Issuer,
		// Short-lived until the code is redeemed (token.go extends it), so an abandoned login does
		// not leave a 30-day grant holding IdP tokens.
		Resource: res.URL.String(), Scopes: grantScopes, IdPTokens: []byte(sealedTokens), CreatedAt: now, ExpiresAt: now.Add(LoginLifetime)}, MaxPendingGrantsPerSubject)
	if errors.Is(err, store.ErrRevoked) {
		ended("creating a grant failed", err)
		return
	} else if err != nil {
		failed(err)
		return
	}
	b.evicted(r, id.Subject, evicted)
	if err := b.cfg.Store.PutCode(ctx, store.PendingCode{GrantID: g.ID, ClientID: l.ClientID, RedirectURI: l.RedirectURI,
		CodeChallenge: l.Challenge, Scopes: grantScopes, ExpiresAt: now.Add(CodeLifetime)}); errors.Is(err, store.ErrNotFound) {
		ended("storing a code failed", err) // the grant was revoked since CreateGrant
		return
	} else if err != nil {
		failed(err)
		return
	}
	code, err := res.Sealer.Seal(token.Code, token.Claims{GrantID: g.ID, Subject: id.Subject, IssuedAt: now, ExpiresAt: now.Add(CodeLifetime)})
	if err != nil {
		failed(err)
		return
	}
	b.cfg.Audit.Record(r, audit.Event{Name: audit.Login, Outcome: audit.Success, ClientID: l.ClientID, UserKey: id.Subject, GrantID: g.ID, IdP: b.cfg.IdPName})
	b.afterGrant(w, r, l, id, g.ID, remembered, now)
	v := url.Values{"code": {code}, "iss": {b.cfg.Issuer}}
	if l.State != "" {
		v.Set("state", l.State)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, withQuery(l.RedirectURI, v), http.StatusFound)
}

// openLogin returns the login the callback's state names, from its sealed cookie, and the cookie
// itself when present. badLogin is the page title saying why there is no login, "" when it opened. It
// is the callback's only check of a login, for the rate-limited path too.
func (b *Broker) openLogin(r *http.Request) (l login, c *http.Cookie, badLogin string) {
	st := r.URL.Query().Get("state")
	if len(st) < 16 {
		return login{}, nil, "This sign-in link is not valid."
	}
	c, err := r.Cookie(b.cookieName(st))
	if err != nil {
		return login{}, nil, "This sign-in has expired or was started in another browser."
	}
	plain, expires, err := b.cfg.LoginBox.OpenUntil(c.Value)
	if err != nil || json.Unmarshal(plain, &l) != nil || l.IdPState != st {
		return login{}, c, "This sign-in has expired."
	}
	l.expires = expires
	return l, c, ""
}

// spendLogin records l as used, so the server refuses it a second time (store.ErrConsumed) for as
// long as its sealed cookie could still open: also when a replica whose clock is fast sealed it, and so gave
// it an expiry later than LoginLifetime from now (#1317).
func (b *Broker) spendLogin(r *http.Request, l login) error {
	now := b.cfg.Now()
	until := now.Add(LoginLifetime)
	if l.expires.After(until) {
		until = l.expires
	}
	return b.cfg.Store.SpendLogin(r.Context(), sha256.Sum256([]byte(l.IdPState)), now, until)
}

// expireLogin deletes a login cookie, so the login it holds cannot be used again.
func (b *Broker) expireLogin(w http.ResponseWriter, c *http.Cookie) { b.setCookie(w, c.Name, "", -1) }

// maxLogins bounds the sign-ins one browser holds in flight (#1179). Each keeps a login cookie of
// about 1.4 KB for LoginLifetime, so without a bound some 50 abandoned sign-ins, which a third-party
// page can start, push the browser's Cookie header past the server's header limit, and every
// request that browser sends byward gets 431 until they expire.
const maxLogins = 5

// expireOldLogins deletes the login cookies r carries beyond the newest maxLogins-1, so with the one
// startLogin sets the browser holds at most maxLogins. Browsers send cookies of one path oldest
// first (RFC 6265 §5.4, step 2), so the first ones go; their sign-ins end at the callback as any
// login without its cookie.
func (b *Broker) expireOldLogins(w http.ResponseWriter, r *http.Request) {
	prefix := b.hostPrefixed(loginPrefix)
	var logins []*http.Cookie
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, prefix) {
			logins = append(logins, c)
		}
	}
	for _, c := range logins[:max(0, len(logins)-maxLogins+1)] {
		b.expireLogin(w, c)
	}
}

func withQuery(base string, v url.Values) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + v.Encode()
}

// redirectError sends an OAuth error to a validated redirect URI, with iss (RFC 9207).
func (b *Broker) redirectError(w http.ResponseWriter, r *http.Request, redirect, state, code, desc string) {
	v := url.Values{"error": {code}, "error_description": {desc}, "iss": {b.cfg.Issuer}}
	if state != "" {
		v.Set("state", state)
	}
	w.Header().Set("Cache-Control", "no-store")
	// redirect was checked with RedirectAllowed (ADR-0009) before any caller gets here.
	http.Redirect(w, r, withQuery(redirect, v), http.StatusFound) //nolint:gosec // G710: validated redirect URI
}

// noteIdPFailure logs and audits a failed IdP sign-in: the operator's fix (idp.Error.Fix) and the IdP's error code, trace ID and correlation ID go to the log, never
// to the user. It returns the user's message.
func (b *Broker) noteIdPFailure(r *http.Request, clientID string, err error) string {
	ctx := r.Context()
	var ie *idp.Error
	msg := "Signing in failed."
	reason, unconfirmed := "the IdP sign-in failed", false
	if errors.As(err, &ie) {
		unconfirmed = ie.Unconfirmed
		if ie.UserMessage != "" {
			msg = ie.UserMessage
		}
		reason = "the IdP sign-in failed (" + ie.Class.String() + ")"
		if ie.Code != 0 { // the IdP's own code (Entra's AADSTS number), so the audit stream tells refusals apart (#1021)
			reason = "the IdP sign-in failed (" + ie.Class.String() + ", IdP error " + strconv.Itoa(ie.Code) + ")"
		}
	}
	b.cfg.Log.ErrorContext(ctx, "IdP sign-in failed", append([]any{"error", err}, idpAttrs(err)...)...)
	b.cfg.Audit.Record(r, audit.Event{Name: audit.Login, Outcome: audit.Failure, Reason: reason, ClientID: clientID, IdP: b.cfg.IdPName, Unconfirmed: unconfirmed})
	return msg
}

// idpAttrs are the log attributes of an IdP error err for the operator (ADR-0021 §7): its fix as
// reason (idp.Error.Fix), and the IdP's error code, trace ID and
// correlation ID (idp.Error.LogAttrs), each only when present: a log line never has an empty
// reason (#315). None for an error that is not an *idp.Error.
func idpAttrs(err error) []any {
	var ie *idp.Error
	if !errors.As(err, &ie) {
		return nil
	}
	var attrs []any
	if fix := ie.Fix(); fix != "" {
		attrs = append(attrs, "reason", fix)
	}
	return append(attrs, ie.LogAttrs()...)
}

// idpFailure explains an IdP error on a page; the rest goes to the log and the audit stream as
// noteIdPFailure says (ADR-0021 §7).
func (b *Broker) idpFailure(w http.ResponseWriter, r *http.Request, clientID string, err error) {
	msg := b.noteIdPFailure(r, clientID, err)
	b.page(w, r, http.StatusBadGateway, msg, "Try again; if it keeps failing, tell your operator the reference below.")
}

// observeIdP records an IdP call that began at start for metrics. When its error needs the
// operator (idp.Alert: a rejected or unusable client credential, a protocol violation), it also
// counts the alert and logs it on its own line, which operators alert on (#204).
func (b *Broker) observeIdP(ctx context.Context, operation string, start time.Time, err error) {
	b.cfg.ObserveIdP(operation, idpOutcome(err), time.Since(start))
	idp.ReportAlert(ctx, b.cfg.Log, b.cfg.IdPName, operation, err, b.cfg.ObserveIdPAlert)
}

// idpOutcome classifies an IdP call for metrics: success, unconfirmed (an error the browser brought,
// which it can forge: #1311), unavailable (try later) or rejected.
func idpOutcome(err error) string {
	var ie *idp.Error
	switch {
	case err == nil:
		return "success"
	case errors.As(err, &ie) && ie.Unconfirmed:
		return "unconfirmed"
	case errors.As(err, &ie) && ie.Class == idp.Unavailable:
		return "unavailable"
	}
	return "rejected"
}

func (b *Broker) serverError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	b.cfg.Log.ErrorContext(ctx, "broker error", "error", err)
	b.page(w, r, http.StatusInternalServerError, "Something went wrong on the proxy.", "Try again; if it keeps failing, tell your operator the reference below.")
}

// Operator log messages for a client refused by its metadata (a CIMD document, or a CIMD or DCR
// client's keys at its jwks_uri), and one whose metadata or keys could not be fetched for now.
const (
	metadataRefused     = "client metadata refused"
	metadataUnavailable = "client metadata unavailable"
)

// clientLookupFailed tells the operator why a client registered by its metadata was refused or
// could not be loaded: a Client ID Metadata Document client for any reason, and a DCR client whose
// keys at its jwks_uri are unusable or could not be fetched, which CIMD and DCR share. The client
// itself only sees invalid_client or the error page. An unknown or expired static or DCR client ID
// is ordinary noise and is not logged; a static client never fetches keys.
//
// found is the client whose keys failed, nil when the lookup itself failed. The line names a found
// client, or a CIMD client ID that is a valid one, so the operator can deny or revoke it; any other
// client ID as sent may carry a password, a query or any length (ADR-0009 §8).
func (b *Broker) clientLookupFailed(ctx context.Context, clientID string, found registration.Client, err error) {
	if !registration.IsCIMDURL(clientID) && !errors.Is(err, registration.ErrUnavailable) && !errors.Is(err, registration.ErrKeysRefused) {
		return
	}
	msg := metadataRefused
	if errors.Is(err, registration.ErrUnavailable) {
		msg = metadataUnavailable
	}
	switch {
	case found != nil:
		b.cfg.Log.WarnContext(ctx, msg, "client_id", found.ID(), "error", err.Error())
	case registration.IsCIMDURL(clientID) && registration.ValidateCIMDURL(clientID) == nil:
		b.cfg.Log.WarnContext(ctx, msg, "client_id", clientID, "error", err.Error())
	default:
		b.cfg.Log.WarnContext(ctx, msg, "error", err.Error())
	}
}

// grantScopes are the scopes a new grant gets: the approved ones but offline_access, which stands for
// the grant's refresh tokens and is added, whether or not it was asked for, only when the page
// showed the grant's lifetime (l.Refresh) and the client still registers the refresh_token grant (ADR-0006
// §4, amended for #287). A grant whose IdP returned no refresh token gets none either, since a proxy
// refresh token could then only revoke the grant at its first use: an IdP adapter that stops asking
// for refresh tokens shows up here, as a warning for a client that may refresh, not as hourly
// sign-ins.
func (b *Broker) grantScopes(ctx context.Context, l login, toks idp.Tokens) []string {
	scopes := withoutOffline(l.Scopes)
	c, err := b.cfg.Clients.Client(ctx, l.ClientID)
	if err != nil {
		b.cfg.Log.WarnContext(ctx, "looking up the client failed, so this grant cannot refresh", "client_id", l.ClientID, "error", err.Error())
		return scopes
	}
	if !l.Refresh || !c.AllowsGrantType("refresh_token") { // as the page said, and as the client still registers
		return scopes
	}
	if toks.RefreshToken == "" {
		b.cfg.Log.WarnContext(ctx, "the IdP returned no refresh token, so this grant cannot refresh", "idp", b.cfg.IdPName, "client_id", l.ClientID, "reason", "check that the IdP is asked for refresh tokens; see the IdP's how-to")
		return scopes
	}
	return append(scopes, offlineAccess)
}
