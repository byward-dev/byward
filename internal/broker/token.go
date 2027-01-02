package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/ratelimit"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// grantTypes are the grant types /token serves: those every client may register (registration's
// list), and the jwt-bearer grant when ID-JAGs are redeemed (ADR-0034 §1). Metadata and errors list
// them from here.
func (b *Broker) grantTypes() []string {
	gt := registration.GrantTypes()
	if b.cfg.IDJAG != nil {
		gt = append(gt, registration.GrantJWTBearer)
	}
	return gt
}

// cannotIssue answers a store or sealing failure after the client authenticated: the code or refresh
// token may still be good, so it is not the client's fault.
var cannotIssue = tokenError{http.StatusInternalServerError, "server_error", "the proxy could not issue a token"}

// clientAuthFailed is the one answer to an unknown client ID and to a known client whose
// authentication failed, at /token and /revoke: the same status, code and description, so the
// answer does not say whether a client ID exists (#939).
var clientAuthFailed = tokenError{http.StatusUnauthorized, "invalid_client", "client authentication failed"}

// tokenError is an RFC 6749 §5.2 error. Descriptions are fixed strings plus the request ID, never
// IdP or store text (ADR-0013 §4, ADR-0021 §2).
type tokenError struct {
	status int
	code   string
	desc   string
}

func (b *Broker) token(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	if retry, limited := b.throttled(w, r, ratelimit.Token); limited {
		// RFC 6749 §5.2 has no rate-limit code; the 429 and Retry-After carry the meaning (as in babs).
		writeTokenError(w, r, tokenError{http.StatusTooManyRequests, "temporarily_unavailable",
			"too many requests from this address; retry after " + strconv.Itoa(retry) + " s"})
		return
	}
	if err := r.ParseForm(); err != nil {
		if shutdown.AnswerIfEnded(w, r) { // a request that ended as its body was read is answered by how it ended, and is no failed request (#672)
			return
		}
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_request", "the request body is not a valid form"})
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		b.redeemCode(w, r)
	case "refresh_token":
		b.refresh(w, r)
	case registration.GrantJWTBearer:
		if b.cfg.IDJAG == nil { // the setting off (ADR-0034 §1)
			b.unsupportedGrant(w, r)
			return
		}
		b.redeemIDJAG(w, r)
	case "":
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_request", "grant_type is required"})
	default:
		// client_credentials is not offered (ADR-0022 §9).
		b.unsupportedGrant(w, r)
	}
}

func (b *Broker) unsupportedGrant(w http.ResponseWriter, r *http.Request) {
	b.tokenFail(w, r, tokenError{http.StatusBadRequest, "unsupported_grant_type", "supported: " + strings.Join(b.grantTypes(), ", ")})
}

// authenticateClient finds and authenticates the calling client (ADR-0008 §6), for /token and
// /revoke. On failure it has already answered: 401 invalid_client, or 503 temporarily_unavailable
// when a client's metadata or keys could not be fetched for now (draft -03 §6.1) or the proxy's
// store could not read a DCR registration.
//
// onRefused, when set, runs before the 401 with the grant_revoked reason (refusalReason) if the
// client was definitely refused. Refresh, code redemption and /revoke use it to revoke the grant
// behind what the refused client presents, when that grant is its own.
//
// ctx is the context the lookup and the authentication run on: the request's at /token, a detached
// one at /revoke, whose revocation must not be lost to the request's end (#693). Whether the
// request ended is read from r.
func (b *Broker) authenticateClient(ctx context.Context, w http.ResponseWriter, r *http.Request, now time.Time, onRefused func(r *http.Request, clientID string, now time.Time, why string)) (registration.Client, registration.AudForm, bool) {
	f := r.PostForm
	clientID := f.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok {
		// RFC 6749 §2.3.1: the Basic user is form-encoded, as registration compares it.
		u, err := url.QueryUnescape(user)
		if err != nil {
			b.tokenFail(w, r, clientAuthFailed)
			return nil, "", false
		}
		clientID = u
	}
	if clientID == "" && f.Get("client_assertion") != "" {
		// RFC 7523 §3: with an assertion, client_id is optional and the assertion's sub names the
		// client. It is only used to find the client; Authenticate verifies the assertion.
		clientID = assertionSubject(f.Get("client_assertion"))
	}
	client, err := b.cfg.Clients.Client(ctx, clientID)
	if err != nil {
		if errors.Is(err, registration.ErrStoreUnavailable) { // a DCR registration could not be read: the store, not the client
			b.unavailable(w, r, "loading a client registration failed", err)
			return nil, "", false
		}
		if errors.Is(err, registration.ErrUnavailable) && shutdown.AnswerIfEnded(w, r) { // a lookup that waited until its request ended is answered by how it ended, and is no failed lookup (#672)
			return nil, "", false
		}
		b.clientLookupFailed(ctx, clientID, nil, err)
		if errors.Is(err, registration.ErrUnavailable) { // draft -03 §6.1: 503 for a transient failure
			w.Header().Set("Retry-After", cimdRetryAfter)
			b.tokenFail(w, r, tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the client's metadata could not be fetched"})
			return nil, "", false
		}
		if why, refused := refusalReason(err); refused && onRefused != nil {
			onRefused(r, clientID, now, why)
		}
		b.tokenFail(w, r, clientAuthFailed)
		return nil, "", false
	}
	form, err := client.Authenticate(ctx, f, r.Header, b.audience(), now)
	if err != nil {
		if errors.Is(err, registration.ErrReplayCheckUnavailable) { // the store, not the client, failed
			b.unavailable(w, r, "client assertion replay check failed", err)
			return nil, "", false
		}
		if errors.Is(err, registration.ErrUnavailable) { // the client's jwks_uri could not be fetched for now
			if shutdown.AnswerIfEnded(w, r) { // its fetch waited until the request ended (#672)
				return nil, "", false
			}
			b.clientLookupFailed(ctx, clientID, client, err)
			w.Header().Set("Retry-After", cimdRetryAfter)
			b.tokenFail(w, r, tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the client's keys could not be fetched"})
			return nil, "", false
		}
		if errors.Is(err, registration.ErrKeysRefused) { // the client's jwks_uri is unusable, not its assertion
			b.clientLookupFailed(ctx, clientID, client, err)
		}
		b.tokenFail(w, r, clientAuthFailed)
		return nil, "", false
	}
	b.observeAssertionAud(ctx, client.ID(), form)
	return client, form, true
}

// The grant_revoked reasons for a client the operator denied (by its CIMD client ID at lookup, or
// by a redirect host once found) or whose CIMD metadata is now definitely refused.
const (
	reasonClientDenied    = "client on the operator's denylist; grant revoked"
	reasonMetadataRefused = "client metadata no longer valid"
)

// refusalReason reports whether a client lookup error is a definite refusal that ends the grant
// behind what the client presents when that grant is its own, and the grant_revoked reason: its
// client ID on the operator's denylist (registration.ErrClientDenied, #338), or its CIMD metadata
// document refused (registration.ErrMetadataRefused, draft -03 §6.1). It is the one list of such
// refusals; clientRefusal (refused.go) names the same two in the audit stream.
func refusalReason(err error) (why string, refused bool) {
	switch {
	case errors.Is(err, registration.ErrClientDenied):
		return reasonClientDenied, true
	case errors.Is(err, registration.ErrMetadataRefused):
		return reasonMetadataRefused, true
	}
	return "", false
}

// redeemCode applies ADR-0008 §6: client ID, exact redirect URI, S256 verifier and client
// authentication are all re-checked; a code is used once, and a reused code revokes its grant.
func (b *Broker) redeemCode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := r.PostForm
	now := b.cfg.Now()
	client, aud, ok := b.authenticateClient(ctx, w, r, now, b.revokeForRefusedCode)
	if !ok {
		return
	}
	param, desc, ok := resourceParam(f)
	if !ok {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	if desc, foreign := b.foreignResource(param); foreign {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	claims, res, err := b.open(token.Code, f.Get("code"))
	if err != nil || !now.Before(claims.ExpiresAt) {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the authorization code is invalid or expired"})
		return
	}
	r = forResource(r, res)
	// Before the code is spent: a client that names another resource may retry with the right one.
	if desc, other := otherResource(param, res); other {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	pc, err := b.cfg.Store.ConsumeCode(ctx, claims.GrantID, now)
	switch {
	case errors.Is(err, store.ErrConsumed):
		// ADR-0006 §5: a reused code revokes the tokens it produced.
		b.revoke(r, client.ID(), claims.GrantID, now, "authorization code reused; grant revoked")
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the authorization code was already used"})
		return
	case errors.Is(err, store.ErrNotFound):
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the authorization code is invalid or expired"})
		return
	case err != nil:
		// An outage is not the client's fault: the code may still be good.
		b.storeFailed(w, r, "redeeming an authorization code failed", err, tokenError{http.StatusInternalServerError, "server_error", "the proxy could not redeem the code; try again"})
		return
	}
	// The operator denied the app (ADR-0008 §9, #338) after the user signed in: end the grant as a
	// refresh does, with the denylist's reason, rather than as a misused code. Only the code's own
	// client: another client's code is a wrong binding below.
	if d, ok := client.(redirectDenier); ok && pc.ClientID == client.ID() && d.Denied() {
		b.revoke(r, client.ID(), claims.GrantID, now, reasonClientDenied)
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the authorization code is invalid or expired"})
		return
	}
	// The code is used up now: any binding failure below means it is being misused, so the grant
	// it stands for is revoked, as for a reused code (RFC 9700 §4.5).
	redirect := f.Get("redirect_uri")
	var mismatch string
	switch {
	case pc.ClientID != client.ID():
		mismatch = "the code was issued to another client"
	case redirect != pc.RedirectURI || client.RedirectAllowed(redirect) != nil:
		mismatch = "redirect_uri does not match the authorization request"
	case !pkceMatches(f.Get("code_verifier"), pc.CodeChallenge):
		mismatch = "code_verifier does not match the code challenge"
	}
	if mismatch != "" {
		b.revoke(r, client.ID(), claims.GrantID, now, "authorization code redeemed with the wrong binding; grant revoked")
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", mismatch})
		return
	}
	// The grant was created short-lived at the callback, so an abandoned login expires soon; now
	// that the code is redeemed it lives as long as its tokens can (ADR-0006 §5).
	// A refresh token needs offline_access in the grant (grantScopes: a client that registered the
	// refresh_token grant, and an IdP refresh token) and a client that still allows refresh.
	offline := slices.Contains(pc.Scopes, offlineAccess) && client.AllowsGrantType("refresh_token")
	expires := now.Add(b.cfg.AccessLifetime)
	if offline {
		expires = now.Add(b.cfg.GrantLifetime)
	}
	// From here the grant may be gone: a second redemption of the same code, racing this one, found
	// the code spent and revoked the grant (ADR-0006 §5), as may a revocation or the store's
	// cleanup. That is the client's invalid grant, not a store fault (#1110).
	failed := func(what string, err error) {
		if errors.Is(err, store.ErrNotFound) {
			b.cfg.Log.WarnContext(ctx, what+": the grant ended meanwhile", "error", err)
			b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the authorization code's grant has ended; sign in again"})
			return
		}
		b.storeFailed(w, r, what, err, cannotIssue)
	}
	evicted, err := b.cfg.Store.RedeemGrant(ctx, claims.GrantID, now, expires, MaxGrantsPerSubject)
	if err != nil {
		failed("extending a grant failed", err)
		return
	}
	b.evicted(r, claims.Subject, evicted)
	var refresh string
	if offline {
		var hash [sha256.Size]byte
		refresh, hash = token.NewRefreshToken()
		if err := b.cfg.Store.PutRefreshToken(ctx, store.RefreshToken{Hash: hash, GrantID: claims.GrantID, ClientID: client.ID(),
			CreatedAt: now, IdleExpiresAt: minTime(now.Add(b.cfg.RefreshIdleLifetime), expires)}); err != nil {
			failed("storing a refresh token failed", err)
			return
		}
	}
	scopes := pc.Scopes
	if !offline { // the response reports the scope actually granted (RFC 6749 §5.1)
		scopes = withoutOffline(scopes)
	}
	asserted, idpExpiry, err := b.grantClaims(ctx, claims.GrantID)
	if err != nil {
		failed("reading a grant's identity claims failed", err)
		return
	}
	b.recordUse(ctx, client, now)
	b.issue(w, r, res, client.ID(), aud, claims.GrantID, claims.Subject, asserted, idpExpiry, now, expires, scopes, refresh, "")
}

// grantClaims are the identity claims kept with a grant at sign-in, for its first access token,
// and the expiry of the IdP access token kept with them (zero if unknown).
func (b *Broker) grantClaims(ctx context.Context, grantID string) (assertedClaims, time.Time, error) {
	g, err := b.cfg.Store.Grant(ctx, grantID)
	if err != nil {
		return assertedClaims{}, time.Time{}, err
	}
	if len(g.IdPTokens) == 0 {
		return assertedClaims{}, time.Time{}, nil
	}
	s, err := b.openSecrets(g.IdPTokens)
	return s.Claims, s.Tokens.Expiry, err
}

// issue seals an access token for res (capped at the grant's expiry and, with CapAccessToIdPToken,
// at the IdP access token's) carrying the client and the asserted identity claims, and writes the
// token response. origin is the grant's origin for the audit record, "" for a sign-in's (ADR-0034 §6).
func (b *Broker) issue(w http.ResponseWriter, r *http.Request, res *Resource, clientID string, aud registration.AudForm, grantID, subject string, asserted assertedClaims, idpExpiry, now, grantExpires time.Time, scopes []string, refresh, origin string) {
	ctx := r.Context()
	exp := minTime(now.Add(b.cfg.AccessLifetime), grantExpires)
	if res.CapAccessToIdPToken && !idpExpiry.IsZero() {
		// On-Behalf-Of presents the stored IdP token; an access token that outlived it would reach
		// the upstream without a downstream token (ADR-0017 amendment 2026-11-07).
		// An IdP token that ends within the margin plus MinCappedLifetime is not a cap: the code or refresh token is
		// already spent, so failing here would strand the client; On-Behalf-Of refuses instead.
		if capped := idpExpiry.Add(-IdPTokenMargin); !capped.Before(now.Add(MinCappedLifetime)) {
			exp = minTime(exp, capped)
		} else {
			b.cfg.Log.WarnContext(ctx, "the IdP access token expires too soon to cap the access token to it (within the margin plus the shortest capped lifetime)", "idp_token_expires_in", idpExpiry.Sub(now).String(), "margin", IdPTokenMargin.String())
		}
	}
	c := token.Claims{GrantID: grantID, Subject: subject, IssuedAt: now, ExpiresAt: exp, ClientID: clientID, Claims: resource.Claims(asserted)}
	access, err := res.Sealer.Seal(token.Access, c)
	if errors.Is(err, token.ErrTooLong) && len(c.Groups) > 0 {
		// Too many groups for a token: assert none rather than fail the sign-in; the upstream then
		// sees no groups claim, as with Entra's groups overage.
		b.cfg.Log.WarnContext(ctx, "the user's groups do not fit in an access token; the assertion carries no groups", "groups", len(c.Groups), "setting", "BYWARD_ASSERTION_CLAIMS")
		c.Groups = nil
		access, err = res.Sealer.Seal(token.Access, c)
	}
	if err != nil {
		b.cfg.Log.ErrorContext(ctx, "sealing an access token failed", "error", err)
		b.tokenFail(w, r, cannotIssue)
		return
	}
	b.cfg.Audit.Record(r, audit.Event{Name: audit.TokenIssued, Outcome: audit.Success, ClientID: clientID, ClientAssertionAud: string(aud), UserKey: subject, GrantID: grantID, GrantOrigin: origin})
	body := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(exp.Sub(now).Seconds()),
		"scope":        strings.Join(scopes, " "),
	}
	if refresh != "" {
		body["refresh_token"] = refresh
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(body)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// assertionSubject returns the unverified sub claim of a JWT client assertion, or "".
func assertionSubject(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || len(parts[1]) > 8<<10 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return c.Sub
}

// revokeForRefusedCode revokes, with why, the grant behind the code a client refused at lookup
// (refusalReason) presents. Without it an unspent code would outlive the refusal and redeem once
// the lookup succeeds again within its lifetime; a spent or expired code of its own ends the grant
// it stands for too. Only the code's own client's grant is revoked, as refresh does; the grant is
// read, not the code consumed, so another client's code is left to its own redemption.
func (b *Broker) revokeForRefusedCode(r *http.Request, clientID string, now time.Time, why string) {
	claims, _, err := b.open(token.Code, r.PostForm.Get("code"))
	if err != nil {
		return
	}
	ctx, cancel := detached(r.Context()) // the revocation's lookup finishes whatever the request's end (#693)
	defer cancel()
	g, err := b.cfg.Store.Grant(ctx, claims.GrantID)
	if err != nil || g.ClientID != clientID {
		return
	}
	b.revoke(r, clientID, g.ID, now, why)
}

// revoke ends a grant (store and deny list) and logs why, on one line with attrs. The store write is
// detached: a revocation detected on a request whose client then goes away, or that shutdown ends,
// still reaches the store, so the grant ends on every replica and its refresh tokens stop, not only
// its access tokens on this replica (#693). A revocation the store fails is tried again (notRevoked).
func (b *Broker) revoke(r *http.Request, clientID, grantID string, now time.Time, why string, attrs ...any) {
	ctx, cancel := detached(r.Context())
	defer cancel()
	if err := b.cfg.Store.RevokeGrant(ctx, grantID, now); err != nil && !errors.Is(err, store.ErrNotFound) {
		b.notRevoked(r, clientID, grantID, why, err)
	} else {
		b.revoked(r, clientID, grantID, why)
	}
	b.cfg.Log.WarnContext(ctx, why, attrs...)
}

// revoked is the end of every revocation of one grant the broker names, once the store has revoked
// the grant: the deny list stops its access tokens now, the audit stream records why, and an earlier
// try that failed needs no retry. Grants the cap ends go through evicted instead.
func (b *Broker) revoked(r *http.Request, clientID, grantID, why string) {
	b.deny.Add(grantID)
	b.unsaved.remove(grantID)
	b.cfg.Audit.Record(r, audit.Event{Name: audit.GrantRevoked, Outcome: audit.Success, Reason: why, ClientID: clientID, GrantID: grantID})
}

// evicted ends, on this replica, the grants the store ended for user's new grant under
// MaxPendingGrantsPerSubject (CreateGrant) or for a redemption under MaxGrantsPerSubject
// (RedeemGrant); the store has revoked them: the deny list stops their access tokens now, the
// audit stream records each, and the metric counts it. Other replicas stop them at their next sync.
// It is revoked's second copy: the store names no client for an evicted grant, so the record keys
// the user instead.
func (b *Broker) evicted(r *http.Request, user string, grantIDs []string) {
	for _, id := range grantIDs {
		b.deny.Add(id)
		b.cfg.Audit.Record(r, audit.Event{Name: audit.GrantRevoked, Outcome: audit.Success, Reason: ReasonGrantCap, UserKey: user, GrantID: id})
		b.cfg.ObserveEviction()
	}
}

// pkceMatches checks S256 (RFC 7636 §4.6) in constant time; verifiers are 43–128 characters.
func pkceMatches(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(idp.CodeChallenge(verifier)), []byte(challenge)) == 1
}

// allowPost applies the preamble of the POST endpoints (/token, /revoke, /register): the discovery
// CORS policy, 204 to a preflight, 405 to any method but POST. It reports whether to go on.
func allowPost(w http.ResponseWriter, r *http.Request) bool {
	resource.DiscoveryCORS(w, r, "POST, OPTIONS")
	switch r.Method {
	case http.MethodPost:
		return true
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, "POST, OPTIONS")
	}
	return false
}

func (b *Broker) tokenFail(w http.ResponseWriter, r *http.Request, e tokenError) {
	// The caller may not have authenticated, so the event is rate-limited per source.
	b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.TokenRejected, Outcome: audit.Failure, Reason: e.code})
	writeTokenError(w, r, e)
}

// writeTokenError writes an OAuth error response (RFC 6749 §5.2) with the request ID as reference.
func writeTokenError(w http.ResponseWriter, r *http.Request, e tokenError) {
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e.code,
		"error_description": e.desc + " (reference " + logging.RequestID(r.Context()) + ")"})
}

// Retry-After for store and admission 503s from /token and /revoke (ADR-0007 §7); a CIMD client whose
// metadata cannot be fetched gets 60 s instead (authenticateClient).
const retryAfter = "5"

// cimdRetryAfter is the Retry-After for a CIMD client whose metadata or keys could not be fetched
// for now: about one per-URL retry gap and cache minimum (docs/how-to/cimd.md).
const cimdRetryAfter = "60"

// endedStoreCall answers r by how it ended, and reports whether it did, when err is its ending's: a
// store call on a request whose client went away, or that the proxy's shutdown ended, fails with
// context.Canceled, and that request is answered as it ended (shutdown.AnswerIfEnded), with nothing
// logged as a failure (#527, #693). A detached call's own timeout (DeadlineExceeded) and a store
// failure are the caller's to log.
func endedStoreCall(w http.ResponseWriter, r *http.Request, err error) bool {
	return errors.Is(err, context.Canceled) && shutdown.AnswerIfEnded(w, r)
}

// storeFailed answers a /token store failure: by how the request ended, if that is why it failed
// (endedStoreCall), else with ERROR what and answer.
func (b *Broker) storeFailed(w http.ResponseWriter, r *http.Request, what string, err error, answer tokenError) {
	if endedStoreCall(w, r, err) {
		return
	}
	b.cfg.Log.ErrorContext(r.Context(), what, "error", err)
	b.tokenFail(w, r, answer)
}

// unavailable answers 503 with Retry-After for a store failure (ADR-0007 §7); the refresh token is
// not spent. A request that ended is answered by how it ended (endedStoreCall).
func (b *Broker) unavailable(w http.ResponseWriter, r *http.Request, what string, err error) {
	w.Header().Set("Retry-After", retryAfter)
	b.storeFailed(w, r, what, err, tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the proxy's store is unavailable; try again"})
}

// DetachedTimeout bounds a store call that finishes whatever its request's end (detached). Each call
// of detached starts its own bound: a /revoke by a client refused at lookup makes three in a row (the
// client's lookup, then revokeForRefusedRevocation's token lookup, then revoke's write), an accepted
// one two (the client's lookup and authentication, then the token's lookup and revocation). So three
// times it is inside the server's shutdown grace, and a shutdown waits for them while the store is
// still open (ADR-0018 §9; internal/server pins it).
const DetachedTimeout = 5 * time.Second

// StoreCallTimeout bounds each store call an OAuth request makes (store.Bounded, wired by the server
// around the broker's store, the DCR registry's and the client assertions' replay cache): a store that
// stops answering without closing its connections then fails the call, and the request is answered
// as on any store failure, 503 temporarily_unavailable with Retry-After at /token and /revoke,
// within seconds instead of when its client gives up (#1109). It is DetachedTimeout's value, so a
// detached call is bounded the same. The server's background loops bound their store calls with it
// too (#1180): the deny list's sync, the gateway's reading of the other replicas' changes, the
// restore check, the shared rate limits' sweep and the retry of failed revocations.
const StoreCallTimeout = DetachedTimeout

// detached is ctx without its end, bounded by DetachedTimeout, for a store call that must finish
// even if the request's client goes away or the proxy shuts down: a grant's revocation and the
// lookup it needs, and the writes that keep a grant's IdP tokens or a client's registration (#693).
// It keeps ctx's values, so its logs keep the request's reference.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), DetachedTimeout)
}

// useRecorder is a client whose registration slides with use (a DCR client), or whose cached document
// is kept for it (a CIMD client).
type useRecorder interface {
	RecordUse(ctx context.Context, now time.Time) error
}

// recordUse tells the client of a code or ID-JAG redemption or a refresh (useRecorder); a failure is
// logged, never a reason to fail the token request.
func (b *Broker) recordUse(ctx context.Context, client registration.Client, now time.Time) {
	ctx, cancel := detached(ctx) // the client did authenticate: its registration slides whatever the request's end (#693)
	defer cancel()
	if u, ok := client.(useRecorder); ok {
		if err := u.RecordUse(ctx, now); err != nil {
			b.cfg.Log.WarnContext(ctx, "renewing a client registration failed", "client_id", client.ID(), "error", err.Error())
		}
	}
}
