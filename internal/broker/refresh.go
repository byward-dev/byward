package broker

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/token"
)

// refresh is grant_type=refresh_token (ADR-0006 §4–6). Every refresh also refreshes the IdP tokens,
// so a grant never outlives the IdP session, and re-runs the access gate with the fresh claims.
// An IdP outage answers 503 without spending the refresh token.
func (b *Broker) refresh(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := r.PostForm
	now := b.cfg.Now()
	client, aud, ok := b.authenticateClient(ctx, w, r, now, b.revokeForRefusedRefresh)
	if !ok {
		return
	}
	if !client.AllowsGrantType("refresh_token") {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "unauthorized_client", "this client did not register the refresh_token grant"})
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
	invalid := tokenError{http.StatusBadRequest, "invalid_grant", "the refresh token is invalid or expired"}
	hash, ok := token.HashRefreshToken(f.Get("refresh_token"))
	if !ok {
		b.tokenFail(w, r, invalid)
		return
	}
	rt, err := b.cfg.Store.RefreshToken(ctx, hash, now)
	switch {
	case errors.Is(err, store.ErrNotFound):
		b.tokenFail(w, r, invalid)
		return
	case err != nil:
		b.unavailable(w, r, "looking up a refresh token failed", err)
		return
	}
	if rt.ClientID != client.ID() {
		// RFC 6749 §6: bound to the client it was issued to. Not a reason to revoke: the caller
		// may simply be another client holding a leaked token.
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the refresh token was issued to another client"})
		return
	}
	// The revocations below come before the grant's lock, so a refresh in flight neither delays
	// them nor, when the request ends waiting for it, skips them. Without the lock they are safe, as
	// another replica's are: a rotation of a revoked grant fails.
	if d, ok := client.(redirectDenier); ok && d.Denied() {
		// The operator denied the client after it signed in (ADR-0008 §9, #338): end its grant.
		b.revoke(r, client.ID(), rt.GrantID, now, reasonClientDenied)
		b.tokenFail(w, r, invalid)
		return
	}
	if !rt.RotatedAt.IsZero() && now.Sub(rt.RotatedAt) >= b.cfg.RefreshGrace {
		// Clear reuse: revoke without calling the IdP. Retries within the window go on, and the
		// store decides atomically below.
		b.revoke(r, client.ID(), rt.GrantID, now, reasonRefreshReused)
		b.tokenFail(w, r, invalid)
		return
	}
	unlock, err := b.refreshing.lock(ctx, rt.GrantID)
	if err != nil {
		if !shutdown.AnswerIfEnded(w, r) {
			b.tokenFail(w, r, idpUnavailable) // never a status 0
		}
		return
	}
	defer unlock()
	g, err := b.cfg.Store.Grant(ctx, rt.GrantID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		b.tokenFail(w, r, invalid)
		return
	case err != nil:
		b.unavailable(w, r, "loading a grant failed", err)
		return
	case !now.Before(g.ExpiresAt):
		b.tokenFail(w, r, invalid)
		return
	}
	// No fallback to the default resource: a grant whose resource is no longer served may have been
	// consented for another one (a resources file's, before a return to the flat settings), and a
	// grant belongs to one resource (ADR-0035 §4). A flat grant made before a change of the public
	// URL so ends at its next refresh, as its access tokens already did.
	res, ok := b.resourceByURL(g.Resource)
	if !ok {
		b.tokenFail(w, r, invalid)
		return
	}
	r = forResource(r, res)
	if desc, other := otherResource(param, res); other {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	scopes, ok := narrowScopes(f.Get("scope"), g.Scopes)
	if !ok {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_scope", "the requested scope exceeds the grant"})
		return
	}
	sealed, asserted, idpExpiry, e, ok := b.refreshIdP(r, g, res, now)
	if !ok && e == requestEnded {
		if shutdown.AnswerIfEnded(w, r) {
			return
		}
		e = idpUnavailable // never a status 0
	}
	if !ok {
		if sealed != nil {
			b.keepIdPTokens(r, g.ID, sealed)
		}
		b.tokenFail(w, r, e)
		return
	}
	next, nextHash := token.NewRefreshToken()
	// The next grace runs from the rotation, not from this request's start, so a slow IdP takes nothing
	// off it. This request is still judged by when it arrived: the time it has waited since does not
	// count against the grace. With no grace, adding that time would let a refresh that waited reuse a
	// token.
	rotatedAt, grace := b.cfg.Now(), b.cfg.RefreshGrace
	if grace > 0 {
		grace += rotatedAt.Sub(now)
	}
	err = b.cfg.Store.RotateRefreshToken(ctx, store.RotateRequest{Old: hash, Now: rotatedAt, Grace: grace, IdPTokens: sealed,
		Next: store.RefreshToken{Hash: nextHash, GrantID: g.ID, ClientID: client.ID(), CreatedAt: now,
			IdleExpiresAt: minTime(now.Add(b.cfg.RefreshIdleLifetime), g.ExpiresAt)}})
	switch {
	case errors.Is(err, store.ErrReused):
		b.revoked(r, client.ID(), g.ID, reasonRefreshReused) // the store revoked it in the same step
		b.cfg.Log.WarnContext(ctx, reasonRefreshReused)
		b.tokenFail(w, r, invalid)
		return
	case errors.Is(err, store.ErrNotFound):
		b.tokenFail(w, r, invalid)
		return
	case err != nil:
		b.keepIdPTokens(r, g.ID, sealed) // the IdP may have revoked the tokens the grant holds
		b.unavailable(w, r, "rotating a refresh token failed", err)
		return
	}
	b.recordUse(ctx, client, now)
	b.issue(w, r, res, client.ID(), aud, g.ID, g.Subject, asserted, idpExpiry, now, g.ExpiresAt, scopes, next, "")
}

// idpUnavailable is the answer to a refresh the IdP could not serve for now.
var idpUnavailable = tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the identity provider is unavailable; try again"}

// requestEnded is refreshIdP's error for a refresh whose request ended while it waited on the
// IdP: there is nothing to send but the ending's own answer (shutdown.AnswerIfEnded).
//
// The rule for an IdP call that fails on a request that ended (#700), here and in startLogin:
//   - An idp.Unavailable failure is the ending's own: the call waited until its request ended. It
//     is not logged, audited or counted as a failure; observeIdP still counts the attempt.
//   - Any other failure is the IdP's, and the operator may need it. It keeps every signal it has
//     on a live request: its ERROR log, observeIdP's alert and its audit event.
//
// Either way, the answer follows the ending.
var requestEnded = tokenError{}

// refreshIdP renews the grant's IdP tokens and re-checks the user (ADR-0006 §6, ADR-0012). It
// returns the new sealed IdP tokens, or the error to send (requestEnded for a refresh that waited
// until its request ended); when the IdP says the user must sign in
// again, or the identity no longer matches or passes the gate, the grant is revoked. When the gate
// cannot decide, it returns the error together with the sealed new tokens, for the caller to keep.
func (b *Broker) refreshIdP(r *http.Request, g store.Grant, res *Resource, now time.Time) ([]byte, assertedClaims, time.Time, tokenError, bool) {
	ctx := r.Context()
	signInAgain := tokenError{http.StatusBadRequest, "invalid_grant", "sign in again"}
	// end revokes the grant; revoke logs why, with the IdP's name and attrs when attrs are given.
	end := func(why string, attrs ...any) ([]byte, assertedClaims, time.Time, tokenError, bool) {
		if len(attrs) > 0 {
			attrs = append([]any{"idp", b.cfg.IdPName}, attrs...)
		}
		b.revoke(r, g.ClientID, g.ID, now, why, attrs...)
		return nil, assertedClaims{}, time.Time{}, signInAgain, false
	}
	held, err := b.openSecrets(g.IdPTokens)
	old := held.Tokens
	if err != nil || old.RefreshToken == "" {
		return end("the grant holds no usable IdP refresh token; grant revoked")
	}
	start := time.Now()
	id, fresh, err := b.cfg.IdP.Refresh(ctx, old.RefreshToken)
	b.observeIdP(ctx, OpRefresh, start, err)
	if err != nil {
		ended := shutdown.Ended(ctx)
		var ie *idp.Error
		switch {
		case errors.As(err, &ie) && ie.Class == idp.SignInAgain:
			// Log the IdP's error with the revocation: its code says why, and its trace and correlation
			// IDs find the IdP's record (ADR-0021 §7).
			return end("the IdP ended the session; grant revoked", append([]any{"error", err}, idpAttrs(err)...)...)
		case errors.As(err, &ie) && ie.Class == idp.Unavailable && ended:
			// The refresh waited until its request ended: no failure of the IdP's (requestEnded's rule).
			return nil, assertedClaims{}, time.Time{}, requestEnded, false
		case errors.As(err, &ie) && ie.Class == idp.Unavailable:
			b.cfg.Log.WarnContext(ctx, "IdP refresh unavailable", append([]any{"error", err}, idpAttrs(err)...)...)
			return nil, assertedClaims{}, time.Time{}, idpUnavailable, false
		default:
			b.cfg.Log.ErrorContext(ctx, "IdP refresh failed", append([]any{"error", err}, idpAttrs(err)...)...)
			if ended { // the IdP's failure keeps its audit event; only the answer follows the ending (requestEnded's rule)
				b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.TokenRejected, Outcome: audit.Failure, Reason: cannotRefresh.code}) // as tokenFail
				return nil, assertedClaims{}, time.Time{}, requestEnded, false
			}
			return nil, assertedClaims{}, time.Time{}, cannotRefresh, false
		}
	}
	switch {
	case id == nil:
		// The gate is re-run on fresh claims at every refresh (ADR-0015 §1); without them it cannot be.
		return end("the IdP returned no ID token on refresh; grant revoked",
			"reason", "the IdP must return an ID token on the refresh_token grant (openid scope); see the IdP's how-to")
	case id.Subject != g.Subject || id.Issuer != g.Issuer:
		return end("the IdP returned another user on refresh; grant revoked", "reason", "OIDC Core §12.2: sub and iss must not change")
	}
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = old.RefreshToken // the IdP kept its refresh token (idp.Refresher)
	}
	if denied, err := b.admit(r, res, *id, g.ClientID, g.ID); err != nil {
		// A failure to decide is not a denial (the Gate contract): keep the grant and our refresh
		// token, and the IdP's new tokens, since the IdP may have revoked the ones the grant holds.
		// That grants nothing: only a refresh reads them, and it runs the gate again.
		b.cfg.Log.ErrorContext(ctx, "the access gate could not decide on refresh", "error", err)
		// The claims stay as they were: the gate has not approved the new identity.
		sealed, _ := b.sealIdPTokens(ctx, g, fresh, held.Claims) // nil when sealing fails: nothing to keep
		return sealed, assertedClaims{}, time.Time{}, cannotRefresh, false
	} else if denied {
		return end("the access gate refused the user on refresh; grant revoked")
	}
	asserted := claimsOf(res, *id)
	sealed, err := b.sealIdPTokens(ctx, g, fresh, asserted)
	if err != nil {
		// The IdP's new tokens are lost: nothing safe is left to store. With an IdP whose refresh
		// tokens are single use, the next refresh fails and the user signs in again (#92).
		return nil, assertedClaims{}, time.Time{}, cannotRefresh, false
	}
	return sealed, asserted, fresh.Expiry, tokenError{}, true
}

// sealIdPTokens seals the grant's IdP tokens and the claims to assert for the store (ADR-0006 §8),
// logging a failure.
func (b *Broker) sealIdPTokens(ctx context.Context, g store.Grant, t idp.Tokens, c assertedClaims) ([]byte, error) {
	sealed, err := b.cfg.IdPTokenBox.Seal(marshalSecrets(t, c), g.ExpiresAt)
	if err != nil {
		b.cfg.Log.ErrorContext(ctx, "sealing IdP tokens failed", "error", err)
		return nil, err
	}
	return []byte(sealed), nil
}

// CallbackTimeout bounds a callback once it has spent its login: the IdP's code exchange and every
// step after it run detached from the request, which cannot be retried (the login and the IdP's
// code are both spent). It is below the server's shutdown grace, so a shutdown waits for it
// (server.ShutdownTimeout, ADR-0018 §9).
const CallbackTimeout = 20 * time.Second

// keepIdPTokens stores the IdP's new tokens for a refresh that renewed them but failed afterwards,
// so an IdP that revoked the old refresh token does not force a new sign-in (#92). It is best
// effort: the refresh fails either way, and a grant revoked meanwhile stays revoked.
func (b *Broker) keepIdPTokens(r *http.Request, grantID string, sealed []byte) {
	ctx := r.Context()
	// Detached from cancellation: a client that gave up is a common reason the refresh failed, and
	// the IdP has already spent the old token either way.
	keep, cancel := detached(ctx)
	defer cancel()
	if err := b.cfg.Store.SetIdPTokens(keep, grantID, sealed); err != nil && !errors.Is(err, store.ErrNotFound) {
		b.cfg.Log.WarnContext(ctx, "keeping the IdP's new tokens failed", "error", err)
	}
}

// narrowScopes returns the requested scopes when they are a subset of the grant's (RFC 6749 §6),
// or the grant's when none were requested.
func narrowScopes(requested string, granted []string) ([]string, bool) {
	if requested == "" {
		return granted, true
	}
	want := strings.Fields(requested)
	for _, s := range want {
		if !slices.Contains(granted, s) {
			return nil, false
		}
	}
	return want, true
}

// redirectDenier is a client the operator can deny by its redirect hosts after it signed in (a CIMD
// or DCR client).
type redirectDenier interface {
	Denied() bool
}

// cannotRefresh answers a refresh that failed on the proxy's side, the IdP's renewal or the gate.
var cannotRefresh = tokenError{http.StatusInternalServerError, "server_error", "the proxy could not refresh the sign-in"}

// reasonRefreshReused is the grant_revoked reason for a refresh token presented again after its
// rotation, outside the grace window.
const reasonRefreshReused = "refresh token reused; grant revoked"

// revokeForRefusedRefresh revokes the grant behind the refresh token a client refused at lookup
// (refusalReason) presents, with why, so restoring the client cannot revive it. Only the token's own
// client's grant is revoked, without waiting for a refresh of it in flight (refresh says why).
func (b *Broker) revokeForRefusedRefresh(r *http.Request, clientID string, now time.Time, why string) {
	hash, ok := token.HashRefreshToken(r.PostForm.Get("refresh_token"))
	if !ok {
		return
	}
	ctx, cancel := detached(r.Context()) // the revocation's lookup finishes whatever the request's end (#693)
	defer cancel()
	rt, err := b.cfg.Store.RefreshToken(ctx, hash, now)
	if err != nil || rt.ClientID != clientID {
		return
	}
	b.revoke(r, clientID, rt.GrantID, now, why)
}
