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
	if !rt.RotatedAt.IsZero() && !store.WithinGrace(rt.RotatedAt, now, b.cfg.RefreshGrace) {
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
	if shutdown.AnswerIfEnded(w, r) {
		return // the IdP is not asked, so nothing is spent
	}
	// The IdP may spend its refresh token as the call arrives, so the refresh no longer ends with its
	// request: the call, the user's checks, and then keeping the IdP's tokens or revoking the grant run
	// detached, within RefreshTimeout (#1242). Only the rotation, for a client still there, stays on the
	// request's context.
	finish, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), RefreshTimeout-DetachedTimeout) // r's, which carries the resource for the audit log
	defer cancel()
	sealed, asserted, idpExpiry, e, ok := b.refreshIdP(r.WithContext(finish), g, res, now)
	// Decided once, before the write: a request that ended by now gets no token of ours, so the one its
	// client holds is not rotated and, unless an earlier refresh rotated it, works past the grace too.
	// A client that leaves after this either ends the rotation, which keeps the IdP's tokens as well, or
	// has the ordinary lost answer, which the grace covers.
	ended := shutdown.Ended(ctx)
	if sealed != nil && (!ok || ended) {
		b.keepIdPTokens(r, g, sealed)
	}
	switch {
	case !ok && ended && e != signInAgain:
		// The failure is the IdP's, the gate's or ours, not the ending's, since the ending no longer reaches
		// them: it keeps its log and its audit event, as tokenFail's, and only the answer follows the ending.
		b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.TokenRejected, Outcome: audit.Failure, Reason: e.code})
		shutdown.AnswerIfEnded(w, r)
		return
	case !ok:
		b.tokenFail(w, r, e)
		return
	case ended:
		shutdown.AnswerIfEnded(w, r)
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
	err = b.cfg.Store.RotateRefreshToken(ctx, store.RotateRequest{Old: hash, Now: rotatedAt, Grace: grace, MaxRotated: MaxRotationsPerGrant, IdPTokens: sealed,
		Next: store.RefreshToken{Hash: nextHash, GrantID: g.ID, ClientID: client.ID(), CreatedAt: now,
			IdleExpiresAt: minTime(now.Add(b.cfg.RefreshIdleLifetime), g.ExpiresAt)}})
	switch {
	case errors.Is(err, store.ErrReused):
		b.revoked(r, client.ID(), g.ID, reasonRefreshReused) // the store revoked it in the same step
		b.cfg.Log.WarnContext(ctx, reasonRefreshReused)
		b.tokenFail(w, r, invalid)
		return
	case errors.Is(err, store.ErrRotatedTooOften):
		b.revoked(r, client.ID(), g.ID, reasonRotatedTooOften) // as a reuse
		b.cfg.Log.WarnContext(ctx, reasonRotatedTooOften)
		b.tokenFail(w, r, invalid)
		return
	case errors.Is(err, store.ErrNotFound):
		b.tokenFail(w, r, invalid)
		return
	case err != nil:
		b.keepIdPTokens(r, g, sealed) // the IdP may have revoked the tokens the grant holds
		b.unavailable(w, r, "rotating a refresh token failed", err)
		return
	}
	b.recordUse(ctx, client, now)
	b.issue(w, r, res, client.ID(), aud, g.ID, g.Subject, asserted, idpExpiry, now, g.ExpiresAt, scopes, next, "")
}

// idpUnavailable is the answer to a refresh the IdP could not serve for now.
var idpUnavailable = tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the identity provider is unavailable; try again"}

// signInAgain is refreshIdP's answer when it ended the grant.
var signInAgain = tokenError{http.StatusBadRequest, "invalid_grant", "sign in again"}

// refreshIdP renews the grant's IdP tokens and re-checks the user (ADR-0006 §6, ADR-0012). It
// returns the new sealed IdP tokens, or the error to send; when the IdP says the user must sign in
// again, or the identity no longer matches or passes the gate, the grant is revoked (signInAgain).
// When the IdP's tokens cannot be checked for now, or the gate cannot decide, it returns the error
// together with sealed tokens for the caller to keep: the grant's own, with the IdP's new refresh
// token. r's context is not the request's: it outlives it (refresh).
func (b *Broker) refreshIdP(r *http.Request, g store.Grant, res *Resource, now time.Time) ([]byte, assertedClaims, time.Time, tokenError, bool) {
	ctx := r.Context()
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
	// keep seals what the grant holds with the IdP's new refresh token in place of the old one, which the
	// IdP may have revoked. That grants nothing: only a refresh reads it, and it checks the user again. The
	// access token, which IdPAccessToken hands out, and the claims stay the last ones that were checked
	// and that the gate let in. It is nil when the IdP gave no new one or sealing fails: nothing to keep.
	keep := func(refreshToken string) []byte {
		if refreshToken == "" {
			return nil
		}
		t := old
		t.RefreshToken = refreshToken
		sealed, _ := b.sealIdPTokens(ctx, g, t, held.Claims)
		return sealed
	}
	start := time.Now()
	id, fresh, err := b.cfg.IdP.Refresh(ctx, old.RefreshToken)
	b.observeIdP(ctx, OpRefresh, start, err)
	if err != nil {
		var ie *idp.Error
		switch {
		case errors.As(err, &ie) && ie.Class == idp.SignInAgain:
			// Log the IdP's error with the revocation: its code says why, and its trace and correlation
			// IDs find the IdP's record (ADR-0021 §7).
			return end("the IdP ended the session; grant revoked", append([]any{"error", err}, idpAttrs(err)...)...)
		case errors.As(err, &ie) && ie.Class == idp.Unavailable:
			b.cfg.Log.WarnContext(ctx, "IdP refresh unavailable", append([]any{"error", err}, idpAttrs(err)...)...)
			return keep(fresh.RefreshToken), assertedClaims{}, time.Time{}, idpUnavailable, false
		default:
			b.cfg.Log.ErrorContext(ctx, "IdP refresh failed", append([]any{"error", err}, idpAttrs(err)...)...)
			return keep(fresh.RefreshToken), assertedClaims{}, time.Time{}, cannotRefresh, false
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
	if denied, err := b.admit(r, res, *id, g.ClientID, g.ID); err != nil {
		// A failure to decide is not a denial (the Gate contract): keep the grant and our refresh
		// token, and the IdP's new refresh token.
		b.cfg.Log.ErrorContext(ctx, "the access gate could not decide on refresh", "error", err)
		return keep(fresh.RefreshToken), assertedClaims{}, time.Time{}, cannotRefresh, false
	} else if denied {
		return end("the access gate refused the user on refresh; grant revoked")
	}
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = old.RefreshToken // the IdP kept its refresh token (idp.Refresher)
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

// RefreshTimeout bounds the part of a refresh that runs detached from its request: the IdP's answer
// and the access gate, then keeping the IdP's tokens or revoking the grant, for which DetachedTimeout
// of it is kept. It is the longest a shutdown waits for a refresh, and below Run's part of the
// server's shutdown grace, so the store is still open (ADR-0018 §9; internal/server pins it). A live
// refresh whose rotation hangs can take longer: a shutdown ends that rotation.
const RefreshTimeout = 20 * time.Second

// keepIdPTokens stores what refreshIdP says to keep for a refresh that renewed the IdP's tokens but
// failed afterwards or whose request ended: all the new ones, or the refresh token alone. The user
// then needs no new sign-in when the IdP revoked the old refresh token (#92, #1242, #1247). It is best
// effort: the refresh gives its client no token either way. A grant revoked meanwhile stays revoked,
// and tokens another replica's refresh stored meanwhile stay.
func (b *Broker) keepIdPTokens(r *http.Request, g store.Grant, sealed []byte) {
	ctx := r.Context()
	// Detached from cancellation: a client that gave up is a common reason byward's token was not
	// rotated, and the IdP has already spent the old token either way.
	keep, cancel := detached(ctx)
	defer cancel()
	switch err := b.cfg.Store.SetIdPTokens(keep, g.ID, g.IdPTokens, sealed); {
	case errors.Is(err, store.ErrNotFound):
		b.cfg.Log.DebugContext(ctx, "the IdP's new tokens were not kept: the grant is gone, or its tokens were replaced meanwhile")
	case err != nil:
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

// reasonRotatedTooOften is the grant_revoked reason for a grant at MaxRotationsPerGrant.
const reasonRotatedTooOften = "refresh token rotated too often; grant revoked"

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
