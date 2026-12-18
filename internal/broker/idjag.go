package broker

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
)

// idJAGProfile is the authorization grant profile the metadata advertises when ID-JAGs are redeemed
// (ADR-0034 §9).
const idJAGProfile = "urn:ietf:params:oauth:grant-profile:id-jag"

// originIDJAG is the grant origin a token_issued record carries for an ID-JAG's grant (ADR-0034 §6).
const originIDJAG = "id-jag"

// redeemIDJAG redeems an ID-JAG, the RFC 7523 jwt-bearer grant's assertion (ADR-0034): from an
// authenticated static or CIMD client that registered the grant, for the client the IdP issued it
// to, once. Each redemption runs the access gate and creates a grant with no refresh token and no IdP
// tokens, under which one access token is issued. A failed check of the ID-JAG is invalid_grant; a
// client or user the operator does not allow is access_denied, which a new ID-JAG will not change
// (§5).
func (b *Broker) redeemIDJAG(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := r.PostForm
	now := b.cfg.Now()
	client, aud, ok := b.authenticateClient(ctx, w, r, now, nil)
	if !ok {
		return
	}
	// A client that sent no credential is refused, whatever else it registered: byward cannot bind
	// an ID-JAG to a public client (§4).
	if registration.PresentedMethod(f, r.Header) == registration.None {
		b.tokenFail(w, r, tokenError{http.StatusUnauthorized, "invalid_client", "redeeming an ID-JAG needs client authentication: a signed assertion or a secret"})
		return
	}
	denied := tokenError{http.StatusBadRequest, "access_denied", "this client may not redeem ID-JAGs"}
	if !client.AllowsGrantType(registration.GrantJWTBearer) { // a DCR client never registers it (§4)
		b.tokenFail(w, r, denied)
		return
	}
	if d, ok := client.(redirectDenier); ok && d.Denied() { // the operator's denylist, by a redirect host (§4)
		b.tokenFail(w, r, denied)
		return
	}
	raw := f.Get("assertion")
	if raw == "" {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_request", "assertion is required"})
		return
	}
	invalid := tokenError{http.StatusBadRequest, "invalid_grant", "the ID-JAG is not valid"}
	id, j, err := b.cfg.IDJAG.VerifyIDJAG(ctx, raw, b.cfg.Issuer)
	if err != nil {
		if idp.ClassOf(err) == idp.Unavailable {
			b.cfg.Log.WarnContext(ctx, "the ID-JAG issuer's keys could not be fetched", "error", err.Error())
			w.Header().Set("Retry-After", retryAfter)
			b.tokenFail(w, r, tokenError{http.StatusServiceUnavailable, "temporarily_unavailable", "the IdP's keys could not be fetched; try again"})
			return
		}
		b.cfg.Log.InfoContext(ctx, "an ID-JAG was refused", "client_id", client.ID(), "error", err.Error())
		b.tokenFail(w, r, invalid)
		return
	}
	if j.ClientID != client.ID() {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the ID-JAG was issued to another client"})
		return
	}
	res, desc, ok := b.idJAGResource(j.Resources, j.Scope)
	if !ok {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", desc})
		return
	}
	r = forResource(r, res)
	param, desc, ok := resourceParam(f)
	if !ok {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	if desc, other := otherResource(param, res); other {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_target", desc})
		return
	}
	scopes, ok := scopesFor(j.Scope, res)
	if !ok {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_scope", "the ID-JAG's scope is not one this resource serves"})
		return
	}
	scopes = withoutOffline(scopes) // no refresh token (§6)
	if res.CapAccessToIdPToken {
		// The resource presents the user's IdP token upstream (On-Behalf-Of or token exchange), which
		// an ID-JAG does not carry; as an app-only caller is kept from such a resource (ADR-0036 §7).
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "access_denied", "this resource needs a sign-in, not an ID-JAG"})
		return
	}
	if denied, err := b.admit(r, res, id, client.ID(), ""); err != nil {
		b.cfg.Log.ErrorContext(ctx, "the access gate could not decide on an ID-JAG", "error", err)
		b.tokenFail(w, r, cannotIssue)
		return
	} else if denied {
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "access_denied", "access denied by the operator's policy"})
		return
	}
	switch err := b.spendIDJAG(ctx, j, now); {
	case errors.Is(err, store.ErrConsumed):
		b.tokenFail(w, r, tokenError{http.StatusBadRequest, "invalid_grant", "the ID-JAG was already used; ask the IdP for a new one"})
		return
	case err != nil:
		b.unavailable(w, r, "spending an ID-JAG failed", err)
		return
	}
	// No cap: the grant holds no IdP tokens and lives one access lifetime, so the /token rate and
	// Collect bound it, and it never counts against or evicts the user's sign-ins (ADR-0006,
	// amendment 2026-12-18).
	g, _, err := b.cfg.Store.CreateGrant(ctx, store.Grant{ID: randomID(), ClientID: client.ID(), Subject: id.Subject, Issuer: id.Issuer,
		Resource: res.URL.String(), Scopes: scopes, CreatedAt: now, ExpiresAt: now.Add(b.cfg.AccessLifetime)}, 0)
	if err != nil {
		b.storeFailed(w, r, "creating a grant for an ID-JAG failed", err, cannotIssue)
		return
	}
	b.recordUse(ctx, client, now)
	b.issue(w, r, res, client.ID(), aud, g.ID, id.Subject, claimsOf(res, id), time.Time{}, now, g.ExpiresAt, scopes, "", originIDJAG)
}

// idJAGResource is the resource an ID-JAG is for, by requestedResource's rule (ADR-0035 §4): the one
// URL its resource claim names, given once or more, else the default, else the one resource its
// scope names. A grant is for one resource, so two URLs are refused (ADR-0034 §3, dated note).
func (b *Broker) idJAGResource(urls []string, scope string) (*Resource, string, bool) {
	var param string
	for _, u := range urls {
		if param != "" && u != param {
			return nil, "the ID-JAG names several resources; ask the IdP for one per resource", false
		}
		param = u
	}
	return b.requestedResource(param, scope)
}

// spendIDJAG spends the ID-JAG's replay key until its exp, plus the leeway it was accepted with
// (ADR-0034 §7), in the store's ClientAssertions, as registration.StoreJTICache.Seen spends a client
// assertion's. The key is "\x00id-jag\x00" + iss + "\x00" + jti, hashed: a client assertion's key is
// its client ID + "\x00" + jti, and no client ID starts with 0x00, so neither can block the other.
func (b *Broker) spendIDJAG(ctx context.Context, j idp.IDJAG, now time.Time) error {
	return b.cfg.Store.SpendAssertion(ctx, sha256.Sum256([]byte("\x00id-jag\x00"+j.Issuer+"\x00"+j.ID)), now, j.Expiry.Add(idp.Leeway))
}
