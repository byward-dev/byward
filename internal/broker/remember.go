package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
)

// Remembered consent (ADR-0010 §2-3). Static clients and trusted CIMD hosts are asked once; the
// answer is kept in the store per user, client, redirect key and resource for ConsentLifetime.
// Before the IdP sign-in the user is not known, so a sealed hint cookie names the user the browser
// last signed in as. It only lets /authorize skip the page: the callback checks the registry again
// for the user who actually signed in, and on any mismatch issues nothing and shows the page.

// Why a remembered consent did not hold after the sign-in (the audit reason).
const (
	hintUserMismatch  = "user_mismatch"  // someone else signed in than the hint named
	hintNotRemembered = "not_remembered" // no live consent covers the request any more, or it could not be checked
)

// hint names a user of an IdP; it is sealed in the hint cookie and carried in the login.
type hint struct {
	Issuer  string `json:"i"`
	Subject string `json:"s"`
}

// remembers reports whether consent for client may be remembered: only for clients whose identity
// is assured (ADR-0008 trust levels; ASVS 5.0.0 10.7.1). Trust is read live, so an operator who
// removes a host from the trusted list makes its users answer again.
func (b *Broker) remembers(client registration.Client) bool {
	return b.cfg.ConsentHintBox != nil && client.Trust() == registration.Verified
}

// forcesConsent reports whether the request asks for the page whatever is remembered (OIDC Core
// 1.0 §3.1.2.1 prompt=consent). Other prompt values are ignored.
func forcesConsent(prompt string) bool { return slices.Contains(promptValues(prompt), "consent") }

// consentKey is the remembered consent's key for l: per user, client, redirect and resource
// (ADR-0035). A login whose resource this server does not serve never reaches it with a page
// shown or a grant made (renderConsent, callback).
func (b *Broker) consentKey(h hint, l login) store.ConsentKey {
	key := store.ConsentKey{Issuer: h.Issuer, Subject: h.Subject, ClientID: l.ClientID, Redirect: registration.RedirectKey(l.RedirectURI)}
	if res, ok := b.loginResource(l); ok {
		key.Resource = res.URL.String()
	}
	return key
}

// remembered reports whether a live consent of h covers l's request: same key, every scope the page
// would approve (consentScopes, for a client that may refresh or not) approved, not expired, and a
// page that showed at least the lifetime this one would (#727): after the operator raises it, the
// user is asked again. In a consent from before #287's rule, or rewritten by an older replica
// (RecordsLifetime unset), offline_access does not count: it may have been approved on a page that
// said "up to 1 hour" (#363).
func (b *Broker) remembered(ctx context.Context, h hint, l login, allowsRefresh bool, now time.Time) (bool, error) {
	c, err := b.cfg.Store.Consent(ctx, b.consentKey(h, l))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	if !now.Before(c.ExpiresAt) || c.Lifetime < b.shownLifetime(allowsRefresh) {
		return false, nil
	}
	approved := c.Scopes
	if !c.RecordsLifetime { // from before #287's rule, or an older replica's: offline_access may have been shown as "up to 1 hour" (#363)
		approved = withoutOffline(approved)
	}
	for _, s := range consentScopes(l.Scopes, allowsRefresh) {
		if !slices.Contains(approved, s) {
			return false, nil
		}
	}
	return true, nil
}

// skipConsent decides at /authorize whether the page may be skipped: a client whose consent is
// remembered, no prompt=consent, and a hint naming a user with a live consent for this request.
// It sets l.Hint for the callback's check. A store failure shows the page; a request that ended as
// the consent was read is answered by how it ended (endedStoreCall), and answered reports it.
func (b *Broker) skipConsent(w http.ResponseWriter, r *http.Request, client registration.Client, l *login) (skip, answered bool) {
	if !b.remembers(client) || forcesConsent(r.URL.Query().Get("prompt")) {
		return false, false
	}
	h, ok := b.readHint(r)
	if !ok {
		return false, false
	}
	ok, err := b.remembered(r.Context(), h, *l, l.Refresh, b.cfg.Now())
	if endedStoreCall(w, r, err) {
		return false, true
	}
	if err != nil {
		b.cfg.Log.WarnContext(r.Context(), "checking remembered consent failed; asking", "error", err.Error())
		return false, false
	}
	if ok {
		l.Hint = &h
	}
	return ok, false
}

// confirmRemembered is the callback's check of a login that skipped the page: the user who signed
// in is the one the hint named, the client is still one whose consent is remembered, and a live
// consent still covers the request. It returns the client when it holds, or the audit reason, with
// the lookup error when the check could not be made (a store or registry failure).
func (b *Broker) confirmRemembered(ctx context.Context, l login, id idp.Identity) (registration.Client, string, error) {
	if l.Hint.Issuer != id.Issuer || l.Hint.Subject != id.Subject {
		return nil, hintUserMismatch, nil
	}
	client, err := b.cfg.Clients.Client(ctx, l.ClientID)
	switch {
	case err != nil && !errors.Is(err, registration.ErrUnknownClient):
		return nil, hintNotRemembered, err
	case err != nil || !b.remembers(client) || client.RedirectAllowed(l.RedirectURI) != nil:
		return nil, hintNotRemembered, nil
	}
	// The registration now, not l.Refresh: a client that registered the grant since /authorize is
	// asked again, on a page that still states the lifetime the login started with (#287).
	ok, err := b.remembered(ctx, hint{Issuer: id.Issuer, Subject: id.Subject}, l, client.AllowsGrantType("refresh_token"), b.cfg.Now())
	if err != nil {
		b.cfg.Log.WarnContext(ctx, "checking remembered consent failed", "error", err.Error())
		return nil, hintNotRemembered, err
	}
	if !ok {
		return nil, hintNotRemembered, nil
	}
	return client, "", nil
}

// askAfterMismatch handles a login that skipped the page when the callback's check failed: it
// issues nothing (the IdP tokens of this sign-in are dropped), forgets the hint and shows the page
// for the same request, which leads to a new IdP sign-in after Allow. A prompt=none login gets no
// page: consent_required, or temporarily_unavailable keeping the hint when lookupErr says the
// check could not be made.
func (b *Broker) askAfterMismatch(w http.ResponseWriter, r *http.Request, l login, id idp.Identity, reason string, lookupErr error) {
	b.cfg.Audit.Record(r, audit.Event{Name: audit.ConsentRemembered, Outcome: audit.Failure, Reason: reason, ClientID: l.ClientID,
		UserKey: id.Subject, IdP: b.cfg.IdPName})
	if l.Silent && lookupErr != nil {
		b.refuseSilently(w, r, "", l, "temporarily_unavailable", "the proxy could not check the consent; try again")
		return
	}
	b.clearHint(w)
	if l.Silent {
		b.refuseSilently(w, r, "", l, "consent_required", "the user has not approved this request")
		return
	}
	// Not audited as authorization_refused, which is /authorize's and /consent's own checks: the
	// consent_remembered failure above already records this sign-in.
	client, _, ok := b.loadClient(w, r, l.ClientID, l.RedirectURI)
	if !ok {
		return
	}
	// A fresh IdP login: the one just used is spent.
	l.Hint, l.IdPState, l.Nonce, l.Verifier = nil, randomID()+randomID(), randomID(), randomID()+randomID()
	b.showConsent(w, r, client, l)
}

// afterGrant records the consent side of a sign-in once its grant exists: a remembered consent is
// audited and counted (and not renewed: its 30 days run from the Allow); an Allow on the page is
// remembered for a client whose consent may be.
func (b *Broker) afterGrant(w http.ResponseWriter, r *http.Request, l login, id idp.Identity, grantID string, remembered registration.Client, now time.Time) {
	if remembered != nil {
		b.cfg.Audit.Record(r, audit.Event{Name: audit.ConsentRemembered, Outcome: audit.Success, ClientID: l.ClientID,
			ClientTrust: string(remembered.Trust()), UserKey: id.Subject, GrantID: grantID, IdP: b.cfg.IdPName})
		b.cfg.ObserveConsent(string(remembered.Trust()), ConsentOutcomeRemembered)
		return
	}
	b.rememberAllow(w, r, l, id, now)
}

// consentScopes are what the user approves on the page: the requested scopes but offline_access, and
// offline_access exactly when the page shows the grant's lifetime (allowsRefresh: a client that registered
// the refresh_token grant), whether or not it was requested (#287). A consent given while the page
// showed one access token's lifetime so never covers a grant that refreshes.
func consentScopes(scopes []string, allowsRefresh bool) []string {
	out := withoutOffline(scopes)
	if allowsRefresh {
		out = append(out, offlineAccess)
	}
	return out
}

// rememberAllow keeps the user's Allow, for a client whose consent is remembered, and points the
// hint at this user. A failure only means asking next time.
func (b *Broker) rememberAllow(w http.ResponseWriter, r *http.Request, l login, id idp.Identity, now time.Time) {
	ctx := r.Context()
	client, err := b.cfg.Clients.Client(ctx, l.ClientID)
	if err != nil || !b.remembers(client) {
		return
	}
	h := hint{Issuer: id.Issuer, Subject: id.Subject}
	if err := b.cfg.Store.RememberConsent(ctx, store.Consent{Key: b.consentKey(h, l), Scopes: consentScopes(l.Scopes, l.Refresh), RecordsLifetime: true,
		Lifetime: b.shownLifetime(l.Refresh), ApprovedAt: now, ExpiresAt: now.Add(ConsentLifetime)}); err != nil {
		b.cfg.Log.WarnContext(ctx, "remembering consent failed; the user will be asked again", "error", err.Error())
		return
	}
	b.setHint(w, h, now)
}

// hintCookie is the hint cookie's name; like the binding cookie's it carries the instance ID.
func (b *Broker) hintCookie() string {
	sum := sha256.Sum256([]byte(b.cfg.Issuer))
	return b.hostPrefixed("byw_hint_" + hex.EncodeToString(sum[:4]))
}

func (b *Broker) readHint(r *http.Request) (hint, bool) {
	c, err := r.Cookie(b.hintCookie())
	if err != nil {
		return hint{}, false
	}
	var h hint
	if b.cfg.ConsentHintBox.OpenJSON(c.Value, &h) != nil { // a hint naming nobody matches no consent
		return hint{}, false
	}
	return h, true
}

func (b *Broker) setHint(w http.ResponseWriter, h hint, now time.Time) {
	sealed, err := b.cfg.ConsentHintBox.SealJSON(h, now.Add(ConsentLifetime))
	if err != nil {
		return
	}
	b.setCookie(w, b.hintCookie(), sealed, int(ConsentLifetime.Seconds()))
}

func (b *Broker) clearHint(w http.ResponseWriter) { b.setCookie(w, b.hintCookie(), "", -1) }
