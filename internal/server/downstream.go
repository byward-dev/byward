package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/entra"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/tokensocket"
	"github.com/byward-dev/byward/internal/upstream/answer"
	"github.com/byward-dev/byward/internal/upstream/relay"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// downstreamTokens is a token for the downstream API, exchanged for the signed-in user's stored IdP
// token, by Entra's On-Behalf-Of (ADR-0017) or an oidc IdP's RFC 8693 token exchange (ADR-0033), and
// cached. Every request to an HTTP upstream carries it in
// its own header; a stdio upstream process asks its token socket for it (forProcess), after the
// same check in front of every request has made sure there is one.
type downstreamTokens struct {
	cache  *downstream.Cache
	header string
	// bare sends the token alone in header, not as Bearer <token> (BYWARD_OBO_HEADER_VALUE=bare).
	bare     bool
	resource string // the downstream API, for messages
	// idpToken returns the grant's stored IdP access token and its expiry.
	idpToken func(ctx context.Context, grantID string) (string, time.Time, error)
	// consentURL is where an administrator of the user's tenant grants the scopes (Entra); nil for an
	// IdP without one.
	consentURL func(userKey string) string
	// consentRequired reports an exchange error that is the IdP's refusal to give the API's
	// permissions (consent_required), by the exchange's own rule: Entra's AADSTS65001
	// (entraConsentRequired) or a token exchange's refused audience (oidc.RefusesAudience). Nil
	// reports none.
	consentRequired func(error) bool
	idp             string
	// name is the protected resource's (ADR-0035 §3), "" for the flat settings' one, and upstream the
	// upstream's in a gateway resource (ADR-0036 §15), "" in a direct one: the audit record, the
	// metric and the error line of a refusal name them.
	name, upstream string
	log            *slog.Logger
	o              Observability
	now            func() time.Time
}

// metric names the upstream the tokens are for in the metrics' labels.
func (d *downstreamTokens) metric() metrics.Upstream {
	return metrics.Upstream{Resource: d.name, Name: d.upstream}
}

// newDownstreamTokens serves the tokens exchange gets for req, naming the downstream API api in
// messages; consentRequired is the exchange's consent rule, and consentURL is nil for an IdP without
// an admin-consent URL.
func newDownstreamTokens(exchange downstream.Exchange, req downstream.Request, api, header string, consentRequired func(error) bool, consentURL func(userKey string) string,
	idpName string, idpToken func(context.Context, string) (string, time.Time, error), log *slog.Logger, o Observability) *downstreamTokens {
	return &downstreamTokens{cache: downstream.New(alertingExchange(exchange, idpName, log, o), req, 0, time.Now), header: header, resource: api,
		idpToken: idpToken, consentRequired: consentRequired, consentURL: consentURL, idp: idpName, log: log, o: o, now: time.Now}
}

// entraConsentRequired is Entra's consent rule: AADSTS65001, the downstream API's permissions not
// consented (ADR-0017 §5).
func entraConsentRequired(err error) bool {
	var ie *idp.Error
	return errors.As(err, &ie) && ie.Code == entra.CodeConsentRequired
}

// entraConsentURL is the admin-consent URL for the tenant of the user key (tid:oid).
func entraConsentURL(p *entra.Provider, scopes []string) func(userKey string) string {
	return func(userKey string) string {
		tid, _, _ := entra.SplitUserKey(userKey)
		return p.AdminConsentURL(tid, scopes)
	}
}

// downstreamKey carries a request's downstream token from middleware to the relay.
type downstreamKey struct{}

// inject sets the downstream token on the upstream request, after the inbound copies are gone: as
// Bearer <token>, or the token alone when bare.
func (d *downstreamTokens) inject(ctx context.Context, h http.Header) {
	if tok, ok := ctx.Value(downstreamKey{}).(string); ok {
		if !d.bare {
			tok = "Bearer " + tok
		}
		h.Set(d.header, tok)
	}
}

// middleware gets the user's downstream token before the request is relayed. A request it cannot
// get one for is answered in the proxy's name (ADR-0025 shapes, ADR-0017 §5) and never reaches the
// upstream.
func (d *downstreamTokens) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := resource.IdentityFrom(r.Context())
		d.serve(w, r, id, ok, next)
	})
}

// serve relays r with the downstream token of id, the identity the guard attached (ok), or refuses.
func (d *downstreamTokens) serve(w http.ResponseWriter, r *http.Request, id resource.Identity, ok bool, next http.Handler) {
	ctx := r.Context()
	if ok && id.PrincipalType == resource.PrincipalClient {
		// An app-only caller (ADR-0022) acts for no user, so there is no one to act on behalf of: it is
		// relayed without a downstream token, and the identity assertion's principal_type tells the upstream.
		next.ServeHTTP(w, r)
		return
	}
	if !ok || id.Subject == "" || id.GrantID == "" {
		d.refuse(w, r, id, downstream.Failed, errors.New("no signed-in user for the request"))
		return
	}
	idpToken, expires, err := d.idpToken(ctx, id.GrantID)
	if err != nil && shutdown.AnswerIfEnded(w, r) {
		return // the request ended while its grant was read: nothing was refused
	}
	if err != nil {
		d.refuse(w, r, id, d.outcomeOf(err), err)
		return
	}
	tok, cached, err := d.cache.Token(ctx, downstream.User{Key: id.Subject, GrantID: id.GrantID, IdPToken: idpToken, IdPTokenExpiresAt: expires})
	if err != nil && shutdown.AnswerIfEnded(w, r) {
		return // the request ended while waiting (the client went away, or shutdown): nothing was refused
	}
	if err != nil {
		d.refuse(w, r, id, d.outcomeOf(err), err)
		return
	}
	if cached {
		d.o.Metrics.Downstream(d.metric(), downstream.Cached)
	} else {
		d.o.Metrics.Downstream(d.metric(), downstream.Issued)
	}
	next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, downstreamKey{}, tok.AccessToken)))
}

// outcomeOf names an exchange error: consent by the exchange's own rule (consentRequired), Entra's
// Conditional Access answer (ADR-0017 §5), an IdP that is unavailable, or anything else. byward's own
// deadline, such as a gateway resource's for a list, is no refusal: the token did not come in time (#1307).
func (d *downstreamTokens) outcomeOf(err error) string {
	var ie *idp.Error
	switch {
	case d.consentRequired != nil && d.consentRequired(err):
		return downstream.ConsentRequired
	case errors.As(err, &ie) && ie.OAuth == entra.OAuthInteractionNeeded:
		return downstream.InteractionRequired
	case idp.ClassOf(err) == idp.Unavailable, errors.Is(err, context.DeadlineExceeded):
		return downstream.Unavailable
	}
	return downstream.Failed
}

// alertingExchange counts and logs an exchange error that needs the operator once per exchange, as
// the broker does per IdP call: the cache shares one exchange among the requests waiting on it and
// finishes it even when they have gone, so neither a count nor its line depends on a waiter (#204).
// Each refused waiter's own line still carries the alert.
func alertingExchange(exchange downstream.Exchange, idpName string, log *slog.Logger, o Observability) downstream.Exchange {
	return func(ctx context.Context, userKey, idpToken string, req downstream.Request) (downstream.Token, error) {
		t, err := exchange(ctx, userKey, idpToken, req)
		idp.ReportAlert(ctx, log, idpName, opOnBehalfOf, err, func(op, reason string) { o.Metrics.IdPAlert(idpName, op, reason) })
		return t, err
	}
}

// opOnBehalfOf labels the exchange in the IdP alert metric, On-Behalf-Of and token exchange alike
// (ADR-0033 §5): Okta and Auth0 name the feature On-Behalf-Of too.
const opOnBehalfOf = "on_behalf_of"

// refuse answers a request without a downstream token, alerts the operator and records it.
func (d *downstreamTokens) refuse(w http.ResponseWriter, r *http.Request, id resource.Identity, outcome string, err error) {
	d.record(r.Context(), r, id, outcome, err)
	answer.MarkNotRun(r.Context())
	relay.Answer(w, r, refusalMessage(outcome, d.resource), map[string]string{"downstream": outcome}, http.StatusServiceUnavailable, answer.FailedDownstreamToken)
}

// record alerts the operator to a refused token and records it: the metric, the audit record (for
// request r, nil for a stdio process's own ask) and the error log, with the admin-consent URL when
// consent is missing.
func (d *downstreamTokens) record(ctx context.Context, r *http.Request, id resource.Identity, outcome string, err error) {
	d.o.Metrics.Downstream(d.metric(), outcome)
	d.o.Audit.Record(r, audit.Event{Name: audit.DownstreamTokenRefused, Outcome: audit.Failure, Reason: outcome,
		ClientID: id.ClientID, UserKey: id.Subject, GrantID: id.GrantID, IdP: d.idp, Resource: d.name, Upstream: d.upstream})
	reason := outcome
	var ie *idp.Error
	isIdP := errors.As(err, &ie)
	if isIdP && ie.Fix() != "" {
		reason = outcome + ": " + ie.Fix()
	}
	attrs := []any{"reason", reason, "error", err}
	if d.name != "" { // the unnamed resource of the flat settings adds none
		attrs = append(attrs, "resource", d.name)
	}
	if d.upstream != "" {
		attrs = append(attrs, "upstream", d.upstream)
	}
	if isIdP {
		attrs = append(attrs, ie.LogAttrs()...)
		if ie.Alert != "" { // the IdP refuses the proxy itself: no user can fix it (#204)
			attrs = append(attrs, "alert", string(ie.Alert))
		}
	}
	if outcome == downstream.ConsentRequired && d.consentURL != nil {
		attrs = append(attrs, "admin_consent_url", d.consentURL(id.Subject))
	}
	if r == nil {
		d.log.ErrorContext(ctx, "no downstream token for a stdio process's ask on its token socket", attrs...)
		return
	}
	d.log.ErrorContext(ctx, "no downstream token for the upstream request; answered in the proxy's name", attrs...)
}

// forProcess is the downstream token a stdio upstream process asks its token socket for: for its
// user, exchanged for the stored IdP token of the grant whose request it served last. A refusal
// is alerted and recorded as for a request; the process gets only the outcome. An app-only caller
// acts for no user (no_user). A grant whose stored token or own lifetime has ended, or that was
// revoked or signed out since, waits for the client's next request (sign_in_expired): byward never
// refreshes IdP tokens outside a request.
func (d *downstreamTokens) forProcess(ctx context.Context, p stdio.Identity) tokensocket.DownstreamToken {
	id := resource.Identity{Subject: p.Subject, PrincipalType: p.PrincipalType, GrantID: p.Grant, ClientID: p.Client}
	if id.PrincipalType == resource.PrincipalClient || id.Subject == "" || id.GrantID == "" {
		d.o.Metrics.Downstream(d.metric(), downstream.NoUser)
		return tokensocket.DownstreamToken{Error: downstream.NoUser}
	}
	idpToken, expires, err := d.idpToken(ctx, id.GrantID)
	if errors.Is(err, store.ErrNotFound) {
		// Signed out or revoked since its last request (revocation deletes the grant): routine, not
		// a refusal to alert on; the user's next request, under a new grant, brings a new token.
		d.o.Metrics.Downstream(d.metric(), downstream.SignInExpired)
		return tokensocket.DownstreamToken{Error: downstream.SignInExpired}
	}
	if err != nil {
		outcome := d.outcomeOf(err)
		d.record(ctx, nil, id, outcome, err)
		return tokensocket.DownstreamToken{Error: outcome}
	}
	if !expires.IsZero() && !d.now().Before(expires) {
		d.o.Metrics.Downstream(d.metric(), downstream.SignInExpired)
		return tokensocket.DownstreamToken{Error: downstream.SignInExpired}
	}
	tok, cached, err := d.cache.Token(ctx, downstream.User{Key: id.Subject, GrantID: id.GrantID, IdPToken: idpToken, IdPTokenExpiresAt: expires})
	if err != nil {
		outcome := d.outcomeOf(err)
		d.record(ctx, nil, id, outcome, err)
		return tokensocket.DownstreamToken{Error: outcome}
	}
	if cached {
		d.o.Metrics.Downstream(d.metric(), downstream.Cached)
	} else {
		d.o.Metrics.Downstream(d.metric(), downstream.Issued)
	}
	return tokensocket.DownstreamToken{Token: tok}
}

// refusalMessage is what the client is told for a refusal outcome; it names the downstream API and
// never the IdP's error.
func refusalMessage(outcome, api string) string {
	if !strings.Contains(api, "://") { // an API addressed by its app ID (#196): say what the GUID is
		api = "the application " + api
	}
	switch outcome {
	case downstream.ConsentRequired:
		return "This tool needs an administrator to grant access to " + api + ". Ask your operator."
	case downstream.InteractionRequired:
		return "Your organisation's access policy requires a step for " + api + " that this app cannot complete. Ask your operator."
	case downstream.Unavailable:
		return "The sign-in service is temporarily unavailable. Try again shortly."
	}
	return "The proxy could not get access to " + api + " on your behalf. Ask your operator."
}
