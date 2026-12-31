package broker

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
)

// Silent sign-in (#126; OIDC Core 1.0 §3.1.2.1 prompt=none). The consent page is never shown:
// a request that needs the user gets an OAuth error at its validated redirect URI instead. Only a
// remembered consent for the user the hint cookie names lets it proceed, and then the IdP is asked
// with its own prompt=none. Without a hint the user is unknown before the IdP, and nothing goes to
// the IdP before consent is established (ADR-0010 §1), so the answer is login_required.

// silentIdPErrors are the IdP's answers that are passed to the client as they are: those to its own
// prompt=none (OIDC Core 1.0 §3.1.2.6), and its refusal of the user.
var silentIdPErrors = []string{"login_required", "interaction_required", "consent_required", "account_selection_required", "access_denied"}

// promptValues returns the prompt parameter's space-separated values.
func promptValues(prompt string) []string { return strings.Fields(prompt) }

// wantsSilent reports whether the request asks for prompt=none.
func wantsSilent(prompt string) bool { return slices.Contains(promptValues(prompt), "none") }

// authorizeSilently handles prompt=none once the request is valid: it starts a silent IdP sign-in
// on a remembered consent, or answers the error that says why it cannot.
func (b *Broker) authorizeSilently(w http.ResponseWriter, r *http.Request, client registration.Client, l login) {
	if !b.remembers(client) { // a client asked every time (ASVS 5.0.0 10.7.1); before the hint, so it learns nothing about it
		b.refuseSilently(w, r, client.Trust(), l, "consent_required", "this client must be approved by the user each time")
		return
	}
	h, ok := b.readHint(r)
	if !ok {
		b.refuseSilently(w, r, client.Trust(), l, "login_required", "the user must sign in")
		return
	}
	ok, err := b.remembered(r.Context(), h, l, l.Refresh, b.cfg.Now())
	switch {
	case endedStoreCall(w, r, err): // a request that ended as it was checked (#693)
		return
	case err != nil:
		b.cfg.Log.WarnContext(r.Context(), "checking remembered consent failed", "error", err.Error())
		b.refuseSilently(w, r, client.Trust(), l, "temporarily_unavailable", "the proxy could not check the consent; try again")
		return
	case !ok:
		b.refuseSilently(w, r, client.Trust(), l, "consent_required", "the user has not approved this request")
		return
	}
	l.Hint, l.Silent = &h, true
	b.startLogin(w, r, l, b.cfg.Now())
}

// refuseSilentIdPFailure answers a silent sign-in whose IdP leg failed: the IdP's own silent answers
// pass through, unless one alerts the operator (Auth0's access_denied for a wrong secret, #315); one
// the IdP explains with a fix for the operator (Entra's assignment required or Conditional Access) is
// also logged and audited as for an interactive sign-in, so the operator sees why (#1035). Any other
// failure is logged and audited, then sent as server_error, or temporarily_unavailable when the IdP
// is unavailable. Never a page.
func (b *Broker) refuseSilentIdPFailure(w http.ResponseWriter, r *http.Request, l login, err error) {
	var ie *idp.Error
	unconfirmed := errors.As(err, &ie) && ie.Unconfirmed
	if errors.As(err, &ie) && slices.Contains(silentIdPErrors, ie.OAuth) && ie.Alert == "" {
		if ie.OperatorHint != "" {
			b.noteIdPFailure(r, l.ClientID, err)
		}
		b.answerSilentRefusal(w, r, audit.Event{Unconfirmed: unconfirmed}, l, ie.OAuth, "the identity provider did not sign the user in silently")
		return
	}
	b.noteIdPFailure(r, l.ClientID, err)
	code := "server_error"
	if errors.As(err, &ie) && ie.Class == idp.Unavailable {
		code = "temporarily_unavailable"
	}
	b.answerSilentRefusal(w, r, audit.Event{Unconfirmed: unconfirmed}, l, code, "the sign-in failed; try again")
}

// refuseSilently answers a prompt=none request with code at its validated redirect URI, audited
// and counted. trust is empty after the callback, where the request's client is not re-read.
func (b *Broker) refuseSilently(w http.ResponseWriter, r *http.Request, trust registration.TrustLevel, l login, code, desc string) {
	b.answerSilentRefusal(w, r, audit.Event{ClientTrust: string(trust)}, l, code, desc)
}

// answerSilentRefusal is refuseSilently for an event e that already says what is known besides the
// request's own: the client's trust, or that the IdP's error is unconfirmed.
func (b *Broker) answerSilentRefusal(w http.ResponseWriter, r *http.Request, e audit.Event, l login, code, desc string) {
	e.Name, e.Outcome, e.Reason, e.ClientID, e.IdP = audit.ConsentSilent, audit.Failure, code, l.ClientID, b.cfg.IdPName
	b.cfg.Audit.Record(r, e)
	b.cfg.ObserveConsent(e.ClientTrust, ConsentOutcomeSilentRefused)
	b.redirectError(w, r, l.RedirectURI, l.State, code, desc)
}
