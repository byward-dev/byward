package broker

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/ratelimit"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/token"
)

// Consent (ADR-0010). /authorize validates the request and shows the consent page; the page posts
// to /consent, which checks the request came from that page in this browser, then either sends the
// user to the IdP (Allow) or back to the client with access_denied (Deny).
//
// Static clients and trusted CIMD hosts are asked once and then remembered (remember.go); other
// clients are asked every time.

// Consent outcomes, for metrics with the client's trust level (ADR-0010 §12).
const (
	ConsentOutcomeShown      = "shown"
	ConsentOutcomeGranted    = "granted"
	ConsentOutcomeDenied     = "denied"
	ConsentOutcomeRemembered = "remembered"
	// ConsentOutcomeSilentRefused is a prompt=none request answered with an error (#126).
	ConsentOutcomeSilentRefused = "silent_refused"
)

const (
	// FlowLifetime is how long a consent page can be answered (ADR-0010 §5).
	FlowLifetime = 10 * time.Minute
	// ConsentDelay is how long Allow is refused after the page was shown (ADR-0010 §7): a click
	// that lands on Allow before the user could read the page does nothing.
	ConsentDelay = time.Second
	maxNameRunes = 80
)

// confirmField is the consent form's required checkbox, which Allow needs ticked (ADR-0010 §7 as
// amended, #1178): a second interaction away from Allow, so one click, or a double click whose first
// half a page byward does not control took (double-clickjacking), cannot allow.
const confirmField, confirmValue = "confirm", "yes"

// actionReview is the answer of the form's default button, which Enter in the confirmation box
// presses (implicit submission): no answer, the page again (#1178). Without that button, Enter
// would press Deny, the form's first; a disabled one does not stop Chromium, which then presses
// the next.
const actionReview = "review"

// flow is the sealed consent flow, carried in the page's form. It already holds the IdP login
// (state, nonce, verifier), so a repeated Allow sends the browser to the identical IdP request.
type flow struct {
	ID      string `json:"id"`
	Binding string `json:"b"` // sha256 of the binding cookie
	Shown   int64  `json:"t"` // unix milliseconds
	Login   login  `json:"l"`
}

// bindingCookie is the per-browser cookie a flow is bound to. Its name carries the instance ID, so
// two proxies on one host never read each other's cookie.
func (b *Broker) bindingCookie() string {
	sum := sha256.Sum256([]byte(b.cfg.Issuer))
	return b.hostPrefixed(consentPrefix + hex.EncodeToString(sum[:4]))
}

func bindingHash(v string) string {
	sum := sha256.Sum256([]byte("byward consent binding\x00" + v))
	return hex.EncodeToString(sum[:])
}

// showConsent renders the consent page for a validated authorization request.
func (b *Broker) showConsent(w http.ResponseWriter, r *http.Request, client registration.Client, l login) {
	binding := ""
	if c, err := r.Cookie(b.bindingCookie()); err == nil && len(c.Value) == 32 && strings.Trim(c.Value, "0123456789abcdef") == "" {
		binding = c.Value
	} else {
		binding = randomID()
	}
	now := b.cfg.Now()
	f := flow{ID: randomID(), Binding: bindingHash(binding), Shown: now.UnixMilli(), Login: l}
	sealed, err := b.cfg.ConsentBox.SealJSON(f, now.Add(FlowLifetime))
	if err != nil {
		b.serverError(w, r, err)
		return
	}
	b.setCookie(w, b.bindingCookie(), binding, int(FlowLifetime.Seconds()))
	b.cfg.Audit.RecordUnauthenticated(r, audit.Event{Name: audit.ConsentShown, Outcome: audit.Success, ClientID: client.ID(),
		ClientTrust: string(client.Trust())})
	b.cfg.ObserveConsent(string(client.Trust()), ConsentOutcomeShown)
	b.renderConsent(w, r, http.StatusOK, client, l, sealed, "")
}

// consent handles the page's answer.
func (b *Broker) consent(w http.ResponseWriter, r *http.Request) {
	// The method first, as on /authorize and /revoke: a stray GET is a 405, not a spent token.
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if retry, limited := b.throttled(w, r, ratelimit.Consent); limited {
		b.page(w, r, http.StatusTooManyRequests, tooManyTitle, tooManyHint(retry))
		return
	}
	ctx := r.Context()
	f, sealed, action, ok := b.readAnswer(w, r)
	if !ok {
		return
	}
	allow := action == "allow"
	l := f.Login
	if res, ok := b.loginResource(l); ok {
		r = forResource(r, res)
	}
	// The client and its redirect URI are checked again: the operator may have removed either. Its
	// ID comes from the sealed flow, so the refusal names it.
	client, refused, ok := b.loadClient(w, r, l.ClientID, l.RedirectURI)
	if !ok {
		if refused.Reason != "" {
			refused.ClientID = l.ClientID
			b.refuseAuthorization(r, refused)
		}
		return
	}
	known := audit.Event{ClientID: client.ID(), ClientTrust: string(client.Trust())}
	// answeredAlready refuses a second, different answer: seen before the delay check, or recorded
	// by an answer that arrived at the same time.
	answeredAlready := func() {
		known.Reason = refusedAnswered
		b.refuseAuthorization(r, known)
		b.page(w, r, http.StatusConflict, "You already answered this request.", "Start again from your app if you want to change your answer.")
	}
	// storeDown answers a store failure: no answer goes on unrecorded.
	storeDown := func(err error) {
		if !endedStoreCall(w, r, err) {
			b.serverError(w, r, err)
		}
	}
	// The store holds the answer by the flow's hash, so every replica sees it (#903).
	hash, now, expires := sha256.Sum256([]byte(f.ID)), b.cfg.Now(), time.UnixMilli(f.Shown).Add(FlowLifetime)
	if !now.Before(expires) { // the flow opened a moment earlier (readAnswer) and has expired since
		known.Reason = refusedExpired
		b.refuseAuthorization(r, known)
		b.page(w, r, http.StatusBadRequest, "This consent page has expired.", "Start again from your app.") // as readAnswer
		return
	}
	if action == actionReview { // Enter in the box: no answer, so nothing is recorded or refused
		b.renderConsent(w, r, http.StatusOK, client, l, sealed, "Choose Allow or Deny. To allow, first tick the box that says you want to allow this app.")
		return
	}
	prev, answered, err := b.cfg.Store.PriorAnswer(ctx, hash, now)
	if err != nil {
		storeDown(err)
		return
	}
	if answered && prev != allow {
		answeredAlready()
		return
	}
	if allow && r.PostForm.Get(confirmField) != confirmValue { // however long the page has been shown
		known.Reason = refusedUnconfirmed
		b.refuseAuthorization(r, known)
		b.renderConsent(w, r, http.StatusOK, client, l, sealed, "To allow, first tick the box that says you want to allow this app, then choose Allow.")
		return
	}
	if allow && now.Sub(time.UnixMilli(f.Shown)) < ConsentDelay {
		known.Reason = refusedTooSoon
		b.refuseAuthorization(r, known)
		b.renderConsent(w, r, http.StatusOK, client, l, sealed, "Take a moment to check the details, then choose again.")
		return
	}
	// PriorAnswer was a fast path; this records the answer, or returns the one another request (at
	// any replica) recorded first, which decides.
	answer, first, err := b.cfg.Store.AnswerFlow(ctx, hash, allow, now, expires)
	if err != nil {
		storeDown(err)
		return
	}
	if answer != allow {
		answeredAlready()
		return
	}
	// One record per decision: a repeated answer (a double click) repeats the response only. The
	// sender is not signed in yet, so the records are limited per source (ADR-0021 §5).
	ev := audit.Event{ClientID: client.ID(), ClientTrust: string(client.Trust())}
	if !allow {
		ev.Name, ev.Outcome, ev.Reason = audit.ConsentDenied, audit.Failure, "the user denied the request"
		if first {
			b.cfg.Audit.RecordUnauthenticated(r, ev)
			b.cfg.ObserveConsent(string(client.Trust()), ConsentOutcomeDenied)
		}
		b.redirectError(w, r, l.RedirectURI, l.State, "access_denied", "the user denied the request")
		return
	}
	ev.Name, ev.Outcome = audit.ConsentGranted, audit.Success
	if first {
		b.cfg.Audit.RecordUnauthenticated(r, ev)
		b.cfg.ObserveConsent(string(client.Trust()), ConsentOutcomeGranted)
	}
	// The IdP state is stored only now, after Allow (ADR-0010 §5).
	b.startLogin(w, r, l, now)
}

// readAnswer checks that the answer is genuine: a POST from our own page (CSRF), a known action,
// an intact unexpired flow, and the browser the flow was shown in. Otherwise it writes the error
// page, records authorization_refused with the check that failed, and returns ok false. The flow is
// unexpired on the consent box's clock; consent checks it again when it reads the broker's.
func (b *Broker) readAnswer(w http.ResponseWriter, r *http.Request) (f flow, sealed, action string, ok bool) {
	if !b.fromConsentPage(r) {
		b.refuseAuthorization(r, audit.Event{Reason: refusedOrigin, Origin: audit.SentOrigin(r)})
		b.page(w, r, http.StatusForbidden, "This answer did not come from the proxy's consent page.", "Start again from your app.")
		return f, "", "", false
	}
	unreadable := func() {
		b.refuseAuthorization(r, audit.Event{Reason: refusedInvalidRequest})
		b.page(w, r, http.StatusBadRequest, "This answer could not be read.", "Start again from your app.")
	}
	if err := r.ParseForm(); err != nil {
		if shutdown.AnswerIfEnded(w, r) { // a request that ended as its body was read is answered by how it ended, and is no failed request (#672)
			return f, "", "", false
		}
		unreadable()
		return f, "", "", false
	}
	switch action = r.PostForm.Get("action"); action {
	case "allow", "deny", actionReview:
	default:
		unreadable()
		return f, "", "", false
	}
	sealed = r.PostForm.Get("flow")
	if err := b.cfg.ConsentBox.OpenJSON(sealed, &f); err != nil {
		reason := refusedInvalidFlow
		if errors.Is(err, token.ErrBoxExpired) {
			reason = refusedExpired
		}
		b.refuseAuthorization(r, audit.Event{Reason: reason})
		// The same page either way: the client is never told an expired flow from a forged one.
		b.page(w, r, http.StatusBadRequest, "This consent page has expired.", "Start again from your app.")
		return f, "", "", false
	}
	c, err := r.Cookie(b.bindingCookie())
	if err != nil || subtle.ConstantTimeCompare([]byte(bindingHash(c.Value)), []byte(f.Binding)) != 1 {
		b.refuseAuthorization(r, audit.Event{Reason: refusedBinding, ClientID: f.Login.ClientID}) // from the opened flow, not request text
		b.page(w, r, http.StatusForbidden, "This consent page was opened in another browser.", "Start again from your app, in the browser it opens.")
		return f, "", "", false
	}
	return f, sealed, action, true
}

// fromConsentPage is the CSRF check (ADR-0010 §5): exactly one Origin, our own, never derived from
// Host; Sec-Fetch-Site, when the browser sends it, agrees. A missing or "null" Origin fails.
func (b *Broker) fromConsentPage(r *http.Request) bool {
	if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != b.cfg.Origin {
		return false
	}
	s := r.Header.Get("Sec-Fetch-Site")
	return s == "" || s == "same-origin"
}
