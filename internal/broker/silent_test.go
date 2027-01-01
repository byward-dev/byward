package broker

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// silentAnswer is where a prompt=none request ended: the error the client got at its redirect URI
// (or "" for a code), with the state and iss that came with it.
type silentAnswer struct {
	error, state, iss, code string
}

func answerOf(t *testing.T, res *http.Response) silentAnswer {
	t.Helper()
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), clientCB) {
		t.Fatalf("%d to %q, want a redirect to the client %s", res.StatusCode, res.Header.Get("Location"), clientCB)
	}
	q := loc.Query()
	return silentAnswer{error: q.Get("error"), state: q.Get("state"), iss: q.Get("iss"), code: q.Get("code")}
}

// refused is the answer a refused prompt=none request must get: the error, with state and iss.
func refused(e *env, code string) silentAnswer {
	return silentAnswer{error: code, state: "client-state", iss: e.b.cfg.Issuer}
}

func silent(extra url.Values) url.Values {
	q := url.Values{"prompt": {"none"}}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// silentLogin starts a silent sign-in that can finish: an interactive sign-in remembers the
// consent and sets the hint, the IdP is given a session, and a prompt=none /authorize is sent with
// that hint. It returns the env and the /authorize response, on its way to the IdP.
func silentLogin(t *testing.T, counted *consentOutcomes) (*env, *http.Response) {
	t.Helper()
	e := newEnv(t, withRemember(t, counted))
	h := e.remember(t, nil)
	e.fake.Set(fakeidp.WithSilentSession())
	return e, e.authorizeWith(t, silent(nil), h)
}

// prompt=none never shows the consent page: a request that cannot finish silently gets an OAuth
// error at its validated redirect URI, with state and iss, before anything goes to the IdP.
// Without a hint the user is unknown before the IdP, so it is login_required (ADR-0010 §1). A
// client asked every time gets consent_required before the hint is even read, so it learns
// nothing about it.
func TestPromptNoneThatCannotFinishSilentlyIsAnsweredWithoutAPage(t *testing.T) {
	asked := url.Values{"client_id": {unverifiedID}} // a client asked every time
	for _, tc := range []struct {
		name, want    string
		extra         url.Values
		hint          bool
		storedConsent bool // a consent remembered for the client while it was verified
		storeDown     bool
		idpDown       bool // the IdP is not ready when the silent sign-in starts
	}{
		{name: "a client asked every time is refused with consent_required", want: "consent_required", extra: asked, hint: true},
		{name: "a client asked every time without a hint is refused with consent_required, not login_required", want: "consent_required", extra: asked},
		{name: "a client no longer verified is refused with consent_required, whatever is remembered", want: "consent_required", extra: asked, hint: true, storedConsent: true},
		{name: "no hint cookie is refused with login_required", want: "login_required"},
		{name: "a hint without a consent covering the request is refused with consent_required", want: "consent_required", extra: url.Values{"client_id": {otherClientID}}, hint: true},
		{name: "a store failure is answered with temporarily_unavailable", want: "temporarily_unavailable", hint: true, storeDown: true},
		{name: "an IdP that is not ready is answered with temporarily_unavailable", want: "temporarily_unavailable", hint: true, idpDown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := "verified"
			switch {
			case tc.extra.Get("client_id") == unverifiedID:
				trust = "not-verified"
			case tc.idpDown: // refused while starting the IdP leg, where the client is not re-read
				trust = ""
			}
			counted := &consentOutcomes{}
			e := newEnv(t, withRemember(t, counted))
			var h *http.Cookie
			if tc.hint {
				h = e.remember(t, url.Values{"scope": {"mcp"}})
			}
			if tc.storedConsent {
				g := user(e)
				if err := e.st.RememberConsent(context.Background(), store.Consent{Key: store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject,
					ClientID: unverifiedID, Redirect: registration.RedirectKey(clientCB), Resource: resourceID}, Scopes: []string{"mcp"},
					ApprovedAt: e.now, ExpiresAt: e.now.Add(ConsentLifetime)}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.idpDown { // after the interactive sign-in that set the hint
				e.b.cfg.IdP = &failOnceIdP{IdP: e.b.cfg.IdP}
			}
			e.st.Down(storeErr(tc.storeDown))
			logins, before := len(e.auditEvents(t, "login")), counted.list()
			if got := answerOf(t, e.authorizeWith(t, silent(tc.extra), h)); got != refused(e, tc.want) {
				t.Fatalf("answer %+v, want error %s with state and iss", got, tc.want)
			}
			rec := e.oneAuditEvent(t, "consent_silent", map[string]any{"outcome": "failure", "reason": tc.want, "client_id": "*"})
			e.noAuditEvent(t, "authorization_refused") // consent_silent records it
			if got, _ := rec["client_trust"].(string); got != trust {
				t.Fatalf("client_trust = %q, want %q", got, trust)
			}
			if got := counted.list()[len(before):]; !slices.Equal(got, []string{trust + " silent_refused"}) {
				t.Fatalf("consent outcomes %v, want only %q", got, trust+" silent_refused")
			}
			if tc.idpDown { // the IdP failure is logged and audited as for an interactive sign-in
				if got := e.auditEvents(t, "login")[logins:]; len(got) != 1 || got[0]["outcome"] != "failure" {
					t.Fatalf("login records after the IdP failure: %v, want one failure", got)
				}
			}
		})
	}
}

// prompt=none goes with no other prompt value, in any order, and prompt is sent once (OIDC Core
// 1.0 §3.1.2.1; RFC 6749 §3.1), so a request carrying none with consent can never reach the page.
func TestPromptNoneWithAnotherValueIsAnInvalidRequest(t *testing.T) {
	for _, prompt := range [][]string{{"none consent"}, {"consent none"}, {"login none"}, {"none select_account"}, {"none", "consent"}, {"consent", "none"}} {
		t.Run(strings.Join(prompt, "&"), func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil))
			if got := answerOf(t, e.authorizeWith(t, url.Values{"prompt": prompt}, nil)); got != refused(e, "invalid_request") {
				t.Fatalf("answer %+v, want invalid_request with state and iss", got)
			}
		})
	}
}

// prompt is sent once (RFC 6749 §3.1), whatever its values.
func TestARepeatedPromptIsAnInvalidRequest(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	if got := answerOf(t, e.authorizeWith(t, url.Values{"prompt": {"consent", "login"}}, nil)); got != refused(e, "invalid_request") {
		t.Fatalf("answer %+v, want invalid_request with state and iss", got)
	}
}

// On a remembered consent prompt=none signs in without any page: the IdP is asked with its own
// prompt=none, and an IdP session gives the client a code.
func TestPromptNoneOnARememberedConsentSignsInSilently(t *testing.T) {
	e, res := silentLogin(t, nil)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if !skipped(res) || loc.Query().Get("prompt") != "none" {
		t.Fatalf("authorize: %d to %s, want the IdP with prompt=none", res.StatusCode, loc)
	}
	if got := answerOf(t, e.finish(t, res)); got.error != "" || got.code == "" {
		t.Fatalf("callback answer %+v, want a code", got)
	}
}

// When the IdP's own prompt=none needs or refuses the user, the client gets the IdP's answer as it is; any
// other IdP failure becomes server_error, or temporarily_unavailable when the IdP is unavailable.
// Nothing is issued, and nothing is a page. The fake answers login_required unless told otherwise
// (it fails closed).
func TestPromptNoneAnswersTheIdPsFailureAtTheRedirect(t *testing.T) {
	for _, tc := range []struct {
		name    string
		idp     fakeidp.Option
		want    string
		audited string   // the reason of the IdP sign-in failure logged and audited, if one is
		redeem  error    // what the IdP's code redemption fails with, if it does
		alerts  string   // the operator alerts raised
		logged  []string // what the sign-in failure line must carry, if one is logged
	}{
		{"no IdP session passes login_required through", nil, "login_required", "", nil, "[]", nil},
		{"the IdP needing interaction passes interaction_required through", fakeidp.WithSilentError("interaction_required"), "interaction_required", "", nil, "[]", nil},
		{"the IdP needing an account choice passes account_selection_required through", fakeidp.WithSilentError("account_selection_required"), "account_selection_required", "", nil, "[]", nil},
		{"the IdP needing its own consent passes consent_required through", fakeidp.WithSilentError("consent_required"), "consent_required", "", nil, "[]", nil},
		{"the IdP refusing the user passes access_denied through", fakeidp.WithSilentError("access_denied"), "access_denied", "", nil, "[]", nil},
		{"the IdP being unavailable is temporarily_unavailable", fakeidp.WithSilentError("temporarily_unavailable"), "temporarily_unavailable", "the IdP sign-in failed (unavailable)", nil, "[]", nil},
		{"any other IdP error is server_error", fakeidp.WithSilentError("invalid_request"), "server_error", "the IdP sign-in failed (fatal)", nil, "[]", nil},
		// Entra explains its refusal with a fix for the operator: the client gets access_denied, and the
		// operator the fix, the code and Entra's IDs (#1035).
		{"the IdP refusing the user with a fix for the operator passes access_denied through and logs the fix", fakeidp.FailAuthorize(&fakeidp.UserNotAssigned),
			"access_denied", "the IdP sign-in failed (fatal, IdP error 50105)", nil, "[]",
			[]string{`"reason":"not confirmed by the IdP: `, `. If it did: AADSTS50105: `, `"unconfirmed":true`, `"idp_error_code":50105`, `"trace_id":"`, `"correlation_id":"`}},
		// Auth0 answers its wrong secret access_denied 401 (#315): no refusal of the user, so it is not passed through.
		{"an access_denied refusing the proxy's credential is server_error", fakeidp.WithSilentSession(), "server_error", "the IdP sign-in failed (fatal)",
			&idp.Error{Class: idp.Fatal, OAuth: "access_denied", Status: 401, Alert: idp.AlertCredentialRejected}, "[callback credential_rejected]", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counted := &consentOutcomes{}
			e := newEnv(t, withRemember(t, counted))
			h := e.remember(t, nil)
			if tc.redeem != nil { // after remember, whose own sign-in must succeed
				cfg := e.cfg
				cfg.IdP = failingCallback{IdP: cfg.IdP, err: tc.redeem}
				e.start(t, cfg)
			}
			if tc.idp != nil {
				e.fake.Set(tc.idp)
			}
			grants, before, logins := len(e.st.GrantIDs()), counted.list(), len(e.auditEvents(t, "login"))
			if got := answerOf(t, e.finish(t, e.authorizeWith(t, silent(nil), h))); got != refused(e, tc.want) {
				t.Fatalf("answer %+v, want %s with state and iss", got, tc.want)
			}
			if got := e.auditEvents(t, "login")[logins:]; tc.audited == "" && len(got) != 0 || tc.audited != "" && (len(got) != 1 || got[0]["outcome"] != "failure" || got[0]["reason"] != tc.audited) {
				t.Fatalf("login records %v, want an IdP failure audited as %q", got, tc.audited)
			}
			for _, want := range tc.logged {
				if !strings.Contains(e.logs.String(), want) {
					t.Fatalf("the log has no %s: %s", want, e.logs.String())
				}
			}
			// ADR-0021 §7: a field the IdP did not send is left out, not logged as a zero or an empty one.
			for _, unset := range []string{`"idp_error_code":0`, `"trace_id":""`, `"correlation_id":""`} {
				if strings.Contains(e.logs.String(), unset) {
					t.Fatalf("the log has %s, a field the IdP did not send: %s", unset, e.logs.String())
				}
			}
			if len(e.st.GrantIDs()) != grants {
				t.Fatal("a grant was created")
			}
			var unconfirmed any // the callback's error is the browser's word (#1311); the token endpoint's is not
			if tc.redeem == nil {
				unconfirmed = true
			}
			e.oneAuditEvent(t, "consent_silent", map[string]any{"outcome": "failure", "reason": tc.want, "client_id": clientID, "idp": "entra", "unconfirmed": unconfirmed})
			if got := counted.list()[len(before):]; !slices.Equal(got, []string{" silent_refused"}) {
				t.Fatalf("consent outcomes %v, want only a silent refusal with no trust", got)
			}
			if fmt.Sprint(e.alerts) != tc.alerts {
				t.Fatalf("alerts = %v, want %s", e.alerts, tc.alerts)
			}
		})
	}
}

// An interactive sign-in whose IdP answers interaction_required keeps the interactive handling
// (the IdP failure page); it is not a silent refusal.
func TestAnInteractiveSignInIsNeverRefusedSilently(t *testing.T) {
	counted := &consentOutcomes{}
	e := newEnv(t, withRemember(t, counted))
	e.fake.Set(fakeidp.FailAuthorize(&fakeidp.Failure{Error: "interaction_required"}))
	c, cb := e.startLogin(t, nil)
	if res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); res.StatusCode != http.StatusBadGateway {
		t.Fatalf("callback: %d, want the IdP failure page", res.StatusCode)
	}
	if n := len(e.auditEvents(t, "consent_silent")); n != 0 || slices.ContainsFunc(counted.list(), func(s string) bool { return strings.HasSuffix(s, "silent_refused") }) {
		t.Fatalf("an interactive sign-in was refused silently: %d consent_silent records, outcomes %v", n, counted.list())
	}
}

// After the IdP, a silent sign-in whose remembered consent no longer holds gets consent_required
// and no code, never the page: someone else signed in behind a stale hint, or the consent went
// between /authorize and the callback. The hint is cleared and the mismatch audited as for an
// interactive sign-in. A store or registry failure while checking is temporarily_unavailable and
// keeps the hint.
func TestPromptNoneWhoseConsentDoesNotHoldAfterTheIdPGetsNoCodeAndNoPage(t *testing.T) {
	for _, tc := range []struct {
		name, want, reason string
		between            func(t *testing.T, e *env) // after /authorize, before the callback
		hintCleared        bool
	}{
		{"another user behind a stale hint gets consent_required", "consent_required", hintUserMismatch, func(t *testing.T, e *env) {
			e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: fakeidp.NewGUID(), Name: "Mallory"}))
		}, true},
		{"a consent forgotten in between gets consent_required", "consent_required", hintNotRemembered, func(t *testing.T, e *env) {
			if err := e.st.RevokeGrant(context.Background(), firstGrant(e.st), e.now); err != nil { // every revocation forgets
				t.Fatal(err)
			}
		}, true},
		{"a store failure while checking gets temporarily_unavailable", "temporarily_unavailable", hintNotRemembered, func(t *testing.T, e *env) {
			e.st.Fail(errStoreDown, "Consent")
		}, false},
		{"a registry failure while checking gets temporarily_unavailable", "temporarily_unavailable", hintNotRemembered, func(t *testing.T, e *env) {
			e.reg.fail()
		}, false},
		{"a client removed in between gets consent_required", "consent_required", hintNotRemembered, func(t *testing.T, e *env) {
			e.reg.remove(clientID)
		}, true},
		{"a grant lifetime raised in between gets consent_required", "consent_required", hintNotRemembered, func(t *testing.T, e *env) {
			e.restartWith(t, 0, 89*24*time.Hour, 89*24*time.Hour) // longer than the consent's page showed (#727)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counted := &consentOutcomes{}
			e, res := silentLogin(t, counted)
			tc.between(t, e)
			grants, before := len(e.st.GrantIDs()), counted.list()
			back := e.finish(t, res)
			if got := answerOf(t, back); got != refused(e, tc.want) {
				t.Fatalf("answer %+v, want %s and no code", got, tc.want)
			}
			if c := hintIn(e, back); (c != nil && c.MaxAge < 0) != tc.hintCleared {
				t.Fatalf("hint cookie %+v, want cleared %v", c, tc.hintCleared)
			}
			if len(e.st.GrantIDs()) != grants {
				t.Fatal("a grant was created")
			}
			e.oneAuditEvent(t, "consent_remembered", map[string]any{"outcome": "failure", "reason": tc.reason, "client_id": clientID, "user_key": "*"})
			e.oneAuditEvent(t, "consent_silent", map[string]any{"outcome": "failure", "reason": tc.want, "client_id": clientID})
			if got := counted.list()[len(before):]; !slices.Equal(got, []string{" silent_refused"}) {
				t.Fatalf("consent outcomes %v, want only a silent refusal with no trust", got)
			}
		})
	}
}

// A broker failure at the callback is answered at the redirect for a silent sign-in, not a page:
// temporarily_unavailable when the used login cannot be spent (before the IdP leg, rate limited or
// not, and logged for the operator), server_error after the IdP.
func TestPromptNoneWhoseSignInFailsInTheBrokerIsAnsweredAtTheRedirect(t *testing.T) {
	const unrecorded = "recording a used login failed"
	for _, tc := range []struct {
		name, want, log string // log: a line the operator must see, "" for none checked
		breakIt         func(e *env)
	}{
		{"the login cannot be spent", "temporarily_unavailable", unrecorded, func(e *env) { e.st.Fail(errStoreDown, "SpendLogin") }},
		{"the login cannot be spent on a rate-limited callback", "temporarily_unavailable", unrecorded, func(e *env) {
			e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
			e.st.Fail(errStoreDown, "SpendLogin")
		}},
		{"the access gate cannot decide", "server_error", "", func(e *env) { e.b.cfg.Gate = brokenGate{} }},
		{"the grant cannot be stored", "server_error", "", func(e *env) { e.st.Fail(errStoreDown, "CreateGrant") }},
		{"the code cannot be stored", "server_error", "", func(e *env) { e.st.Fail(errStoreDown, "PutCode") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, res := silentLogin(t, nil)
			tc.breakIt(e) // after the interactive sign-in that set the hint
			if got := answerOf(t, e.finish(t, res)); got != refused(e, tc.want) {
				t.Fatalf("answer %+v, want %s", got, tc.want)
			}
			if tc.log != "" && !strings.Contains(e.logs.String(), tc.log) {
				t.Fatalf("the log has no %q", tc.log)
			}
		})
	}
}

// A silent sign-in whose callback is rate limited is answered at its redirect URI, which its sealed
// login names, not with the page, and its login is spent on both sides: the browser is told to drop
// it, and the server refuses even a kept copy of the cookie (#150). A replay of that spent login
// gets the 429 page while the limit holds, not a second answer at the redirect.
func TestPromptNoneWhoseCallbackIsRateLimitedIsTemporarilyUnavailableAndSpendsItsLogin(t *testing.T) {
	e, res := silentLogin(t, nil)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
	login, cb := e.toCallback(t, res)
	throttled := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login})
	if got := answerOf(t, throttled); got != refused(e, "temporarily_unavailable") {
		t.Fatalf("answer %+v, want temporarily_unavailable", got)
	}
	if c := cookieNamed(throttled, login.Name); c == nil || c.MaxAge >= 0 || c.Path != login.Path { // a browser deletes only a matching cookie
		t.Fatalf("the login cookie was not expired: %+v", c)
	}
	if again := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login}); again.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a replay of the spent login under the limit: %d, want the 429 page", again.StatusCode)
	}
	e.b.cfg.Limiter = nil
	if replay := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login}); replay.StatusCode != http.StatusBadRequest || replay.Header.Get("Location") != "" {
		t.Fatalf("a replay with a kept copy of the cookie after the limit lifted: %d to %q, want the expired-sign-in page", replay.StatusCode, replay.Header.Get("Location"))
	}
}

// The method is checked before the rate limit (#734): a silent sign-in's callback by POST while the
// limit holds gets 405, not the temporarily_unavailable answer that would spend its login, so the
// GET once the limit lifts still finishes the sign-in.
func TestPromptNoneCallbackByPostWhileRateLimitedIs405AndKeepsItsLogin(t *testing.T) {
	e, res := silentLogin(t, nil)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
	login, cb := e.toCallback(t, res)
	post := e.do(t, "POST", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login})
	if post.StatusCode != http.StatusMethodNotAllowed || post.Header.Get("Allow") != "GET, HEAD" || post.Header.Get("Location") != "" {
		t.Fatalf("POST callback under the limit: %d, Allow %q, Location %q; want 405 with Allow: GET, HEAD and no redirect", post.StatusCode, post.Header.Get("Allow"), post.Header.Get("Location"))
	}
	if c := cookieNamed(post, login.Name); c != nil {
		t.Fatalf("the 405 touched the login cookie: %+v", c)
	}
	e.b.cfg.Limiter = nil
	if got := answerOf(t, e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login})); got.error != "" || got.code == "" {
		t.Fatalf("the GET once the limit lifted: %+v, want a code", got)
	}
}

func cookieNamed(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// A user the access gate refuses gets access_denied at the redirect on a silent sign-in, audited
// as every denial is, and the description never names the rule, role or group that refused them
// (ADR-0015 §2, clarified for #126).
func TestPromptNoneForAUserTheGateRefusesIsAccessDeniedNamingNoRule(t *testing.T) {
	e, res := silentLogin(t, nil)
	e.b.cfg.Gate = roleGate{role: "mcp-admins"} // only now: from the start it would refuse the sign-in that set the hint
	back := e.finish(t, res)
	if got := answerOf(t, back); got != refused(e, "access_denied") {
		t.Fatalf("answer %+v, want access_denied", got)
	}
	loc, _ := url.Parse(back.Header.Get("Location"))
	desc := strings.ToLower(loc.Query().Get("error_description"))
	for _, secret := range []string{"role", "mcp-admins", "group", "tenant", "domain"} {
		if strings.Contains(desc, secret) {
			t.Fatalf("error_description %q names %q", desc, secret)
		}
	}
	e.oneAuditEvent(t, "access_denied", map[string]any{"outcome": "failure", "reason": "role", "client_id": clientID})
	if n := len(e.auditEvents(t, "consent_silent")); n != 0 {
		t.Fatalf("%d consent_silent records; a denial is audited as access_denied only", n)
	}
}
