package broker

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/token"
)

// consentOutcomes records the consent metric's "trust outcome" pairs.
type consentOutcomes struct {
	mu   sync.Mutex
	seen []string
}

func (o *consentOutcomes) observe(trust, outcome string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, trust+" "+outcome)
}

func (o *consentOutcomes) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.seen)
}

// withRemember turns remembered consent on: a hint box, and the consent metric into counted.
func withRemember(t *testing.T, counted *consentOutcomes) func(*Config) {
	ring, _ := keyRing(t)
	return func(c *Config) {
		box, err := token.NewBox(ring, token.PurposeConsentHint, c.Now)
		if err != nil {
			t.Fatal(err)
		}
		c.ConsentHintBox = box
		if counted != nil {
			c.ObserveConsent = counted.observe
		}
	}
}

// remember signs in through the consent page and returns the hint cookie the callback set (nil
// when it set none).
func (e *env) remember(t *testing.T, extra url.Values) *http.Cookie {
	t.Helper()
	c, cb := e.startLogin(t, extra)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	if res.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("callback: %d %s", res.StatusCode, b)
	}
	return hintIn(e, res)
}

func hintIn(e *env, res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == e.b.hintCookie() {
			return c
		}
	}
	return nil
}

// authorizeWith sends an authorization request carrying the cookie h (a hint or a binding), if any.
func (e *env) authorizeWith(t *testing.T, extra url.Values, h *http.Cookie) *http.Response {
	t.Helper()
	var cookies []*http.Cookie
	if h != nil {
		cookies = []*http.Cookie{h}
	}
	return e.do(t, "GET", "/authorize?"+authorizeQuery(extra).Encode(), nil, cookies)
}

// skipped reports whether /authorize went straight to the IdP, without the page.
func skipped(res *http.Response) bool {
	return res.StatusCode == http.StatusSeeOther && strings.Contains(res.Header.Get("Location"), "/oauth2/v2.0/authorize")
}

// finish completes a login that /authorize sent straight to the IdP, returning the callback's answer.
func (e *env) finish(t *testing.T, res *http.Response) *http.Response {
	t.Helper()
	login, cb := e.toCallback(t, res)
	return e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{login})
}

// toCallback follows a login that /authorize sent straight to the IdP back to the callback,
// returning the login cookie /authorize set and the callback URL the IdP redirects to.
func (e *env) toCallback(t *testing.T, res *http.Response) (*http.Cookie, *url.URL) {
	t.Helper()
	var login *http.Cookie
	for _, c := range res.Cookies() {
		if strings.Contains(c.Name, "byw_login_") && c.MaxAge >= 0 { // not an older login it expired
			login = c
		}
	}
	if login == nil {
		t.Fatal("authorize set no login cookie")
	}
	idpRes, err := e.fake.HTTPClient().Get(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = idpRes.Body.Close()
	cb, err := url.Parse(idpRes.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return login, cb
}

// A static client is asked once: the page says so, and the next sign-in of the same user for the
// same request goes straight to the IdP and returns a code, audited as remembered consent.
func TestAStaticClientIsAskedOnceThenRemembered(t *testing.T) {
	counted := &consentOutcomes{}
	e := newEnv(t, withRemember(t, counted))
	if p := e.showConsent(t, nil); !strings.Contains(p.body, "remember your choice for this app for 30 days") {
		t.Fatalf("the page does not say the answer is remembered: %s", p.body)
	}
	h := e.remember(t, nil)
	if h == nil || !h.HttpOnly || !h.Secure || h.SameSite != http.SameSiteLaxMode || !strings.HasPrefix(h.Name, "__Host-") || h.MaxAge != int(ConsentLifetime.Seconds()) ||
		h.Path != "/" || h.Domain != "" {
		t.Fatalf("hint cookie %+v: want __Host-, HttpOnly, Secure, SameSite=Lax, Path=/, no Domain, 30 days", h)
	}
	e.now = e.now.Add(ConsentLifetime - 1)
	res := e.authorizeWith(t, nil, h)
	if !skipped(res) {
		t.Fatalf("second sign-in: %d to %q, want straight to the IdP", res.StatusCode, res.Header.Get("Location"))
	}
	back := e.finish(t, res)
	loc, _ := url.Parse(back.Header.Get("Location"))
	if back.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), clientCB) || !strings.HasPrefix(loc.Query().Get("code"), token.CodePrefix) {
		t.Fatalf("remembered sign-in: %d to %s", back.StatusCode, loc)
	}
	e.oneAuditEvent(t, "consent_remembered", map[string]any{"outcome": "success", "client_id": clientID, "client_trust": "verified",
		"user_key": "*", "grant_id": "*"})
	// A remembered sign-in renews nothing: the 30 days run from the Allow.
	if hintIn(e, back) != nil {
		t.Fatal("a remembered sign-in renewed the hint")
	}
	g, _ := e.st.Grant(context.Background(), lastGrant(e.st))
	if c, err := e.st.Consent(context.Background(), store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject, ClientID: clientID,
		Redirect: registration.RedirectKey(clientCB), Resource: resourceID}); err != nil || !c.ExpiresAt.Equal(t0.Add(ConsentDelay+ConsentLifetime)) {
		t.Fatalf("consent after a remembered sign-in: %+v %v, want it to expire 30 days after the Allow", c, err)
	}
	if got, want := counted.list(), []string{"verified shown", "verified shown", "verified granted", "verified remembered"}; !slices.Equal(got, want) {
		t.Fatalf("consent outcomes %v, want %v", got, want)
	}
}

// The page is shown again for anything the remembered consent does not cover, and whenever the
// hint or the registry cannot be trusted.
func TestTheConsentPageReturnsForWhatIsNotRemembered(t *testing.T) {
	sealHint := func(e *env, plain string) string {
		v, err := e.b.cfg.ConsentHintBox.Seal([]byte(plain), e.now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for name, tc := range map[string]struct {
		later  url.Values
		before func(e *env, h **http.Cookie) // changes the world between the two sign-ins
	}{
		"another client":    {later: url.Values{"client_id": {otherClientID}}},
		"another redirect":  {later: url.Values{"redirect_uri": {webCB}}, before: func(e *env, _ **http.Cookie) { e.reg.reregister(clientID, webCB) }},
		"prompt=consent":    {later: url.Values{"prompt": {"login consent"}}},
		"after 30 days":     {before: func(e *env, _ **http.Cookie) { e.now = e.now.Add(ConsentLifetime) }},
		"trust withdrawn":   {before: func(e *env, _ **http.Cookie) { e.reg.demote(clientID) }},
		"the store is down": {before: func(e *env, _ **http.Cookie) { e.st.Down(errStoreDown) }},
		"without the hint":  {before: func(_ *env, h **http.Cookie) { *h = nil }},
		"a tampered hint": {before: func(_ *env, h **http.Cookie) {
			v := []byte((*h).Value)
			v[len(v)/2] = map[bool]byte{true: 'B', false: 'A'}[v[len(v)/2] == 'A'] // always another character
			(*h).Value = string(v)                                                 //nolint:gosec // G124: a forged hint the test sends, not a cookie the proxy sets
		}},
		"a hint without its issuer": {before: func(e *env, h **http.Cookie) {
			(*h).Value = sealHint(e, `{"i":"","s":"`+user(e).Subject+`"}`) //nolint:gosec // G124: a forged hint the test sends, not a cookie the proxy sets
		}},
		"another proxy's hint for this user": {before: func(e *env, h **http.Cookie) {
			ring, _ := keyRing(t)
			other, _ := token.NewBox(ring, token.PurposeConsentHint, e.cfg.Now)
			v, _ := other.Seal([]byte(`{"i":"`+user(e).Issuer+`","s":"`+user(e).Subject+`"}`), e.now.Add(time.Hour))
			(*h).Value = v //nolint:gosec // G124: a forged hint the test sends, not a cookie the proxy sets
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil))
			h := e.remember(t, nil)
			if tc.before != nil {
				tc.before(e, &h)
			}
			if res := e.authorizeWith(t, tc.later, h); res.StatusCode != http.StatusOK {
				t.Fatalf("authorize: %d to %q, want the consent page", res.StatusCode, res.Header.Get("Location"))
			}
		})
	}
}

// Domain CIMD hosts and DCR clients are asked every time (ASVS 5.0.0 10.7.1): no hint is set, the
// page does not promise to remember, nothing is stored, and a hint from another client does not
// carry over.
func TestAnUnverifiedClientIsAskedEveryTime(t *testing.T) {
	counted := &consentOutcomes{}
	e := newEnv(t, withRemember(t, counted))
	as := url.Values{"client_id": {unverifiedID}}
	if p := e.showConsent(t, as); strings.Contains(p.body, "remember your choice") {
		t.Fatal("the page for an unverified client promises to remember")
	}
	if h := e.remember(t, as); h != nil {
		t.Fatalf("a hint was set for an unverified client: %+v", h)
	}
	if got, want := counted.list(), []string{"not-verified shown", "not-verified shown", "not-verified granted"}; !slices.Equal(got, want) {
		t.Fatalf("consent outcomes %v, want %v (labelled with the client's trust)", got, want)
	}
	// Even with the hint a verified client left in the browser, the unverified client is asked.
	h := e.remember(t, nil)
	if res := e.authorizeWith(t, as, h); res.StatusCode != http.StatusOK {
		t.Fatalf("unverified client with a valid hint: %d, want the consent page", res.StatusCode)
	}
	g, _ := e.st.Grant(context.Background(), firstGrant(e.st))
	if _, err := e.st.Consent(context.Background(), store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject, ClientID: unverifiedID,
		Redirect: registration.RedirectKey(clientCB), Resource: resourceID}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a consent was stored for an unverified client: %v", err)
	}
}

// A loopback client is remembered whatever port it listens on next time (Claude Code picks a new
// one every run; ADR-0009 §2).
func TestALoopbackClientIsRememberedOnAnyPort(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	h := e.remember(t, url.Values{"client_id": {loopbackID}, "redirect_uri": {"http://127.0.0.1:53124/callback"}})
	if res := e.authorizeWith(t, url.Values{"client_id": {loopbackID}, "redirect_uri": {"http://127.0.0.1:61000/callback"}}, h); !skipped(res) {
		t.Fatalf("another loopback port: %d, want remembered", res.StatusCode)
	}
}

// Someone else signing in behind a stale hint gets no code: the page is shown for the request, the
// hint is cleared, and nothing is stored for them.
func TestADifferentUserBehindAStaleHintGetsThePageAndNoCode(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	h := e.remember(t, nil)
	grants := len(e.st.GrantIDs())
	e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: fakeidp.NewGUID(), Name: "Mallory"}))
	res := e.authorizeWith(t, nil, h)
	if !skipped(res) {
		t.Fatalf("authorize with the hint: %d, want straight to the IdP", res.StatusCode)
	}
	back := e.finish(t, res)
	body, _ := io.ReadAll(back.Body)
	if back.StatusCode != http.StatusOK || back.Header.Get("Location") != "" || !flowRE.Match(body) {
		t.Fatalf("callback for another user: %d to %q, want the consent page", back.StatusCode, back.Header.Get("Location"))
	}
	// A browser drops a __Host- cookie only for a deletion with the same Secure and Path.
	if c := hintIn(e, back); c == nil || c.MaxAge >= 0 || !c.Secure || c.Path != "/" || !c.HttpOnly {
		t.Fatalf("hint not cleared: %+v", c)
	}
	if len(e.st.GrantIDs()) != grants {
		t.Fatal("a grant was created for the user behind a stale hint")
	}
	if rec := e.oneAuditEvent(t, "consent_remembered", map[string]any{"outcome": "failure", "reason": hintUserMismatch, "client_id": clientID, "user_key": "*"}); rec["client_trust"] != nil {
		t.Fatalf("a failure record carries client_trust: %v", rec)
	}

	// Allow on that page starts a new IdP sign-in (the first is spent) and gives Mallory a code.
	m := flowRE.FindSubmatch(body)
	var binding *http.Cookie
	for _, c := range back.Cookies() {
		if c.Name == e.b.bindingCookie() {
			binding = c
		}
	}
	e.now = e.now.Add(ConsentDelay)
	allow := e.answer(t, consentPage{flow: html.UnescapeString(string(m[1])), binding: binding}, "allow", nil)
	first, _ := url.Parse(res.Header.Get("Location"))
	second, _ := url.Parse(allow.Header.Get("Location"))
	if allow.StatusCode != http.StatusSeeOther || second.Query().Get("state") == "" || second.Query().Get("state") == first.Query().Get("state") {
		t.Fatalf("Allow after the mismatch: %d, IdP state %q (first %q), want a new sign-in", allow.StatusCode, second.Query().Get("state"), first.Query().Get("state"))
	}
	done := e.finish(t, allow)
	if loc, _ := url.Parse(done.Header.Get("Location")); done.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("Mallory's sign-in after Allow: %d to %s", done.StatusCode, loc)
	}
	if n := len(e.auditEvents(t, "consent_remembered")); n != 1 {
		t.Fatalf("%d consent_remembered records, want only the failure", n)
	}
	// The failure names who actually signed in, never the user the hint named.
	mallory, _ := e.st.Grant(context.Background(), lastGrant(e.st))
	if got := e.auditEvents(t, "consent_remembered")[0]["user_key"]; got != mallory.Subject || got == user(e).Subject {
		t.Fatalf("mismatch record user_key = %v, want the signed-in user %s, not the hinted %s", got, mallory.Subject, user(e).Subject)
	}
}

// Revoking the grant (the client's /revoke) forgets the consent: the next sign-in asks again.
func TestRevokingTheGrantForgetsTheConsent(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	h := e.remember(t, url.Values{"scope": {"mcp offline_access"}})
	// Redeem the remembered sign-in's code for tokens, then revoke them.
	res := e.authorizeWith(t, url.Values{"scope": {"mcp offline_access"}}, h)
	back := e.finish(t, res)
	loc, _ := url.Parse(back.Header.Get("Location"))
	tok, body := e.redeem(t, loc.Query().Get("code"), nil)
	if tok.StatusCode != http.StatusOK {
		t.Fatalf("redeem: %d %v", tok.StatusCode, body)
	}
	if r := e.revokeToken(t, body["refresh_token"].(string), clientID); r.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", r.StatusCode)
	}
	if res := e.authorizeWith(t, url.Values{"scope": {"mcp offline_access"}}, h); res.StatusCode != http.StatusOK {
		t.Fatalf("authorize after /revoke: %d, want the consent page", res.StatusCode)
	}
}

// A consent expires 30 days after its Allow even while the hint stays fresh: another client's
// later Allow renewed the hint, not this client's consent.
func TestAConsentExpiresWhileTheHintIsStillFresh(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	e.remember(t, nil) // clientID, day 0
	first, err := e.st.Consent(context.Background(), store.ConsentKey{Issuer: user(e).Issuer, Subject: user(e).Subject, ClientID: clientID,
		Redirect: registration.RedirectKey(clientCB), Resource: resourceID})
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(10 * 24 * time.Hour)
	h := e.remember(t, url.Values{"client_id": {otherClientID}}) // day 10: the hint now lasts to day 40
	e.now = first.ExpiresAt.Add(-1)
	if res := e.authorizeWith(t, nil, h); !skipped(res) {
		t.Fatalf("authorize just before the first consent expires: %d, want remembered", res.StatusCode)
	}
	e.now = first.ExpiresAt
	if res := e.authorizeWith(t, nil, h); res.StatusCode != http.StatusOK {
		t.Fatalf("authorize as the first consent expires: %d, want the consent page", res.StatusCode)
	}
	if res := e.authorizeWith(t, url.Values{"client_id": {otherClientID}}, h); !skipped(res) {
		t.Fatalf("authorize for the client consented on day 10: %d, want remembered", res.StatusCode)
	}
}

// The callback checks again before trusting a remembered consent: an app removed, its redirect or
// trust withdrawn, or the consent forgotten (revoke-user) during the sign-in gets no code, and
// neither does a registry that cannot be read.
func TestARememberedSignInGetsNoCodeUnlessTheCallbackCanConfirmTheClientAndConsent(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(t *testing.T, e *env)
		status int
	}{
		"the client removed":        {func(_ *testing.T, e *env) { e.reg.remove(clientID) }, http.StatusBadRequest},
		"its redirect withdrawn":    {func(_ *testing.T, e *env) { e.reg.reregister(clientID, webCB) }, http.StatusBadRequest},
		"its trust withdrawn":       {func(_ *testing.T, e *env) { e.reg.demote(clientID) }, http.StatusOK},
		"the consent check failing": {func(_ *testing.T, e *env) { e.st.Fail(errStoreDown, "Consent") }, http.StatusOK},
		"the registry down":         {func(_ *testing.T, e *env) { e.reg.fail() }, http.StatusInternalServerError},
		// A replica raised to 89 days answers the callback of a login another, still at 30 days, let skip the page (#727).
		"the grant lifetime raised": {func(t *testing.T, e *env) { e.restartWith(t, 0, 89*24*time.Hour, 89*24*time.Hour) }, http.StatusOK},
		"consent forgotten by revoke-user": {func(t *testing.T, e *env) {
			if _, err := e.st.RevokeSubject(context.Background(), user(e).Subject, e.now.Add(1), e.now); err != nil {
				t.Fatal(err)
			}
		}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil))
			h := e.remember(t, nil)
			grants := len(e.st.GrantIDs())
			res := e.authorizeWith(t, nil, h)
			if !skipped(res) {
				t.Fatal("not remembered before the change")
			}
			tc.change(t, e)
			back := e.finish(t, res)
			if back.StatusCode != tc.status || back.Header.Get("Location") != "" || len(e.st.GrantIDs()) != grants {
				t.Fatalf("callback: %d to %q, %d new grants; want %d, no redirect, no grant", back.StatusCode, back.Header.Get("Location"), len(e.st.GrantIDs())-grants, tc.status)
			}
			if rec := e.oneAuditEvent(t, "consent_remembered", map[string]any{"outcome": "failure", "reason": hintNotRemembered}); rec["client_trust"] != nil {
				t.Fatalf("a failure record carries client_trust: %v", rec)
			}
			e.noAuditEvent(t, "authorization_refused") // consent_remembered records it
		})
	}
}

// Remembering that fails is not a failed sign-in: the code is issued, and no hint is set, so the
// user is simply asked next time.
func TestAFailureToRememberStillIssuesTheCode(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	e.st.Fail(errStoreDown, "RememberConsent")
	c, cb := e.startLogin(t, nil)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	if loc, _ := url.Parse(res.Header.Get("Location")); res.StatusCode != http.StatusFound || loc.Query().Get("code") == "" || hintIn(e, res) != nil {
		t.Fatalf("callback with remembering down: %d to %s, hint %v", res.StatusCode, loc, hintIn(e, res))
	}
}

// In development mode on loopback http the hint cookie drops the __Host- prefix and Secure, like
// the other cookies (ADR-0010 §10), and still works.
func TestAConsentIsRememberedOverPlainHTTPInDevelopmentMode(t *testing.T) {
	e := newEnv(t, withRemember(t, nil), func(c *Config) { c.SecureCookies = false })
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	h := hintIn(e, e.finish(t, e.answer(t, p, "allow", nil)))
	if h == nil || !strings.HasPrefix(h.Name, "byw_hint_") || h.Secure {
		t.Fatalf("hint cookie %+v: want no prefix and not Secure", h)
	}
	if res := e.authorizeWith(t, nil, h); !skipped(res) {
		t.Fatalf("second sign-in in development mode: %d, want remembered", res.StatusCode)
	}
}

// Each answer on the page is counted with the client's trust level.
func TestConsentAnswersAreCounted(t *testing.T) {
	counted := &consentOutcomes{}
	e := newEnv(t, withRemember(t, counted))
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	e.answer(t, p, "deny", nil)
	if got, want := counted.list(), []string{"verified shown", "verified denied"}; !slices.Equal(got, want) {
		t.Fatalf("consent outcomes %v, want %v", got, want)
	}
}

// user is the signed-in user of the first grant: the one a hint names.
func user(e *env) store.Grant {
	g, _ := e.st.Grant(context.Background(), firstGrant(e.st))
	return g
}

// What a remembered consent covers still skips the page: fewer scopes than approved, and prompt
// values other than consent (only prompt=consent forces the page; prompt=none is #126).
func TestARememberedConsentCoversLessAndOtherPrompts(t *testing.T) {
	for name, later := range map[string]url.Values{
		"a subset of the approved scopes": {"scope": {"mcp"}},
		"prompt=login":                    {"scope": {"mcp offline_access"}, "prompt": {"login"}},
		"prompt=select_account":           {"scope": {"mcp offline_access"}, "prompt": {"select_account"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil))
			h := e.remember(t, url.Values{"scope": {"mcp offline_access"}})
			res := e.authorizeWith(t, later, h)
			if !skipped(res) {
				t.Fatalf("authorize: %d, want remembered", res.StatusCode)
			}
			if back := e.finish(t, res); back.StatusCode != http.StatusFound || !strings.Contains(back.Header.Get("Location"), "code=") {
				t.Fatalf("callback: %d to %q, want a code", back.StatusCode, back.Header.Get("Location"))
			}
		})
	}
}

// An IdP that returns no refresh token costs the grant its offline_access, not the user's consent:
// the remembered consent keeps what the user approved, so the next sign-in is still remembered.
func TestAGrantWithoutRefreshKeepsTheApprovedScopesRemembered(t *testing.T) {
	e := newEnv(t, withRemember(t, nil), func(c *Config) { c.IdP = noRefreshToken{c.IdP} })
	as := url.Values{"scope": {"mcp offline_access"}}
	h := e.remember(t, as)
	g := user(e)
	c, err := e.st.Consent(context.Background(), store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject, ClientID: clientID,
		Redirect: registration.RedirectKey(clientCB), Resource: resourceID})
	if err != nil || !slices.Contains(c.Scopes, "offline_access") || slices.Contains(g.Scopes, "offline_access") {
		t.Fatalf("consent %v (%v), grant scopes %v: want offline_access remembered but not granted", c.Scopes, err, g.Scopes)
	}
	if res := e.authorizeWith(t, as, h); !skipped(res) {
		t.Fatalf("the next sign-in asking for offline_access: %d, want remembered", res.StatusCode)
	}
}

// A consent given while the page said "up to 1 hour" (a client without the refresh_token grant) does
// not cover a grant that refreshes once the client registers the grant (#287): the page returns, and
// a silent sign-in is refused with consent_required, rather than a 30-day grant the user never saw.
func TestARememberedOneHourConsentDoesNotCoverARefreshingGrant(t *testing.T) {
	interactive := func(t *testing.T, _ *env, res *http.Response) {
		if res.StatusCode != http.StatusOK {
			t.Fatalf("authorize: %d to %q, want the consent page", res.StatusCode, res.Header.Get("Location"))
		}
	}
	quiet := func(t *testing.T, e *env, res *http.Response) {
		if got := answerOf(t, res); got != refused(e, "consent_required") {
			t.Fatalf("answer %+v, want consent_required", got)
		}
	}
	for _, tc := range []struct {
		name, remembered string // what the client asked for when the user allowed
		extra            url.Values
		check            func(*testing.T, *env, *http.Response)
	}{
		{"interactive", "mcp", nil, interactive},
		{"silent", "mcp", silent(nil), quiet},
		// offline_access asked for, but the page still said "up to 1 hour": not approved either.
		{"interactive, offline_access asked for", "mcp offline_access", nil, interactive},
		{"silent, offline_access asked for", "mcp offline_access", silent(nil), quiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants := new(atomic.Bool)
			e := newEnv(t, withRemember(t, nil), func(c *Config) { c.Clients = refreshGrantWhen{c.Clients, grants} })
			h := e.remember(t, url.Values{"scope": {tc.remembered}}) // the page said "up to 1 hour"
			if h == nil {
				t.Fatal("no hint cookie: the one-hour consent was not remembered")
			}
			grants.Store(true) // the client registers the refresh_token grant
			tc.check(t, e, e.authorizeWith(t, tc.extra, h))
		})
	}
}

// A client that registers the refresh_token grant between the page ("up to 1 hour") and the callback
// gets the grant the page described: no refresh token, and a consent that does not cover a grant
// that refreshes, so the next sign-in shows the page again (#287).
func TestTheGrantFollowsThePageWhenTheClientRegistersTheRefreshGrantBeforeTheCallback(t *testing.T) {
	grants := new(atomic.Bool)
	e := newEnv(t, withRemember(t, nil), func(c *Config) { c.Clients = refreshGrantWhen{c.Clients, grants} })
	ck, cb := e.startLogin(t, url.Values{"scope": {"mcp"}}) // the page says "up to 1 hour"
	grants.Store(true)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{ck})
	if res.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d, want the redirect to the client", res.StatusCode)
	}
	h := hintIn(e, res)
	if h == nil {
		t.Fatal("the callback set no hint cookie: the one-hour consent was not remembered")
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	e.redeemWithoutRefresh(t, loc.Query().Get("code"))
	if r := e.authorizeWith(t, nil, h); r.StatusCode != http.StatusOK {
		t.Fatalf("next authorize: %d to %q, want the consent page", r.StatusCode, r.Header.Get("Location"))
	}
}

// refreshGrantWhen is the registry with the static client registering the refresh_token grant only
// while grants holds.
type refreshGrantWhen struct {
	registration.Registry
	grants *atomic.Bool
}

func (r refreshGrantWhen) Client(ctx context.Context, id string) (registration.Client, error) {
	c, err := r.Registry.Client(ctx, id)
	if err != nil || r.grants.Load() {
		return c, err
	}
	return noRefresh{c}, nil
}

// A sign-in that skipped the page under a one-hour consent, whose client registers the refresh_token
// grant before the callback, gets the page again (the consent no longer covers it), and that page
// still says what the login started with, "up to 1 hour", which is what its grant will last (#287).
func TestThePageShownAgainAfterTheCallbackStatesTheLifetimeTheLoginStartedWith(t *testing.T) {
	grants := new(atomic.Bool)
	e := newEnv(t, withRemember(t, nil), func(c *Config) { c.Clients = refreshGrantWhen{c.Clients, grants} })
	h := e.remember(t, url.Values{"scope": {"mcp"}})
	res := e.authorizeWith(t, nil, h) // the remembered consent covers it: on to the IdP
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("authorize: %d, want the IdP redirect", res.StatusCode)
	}
	grants.Store(true)
	page := e.finish(t, res)
	b, _ := io.ReadAll(page.Body)
	text := visibleText(string(b))
	if page.StatusCode != http.StatusOK || !strings.Contains(text, "up to 1 hour,") {
		t.Fatalf("callback: %d %s, want the consent page saying up to 1 hour", page.StatusCode, text)
	}
}

// A remembered client that never registered the refresh_token grant keeps its one-hour consent: the
// page is skipped, the callback issues a code, and the grant gets no refresh token; a silent sign-in
// goes on to the IdP (#287).
func TestARememberedClientWithoutTheRefreshGrantKeepsItsOneHourConsent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra url.Values
	}{{"interactive", nil}, {"silent", silent(nil)}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil), withoutRefreshGrant)
			h := e.remember(t, url.Values{"scope": {"mcp"}})
			e.fake.Set(fakeidp.WithSilentSession()) // the IdP still has the user's session
			res := e.authorizeWith(t, tc.extra, h)
			if !skipped(res) {
				t.Fatalf("authorize: %d to %q, want the IdP without the page", res.StatusCode, res.Header.Get("Location"))
			}
			back := e.finish(t, res)
			loc, _ := url.Parse(back.Header.Get("Location"))
			if back.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
				t.Fatalf("callback: %d to %q, want the redirect with a code", back.StatusCode, back.Header.Get("Location"))
			}
			e.redeemWithoutRefresh(t, loc.Query().Get("code"))
		})
	}
}

// A client that drops the refresh_token grant between the page ("up to 30 days") and the callback
// gets a grant without refresh, even if it registers the grant again before redeeming the code: the
// callback grants refresh only to a client that still registers it (#287).
func TestTheCallbackGrantsRefreshOnlyToAClientThatStillRegistersIt(t *testing.T) {
	grants := new(atomic.Bool)
	grants.Store(true)
	e := newEnv(t, func(c *Config) { c.Clients = refreshGrantWhen{c.Clients, grants} })
	ck, cb := e.startLogin(t, url.Values{"scope": {"mcp"}}) // the page says "up to 30 days"
	grants.Store(false)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{ck})
	if res.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d, want the redirect to the client", res.StatusCode)
	}
	grants.Store(true)
	loc, _ := url.Parse(res.Header.Get("Location"))
	e.redeemWithoutRefresh(t, loc.Query().Get("code"))
}

// A consent remembered before #287's rule may hold offline_access approved on a page that said "up
// to 1 hour" (a client that asked for it without the refresh_token grant). It does not cover a grant
// that refreshes: the page returns, or consent_required for prompt=none. The same consent written
// under the rule does (#363). Written before #727, it recorded no lifetime and reads as 720 h: it
// covers the default grant lifetime and any shorter one, so an operator who never changes the
// setting sees no new pages, and not a longer one.
func TestALegacyConsentsOfflineAccessDoesNotCoverARefreshingGrant(t *testing.T) {
	shown := func(t *testing.T, _ *env, res *http.Response) {
		if res.StatusCode != http.StatusOK {
			t.Fatalf("authorize: %d to %q, want the consent page", res.StatusCode, res.Header.Get("Location"))
		}
	}
	covered := func(t *testing.T, _ *env, res *http.Response) {
		if !skipped(res) {
			t.Fatalf("authorize: %d to %q, want the IdP without the page", res.StatusCode, res.Header.Get("Location"))
		}
	}
	for _, tc := range []struct {
		name   string
		marked bool
		grant  time.Duration // the grant lifetime configured; 0 keeps the default, 30 days
		extra  url.Values
		want   func(*testing.T, *env, *http.Response)
	}{
		{"legacy, interactive", false, 0, nil, shown},
		{"legacy, silent", false, 0, silent(nil), func(t *testing.T, e *env, res *http.Response) {
			if got := answerOf(t, res); got != refused(e, "consent_required") {
				t.Fatalf("answer %+v, want consent_required", got)
			}
		}},
		{"written under the rule", true, 0, nil, covered},
		{"written under the rule, grant lowered to 7 days", true, 7 * 24 * time.Hour, nil, covered},
		{"written under the rule, grant raised by a minute", true, 30*24*time.Hour + time.Minute, nil, shown},
		{"written under the rule, grant raised to 89 days", true, 89 * 24 * time.Hour, nil, shown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, withRemember(t, nil), withLifetimesOf(0, tc.grant, tc.grant))
			h := e.remember(t, url.Values{"scope": {"mcp"}})
			if h == nil {
				t.Fatal("no hint cookie")
			}
			g := user(e)
			if err := e.st.RememberConsent(context.Background(), store.Consent{Key: store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject,
				ClientID: clientID, Redirect: registration.RedirectKey(clientCB), Resource: resourceID}, Scopes: []string{"mcp", "offline_access"},
				RecordsLifetime: tc.marked, ApprovedAt: e.now, ExpiresAt: e.now.Add(ConsentLifetime)}); err != nil {
				t.Fatal(err)
			}
			tc.want(t, e, e.authorizeWith(t, tc.extra, h))
		})
	}
}

// A legacy consent still covers what its offline_access does not decide: for a client without the
// refresh_token grant (a one-hour grant) the page stays skipped, so the upgrade re-asks only where a
// grant would refresh (#363).
func TestALegacyConsentStillCoversAClientThatDoesNotRefresh(t *testing.T) {
	e := newEnv(t, withRemember(t, nil), withoutRefreshGrant)
	h := e.remember(t, url.Values{"scope": {"mcp"}})
	if h == nil {
		t.Fatal("no hint cookie")
	}
	g := user(e)
	if err := e.st.RememberConsent(context.Background(), store.Consent{Key: store.ConsentKey{Issuer: g.Issuer, Subject: g.Subject,
		ClientID: clientID, Redirect: registration.RedirectKey(clientCB), Resource: resourceID}, Scopes: []string{"mcp", "offline_access"},
		ApprovedAt: e.now, ExpiresAt: e.now.Add(ConsentLifetime)}); err != nil {
		t.Fatal(err)
	}
	if res := e.authorizeWith(t, nil, h); !skipped(res) {
		t.Fatalf("authorize: %d to %q, want the IdP without the page", res.StatusCode, res.Header.Get("Location"))
	}
}

// A remembered consent covers no longer lifetime than its page showed (#727). After the operator
// raises the lifetime the page would show (the grant's, or one access token's for a client without
// the refresh_token grant), the page returns, or consent_required for prompt=none; an Allow on it is
// remembered for the new lifetime. Lowering the lifetime keeps the consent.
func TestARememberedConsentCoversNoLongerLifetimeThanItsPageShowed(t *testing.T) {
	grant := func(d time.Duration) [3]time.Duration { return [3]time.Duration{0, d, d} }
	access := func(d time.Duration) [3]time.Duration { return [3]time.Duration{d, 0, 0} }
	for _, tc := range []struct {
		name          string
		opts          []func(*Config)  // the broker the user allowed on
		after         [3]time.Duration // the operator's restart with new lifetimes, before the next sign-in
		silent, shown bool
	}{
		{"grant raised", nil, grant(89 * 24 * time.Hour), false, true},
		{"grant raised, silent", nil, grant(89 * 24 * time.Hour), true, true},
		{"grant raised by a minute", nil, grant(30*24*time.Hour + time.Minute), false, true},
		{"grant lowered", nil, grant(7 * 24 * time.Hour), false, false},
		{"grant unchanged, silent", nil, grant(30 * 24 * time.Hour), true, false},
		{"access raised", []func(*Config){withoutRefreshGrant, withLifetimesOf(30*time.Minute, 0, 0)}, access(time.Hour), false, true},
		{"access raised, silent", []func(*Config){withoutRefreshGrant, withLifetimesOf(30*time.Minute, 0, 0)}, access(time.Hour), true, true},
		{"access lowered", []func(*Config){withoutRefreshGrant, withLifetimesOf(30*time.Minute, 0, 0)}, access(5 * time.Minute), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, append([]func(*Config){withRemember(t, nil)}, tc.opts...)...)
			h := e.remember(t, url.Values{"scope": {"mcp"}})
			if h == nil {
				t.Fatal("no hint cookie")
			}
			e.restartWith(t, tc.after[0], tc.after[1], tc.after[2])
			var extra url.Values
			if tc.silent {
				extra = silent(nil)
			}
			res := e.authorizeWith(t, extra, h)
			switch {
			case !tc.shown && !skipped(res):
				t.Fatalf("authorize: %d to %q, want the IdP without the page", res.StatusCode, res.Header.Get("Location"))
			case tc.shown && tc.silent:
				if got := answerOf(t, res); got != refused(e, "consent_required") {
					t.Fatalf("answer %+v, want consent_required", got)
				}
			case tc.shown && res.StatusCode != http.StatusOK:
				t.Fatalf("authorize: %d to %q, want the consent page", res.StatusCode, res.Header.Get("Location"))
			case tc.shown: // Allow on the page shown again: remembered for the new lifetime
				if h = e.remember(t, url.Values{"scope": {"mcp"}}); h == nil {
					t.Fatal("no hint cookie after the second Allow")
				}
				if res := e.authorizeWith(t, nil, h); !skipped(res) {
					t.Fatalf("after the second Allow: %d to %q, want the IdP without the page", res.StatusCode, res.Header.Get("Location"))
				}
			}
		})
	}
}

// jar is a browser's cookies for byward, in the order it stores them, which is the order it sends
// them in (RFC 6265 §5.4): a Set-Cookie of a new name goes last, one of a held name replaces it in
// place, and one with a negative Max-Age deletes it.
type jar []*http.Cookie

func (j jar) apply(res *http.Response) jar {
	for _, c := range res.Cookies() {
		i := slices.IndexFunc(j, func(h *http.Cookie) bool { return h.Name == c.Name })
		switch {
		case c.MaxAge < 0 && i >= 0:
			j = slices.Delete(j, i, i+1)
		case c.MaxAge < 0:
		case i >= 0:
			j[i] = c
		default:
			j = append(j, c)
		}
	}
	return j
}

func (j jar) logins() []string {
	var names []string
	for _, c := range j {
		if strings.Contains(c.Name, "byw_login_") {
			names = append(names, c.Name)
		}
	}
	return names
}

// The caps are the numbers security-posture.md gives: the other tests read the constants, so a changed
// value would pass them while the docs go stale.
// maxLogins login cookies, each under a browser's 4096 bytes, stay far below the server's 64 KiB of
// headers; about 16 of them would reach it.
func TestTheGrantAndLoginCapsAreTheDocumentedOnes(t *testing.T) {
	b, err := os.ReadFile("../../docs/security-posture.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{
		fmt.Sprintf("at most %d live redeemed sign-in grants and %d unredeemed ones", MaxGrantsPerSubject, MaxPendingGrantsPerSubject),
		fmt.Sprintf("at most %d login cookies", maxLogins),
	} {
		if !strings.Contains(strings.Join(strings.Fields(string(b)), " "), claim) {
			t.Errorf("security-posture.md does not state the cap %q: update it with the constant", claim)
		}
	}
}

// Sign-ins a browser starts and abandons, as a third-party page can make it start them (#1179),
// never leave it more than maxLogins login cookies: each /authorize expires the oldest beyond the
// newest maxLogins-1, so the browser's Cookie header stays far below the server's limit. The newest
// sign-in and the oldest one kept still complete; one whose cookie went does not.
func TestAbandonedSignInsLeaveTheBrowserAtMostMaxLoginsLoginCookies(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	h := e.remember(t, nil)
	if h == nil {
		t.Fatal("no hint cookie")
	}
	browser := jar{h}
	var names []string     // each sign-in's login cookie, oldest first
	var callbacks []string // and the IdP's redirect back to byward
	for i := range 3 * maxLogins {
		res := e.do(t, "GET", "/authorize?"+authorizeQuery(nil).Encode(), nil, browser)
		if !skipped(res) {
			t.Fatalf("sign-in %d: %d %s, want straight to the IdP", i, res.StatusCode, res.Header.Get("Location"))
		}
		browser = browser.apply(res)
		login, cb := e.toCallback(t, res)
		names, callbacks = append(names, login.Name), append(callbacks, "/callback/entra?"+cb.RawQuery)
		if n := len(browser.logins()); n > maxLogins {
			t.Fatalf("after sign-in %d the browser holds %d login cookies, want at most %d", i, n, maxLogins)
		}
	}
	if got, want := browser.logins(), names[len(names)-maxLogins:]; !slices.Equal(got, want) {
		t.Fatalf("the browser holds the login cookies %v, want the newest %d %v", got, maxLogins, want)
	}
	for _, c := range []struct {
		name     string
		i        int
		complete bool
	}{
		{"the newest", len(names) - 1, true},
		{"the oldest kept", len(names) - maxLogins, true},
		{"the newest expired", len(names) - maxLogins - 1, false},
	} {
		res := e.do(t, "GET", callbacks[c.i], nil, browser)
		if got := res.StatusCode == http.StatusFound && strings.Contains(res.Header.Get("Location"), "code="); got != c.complete {
			t.Fatalf("%s sign-in: %d %s; completes %v, want %v", c.name, res.StatusCode, res.Header.Get("Location"), got, c.complete)
		}
		browser = browser.apply(res)
	}
}

// An Allow that revoke-user overtakes, after its grant was stored and before its consent was, is not
// remembered (#1319; storetest ARetainedCutOffRefusesEarlierConsents).
func TestAnAllowThatRevokeUserOvertakesIsNotRemembered(t *testing.T) {
	e := newEnv(t, withRemember(t, nil))
	var once sync.Once
	e.st.AfterCall("PutCode", func(context.Context) {
		once.Do(func() {
			cut := e.now.Add(time.Second)
			if _, err := e.st.Store.RevokeSubject(t.Context(), user(e).Subject, cut, cut); err != nil {
				t.Error(err)
			}
		})
	})
	if h := e.remember(t, nil); h != nil {
		t.Fatal("the hint cookie was set for an Allow from before the cut-off")
	}
	e.now = e.now.Add(time.Minute)
	h := e.remember(t, nil) // a later Allow is remembered as usual
	if h == nil || !skipped(e.authorizeWith(t, nil, h)) {
		t.Fatal("an Allow from after the cut-off was not remembered")
	}
}
