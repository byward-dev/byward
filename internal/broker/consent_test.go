package broker

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
)

var tagRE = regexp.MustCompile(`<[^>]*>`)

// visibleText is the page's text as a reader sees it: tags stripped, entities decoded, spaces
// collapsed.
func visibleText(body string) string {
	body = strings.NewReplacer("<bdi>", "", "</bdi>", "").Replace(body) // it stands within a word, as in “<bdi>App</bdi>”
	return strings.Join(strings.Fields(html.UnescapeString(tagRE.ReplaceAllString(body, " "))), " ")
}

// consentEvents names the audit event of each answer.
var consentEvents = map[string]string{"allow": "consent_granted", "deny": "consent_denied"}

// consentProceeds is each recorded answer's response: Allow goes on to the IdP (303), Deny back to
// the client with access_denied (302).
var consentProceeds = map[string]int{"allow": http.StatusSeeOther, "deny": http.StatusFound}

// consentAudit is the one consent record named event, for clientID (verified).
func (e *env) consentAudit(t *testing.T, event, outcome string) {
	t.Helper()
	e.oneAuditEvent(t, event, map[string]any{"outcome": outcome, "client_id": clientID, "client_trust": "verified"})
}

func TestAuthorizeShowsTheConsentPageBeforeTheIdP(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	text := visibleText(p.body)
	for _, want := range []string{
		"Test app wants to use mcp.example.com as you",
		"App Test app Trust Trusted by your operator",
		"an app on this computer",
		"Only allow this if you just started connecting from an app on this computer.",
		"If you allow, you'll sign in with Microsoft Entra next.",
		"Requested permissions: mcp openid profile email offline_access",
		// Without operator wording the page claims the broadest access, never less.
		"It will be able to Use mcp.example.com as you, with everything you can do there.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("consent page lacks %q in %q", want, text)
		}
	}
	if strings.Contains(text, "Run by") {
		t.Error("the page names an operator although none is configured")
	}
	if !strings.Contains(p.body, StylesheetPath) {
		t.Error("consent page does not link the stylesheet")
	}
	// The reference on the page finds the request in the logs (ADR-0021 §2).
	if p.requestID == "" || !strings.Contains(text, "Reference: "+p.requestID) {
		t.Errorf("consent page does not show its request ID %q: %s", p.requestID, text)
	}
	e.consentAudit(t, "consent_shown", "success")
	e.oneAuditEvent(t, "consent_shown", map[string]any{"request_id": p.requestID})
	if len(e.idpOps) != 0 {
		t.Fatalf("IdP contacted before Allow: %v", e.idpOps)
	}
}

// The page states how long access lasts: the grant's lifetime for a client that registered the
// refresh_token grant, which gets refresh tokens with or without offline_access (#287), otherwise
// one access token's (a client without the grant: TestRefreshNeedsTheRefreshTokenGrant).
func TestConsentPageLifetimeFollowsWhatTheGrantWillLast(t *testing.T) {
	days := "up to 30 days" // the default; configured ones: TestTheConsentPageShowsTheConfiguredLifetime
	for _, scope := range []string{"mcp offline_access", "mcp"} {
		t.Run(scope, func(t *testing.T) {
			text := visibleText(newEnv(t).showConsent(t, url.Values{"scope": {scope}}).body)
			if !strings.Contains(text, days+",") {
				t.Fatalf("consent page lacks %q: %s", days, text)
			}
		})
	}
}

func TestConsentBindsThePageToTheBrowserWithAHostOnlyCookie(t *testing.T) {
	c := newEnv(t).showConsent(t, nil).binding
	// A browser drops a __Host- cookie that carries a Domain.
	if !strings.HasPrefix(c.Name, "__Host-byw_consent_") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" ||
		c.Domain != "" || c.MaxAge != 600 /* the consent state's 10 min: docs/quality-lenses.md, ADR-0010 */ {
		t.Fatalf("binding cookie %+v: want __Host- prefix, HttpOnly, Secure, SameSite=Lax, Path=/, lasting the flow's lifetime", c)
	}
}

// Browsers send cookies regardless of port, so two proxies on one host must not accept each
// other's binding cookie.
func TestAProxyOnAnotherPortOfTheSameHostIgnoresThisOnesBindingCookie(t *testing.T) {
	a := newEnv(t)
	b := newEnv(t, func(c *Config) { c.Issuer, c.Origin = issuer+":8443", issuer+":8443" })
	fromA := a.showConsent(t, nil).binding
	res := b.do(t, "GET", "/authorize?"+authorizeQuery(nil).Encode(), nil, []*http.Cookie{fromA})
	body, _ := io.ReadAll(res.Body)
	got := res.Cookies()
	if len(got) != 1 || got[0].Name == fromA.Name {
		t.Fatalf("proxy on :8443 set %v; want its own binding cookie, not %s", got, fromA.Name)
	}
	b.now = b.now.Add(ConsentDelay)
	ans := b.answer(t, consentPage{flow: flowOf(t, string(body)), binding: fromA}, "allow", http.Header{"Origin": {issuer + ":8443"}})
	if title := pageTitle(t, ans); ans.StatusCode != http.StatusForbidden || title != "This consent page was opened in another browser." {
		t.Fatalf("answer with the other proxy's cookie: %d %q", ans.StatusCode, title)
	}
}

// Development mode on loopback http (ADR-0010 §10): Safari drops Secure cookies over http, so
// neither the binding nor the login cookie is Secure or __Host-.
func TestDevelopmentModeCookiesWorkOverLoopbackHTTP(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.SecureCookies = false })
	p := e.showConsent(t, nil)
	if c := p.binding; !strings.HasPrefix(c.Name, "byw_consent_") || c.Secure {
		t.Fatalf("binding cookie %+v: want no prefix and not Secure", c)
	}
	e.now = e.now.Add(ConsentDelay)
	res := e.answer(t, p, "allow", nil)
	if got := res.Cookies(); res.StatusCode != http.StatusSeeOther || len(got) != 1 || !strings.HasPrefix(got[0].Name, "byw_login_") || got[0].Secure {
		t.Fatalf("allow: %d, cookies %+v", res.StatusCode, got)
	}
}

// Every HTML page the broker serves, consent or error, is locked down the same way and styled.
func TestBrokerPagesCannotRunScriptsBeFramedOrCachedAndAreStyled(t *testing.T) {
	for _, c := range []struct {
		name, query string
		status      int
	}{
		{"consent page", authorizeQuery(nil).Encode(), http.StatusOK},
		{"error page", authorizeQuery(url.Values{"client_id": {"nobody"}}).Encode(), http.StatusBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := newEnv(t).do(t, "GET", "/authorize?"+c.query, nil, nil)
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != c.status || !strings.Contains(string(body), StylesheetPath) {
				t.Fatalf("%d, want %d with the stylesheet linked", res.StatusCode, c.status)
			}
			want := map[string]string{
				"Content-Security-Policy": "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'self'; img-src 'self'",
				"X-Frame-Options":         "DENY",
				"Cache-Control":           "no-store",
				"Referrer-Policy":         "same-origin", // no-referrer makes browsers post Origin: null
				"X-Content-Type-Options":  "nosniff",
			}
			for k, v := range want {
				if res.Header.Get(k) != v {
					t.Errorf("%s = %q, want %q", k, res.Header.Get(k), v)
				}
			}
		})
	}
}

func TestConsentPageKeepsItsLinkToTheOpeningApp(t *testing.T) {
	res := newEnv(t).do(t, "GET", "/authorize?"+authorizeQuery(nil).Encode(), nil, nil)
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusOK || !flowRE.Match(body) {
		t.Fatalf("authorize did not show the consent page: %d", res.StatusCode)
	}
	if res.Header.Get("Cross-Origin-Opener-Policy") != "" {
		t.Error("COOP set: it would cut the page off from the app that opened it (ADR-0010 §6)")
	}
}

func TestAnHTTPSAppIsNamedByItsHostWithoutTheLoopbackWarning(t *testing.T) {
	text := visibleText(newEnv(t).showConsent(t, url.Values{"client_id": {webClientID}, "redirect_uri": {webCB}}).body)
	if !strings.Contains(text, "Returns to app.example.org") || strings.Contains(text, "Only allow this if") {
		t.Fatalf("https app page: %s", text)
	}
}

func TestTheReturnDestinationIsShownReadablyAndLoopbackIsFlagged(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		loopback       bool
	}{
		{"an https redirect names its host", "https://app.example.org/cb?x=1", "app.example.org", false},
		{"an IPv4 loopback redirect is an app on this computer", "http://127.0.0.1:43210/callback", "an app on this computer", true},
		{"an IPv6 loopback redirect is an app on this computer", "http://[::1]:1/cb", "an app on this computer", true},
		{"an unparseable redirect is shown as sent", "://bad", "://bad", false},
		{"a Unicode host is shown beside its punycode", "https://bücher.example/cb", "bücher.example (xn--bcher-kva.example)", false},
		{"a punycode host is shown beside its Unicode", "https://xn--bcher-kva.example/cb", "bücher.example (xn--bcher-kva.example)", false},
		{"a full-width dot shows the real host", "https://app.example.org\u3002evil.com/cb", "app.example.org\u3002evil.com (app.example.org.evil.com)", false},
		{"an empty punycode label is not a valid address", "https://xn--.example/cb", "xn--.example (not a valid address)", false},
		{"an invisible character alone shows the host once", "https://a\u00adb.example/cb", "ab.example", false},
		{"a zero-width joiner the browser refuses is not a valid address", "https://a\u200db.com/cb", "ab.com (not a valid address)", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, loopback := returnsTo(c.in); got != c.want || loopback != c.loopback {
				t.Fatalf("returnsTo(%q) = %q, %v; want %q, %v", c.in, got, loopback, c.want, c.loopback)
			}
		})
	}
}

func TestConsentPageUsesOperatorWording(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Resources[0].UpstreamName, c.Resources[0].ScopeText, c.OperatorName = "Team\u202e dashboards", "Read and query your team's dashboards.", "Contoso IT"
	})
	body := e.showConsent(t, nil).body
	if strings.Contains(body, "\u202e") {
		t.Error("a bidi override in the upstream name reached the page")
	}
	text := visibleText(body)
	for _, want := range []string{"Test app wants to use Team dashboards as you", "Read and query your team's dashboards.", "Run by Contoso IT."} {
		if !strings.Contains(text, want) {
			t.Errorf("consent page lacks %q in %q", want, text)
		}
	}
}

// The user must always see which upstream the app will act on.
func TestAnInvisibleUpstreamNameFallsBackToThePublicHost(t *testing.T) {
	text := visibleText(newEnv(t, func(c *Config) { c.Resources[0].UpstreamName = "\u200b\u202e " }).showConsent(t, nil).body)
	for _, want := range []string{"wants to use mcp.example.com as you", "Use mcp.example.com as you"} {
		if !strings.Contains(text, want) {
			t.Errorf("consent page lacks %q: %s", want, text)
		}
	}
}

// A client whose registered name shows as nothing is named on the consent page by its client ID, so
// the user always sees which app asks (#739): a name of default-ignorable characters only, which
// strconv.IsPrint accepts, falls back as a name of format characters does. The ID is the client's own word
// too (a CIMD client chose the URL), so the page says so (#1309).
func TestAClientWhoseNameShowsAsNothingIsNamedByItsClientID(t *testing.T) {
	for _, name := range []string{"\u3164", "\u034f\ufe0f \u3164", "\u200b"} {
		e := newEnv(t)
		e.reg.rename(clientID, name)
		text := visibleText(e.showConsent(t, nil).body)
		if !strings.Contains(text, "An app calling itself “"+clientID+"” wants to use ") ||
			!strings.Contains(text, "App “"+clientID+"” (the name it gives itself) Trust Not verified") {
			t.Errorf("%q: the page does not name the client by its ID: %s", name, text)
		}
		if strings.ContainsAny(text, "\u3164\u034f\ufe0f\u200b") {
			t.Errorf("%q: the name reached the page: %s", name, text)
		}
	}
}

func TestClientNamesAreSanitisedForDisplay(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"a plain name is shown unchanged", "Claude Code", "Claude Code"},
		{"control characters go", "Evil\x00\x1b[31m app", "Evil[31m app"},
		{"bidi overrides go", "abc\u202egnp.exe", "abcgnp.exe"},
		{"whitespace collapses", "  a \t\n b  ", "a b"},
		{"a name of only invisible characters falls back", "\u200b", "fallback"},
		{"a name of only a Hangul filler falls back", "\u3164", "fallback"}, // default-ignorable, printable to strconv (#739)
		{"a name of only variation selectors falls back", "\ufe0f\U000e0100", "fallback"},
		{"a grapheme joiner padding a real name goes", "Cla\u034fude Code\u034f", "Claude Code"},
		{"a Braille blank is a space", "a\u2800\u2800b", "a b"}, // shows as blank, printable to strconv and no White_Space (#1309)
		{"a name of only characters that show as blank falls back", "\u2800 \U0001D159\u00a0", "fallback"},
		{"an object replacement character is a space", "a\ufffcb", "a b"},
		{"a name of only combining marks falls back", "\u0301 \u0336\u20dd", "fallback"},
		{"more than four marks on a character go", "a" + strings.Repeat("\u0316", 9) + "b\u0301", "a" + strings.Repeat("\u0316", 4) + "b\u0301"},
		{"a mark that goes does not start the count again", "a\u0316\u0316\u200b\u0316\u0316\u200b\u0316", "a\u0316\u0316\u0316\u0316"},
		{"enclosing marks count too", "a" + strings.Repeat("\u20dd", 9), "a" + strings.Repeat("\u20dd", 4)},
		{"a spacing mark does not start the count again", "\u0915\u0316\u0316\u0316\u0316\u0903\u0316", "\u0915\u0316\u0316\u0316\u0316\u0903"},
		{"a Burmese syllable keeps its marks", "\u1019\u103c\u103d\u103e\u1031\u102c\u1037\u103a", "\u1019\u103c\u103d\u103e\u1031\u102c\u1037\u103a"},
		{"an empty name falls back", "", "fallback"},
		{"80 characters at most", strings.Repeat("x", 100), strings.Repeat("x", 79) + "…"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := displayName(c.in, "fallback"); got != c.want {
				t.Fatalf("displayName(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestAnUnverifiedAppShowsItsCleanedNameLabelledNotVerified(t *testing.T) {
	body := newEnv(t).showConsent(t, url.Values{"client_id": {unverifiedID}}).body
	if strings.ContainsAny(body, "\u202e\x1b") {
		t.Fatal("control or bidi characters from the client name reached the page")
	}
	if text := visibleText(body); !strings.Contains(text, "App “Free Tools[0m Helper” (the name it gives itself) Trust Not verified") {
		t.Fatalf("unverified app page: %s", text)
	}
}

// A client nobody vouches for can call itself anything, a name that seems to close its quotation marks
// included, so wherever the name stands the page first says in words that it is the app's own, and the trust
// label has a line of its own (#1309).
func TestAClientsNameCannotImitateATrustLabel(t *testing.T) {
	for quote, shown := range map[string]string{"": "", `"`: "'", "”": "'", "“": "'", "＂": "'", "″": "'", "❞": "'", "״": "'", "''": "'", "’’": "'", "’”": "'", `""`: "'",
		"\u055a\u055a": "\u055a\u055a", "\u02ca\u02ca": "\u02ca\u02ca", "\u02f6": "\u02f6"} { // no list has every lookalike
		e := newEnv(t)
		e.reg.rename(unverifiedID, "Claude"+quote+" Trust Trusted by your operator")
		text := visibleText(e.showConsent(t, url.Values{"client_id": {unverifiedID}}).body)
		name := "“Claude" + shown + " Trust Trusted by your operator”"
		for _, want := range []string{
			"Allow an app calling itself " + name + " to use mcp.example.com?", // the title
			"An app calling itself " + name + " wants to use mcp.example.com as you",
			"App " + name + " (the name it gives itself) Trust Not verified Returns to",
			"I want to allow the app calling itself " + name + " to use mcp.example.com as me",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("with %q in the name, the page says %s\nwant %q in it", quote, text, want)
			}
		}
		if n := strings.Count(text, name); n != 4 {
			t.Errorf("the name stands %d times, want only the 4 above: %s", n, text)
		}
	}
}

// Only a client the operator vouches for has its name shown as a fact; a single quotation mark in a name stays.
func TestOnlyAVouchedClientsNameStandsWithoutQuotationMarks(t *testing.T) {
	for trust, wantOwn := range map[registration.TrustLevel]bool{registration.Verified: false, registration.Domain: true, registration.NotVerified: true} {
		if name, own := ownName(staticClient{name: "O’Brien's App", trust: trust}); own != wantOwn || name != "O’Brien's App" {
			t.Errorf("a client of trust %q is shown as %q, its own word: %v; want %v", trust, name, own, wantOwn)
		}
		if name, own := ownName(staticClient{id: "https://app.example/client.json", name: "\u3164", trust: trust}); own != wantOwn || name != "https://app.example/client.json" {
			t.Errorf("a client of trust %q without a name is shown as %q, its own word: %v; want its ID and %v", trust, name, own, wantOwn)
		}
	}
}

func TestAVouchedClientsPageDoesNotCallTheNameTheAppsOwnWord(t *testing.T) {
	if body := newEnv(t).showConsent(t, nil).body; strings.Contains(body, "calling itself") {
		t.Errorf("the page of an app the operator vouches for says that it calls itself so: %s", body)
	}
}

// A name in a right-to-left script is isolated wherever the page shows it, so it reorders neither its
// quotation marks nor the text after it (#1309). The title holds no elements.
func TestAClientsNameIsIsolatedOnTheConsentPage(t *testing.T) {
	const name = "מקבץ כלים (מאושר)"
	e := newEnv(t)
	e.reg.rename(unverifiedID, name)
	body := e.showConsent(t, url.Values{"client_id": {unverifiedID}}).body
	if all, isolated := strings.Count(body, name), strings.Count(body, "“<bdi>"+name+"</bdi>”"); all != 4 || isolated != 3 {
		t.Errorf("the name stands %d times, %d of them isolated in quotation marks; want 4 and 3: %s", all, isolated, body)
	}
}

func TestEachTrustLevelHasAPlainLabelAndUnknownIsNotVerified(t *testing.T) {
	for level, want := range map[registration.TrustLevel]string{
		registration.Verified: "Trusted by your operator", registration.Domain: "Identified by its web address",
		registration.NotVerified: "Not verified", "": "Not verified",
	} {
		if got := trustLabel(level); got != want {
			t.Errorf("trustLabel(%q) = %q, want %q", level, got, want)
		}
	}
}

// Deny needs no delay, and no confirmation box ticked: the clock is not advanced, and the form has
// no confirm field (#1178).
func TestDenyReturnsAccessDeniedToTheClientAtOnce(t *testing.T) {
	e := newEnv(t)
	res := e.answer(t, e.showConsent(t, nil), "deny", nil)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("deny: %d", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), clientCB+"?") || q.Get("error") != "access_denied" || q.Get("state") != "client-state" || q.Get("iss") != issuer {
		t.Fatalf("deny redirected to %s", loc)
	}
	if len(res.Cookies()) != 0 {
		t.Fatalf("deny set cookies: %v", res.Cookies())
	}
	e.consentAudit(t, "consent_denied", "failure")
	e.noAuditEvent(t, "authorization_refused") // the user's answer, not a refusal
	if len(e.idpOps) != 0 {
		t.Fatalf("IdP contacted on Deny: %v", e.idpOps)
	}
}

func TestAllowWithinTheDelayShowsThePageAgain(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay - time.Millisecond)
	res := e.answer(t, p, "allow", nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !strings.Contains(visibleText(string(body)), "Take a moment to check the details") || len(res.Cookies()) != 0 {
		t.Fatalf("early allow: %d, cookies %v, %s", res.StatusCode, res.Cookies(), body)
	}
	e.noAuditEvent(t, "consent_granted") // a postponed click is not a decision
	again := consentPage{flow: flowOf(t, string(body)), binding: p.binding}
	e.now = e.now.Add(time.Millisecond)
	if res := e.answer(t, again, "allow", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("allow from the page shown again, 1 s after the first showing: %d (the delay restarted?)", res.StatusCode)
	}
}

// A click that lands on Allow too early is not an answer: the user can still Deny.
func TestAnEarlyAllowDoesNotStopTheUserFromDenying(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay - time.Millisecond)
	body, _ := io.ReadAll(e.answer(t, p, "allow", nil).Body)
	again := consentPage{flow: flowOf(t, string(body)), binding: p.binding}
	res := e.answer(t, again, "deny", nil)
	if loc, _ := url.Parse(res.Header.Get("Location")); res.StatusCode != http.StatusFound || loc.Query().Get("error") != "access_denied" {
		t.Fatalf("deny after an early allow: %d %s", res.StatusCode, loc)
	}
}

// #1178: Allow needs the page's confirmation box ticked, a second interaction away from Allow, so a
// click that lands on Allow alone (the second half of a double click whose first half closed a page
// over it) allows nothing, however long after the page was shown. The page is shown again with the
// box unticked, and the user can still tick it and allow.
func TestAnAllowWithoutTheConfirmationShowsThePageAgainHoweverLateItComes(t *testing.T) {
	unticked := regexp.MustCompile(`<input type="checkbox" name="confirm" value="yes" required>`)
	for _, tc := range []struct {
		name    string
		confirm []string // the confirm field as posted; nil: not posted, as a browser sends an unticked box
		after   time.Duration
		inQuery bool // confirm in the URL's query, not the posted form
	}{
		{"box not ticked, at once", nil, 0, false}, // the double click's timing: unconfirmed, not too soon
		{"box not ticked, at the end of the delay", nil, ConsentDelay, false},
		{"box not ticked, as the page expires", nil, FlowLifetime - time.Second, false},
		{"an empty value", []string{""}, ConsentDelay, false},
		{"another value", []string{"on"}, ConsentDelay, false},
		{"the value in capitals", []string{"YES"}, ConsentDelay, false},
		{"ticked in the query only", []string{"yes"}, ConsentDelay, true}, // the box is a form field
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.showConsent(t, nil)
			e.now = e.now.Add(tc.after)
			form := url.Values{"flow": {p.flow}, "action": {"allow"}}
			if tc.confirm != nil && !tc.inQuery {
				form["confirm"] = tc.confirm
			}
			req := e.formAnswer(p, form, nil)
			if tc.inQuery {
				req.URL.RawQuery = url.Values{"confirm": tc.confirm}.Encode()
			}
			res := e.send(t, req)
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusOK || !strings.Contains(visibleText(string(body)), "To allow, first tick the box") || len(res.Cookies()) != 0 || res.Header.Get("Location") != "" {
				t.Fatalf("allow without the confirmation: %d, cookies %v, Location %q, %s", res.StatusCode, res.Cookies(), res.Header.Get("Location"), body)
			}
			if !unticked.Match(body) || !strings.Contains(string(body), `<form method="post" action="/consent" autocomplete="off">`) {
				t.Fatalf("the page shown again has no unticked confirmation box in a form that restores none: %s", body)
			}
			if len(e.idpOps) != 0 {
				t.Fatalf("IdP contacted on an unconfirmed Allow: %v", e.idpOps)
			}
			e.noAuditEvent(t, "consent_granted") // no decision
			e.oneAuditEvent(t, "authorization_refused", map[string]any{"reason": "unconfirmed", "client_id": clientID})
			again := consentPage{flow: flowOf(t, string(body)), binding: p.binding}
			e.now = e.now.Add(max(0, ConsentDelay-tc.after)) // past the delay, and the flow still live
			if res := e.answer(t, again, "allow", nil); res.StatusCode != http.StatusSeeOther {
				t.Fatalf("allow with the box ticked, from the page shown again: %d", res.StatusCode)
			}
			// The unconfirmed Allow recorded no answer: this one is the user's decision.
			e.oneAuditEvent(t, "consent_granted", map[string]any{"client_id": clientID})
		})
	}
}

// Nothing on the consent page is a fragment target (#1178, ADR-0010 §7: nothing is auto-focused):
// whoever builds the /authorize URL could append #confirm, or the id of a button, and the browser
// would scroll to it and focus it, at a spot the attacker's window decides.
// It reads the template's source, so every branch (a notice, a CIMD publisher, another site, a
// remembered consent) is covered, not only the one a render shows.
func TestTheConsentPageHasNoFragmentTarget(t *testing.T) {
	target := regexp.MustCompile(`(?i)\sid\s*=|<a\s[^>]*\bname\s*=`)
	if m := target.FindString(consentTemplate.Tree.Root.String()); m != "" {
		t.Errorf("the consent page's template holds a fragment target: %q", m)
	}
}

// Enter in the confirmation box presses the form's default button, action=review (#1178): no
// answer, ticked or not. The page comes again with a notice, nothing is recorded, refused or sent to
// the IdP, and the user can still deny (an answer recorded as Allow would make Deny a 409).
func TestEnterInTheConfirmationBoxGivesNoAnswer(t *testing.T) {
	for _, confirm := range []string{"", "yes"} {
		t.Run("confirm="+confirm, func(t *testing.T) {
			e := newEnv(t)
			p := e.showConsent(t, nil)
			e.now = e.now.Add(ConsentDelay)
			form := url.Values{"flow": {p.flow}, "action": {"review"}}
			if confirm != "" {
				form.Set("confirm", confirm)
			}
			res := e.send(t, e.formAnswer(p, form, nil))
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusOK || !strings.Contains(visibleText(string(body)), "Choose Allow or Deny") || len(res.Cookies()) != 0 || res.Header.Get("Location") != "" {
				t.Fatalf("review: %d, cookies %v, Location %q, %s", res.StatusCode, res.Cookies(), res.Header.Get("Location"), body)
			}
			if len(e.idpOps) != 0 {
				t.Fatalf("IdP contacted on a review: %v", e.idpOps)
			}
			for _, name := range []string{"consent_granted", "consent_denied", "authorization_refused"} {
				e.noAuditEvent(t, name)
			}
			again := consentPage{flow: flowOf(t, string(body)), binding: p.binding}
			if loc, _ := url.Parse(e.answer(t, again, "deny", nil).Header.Get("Location")); loc == nil || loc.Query().Get("error") != "access_denied" {
				t.Fatalf("deny after a review: %v, want access_denied", loc)
			}
		})
	}
}

// An Allow without the box after a Deny is a different answer to an answered request: 409, as a
// ticked one gets, not the page again.
func TestAnUnconfirmedAllowAfterADenyIsAlreadyAnswered(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	if res := e.answer(t, p, "deny", nil); res.StatusCode != http.StatusFound {
		t.Fatalf("deny: %d", res.StatusCode)
	}
	res := e.send(t, e.formAnswer(p, url.Values{"flow": {p.flow}, "action": {"allow"}}, nil))
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("unconfirmed allow after a deny: %d, want 409", res.StatusCode)
	}
	e.oneAuditEvent(t, "authorization_refused", map[string]any{"reason": "answered"})
}

func TestAllowSendsTheUserToTheIdPAndAudits(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	res := e.answer(t, p, "allow", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("allow: %d, Cache-Control %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if loc, _ := url.Parse(res.Header.Get("Location")); loc.Host != "login.microsoftonline.com" {
		t.Fatalf("allow redirected to %s", loc)
	}
	e.consentAudit(t, "consent_granted", "success")
}

// failOnceIdP fails the first AuthCodeURL, as an IdP outage would, with err when set.
type failOnceIdP struct {
	IdP
	err    error
	mu     sync.Mutex
	failed bool
}

func (f *failOnceIdP) AuthCodeURL(ctx context.Context, l idp.Login) (string, error) {
	f.mu.Lock()
	first := !f.failed
	f.failed = true
	f.mu.Unlock()
	if first {
		if f.err != nil {
			return "", f.err
		}
		return "", &idp.Error{UserMessage: "Microsoft Entra is not answering."}
	}
	return f.IdP.AuthCodeURL(ctx, l)
}

func TestAnIdPOutageAtAllowCanBeRetried(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.IdP = &failOnceIdP{IdP: c.IdP} })
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	res := e.answer(t, p, "allow", nil)
	if title := pageTitle(t, res); res.StatusCode != http.StatusBadGateway || len(res.Cookies()) != 0 || title != "Microsoft Entra is not answering." {
		t.Fatalf("allow during the outage: %d %q, cookies %v", res.StatusCode, title, res.Cookies())
	}
	if res := e.answer(t, p, "allow", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("retried allow: %d", res.StatusCode)
	}
}

// A double click submits twice; the browser shows the second answer, so it must be the first one
// again (FastMCP #5774).
func TestRepeatedAnswerRepeatsTheResponse(t *testing.T) {
	for _, c := range []struct {
		action string
		status int
		lands  func(*url.URL) bool
	}{
		{"allow", http.StatusSeeOther, func(u *url.URL) bool { return u.Host == "login.microsoftonline.com" }},
		{"deny", http.StatusFound, func(u *url.URL) bool { return u.Query().Get("error") == "access_denied" }},
	} {
		t.Run(c.action, func(t *testing.T) {
			e := newEnv(t)
			p := e.showConsent(t, nil)
			e.now = e.now.Add(ConsentDelay)
			first, second := e.answer(t, p, c.action, nil), e.answer(t, p, c.action, nil)
			loc, _ := url.Parse(first.Header.Get("Location"))
			if first.StatusCode != c.status || !c.lands(loc) {
				t.Fatalf("first %s: %d %s", c.action, first.StatusCode, loc)
			}
			if second.StatusCode != first.StatusCode || second.Header.Get("Location") != first.Header.Get("Location") {
				t.Fatalf("second %s: %d %s, first %d %s", c.action, second.StatusCode, second.Header.Get("Location"), first.StatusCode, loc)
			}
			// One decision, one audit record.
			e.oneAuditEvent(t, consentEvents[c.action], nil)
		})
	}
}

func TestAChangedAnswerIsRefused(t *testing.T) {
	for _, c := range []struct {
		name, first, then string
		status            int
		delay             time.Duration
		later             time.Duration // after the page was shown, when the changed answer comes
	}{
		{"deny then allow", "deny", "allow", http.StatusFound, ConsentDelay, ConsentDelay},
		{"allow then deny", "allow", "deny", http.StatusSeeOther, ConsentDelay, ConsentDelay},
		// Refused outright, not shown again for the delay.
		{"deny then allow at once", "deny", "allow", http.StatusFound, 0, 0},
		// The answer holds for as long as the page can be answered: the flow opens until its
		// last second.
		{"deny then allow as the page expires", "deny", "allow", http.StatusFound, ConsentDelay, FlowLifetime - time.Second},
		{"allow then deny as the page expires", "allow", "deny", http.StatusSeeOther, ConsentDelay, FlowLifetime - time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.showConsent(t, nil)
			shown := e.now
			e.now = e.now.Add(c.delay)
			if res := e.answer(t, p, c.first, nil); res.StatusCode != c.status {
				t.Fatalf("first answer: %d, want %d", res.StatusCode, c.status)
			}
			e.now = shown.Add(c.later)
			res := e.answer(t, p, c.then, nil)
			if title := pageTitle(t, res); res.StatusCode != http.StatusConflict || title != "You already answered this request." {
				t.Fatalf("changed answer: %d %q", res.StatusCode, title)
			}
			e.oneAuditEvent(t, consentEvents[c.first], nil)
			e.noAuditEvent(t, consentEvents[c.then])
		})
	}
}

// Answers to one flow that arrive together have one winner: the first answer recorded decides, once
// (one audit record), every answer the same as it gets its response, and every other answer is
// refused as a changed one.
func TestAnswersArrivingTogetherHaveOneWinner(t *testing.T) {
	for _, c := range []struct {
		name    string
		actions []string
	}{
		{"the same answer", slices.Repeat([]string{"allow"}, 12)},
		{"different answers", slices.Repeat([]string{"allow", "deny"}, 6)},
	} {
		t.Run(c.name, func(t *testing.T) {
			// newEnv's IdP observer appends unguarded, for one request at a time.
			e := newEnv(t, func(cfg *Config) { cfg.ObserveIdP = func(string, string, time.Duration) {} })
			p := e.showConsent(t, nil)
			e.now = e.now.Add(ConsentDelay)
			client := e.client()
			status := make([]int, len(c.actions))
			var wg sync.WaitGroup
			for i, action := range c.actions {
				wg.Go(func() {
					res, err := client.Do(e.answerRequest(p, action, nil))
					if err != nil {
						t.Error(err)
						return
					}
					_ = res.Body.Close()
					status[i] = res.StatusCode
				})
			}
			wg.Wait()
			granted, denied := e.auditEvents(t, "consent_granted"), e.auditEvents(t, "consent_denied")
			if len(granted)+len(denied) != 1 {
				t.Fatalf("%d consent_granted and %d consent_denied records, want one decision", len(granted), len(denied))
			}
			winner := "allow"
			if len(denied) == 1 {
				winner = "deny"
			}
			proceeds := consentProceeds[winner]
			for i, action := range c.actions {
				if want := map[bool]int{true: proceeds, false: http.StatusConflict}[action == winner]; status[i] != want {
					t.Errorf("answer %d (%s, %s won): %d, want %d", i, action, winner, status[i], want)
				}
			}
		})
	}
}

// otherReplica serves a second broker built from e's configuration: the same store, keys and clock,
// as a replica behind the same load balancer.
func (e *env) otherReplica(t *testing.T) *env {
	t.Helper()
	o := *e
	o.start(t, e.cfg)
	return &o
}

// An answer given at one replica decides the flow at every other (#903): the same answer repeats
// the response there, unrecorded, and a different one is refused.
func TestAnAnswerAtOneReplicaHoldsAtAnother(t *testing.T) {
	for _, c := range []struct {
		first, then string
		status      int
	}{
		{"allow", "allow", http.StatusSeeOther},
		{"allow", "deny", http.StatusConflict},
		{"deny", "deny", http.StatusFound},
		{"deny", "allow", http.StatusConflict},
	} {
		t.Run(c.first+" then "+c.then, func(t *testing.T) {
			e := newEnv(t)
			other := e.otherReplica(t)
			p := e.showConsent(t, nil)
			e.now = e.now.Add(ConsentDelay)
			if res := e.answer(t, p, c.first, nil); res.StatusCode != consentProceeds[c.first] {
				t.Fatalf("%s at the first replica: %d", c.first, res.StatusCode)
			}
			if res := other.answer(t, p, c.then, nil); res.StatusCode != c.status {
				t.Fatalf("%s at the other replica: %d, want %d", c.then, res.StatusCode, c.status)
			}
			e.oneAuditEvent(t, consentEvents[c.first], nil)
			if c.then != c.first {
				e.noAuditEvent(t, consentEvents[c.then])
			}
		})
	}
}

// PriorAnswer is a fast path only: an answer whose read finds nothing, because another replica
// records its answer just after, is still decided by the answer recorded first.
func TestAnAnswerRecordedBetweenTheReadAndTheWriteAtAnotherReplicaWins(t *testing.T) {
	for _, c := range []struct{ late, first string }{{"deny", "allow"}, {"allow", "deny"}} {
		t.Run(c.first+" recorded during a "+c.late, func(t *testing.T) {
			e := newEnv(t)
			other := e.otherReplica(t)
			p := e.showConsent(t, nil)
			e.now = e.now.Add(ConsentDelay)
			client := other.client()
			var answered atomic.Bool
			var firstStatus int
			var firstErr error
			e.st.AfterCall("PriorAnswer", func(context.Context) {
				if answered.Swap(true) { // the other replica's own PriorAnswer runs this too
					return
				}
				res, err := client.Do(other.answerRequest(p, c.first, nil))
				if firstErr = err; err == nil {
					firstStatus = res.StatusCode
					_ = res.Body.Close()
				}
			})
			if res := e.answer(t, p, c.late, nil); res.StatusCode != http.StatusConflict {
				t.Fatalf("the late %s: %d, want 409", c.late, res.StatusCode)
			}
			if firstErr != nil {
				t.Fatal(firstErr)
			}
			if want := consentProceeds[c.first]; firstStatus != want {
				t.Fatalf("the other replica's %s: %d, want %d", c.first, firstStatus, want)
			}
			e.oneAuditEvent(t, consentEvents[c.first], nil)
			e.noAuditEvent(t, consentEvents[c.late])
		})
	}
}

// A store outage records no answer: the page says the proxy failed, nothing is audited, and the
// other answer once the store is back is the first.
func TestAStoreOutageAtConsentRecordsNoAnswer(t *testing.T) {
	for _, method := range []string{"PriorAnswer", "AnswerFlow"} {
		for _, action := range []string{"allow", "deny"} {
			t.Run(method+" "+action, func(t *testing.T) {
				e := newEnv(t)
				p := e.showConsent(t, nil)
				e.now = e.now.Add(ConsentDelay)
				e.st.Fail(errStoreDown, method)
				res := e.answer(t, p, action, nil)
				if title := pageTitle(t, res); res.StatusCode != http.StatusInternalServerError || res.Header.Get("Location") != "" ||
					title != "Something went wrong on the proxy." {
					t.Fatalf("%d %q, Location %q", res.StatusCode, title, res.Header.Get("Location"))
				}
				if !strings.Contains(e.logs.String(), "broker error") {
					t.Errorf("no broker error logged: %s", e.logs)
				}
				e.noAuditEvent(t, consentEvents[action])
				e.noAuditEvent(t, "authorization_refused") // an outage, not a refusal
				e.st.Fail(nil, method)
				other := map[string]string{"allow": "deny", "deny": "allow"}[action]
				if res := e.answer(t, p, other, nil); res.StatusCode == http.StatusConflict {
					t.Fatalf("%s after the outage: 409; the failed %s was recorded", other, action)
				}
				e.oneAuditEvent(t, consentEvents[other], nil)
			})
		}
	}
}

// tamperFlow changes one character in the middle of the sealed flow, so it always differs.
func tamperFlow(f string) string {
	i := len(f) / 2
	c := byte('A')
	if f[i] == 'A' {
		c = 'B'
	}
	return f[:i] + string(c) + f[i+1:]
}

func TestConsentRefusesAnAnswerFromOutsideItsPage(t *testing.T) {
	for _, c := range []struct {
		name    string
		headers http.Header
	}{
		{"no Origin", http.Header{"Origin": {""}}},
		{"null Origin", http.Header{"Origin": {"null"}}},
		{"another Origin", http.Header{"Origin": {"https://evil.example"}}},
		{"two Origins, ours first", http.Header{"Origin": {issuer, "https://evil.example"}}},
		{"our host on another port", http.Header{"Origin": {issuer + ":8443"}}},
		{"cross-site fetch", http.Header{"Sec-Fetch-Site": {"cross-site"}}},
		{"same-site fetch", http.Header{"Sec-Fetch-Site": {"same-site"}}},
		{"no Sec-Fetch-Site and another Origin", http.Header{"Sec-Fetch-Site": {""}, "Origin": {"https://evil.example"}}},
	} {
		for _, action := range []string{"allow", "deny"} {
			t.Run(c.name+"/"+action, func(t *testing.T) {
				e := newEnv(t)
				p := e.showConsent(t, nil)
				e.now = e.now.Add(ConsentDelay)
				res := e.answer(t, p, action, c.headers)
				if title := pageTitle(t, res); res.StatusCode != http.StatusForbidden || len(res.Cookies()) != 0 ||
					res.Header.Get("Location") != "" || title != "This answer did not come from the proxy's consent page." {
					t.Fatalf("%d %q, cookies %v", res.StatusCode, title, res.Cookies())
				}
				e.noAuditEvent(t, consentEvents[action])
			})
		}
	}
}

func TestConsentRefusesAnAnswerWhoseBrowserFlowOrClientChanged(t *testing.T) {
	for _, c := range []struct {
		name   string
		edit   func(e *env, p *consentPage)
		status int
		title  string
	}{
		{"no binding cookie", func(_ *env, p *consentPage) { p.binding = nil }, http.StatusForbidden,
			"This consent page was opened in another browser."},
		{"another browser's binding cookie", func(_ *env, p *consentPage) { p.binding = testCookie(p.binding.Name, strings.Repeat("0", 32)) },
			http.StatusForbidden, "This consent page was opened in another browser."},
		{"tampered flow", func(_ *env, p *consentPage) { p.flow = tamperFlow(p.flow) }, http.StatusBadRequest, "This consent page has expired."},
		{"expired flow", func(e *env, _ *consentPage) { e.now = e.now.Add(FlowLifetime) }, http.StatusBadRequest, "This consent page has expired."},
		{"client removed since the page was shown", func(e *env, _ *consentPage) { e.reg.remove(clientID) },
			http.StatusBadRequest, "This app is not registered with the proxy."},
		{"redirect URI no longer registered", func(e *env, _ *consentPage) { e.reg.reregister(clientID, "http://127.0.0.1:1/other") },
			http.StatusBadRequest, "This app asked to return to an address the proxy does not allow."},
	} {
		for _, action := range []string{"allow", "deny"} {
			t.Run(c.name+"/"+action, func(t *testing.T) {
				e := newEnv(t)
				p := e.showConsent(t, nil)
				e.now = e.now.Add(ConsentDelay)
				c.edit(e, &p)
				res := e.answer(t, p, action, nil)
				if title := pageTitle(t, res); res.StatusCode != c.status || len(res.Cookies()) != 0 || res.Header.Get("Location") != "" || title != c.title {
					t.Fatalf("%d %q, cookies %v; want %d %q", res.StatusCode, title, res.Cookies(), c.status, c.title)
				}
				e.noAuditEvent(t, consentEvents[action])
			})
		}
	}
}

// A registry outage is the proxy's fault, not an unregistered app.
func TestARegistryOutageIsAServerError(t *testing.T) {
	t.Run("at authorize", func(t *testing.T) {
		e := newEnv(t)
		e.reg.fail()
		res := e.do(t, "GET", "/authorize?"+authorizeQuery(nil).Encode(), nil, nil)
		if title := pageTitle(t, res); res.StatusCode != http.StatusInternalServerError || res.Header.Get("Location") != "" ||
			title != "Something went wrong on the proxy." {
			t.Fatalf("%d %q, Location %q", res.StatusCode, title, res.Header.Get("Location"))
		}
		if !strings.Contains(e.logs.String(), "broker error") {
			t.Errorf("no broker error logged: %s", e.logs)
		}
		e.noAuditEvent(t, "authorization_refused") // an outage, not a refusal
	})
	t.Run("at consent", func(t *testing.T) {
		e := newEnv(t)
		p := e.showConsent(t, nil)
		e.now = e.now.Add(ConsentDelay)
		e.reg.fail()
		res := e.answer(t, p, "allow", nil)
		if title := pageTitle(t, res); res.StatusCode != http.StatusInternalServerError || len(res.Cookies()) != 0 || title != "Something went wrong on the proxy." {
			t.Fatalf("%d %q", res.StatusCode, title)
		}
		e.noAuditEvent(t, "authorization_refused") // an outage, not a refusal
	})
}

func TestABrowserWithoutFetchMetadataCanStillAllow(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.now = e.now.Add(ConsentDelay)
	if res := e.answer(t, p, "allow", http.Header{"Sec-Fetch-Site": {""}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("allow from a browser without Fetch Metadata: %d", res.StatusCode)
	}
}

func TestConsentRejectsAnUnreadableAnswer(t *testing.T) {
	for _, c := range []struct {
		name, action string
		edit         func(*consentPage)
	}{
		{"unknown action", "maybe", nil},
		{"body over 16 KiB", "allow", func(p *consentPage) { p.flow += strings.Repeat("A", 16<<10) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.showConsent(t, nil)
			if c.edit != nil {
				c.edit(&p)
			}
			res := e.answer(t, p, c.action, nil)
			if title := pageTitle(t, res); res.StatusCode != http.StatusBadRequest || title != "This answer could not be read." {
				t.Fatalf("%d %q", res.StatusCode, title)
			}
			e.oneAuditEvent(t, "authorization_refused", map[string]any{"outcome": "failure", "reason": "invalid_request"})
		})
	}
}

// A flow that expires between its opening and the answer's record is refused as expired, not as a
// proxy failure: the flow opens on the consent box's clock, the answer is recorded at a later reading.
func TestAnAnswerAsItsFlowExpiresIsRefusedAsExpired(t *testing.T) {
	for _, action := range []string{"allow", "deny", actionReview} {
		t.Run(action, func(t *testing.T) {
			var e *env
			var skew time.Duration // the broker's clock ahead of the consent box's
			e = newEnv(t, func(c *Config) {
				c.Now = func() time.Time {
					if e == nil { // New reads the clock before newEnv returns
						return t0
					}
					return e.now.Add(skew)
				}
			})
			p := e.showConsent(t, nil)
			e.now, skew = e.now.Add(FlowLifetime-time.Second), time.Second // the box still opens; the flow has expired
			res := e.answer(t, p, action, nil)
			if title := pageTitle(t, res); res.StatusCode != http.StatusBadRequest || title != "This consent page has expired." {
				t.Fatalf("%d %q, want 400 with the expired page", res.StatusCode, title)
			}
			if strings.Contains(e.logs.String(), "broker error") {
				t.Errorf("an expired flow logged as a proxy failure: %s", e.logs)
			}
			e.oneAuditEvent(t, "authorization_refused", map[string]any{"reason": "expired", "client_id": clientID, "client_trust": "verified"}) // the client is known by now
			e.noAuditEvent(t, consentEvents[action])
		})
	}
}

// Each flow's answer is its own: a Deny on one page leaves another page of the same browser, so
// of the same binding, to be answered, here at another replica.
func TestAnAnswerDecidesOnlyItsOwnFlow(t *testing.T) {
	e := newEnv(t)
	other := e.otherReplica(t)
	denied := e.showConsent(t, nil)
	allowed := e.anotherPage(t, denied.binding) // a second tab
	denied.binding = allowed.binding
	if allowed.flow == denied.flow {
		t.Fatal("the second tab reused the first flow")
	}
	e.now = e.now.Add(ConsentDelay)
	if res := e.answer(t, denied, "deny", nil); res.StatusCode != consentProceeds["deny"] {
		t.Fatalf("deny: %d", res.StatusCode)
	}
	if res := other.answer(t, allowed, "allow", nil); res.StatusCode != consentProceeds["allow"] {
		t.Fatalf("allow of the other tab after a deny: %d, want %d", res.StatusCode, consentProceeds["allow"])
	}
	e.oneAuditEvent(t, "consent_denied", nil)
	e.oneAuditEvent(t, "consent_granted", nil)
}

func TestTwoConsentPagesInOneBrowserCanEachBeAllowedSeparately(t *testing.T) {
	e := newEnv(t)
	first := e.showConsent(t, nil)
	second := e.anotherPage(t, first.binding)
	first.binding = second.binding // the browser holds whatever cookie the proxy last set; both pages must work with it
	if second.flow == first.flow {
		t.Fatal("the second page reused the first flow")
	}
	e.now = e.now.Add(ConsentDelay)
	var targets []string
	for _, p := range []consentPage{first, second} {
		res := e.answer(t, p, "allow", nil)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("allow: %d", res.StatusCode)
		}
		targets = append(targets, res.Header.Get("Location"))
	}
	if targets[0] == targets[1] {
		t.Fatal("two parallel flows sent the same IdP request")
	}
}

// anotherPage opens a consent page in a browser holding the binding cookie held, as a second tab
// does. The page's binding is the cookie the browser then holds: the one the proxy set, else held.
func (e *env) anotherPage(t *testing.T, held *http.Cookie) consentPage {
	t.Helper()
	res := e.authorizeWith(t, nil, held)
	body, _ := io.ReadAll(res.Body)
	if got := res.Cookies(); len(got) == 1 {
		held = got[0]
	}
	return consentPage{flow: flowOf(t, string(body)), binding: held}
}

func flowOf(t *testing.T, body string) string {
	t.Helper()
	m := flowRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no consent form in %s", body)
	}
	return html.UnescapeString(m[1])
}

func TestAMalformedBindingCookieIsReplacedWithAWorkingOne(t *testing.T) {
	e := newEnv(t)
	name := e.showConsent(t, nil).binding.Name
	p := e.anotherPage(t, testCookie(name, "short"))
	if p.binding.Value == "short" {
		t.Fatalf("binding cookie %v: want a fresh value", p.binding)
	}
	e.now = e.now.Add(ConsentDelay)
	if ans := e.answer(t, p, "allow", nil); ans.StatusCode != http.StatusSeeOther {
		t.Fatalf("allow with the fresh cookie: %d", ans.StatusCode)
	}
}

func TestTechnicalDetailsListTheClientsScopesThenTheIdPsEachOnce(t *testing.T) {
	text := visibleText(newEnv(t).showConsent(t, url.Values{"scope": {"mcp offline_access"}}).body)
	if !strings.Contains(text, "Requested permissions: mcp offline_access openid profile email api://") || strings.Count(text, "offline_access") != 1 {
		t.Fatalf("technical details: %s", text)
	}
}

func TestNewRequiresTheConsentSettings(t *testing.T) {
	for name, clear := range map[string]func(*Config){
		"consent box": func(c *Config) { c.ConsentBox = nil },
		"origin":      func(c *Config) { c.Origin = "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newEnv(t).b.cfg
			clear(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatal("New accepted a configuration without the " + name)
			}
		})
	}
}

// Other methods get 405 (TestCORSAndMethods).
func TestTheStylesheetIsServedLocallyToGETAndHEAD(t *testing.T) {
	e := newEnv(t)
	res := e.do(t, "GET", StylesheetPath, nil, nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/css; charset=utf-8" || !strings.Contains(string(body), "button") {
		t.Fatalf("stylesheet: %d %s %q", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	if res := e.do(t, "HEAD", StylesheetPath, nil, nil); res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/css; charset=utf-8" {
		t.Fatalf("HEAD stylesheet: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}

// testCookie is a cookie a browser would send back; only name and value reach the server.
func testCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
}

// A long IdP name (an oidc issuer's host, up to 253 characters) fits the page: it is cut to 80
// characters and cleaned of control characters.
func TestALongIdPNameFitsTheConsentPage(t *testing.T) {
	long := "sso." + strings.Repeat("a", 240) + ".example\u202e"
	p := newEnv(t, func(c *Config) { c.IdPLabel = long }).showConsent(t, nil)
	m := regexp.MustCompile(`you'll sign in with ([^<]*) next`).FindStringSubmatch(html.UnescapeString(p.body))
	if m == nil || utf8.RuneCountInString(m[1]) != maxNameRunes || !strings.HasSuffix(m[1], "…") || strings.ContainsRune(m[1], '\u202e') {
		t.Fatalf("IdP name on the page: %q", m)
	}
}

// Without a name the page still says where the user signs in.
func TestAnUnnamedIdPIsYourIdentityProvider(t *testing.T) {
	p := newEnv(t, func(c *Config) { c.IdPLabel = "" }).showConsent(t, nil)
	if !strings.Contains(html.UnescapeString(p.body), "you'll sign in with your identity provider next") {
		t.Fatalf("consent page: %s", p.body)
	}
}
