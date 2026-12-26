package broker

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/clientdocs"
)

// secretState is the state every refused request carries, so the records can be searched for it.
const secretState = "state-the-audit-must-never-hold"

// refusalRun makes one refused request or answer and returns its broker, the response, and the
// record's fields only known once it ran (a client ID or denylist entry the setup chose), which add
// to the row's want.
type refusalRun func(t *testing.T) (e *env, res *http.Response, exact map[string]any)

// refusalCase is a request /authorize refuses, or a consent answer /consent refuses, and the
// authorization_refused record it must leave: want maps a field to its value, as wantFields reads it
// ("*" present, nil absent).
type refusalCase struct {
	run  refusalRun
	want map[string]any
}

// authorizeRefused runs /authorize with the valid request changed by extra, after before (which may
// change the broker); the record must hold none of extra's state values.
func authorizeRefused(extra url.Values, before ...func(e *env)) refusalRun {
	return func(t *testing.T) (*env, *http.Response, map[string]any) {
		e := newEnv(t)
		for _, f := range before {
			f(e)
		}
		q := withState(extra)
		res := e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil)
		e.noSecretInAudit(t, append(q["state"], q.Get("client_id"))...)
		return e, res, nil
	}
}

// withState is extra with secretState as the state, unless extra sets its own.
func withState(extra url.Values) url.Values {
	q := url.Values{"state": {secretState}}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// answerRefused shows the consent page, runs between (which may change the broker or the page), then
// answers it with action and headers. No record may hold the page's flow or binding cookie.
func answerRefused(action string, headers http.Header, between func(t *testing.T, e *env, p *consentPage)) refusalRun {
	return func(t *testing.T) (*env, *http.Response, map[string]any) {
		e := newEnv(t)
		p := e.showConsent(t, withState(nil))
		shown := p
		if between != nil {
			between(t, e, &p)
		}
		res := e.answer(t, p, action, headers)
		e.noSecretInAudit(t, shown.flow, shown.binding.Value, p.flow)
		return e, res, nil
	}
}

// cimdRefusedAt runs /authorize for the claude.ai CIMD document, refused at lookup as refusal does;
// atConsent shows its consent page first and refuses it before the answer. The record names the
// client by its CIMD URL, which is never request text in these: valid, or from the sealed flow.
func cimdRefusedAt(refusal string, atConsent bool) refusalRun {
	return func(t *testing.T) (*env, *http.Response, map[string]any) {
		c := refusals[refusal](t)
		q := withState(url.Values{"client_id": {c.d.ClientID}, "redirect_uri": {c.d.Redirect}})
		exact := map[string]any{"client_id": c.d.ClientID}
		if refusal == "client ID denied" {
			exact["denylist_entry"] = c.d.ClientID // the entry is the ID as sent here; A2 spells it otherwise
		}
		if !atConsent {
			c.refuse()
			return c.e, c.e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil), exact
		}
		p := c.e.showConsent(t, q)
		c.refuse()
		res := c.e.answer(t, p, "deny", nil)
		c.e.noSecretInAudit(t, p.flow, p.binding.Value)
		return c.e, res, exact
	}
}

// deniedBySpelling runs /authorize for the claude.ai document on a broker whose denylist names its
// client ID with the host in capitals: the same client up to spelling, so the record must name the
// entry as written, not the ID as sent.
func deniedBySpelling(t *testing.T) (*env, *http.Response, map[string]any) {
	d := clientdocs.Load(t, "claude-ai")
	srv := clientdocs.Serve(t, d)
	u, err := url.Parse(d.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = strings.ToUpper(u.Host)
	entry := u.String()
	if entry == d.ClientID {
		t.Fatalf("the entry %q is spelled as the client ID", entry)
	}
	e := newEnv(t, func(c *Config) {
		c.Clients = registration.Chain{c.Clients, newCIMDFor(srv, mustDenylist(t, entry))}
		c.CIMD = true
	})
	q := withState(url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}})
	res := e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil)
	e.noSecretInAudit(t, d.ClientID)
	return e, res, map[string]any{"denylist_entry": entry}
}

// Every refusal of /authorize's and /consent's own checks is one authorization_refused record, by
// its reason class, naming the client only once it is known and never by request text (#812). The
// rows are the triage table's paths, A1–A10 at /authorize and C1–C9 at /consent (#812's PR; C9 #1178). The
// reasons are written out: they are the documented values operators match on.
func TestEveryAuthorizationRefusalIsAuditedByItsReason(t *testing.T) {
	known := map[string]any{"client_id": clientID, "client_trust": "verified"}
	unverified := map[string]any{"client_id": clientID, "client_trust": "not-verified"} // the client demoted: the record names its trust as looked up
	demote := func(_ *testing.T, e *env, _ *consentPage) { e.reg.demote(clientID) }
	with := func(reason string, fields map[string]any) map[string]any {
		m := map[string]any{"outcome": "failure", "reason": reason, "client_id": nil, "client_trust": nil, "origin": nil, "denylist_entry": nil}
		for k, v := range fields {
			m[k] = v
		}
		return m
	}
	cases := map[string]refusalCase{
		// /authorize: the client and its redirect URI, answered with a page.
		"A1 unknown client":                       {run: authorizeRefused(url.Values{"client_id": {"no-such-client"}}), want: with("unknown_client", nil)},
		"A2 client ID denied by another spelling": {run: deniedBySpelling, want: with("client_denied", nil)},
		"A3 metadata refused":                     {run: cimdRefusedAt("document refused", false), want: with("metadata_refused", nil)},
		"A4 redirect not allowed":                 {run: authorizeRefused(url.Values{"redirect_uri": {"https://evil.example/cb"}}), want: with("redirect_uri", known)},
		// /authorize: the request, redirected to the client with an OAuth error.
		"A5 unsupported response type":                      {run: authorizeRefused(url.Values{"response_type": {"token"}}), want: with("unsupported_response_type", known)},
		"A5 unsupported response type, client not verified": {run: authorizeRefused(url.Values{"response_type": {"token"}}, func(e *env) { e.reg.demote(clientID) }), want: with("unsupported_response_type", unverified)},
		"A6 no PKCE":          {run: authorizeRefused(url.Values{"code_challenge": nil}), want: with("pkce", known)},
		"A6 plain PKCE":       {run: authorizeRefused(url.Values{"code_challenge_method": {"plain"}}), want: with("pkce", known)},
		"A7 state too long":   {run: authorizeRefused(url.Values{"state": {strings.Repeat("s", maxState+1)}}), want: with("invalid_request", known)},
		"A7 state not VSCHAR": {run: authorizeRefused(url.Values{"state": {"bad\x01state"}}), want: with("invalid_request", known)},
		"A7 login too large": {run: func(t *testing.T) (*env, *http.Response, map[string]any) {
			// As TestAuthorizeRefusesARequestItCannotKeepInTheLoginCookie: every field at its limit, in characters JSON escapes.
			prefix := "https://app.example.org/"
			id, redirect := strings.Repeat(`\`, registration.MaxClientIDLen), prefix+strings.Repeat(`\`, registration.MaxRedirectURILen-len(prefix))
			e := newEnv(t)
			e.reg.reregister(id, redirect)
			state := strings.Repeat(`"`, maxState)
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(url.Values{"client_id": {id}, "redirect_uri": {redirect}, "state": {state}}).Encode(), nil, nil)
			e.noSecretInAudit(t, strings.Repeat(`\"`, maxState)) // the state as JSON writes it
			return e, res, map[string]any{"client_id": id}
		}, want: with("invalid_request", map[string]any{"client_trust": "verified"})},
		"A8 prompt twice":       {run: authorizeRefused(url.Values{"prompt": {"none", "consent"}}), want: with("invalid_request", known)},
		"A8 none with consent":  {run: authorizeRefused(url.Values{"prompt": {"none consent"}}), want: with("invalid_request", known)},
		"A9 foreign resource":   {run: authorizeRefused(url.Values{"resource": {"https://other.example/mcp"}}), want: with("invalid_target", known)},
		"A9 two resources":      {run: authorizeRefused(url.Values{"resource": {resourceID, foreignResourceID}}), want: with("invalid_target", known)},
		"A10 unsupported scope": {run: authorizeRefused(url.Values{"scope": {"admin"}}), want: with("invalid_scope", known)},
		// /consent: the browser and flow checks, before the flow is trusted.
		"C1 foreign Origin":    {run: answerRefused("deny", http.Header{"Origin": {"https://evil.example"}}, nil), want: with("origin", map[string]any{"origin": "https://evil.example"})},
		"C1 no Origin":         {run: answerRefused("deny", http.Header{"Origin": {""}}, nil), want: with("origin", nil)},
		"C1 two Origins":       {run: answerRefused("deny", http.Header{"Origin": {issuer, issuer}}, nil), want: with("origin", map[string]any{"origin": "multiple"})},
		"C1 cross-site fetch":  {run: answerRefused("deny", http.Header{"Sec-Fetch-Site": {"cross-site"}}, nil), want: with("origin", map[string]any{"origin": issuer})},
		"C2 unknown action":    {run: answerRefused("maybe", nil, nil), want: with("invalid_request", nil)},
		"C3 flow expired":      {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.now = e.now.Add(FlowLifetime + time.Second) }), want: with("expired", nil)},
		"C4 flow tampered":     {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) { p.flow = tamperFlow(p.flow) }), want: with("invalid_flow", nil)},
		"C5 no binding cookie": {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) { p.binding = nil }), want: with("binding", map[string]any{"client_id": clientID})},
		"C5 another browser's binding": {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) {
			p.binding = testCookie(p.binding.Name, strings.Repeat("0", 32))
		}), want: with("binding", map[string]any{"client_id": clientID})},
		// /consent: the client and its redirect URI checked again, named from the sealed flow.
		"C6 client removed":     {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.reg.remove(clientID) }), want: with("unknown_client", map[string]any{"client_id": clientID})},
		"C6 client ID denied":   {run: cimdRefusedAt("client ID denied", true), want: with("client_denied", nil)},
		"C6 metadata refused":   {run: cimdRefusedAt("document refused", true), want: with("metadata_refused", nil)},
		"C6 redirect withdrawn": {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.reg.reregister(clientID, "https://elsewhere.example/cb") }), want: with("redirect_uri", known)},
		// /consent: the answer itself.
		"C7 answered differently": {run: answerRefused("allow", nil, func(t *testing.T, e *env, p *consentPage) {
			_ = e.answer(t, *p, "deny", nil).Body.Close()
			e.now = e.now.Add(2 * ConsentDelay)
		}), want: with("answered", known)},
		"C8 allow too soon":                      {run: answerRefused("allow", nil, nil), want: with("too_soon", known)},
		"C8 allow too soon, client not verified": {run: answerRefused("allow", nil, demote), want: with("too_soon", unverified)},
		"C9 allow without the confirmation": {run: func(t *testing.T) (*env, *http.Response, map[string]any) {
			e := newEnv(t)
			p := e.showConsent(t, withState(nil))
			e.now = e.now.Add(ConsentDelay)
			res := e.send(t, e.formAnswer(p, url.Values{"flow": {p.flow}, "action": {"allow"}}, nil))
			e.noSecretInAudit(t, p.flow, p.binding.Value)
			return e, res, nil
		}, want: with("unconfirmed", known)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, res, exact := tc.run(t)
			_ = res.Body.Close()
			want := maps.Clone(tc.want)
			maps.Copy(want, exact)
			e.oneAuditEvent(t, audit.AuthorizationRefused, want)
			e.noSecretInAudit(t)
		})
	}
}

// A consent answer's Origin is recorded as sent, through the logger's redaction: one of byward's own
// tokens sent as the Origin never reaches the audit stream (#812, #828).
func TestAnOriginHoldingAProxyTokenIsRedacted(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	_, tokens := e.redeem(t, code, nil)
	access, _ := tokens["access_token"].(string)
	if !strings.HasPrefix(access, "byw_at_") {
		t.Fatalf("no proxy access token: %v", tokens)
	}
	p := e.showConsent(t, nil)
	_ = e.answer(t, p, "deny", http.Header{"Origin": {access}}).Body.Close()
	e.oneAuditEvent(t, audit.AuthorizationRefused, map[string]any{"reason": "origin", "origin": "[REDACTED]"})
	e.noSecretInAudit(t, access)
}

// noSecretInAudit fails if any audit record holds the request's default state, its PKCE challenge or
// verifier, or one of secrets (a row's own state, a sealed consent flow, a binding cookie, request
// text such as an unknown client ID).
func (e *env) noSecretInAudit(t *testing.T, secrets ...string) {
	t.Helper()
	all := e.audit.String()
	for _, v := range append([]string{secretState, challenge(), verifier}, secrets...) {
		// A record is JSON: a value with a control character is in it as JSON escapes it.
		quoted, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if v != "" && (strings.Contains(all, v) || strings.Contains(all, string(quoted[1:len(quoted)-1]))) {
			t.Errorf("an audit record holds %q: %s", v, all)
		}
	}
}

// A consent answer whose flow expired and one whose flow was forged get the same answer, byte for
// byte: only the audit record tells them apart (#812).
func TestAnExpiredAndAForgedFlowGetTheSameAnswer(t *testing.T) {
	answer := func(t *testing.T, reason string, change func(e *env, p *consentPage)) (int, http.Header, string) {
		e := newEnv(t)
		p := e.showConsent(t, nil)
		change(e, &p)
		res := e.answer(t, p, "deny", nil)
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		e.oneAuditEvent(t, audit.AuthorizationRefused, map[string]any{"reason": reason}) // the flow check refused it
		// The request ID is each answer's own: the page shows it as the reference.
		id := res.Header.Get("X-Request-Id")
		res.Header.Del("X-Request-Id")
		res.Header.Del("Date")
		return res.StatusCode, res.Header, strings.ReplaceAll(string(body), id, "ID")
	}
	es, eh, eb := answer(t, "expired", func(e *env, _ *consentPage) { e.now = e.now.Add(FlowLifetime + time.Second) })
	fs, fh, fb := answer(t, "invalid_flow", func(_ *env, p *consentPage) { p.flow = tamperFlow(p.flow) })
	if es != http.StatusBadRequest || es != fs || eb != fb {
		t.Errorf("expired: %d %q\nforged: %d %q", es, eb, fs, fb)
	}
	if !maps.EqualFunc(eh, fh, slices.Equal) {
		t.Errorf("headers: expired %v, forged %v", eh, fh)
	}
}

// The sender of a refused request is not signed in, so its records are limited per source like the
// other unauthenticated events (ADR-0021 §5): every reason shares the event's budget, and the first
// record after the burst counts the dropped ones (#812).
func TestAuthorizationRefusedIsLimitedPerSource(t *testing.T) {
	e := newEnv(t)
	refuse := func(reason url.Values) {
		res := e.do(t, "GET", "/authorize?"+authorizeQuery(reason).Encode(), nil, nil)
		_ = res.Body.Close()
	}
	for i := range 11 { // one over the burst of 10, alternating reasons
		if i%2 == 0 {
			refuse(url.Values{"code_challenge": nil})
		} else {
			refuse(url.Values{"scope": {"admin"}})
		}
	}
	if n := len(e.auditEvents(t, audit.AuthorizationRefused)); n != 10 {
		t.Fatalf("%d records after 11 refusals, want the burst of 10", n)
	}
	e.now = e.now.Add(time.Minute)
	refuse(url.Values{"scope": {"admin"}})
	recs := e.auditEvents(t, audit.AuthorizationRefused)
	if len(recs) != 11 || recs[10]["suppressed"] != float64(1) {
		t.Fatalf("after the window: %d records, last %v; want 11, the last with suppressed=1", len(recs), recs[len(recs)-1])
	}
}
