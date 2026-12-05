package broker

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/clientdocs"
)

// secretState is the state every refused request carries, so the records can be searched for it.
const secretState = "state-the-audit-must-never-hold"

// refusalCase is a request /authorize refuses, or a consent answer /consent refuses, and the
// authorization_refused record it must leave. want maps a field to its value; nil means absent.
type refusalCase struct {
	run  func(t *testing.T) (*env, *http.Response)
	want map[string]any
}

// authorizeRefused runs /authorize with the valid request changed by extra, on a broker set up by opts.
func authorizeRefused(extra url.Values, opts ...func(*Config)) func(t *testing.T) (*env, *http.Response) {
	return func(t *testing.T) (*env, *http.Response) {
		e := newEnv(t, opts...)
		extra = withState(extra)
		return e, e.do(t, "GET", "/authorize?"+authorizeQuery(extra).Encode(), nil, nil)
	}
}

func withState(extra url.Values) url.Values {
	q := url.Values{"state": {secretState}}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// answerRefused shows the consent page, runs between (which may change the broker or the page), then
// answers it with action and headers.
func answerRefused(action string, headers http.Header, between func(t *testing.T, e *env, p *consentPage)) func(t *testing.T) (*env, *http.Response) {
	return func(t *testing.T) (*env, *http.Response) {
		e := newEnv(t)
		p := e.showConsent(t, withState(nil))
		shown := p
		if between != nil {
			between(t, e, &p)
		}
		res := e.answer(t, p, action, headers)
		e.noSecretInAudit(t, shown.flow, shown.binding.Value, p.flow)
		return e, res
	}
}

// cimdRefused shows nothing: it runs /authorize for the claude.ai CIMD document, refused at lookup
// as refusal does.
func cimdRefused(refusal string) func(t *testing.T) (*env, *http.Response) {
	return func(t *testing.T) (*env, *http.Response) {
		c := refusals[refusal](t)
		c.refuse()
		q := withState(url.Values{"client_id": {c.d.ClientID}, "redirect_uri": {c.d.Redirect}})
		return c.e, c.e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil)
	}
}

// deniedBySpelling is a broker whose denylist names the claude.ai document's client ID with its host
// in capitals: the same client up to spelling, so the record must name the entry, not the ID sent.
func deniedBySpelling(t *testing.T) (e *env, d clientdocs.Doc, entry string) {
	t.Helper()
	d = clientdocs.Load(t, "claude-ai")
	srv := clientdocs.Serve(t, d)
	u, err := url.Parse(d.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = strings.ToUpper(u.Host)
	if entry = u.String(); entry == d.ClientID {
		t.Fatalf("the entry %q is spelled as the client ID", entry)
	}
	deny, err := registration.NewDenylist([]string{entry})
	if err != nil {
		t.Fatal(err)
	}
	e = newEnv(t, func(c *Config) { c.Clients = registration.Chain{c.Clients, newCIMDFor(srv, deny)}; c.CIMD = true })
	return e, d, entry
}

// Every refusal of /authorize's and /consent's own checks is one authorization_refused record, by
// its reason class, naming the client only once it is known and never by request text (#812).
func TestEveryAuthorizationRefusalIsAuditedByItsReason(t *testing.T) {
	known := map[string]any{"client_id": clientID, "client_trust": "*"}
	with := func(reason string, fields map[string]any) map[string]any {
		m := map[string]any{"reason": reason, "client_id": nil, "client_trust": nil, "origin": nil, "denylist_entry": nil}
		for k, v := range fields {
			m[k] = v
		}
		return m
	}
	cases := map[string]refusalCase{
		// /authorize: the client and its redirect URI, answered with a page.
		"A1 unknown client": {run: authorizeRefused(url.Values{"client_id": {"no-such-client"}}), want: with(refusedUnknownClient, nil)},
		"A2 client ID denied": {run: func(t *testing.T) (*env, *http.Response) {
			e, d, entry := deniedBySpelling(t)
			q := withState(url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}})
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil)
			e.oneAuditEvent(t, audit.AuthorizationRefused, map[string]any{"denylist_entry": entry})
			return e, res
		}, want: with(refusedClientDenied, map[string]any{"denylist_entry": "*"})},
		"A3 metadata refused":     {run: cimdRefused("document refused"), want: with(refusedMetadataRefused, map[string]any{"client_id": "*"})},
		"A4 redirect not allowed": {run: authorizeRefused(url.Values{"redirect_uri": {"https://evil.example/cb"}}), want: with(refusedRedirectURI, known)},
		// /authorize: the request, redirected to the client with an OAuth error.
		"A5 response type":    {run: authorizeRefused(url.Values{"response_type": {"token"}}), want: with("unsupported_response_type", known)},
		"A6 no PKCE":          {run: authorizeRefused(url.Values{"code_challenge": nil}), want: with(refusedPKCE, known)},
		"A6 plain PKCE":       {run: authorizeRefused(url.Values{"code_challenge_method": {"plain"}}), want: with(refusedPKCE, known)},
		"A7 state too long":   {run: authorizeRefused(url.Values{"state": {strings.Repeat("s", maxState+1)}}), want: with(refusedInvalidRequest, known)},
		"A7 state not VSCHAR": {run: authorizeRefused(url.Values{"state": {"bad\x01state"}}), want: with(refusedInvalidRequest, known)},
		"A7 login too large": {run: func(t *testing.T) (*env, *http.Response) {
			// As TestAuthorizeRefusesARequestItCannotKeepInTheLoginCookie: every field at its limit, in characters JSON escapes.
			prefix := "https://app.example.org/"
			id, redirect := strings.Repeat(`\`, registration.MaxClientIDLen), prefix+strings.Repeat(`\`, registration.MaxRedirectURILen-len(prefix))
			e := newEnv(t)
			e.reg.reregister(id, redirect)
			q := url.Values{"client_id": {id}, "redirect_uri": {redirect}, "state": {strings.Repeat(`"`, maxState)}}
			return e, e.do(t, "GET", "/authorize?"+authorizeQuery(q).Encode(), nil, nil)
		}, want: with(refusedInvalidRequest, map[string]any{"client_id": "*", "client_trust": "*"})},
		"A8 prompt twice":       {run: authorizeRefused(url.Values{"prompt": {"none", "consent"}}), want: with(refusedInvalidRequest, known)},
		"A8 none with consent":  {run: authorizeRefused(url.Values{"prompt": {"none consent"}}), want: with(refusedInvalidRequest, known)},
		"A9 foreign resource":   {run: authorizeRefused(url.Values{"resource": {"https://other.example/mcp"}}), want: with("invalid_target", known)},
		"A10 unsupported scope": {run: authorizeRefused(url.Values{"scope": {"admin"}}), want: with("invalid_scope", known)},
		// /consent: the browser and flow checks, before the flow is trusted.
		"C1 foreign Origin":    {run: answerRefused("deny", http.Header{"Origin": {"https://evil.example"}}, nil), want: with(refusedOrigin, map[string]any{"origin": "https://evil.example"})},
		"C1 no Origin":         {run: answerRefused("deny", http.Header{"Origin": {""}}, nil), want: with(refusedOrigin, nil)},
		"C1 two Origins":       {run: answerRefused("deny", http.Header{"Origin": {issuer, issuer}}, nil), want: with(refusedOrigin, map[string]any{"origin": "multiple"})},
		"C1 cross-site fetch":  {run: answerRefused("deny", http.Header{"Sec-Fetch-Site": {"cross-site"}}, nil), want: with(refusedOrigin, map[string]any{"origin": issuer})},
		"C2 unknown action":    {run: answerRefused("maybe", nil, nil), want: with(refusedInvalidRequest, nil)},
		"C3 flow expired":      {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.now = e.now.Add(FlowLifetime + time.Second) }), want: with(refusedExpired, nil)},
		"C4 flow tampered":     {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) { p.flow = tamperFlow(p.flow) }), want: with(refusedInvalidFlow, nil)},
		"C5 no binding cookie": {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) { p.binding = nil }), want: with(refusedBinding, map[string]any{"client_id": clientID})},
		"C5 another browser's": {run: answerRefused("deny", nil, func(_ *testing.T, _ *env, p *consentPage) {
			p.binding = testCookie(p.binding.Name, strings.Repeat("0", 32))
		}), want: with(refusedBinding, map[string]any{"client_id": clientID})},
		"C6 client removed":     {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.reg.remove(clientID) }), want: with(refusedUnknownClient, map[string]any{"client_id": clientID})},
		"C6 redirect withdrawn": {run: answerRefused("deny", nil, func(_ *testing.T, e *env, _ *consentPage) { e.reg.reregister(clientID, "https://elsewhere.example/cb") }), want: with(refusedRedirectURI, known)},
		"C6 client ID denied": {run: func(t *testing.T) (*env, *http.Response) {
			e, d, entry := deniedBySpelling(t)
			before := e.b.cfg.Clients
			e.b.cfg.Clients = registration.Chain{e.reg, newCIMDFor(clientdocs.Serve(t, d), nil)}
			p := e.showConsent(t, withState(url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}}))
			e.b.cfg.Clients = before
			res := e.answer(t, p, "deny", nil)
			e.oneAuditEvent(t, audit.AuthorizationRefused, map[string]any{"denylist_entry": entry, "client_id": d.ClientID})
			return e, res
		}, want: with(refusedClientDenied, map[string]any{"client_id": "*", "denylist_entry": "*"})},
		// /consent: the answer itself.
		"C7 answered differently": {run: answerRefused("allow", nil, func(t *testing.T, e *env, p *consentPage) {
			_ = e.answer(t, *p, "deny", nil).Body.Close()
			e.now = e.now.Add(2 * ConsentDelay)
		}), want: with(refusedAnswered, known)},
		"C8 allow too soon": {run: answerRefused("allow", nil, nil), want: with(refusedTooSoon, known)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, res := tc.run(t)
			_ = res.Body.Close()
			rec := e.oneAuditEvent(t, audit.AuthorizationRefused, nil)
			for k, v := range tc.want {
				got, ok := rec[k]
				switch {
				case v == nil && ok:
					t.Errorf("%s = %v, want it absent", k, got)
				case v == "*" && (!ok || got == ""):
					t.Errorf("%s is missing", k)
				case v != nil && v != "*" && got != v:
					t.Errorf("%s = %v, want %v", k, got, v)
				}
			}
			if rec["outcome"] != audit.Failure {
				t.Errorf("outcome = %v, want failure", rec["outcome"])
			}
			e.noSecretInAudit(t)
		})
	}
}

// noSecretInAudit fails if any audit record holds the request's state, its PKCE challenge or
// verifier, or one of secrets (a sealed consent flow, a binding cookie).
func (e *env) noSecretInAudit(t *testing.T, secrets ...string) {
	t.Helper()
	all := e.audit.String()
	for _, v := range append([]string{secretState, challenge(), verifier}, secrets...) {
		if v != "" && strings.Contains(all, v) {
			t.Errorf("an audit record holds %q: %s", v, all)
		}
	}
}

// A consent answer whose flow expired and one whose flow was forged get the same answer, byte for
// byte: only the audit record tells them apart (#812).
func TestAnExpiredAndAForgedFlowLookTheSame(t *testing.T) {
	answer := func(t *testing.T, change func(e *env, p *consentPage)) (int, http.Header, string) {
		e := newEnv(t)
		p := e.showConsent(t, nil)
		change(e, &p)
		res := e.answer(t, p, "deny", nil)
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		// The request ID is each answer's own: the page shows it as the reference.
		id := res.Header.Get("X-Request-Id")
		res.Header.Del("X-Request-Id")
		res.Header.Del("Date")
		return res.StatusCode, res.Header, strings.ReplaceAll(string(body), id, "ID")
	}
	es, eh, eb := answer(t, func(e *env, _ *consentPage) { e.now = e.now.Add(FlowLifetime + time.Second) })
	fs, fh, fb := answer(t, func(_ *env, p *consentPage) { p.flow = tamperFlow(p.flow) })
	if es != fs || eb != fb {
		t.Errorf("expired: %d %q\nforged: %d %q", es, eb, fs, fb)
	}
	for k := range eh {
		if eh.Get(k) != fh.Get(k) {
			t.Errorf("header %s: expired %q, forged %q", k, eh.Get(k), fh.Get(k))
		}
	}
	if len(eh) != len(fh) {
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
