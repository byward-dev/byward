package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/entra"
	"github.com/byward-dev/byward/internal/idp/oidc"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	proxyanswer "github.com/byward-dev/byward/internal/upstream/answer"
	"github.com/byward-dev/byward/internal/upstream/relay"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

const oboPublic = "https://mcp.example.com"

// oboEnv is the proxy with On-Behalf-Of to Microsoft Graph, its Entra adapter reaching the fake
// IdP through its HTTP client, in front of an upstream that records what it receives.
type oboEnv struct {
	fake  *fakeidp.IdP
	proxy *Servers
	srv   *httptest.Server
	logs  *logsink.Buffer

	up         *fakeupstream.Server // the HTTP upstream; nil with a stdio one
	mu         sync.Mutex
	refuseWith int // when set, the status the upstream answers every request with
}

func newOBOEnv(t *testing.T, scopes string, opts ...fakeidp.Option) *oboEnv {
	t.Helper()
	return newOBOEnvWith(t, scopes, nil, opts...)
}

// newOBOEnvWith is newOBOEnv with extra settings.
func newOBOEnvWith(t *testing.T, scopes string, env []string, opts ...fakeidp.Option) *oboEnv {
	t.Helper()
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{oboPublic + "/callback/entra"}}
	e := &oboEnv{fake: fakeidp.New(t, fakeidp.Entra, append([]fakeidp.Option{fakeidp.WithClient(app)}, opts...)...), logs: &logsink.Buffer{}}
	// The one Entra provider (sign-in and On-Behalf-Of) reaches the fake through its HTTP client.
	useFakeEntra(t, e.fake, app)
	e.up = fakeupstream.New()
	e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		refuseWith := e.refuseWith
		e.mu.Unlock()
		if refuseWith != 0 {
			w.WriteHeader(refuseWith)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}
	t.Cleanup(e.up.Close)
	settings := append(authEnv(t), "BYWARD_PUBLIC_URL="+oboPublic+"/mcp", "BYWARD_UPSTREAM_URL="+e.up.URL+"/mcp", "BYWARD_OBO_SCOPES="+scopes)
	e.serve(t, nil, append(settings, env...))
	return e
}

// serve starts the proxy loaded from args and settings, logging to e.logs, on e.srv; both are
// closed when the test ends.
func (e *oboEnv) serve(t *testing.T, args, settings []string) {
	t.Helper()
	cfg, _, err := config.Load(args, settings, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, logging.New(e.logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.closeStore != nil {
			_ = s.closeStore()
		}
	})
	e.proxy = s
	e.srv = httptest.NewServer(s.Public.Handler)
	t.Cleanup(e.srv.Close)
}

// send makes a request to the proxy as the browser or client would, for host mcp.example.com.
// Cookies are passed explicitly: the proxy's are Secure (an https public URL) and this server is
// plain http, so a cookie jar would not send them.
func (e *oboEnv) send(t *testing.T, c *http.Client, method, path string, body io.Reader, header http.Header, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(method, e.srv.URL+path, body)
	r.Host = "mcp.example.com"
	for k, v := range header {
		r.Header[k] = v
	}
	for _, ck := range cookies {
		r.AddCookie(ck)
	}
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// metrics scrapes the internal listener.
func (e *oboEnv) metrics(t *testing.T) string {
	t.Helper()
	return internalMetrics(t, e.proxy.Internal.Handler)
}

// upstreamHeaders is the headers of each request the HTTP upstream received, in order.
func (e *oboEnv) upstreamHeaders() []http.Header {
	var h []http.Header
	for _, r := range e.up.Requests() {
		h = append(h, r.Header)
	}
	return h
}

// signIn runs the sign-in of the static client test-app and returns the token response.
func (e *oboEnv) signIn(t *testing.T) map[string]any {
	t.Helper()
	b := newTestBrowser(t, e.srv.URL, oboPublic)
	back := b.signIn(e.fake, url.Values{"redirect_uri": {"http://127.0.0.1:7777/callback"}, "state": {"s"}, "scope": {"mcp"}})
	ret, _ := url.Parse(back.Header.Get("Location"))
	tok := b.send(http.MethodPost, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {ret.Query().Get("code")},
		"client_id": {"test-app"}, "redirect_uri": {"http://127.0.0.1:7777/callback"}, "code_verifier": {testVerifier}}, nil)
	var body map[string]any
	if err := json.NewDecoder(tok.Body).Decode(&body); err != nil || tok.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v", tok.StatusCode, err)
	}
	return body
}

// mcp sends an MCP request with the access token (and any extra headers) and returns the response.
func (e *oboEnv) mcp(t *testing.T, access, body string, extra http.Header) (int, string) {
	t.Helper()
	h := mcpHeader(access)
	for k, v := range extra {
		h[k] = v
	}
	res := e.send(t, http.DefaultClient, "POST", "/mcp", strings.NewReader(body), h)
	return res.StatusCode, answerbody.Read(t, res)
}

const graphUserRead = "https://graph.microsoft.com/User.Read"

const oboToolsCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"whoami"}}`

// ADR-0017: every request to the HTTP upstream carries a token for Microsoft Graph obtained On
// Behalf Of the signed-in user, in its own header (a client's copy is removed), from the cache
// after the first; the proxy's access token does not outlive the stored IdP token.
func TestUpstreamGetsADownstreamTokenOnBehalfOfTheUser(t *testing.T) {
	const idpLife = 20 * time.Minute
	e := newOBOEnv(t, graphUserRead, fakeidp.WithTokenLifetime(idpLife))
	tokens := e.signIn(t)
	if got := tokens["expires_in"].(float64); got > (idpLife - broker.IdPTokenMargin).Seconds() {
		t.Fatalf("expires_in %v: the access token outlives the IdP token it rides on", got)
	}
	access := tokens["access_token"].(string)
	for range 2 {
		if status, body := e.mcp(t, access, oboToolsCall, http.Header{"X-Byward-Downstream-Token": {"Bearer forged"}}); status != http.StatusOK {
			t.Fatalf("MCP request: %d %s", status, body)
		}
	}
	headers := e.upstreamHeaders()
	if len(headers) != 2 {
		t.Fatalf("upstream got %d requests, want 2", len(headers))
	}
	first := headers[0].Values("X-Byward-Downstream-Token")
	if len(first) != 1 || !strings.HasPrefix(first[0], "Bearer ") || strings.Contains(first[0], "forged") {
		t.Fatalf("downstream header %q: want our token alone, the client's removed", first)
	}
	tok := strings.TrimPrefix(first[0], "Bearer ")
	claims := jwtClaims(t, tok)
	if claims["aud"] != fakeidp.GraphAppID || claims["scp"] != "User.Read" {
		t.Fatalf("downstream token aud %v scp %v, want Microsoft Graph User.Read", claims["aud"], claims["scp"])
	}
	if second := headers[1].Get("X-Byward-Downstream-Token"); second != first[0] {
		t.Error("the second request got a different token: the cache was not used")
	}
	if strings.Contains(e.logs.String(), tok) {
		t.Error("the downstream token reached the log")
	}
	if !strings.Contains(e.logs.String(), `"msg":"On-Behalf-Of","reason":"downstream API https://graph.microsoft.com;`) {
		t.Errorf("the startup log does not name the downstream API; log: %s", e.logs)
	}
	// The identity assertion (ADR-0016) still reaches the upstream beside the downstream token.
	assertion, isBearer := strings.CutPrefix(headers[0].Get("Authorization"), "Bearer ")
	if !isBearer || assertion == tok {
		t.Fatal("the upstream got no identity assertion beside the downstream token")
	}
	if sub, _ := jwtClaims(t, assertion)["sub"].(string); !strings.HasPrefix(sub, e.fake.TenantID()+":") {
		t.Fatalf("assertion sub %q, want the signed-in user's key in tenant %s", sub, e.fake.TenantID())
	}
	// No token passthrough: neither the proxy's access token nor the user's IdP token (scp
	// access_as_user) reaches the upstream.
	for name, values := range headers[0] {
		for _, v := range values {
			bearer, isBearer := strings.CutPrefix(v, "Bearer ")
			if strings.Contains(v, access) || (isBearer && strings.Count(bearer, ".") == 2 && jwtClaims(t, bearer)["scp"] == "access_as_user") {
				t.Errorf("header %s carries an inbound token", name)
			}
		}
	}
	metrics := e.metrics(t)
	for _, want := range []string{`byward_downstream_tokens_total{outcome="issued"} 1`, `byward_downstream_tokens_total{outcome="cached"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// ADR-0017 §5 (2026-11-07 amendment): Entra's refusals are answered in the proxy's name, as an
// upstream refusal is (ADR-0025), never as 401 or 403; nothing reaches the upstream; the operator
// gets the admin-consent URL for the user's tenant.
func TestDownstreamRefusalsAreAnsweredInTheProxysName(t *testing.T) {
	cases := []struct {
		name      string
		failure   *fakeidp.Failure
		request   string
		want      string // in the response body
		logWant   string
		auditWant string
		alert     string // the alert reason, or "" for none
		fix       string // the alert line's whole reason
	}{
		{"consent missing, tools/call", &fakeidp.ConsentRequired, oboToolsCall,
			`"isError":true,"resultType":"complete"`, `"admin_consent_url":"https://login.microsoftonline.com/`, `"reason":"consent_required"`, "", ""},
		{"Conditional Access, another method", &fakeidp.InteractionRequired, `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`,
			`"data":{"downstream":"interaction_required"}`, "Conditional Access", `"reason":"interaction_required"`, "", ""},
		{"Entra unavailable", &fakeidp.TemporarilyUnavailable, oboToolsCall,
			"temporarily unavailable", `"reason":"unavailable"`, `"reason":"unavailable"`, "", ""},
		{"any other refusal", &fakeidp.InvalidAssertion, oboToolsCall,
			"could not get access to https://graph.microsoft.com on your behalf", `"idp_error_code":50013`, `"reason":"failed"`, "", ""},
		// The token exchange's consent rule (ADR-0033 §6) is not Entra's: an invalid scope stays failed.
		{"an invalid scope", &fakeidp.InvalidScope, oboToolsCall,
			"could not get access to https://graph.microsoft.com on your behalf", `"idp_error_code":70011`, `"reason":"failed"`, "", ""},
		// #204: Entra rejecting the proxy's own credential needs the operator, so it also alerts; it
		// is failed, not unavailable, as on the token exchange (#755).
		{"client secret rejected", &fakeidp.InvalidClientSecret, oboToolsCall,
			"could not get access to https://graph.microsoft.com on your behalf", `"reason":"failed: ` + idp.AlertCredentialRejected.Hint() + `"`, `"reason":"failed"`, "credential_rejected", idp.AlertCredentialRejected.Hint()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newOBOEnv(t, graphUserRead)
			access := e.signIn(t)["access_token"].(string)
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, c.failure))
			status, body := e.mcp(t, access, c.request, nil)
			if status != http.StatusOK || !strings.Contains(body, c.want) || !json.Valid([]byte(body)) {
				t.Fatalf("answer %d %s, want 200 with %s", status, body, c.want)
			}
			reached := len(e.upstreamHeaders())
			if reached != 0 {
				t.Fatalf("the upstream got %d requests without a downstream token", reached)
			}
			logs := e.logs.String()
			// The audit reason is read from the record itself: the refusal line carries the same
			// "reason":"<outcome>" for a refusal with no hint, as in the token-exchange table.
			if audit, ok := auditRecord(t, logs, "downstream_token_refused"); !ok || !strings.Contains(logs, c.logWant) || !strings.Contains(audit, c.auditWant) ||
				strings.Count(logs, `"event":"downstream_token_refused"`) != 1 {
				t.Fatalf("logs lack %s, or exactly one audit record with %s (got %q):\n%s", c.logWant, c.auditWant, audit, logs)
			}
			// The request itself failed too, over its 200 (#1261).
			if r := auditRecords(t, logs, audit.MCPRequestHandled); len(r) != 1 || r[0]["outcome"] != audit.Failure || r[0]["reason"] != "downstream_token_refused" {
				t.Errorf("mcp_request_handled records %v, want one failure, downstream_token_refused", r)
			}
			// No token in the log: not the proxy's access token, nor any JWT (the identity assertion
			// and the IdP token included).
			if strings.Contains(logs, access) || strings.Contains(logs, "eyJ") {
				t.Error("a token reached the log")
			}
			if c.failure.Claims != "" && strings.Contains(logs, "polids") {
				t.Error("the claims challenge reached the log")
			}
			if strings.Contains(logs, `"resource":`) {
				t.Error("the flat settings' unnamed resource is named in the log")
			}
			if c.failure == &fakeidp.ConsentRequired && !strings.Contains(logs, "/"+e.fake.TenantID()+"/v2.0/adminconsent") {
				t.Error("the admin-consent URL is not for the user's tenant")
			}
			if c.failure != &fakeidp.ConsentRequired && strings.Contains(logs, "admin_consent_url") {
				t.Error("an admin-consent URL for a refusal consent would not fix")
			}
			outcome := strings.TrimSuffix(strings.TrimPrefix(c.auditWant, `"reason":"`), `"`)
			metrics := e.metrics(t)
			if want := `byward_downstream_tokens_total{outcome="` + outcome + `"} 1`; !strings.Contains(metrics, want) {
				t.Errorf("metrics lack %s", want)
			}
			// Every series, the broker's and on_behalf_of, is exported from the start, so an increase()
			// rule sees the first alert.
			for _, op := range append(slices.Clone(broker.IdPOperations), opOnBehalfOf) {
				for _, a := range idp.Alerts {
					if want := `byward_idp_alerts_total{idp="entra",operation="` + op + `",reason="` + string(a) + `"} `; !strings.Contains(metrics, want) {
						t.Errorf("%s is not exported:\n%s", want, metrics)
					}
				}
			}
			nonZero := regexp.MustCompile(`byward_idp_alerts_total\{[^}]*\} [1-9]`).FindAllString(metrics, -1)
			counted := strings.Contains(metrics, `byward_idp_alerts_total{idp="entra",operation="on_behalf_of",reason="`+c.alert+`"} 1`) && len(nonZero) == 1
			refusal := regexp.MustCompile(`(?m)^.*"level":"ERROR","msg":"no downstream token for the upstream request.*$`).FindString(logs)
			// The request's ID reaches Entra as client-request-id and comes back as its correlation_id,
			// as on the broker's IdP calls (ADR-0021 §2, §7).
			id := regexp.MustCompile(`"request_id":"([^"]+)"`).FindStringSubmatch(refusal)
			if id == nil || !strings.Contains(refusal, `"correlation_id":"`+id[1]+`"`) {
				t.Errorf("the refusal line does not carry the request's ID back as Entra's correlation_id: %s", refusal)
			}
			logged := strings.Contains(refusal, `"alert":"`+c.alert+`"`)
			if c.alert == "" { // the series are exported at 0; none may have counted
				counted, logged = len(nonZero) > 0, strings.Contains(logs, `"alert":`)
			}
			if want := c.alert != ""; counted != want || logged != want {
				t.Errorf("alert %q counted %v, logged %v; want both %v\nmetrics:\n%s\nlogs:\n%s", c.alert, counted, logged, want, metrics, logs)
			}
			alertLines := regexp.MustCompile(`(?m)^.*"msg":"IdP alert: the operator must act".*$`).FindAllString(logs, -1)
			if c.alert == "" {
				if len(alertLines) != 0 {
					t.Errorf("an IdP alert line for a refusal that is not an alert:\n%s", logs)
				}
			} else if len(alertLines) != 1 || !strings.Contains(alertLines[0], `"operation":"on_behalf_of"`) ||
				!strings.Contains(alertLines[0], `"alert":"`+c.alert+`"`) || !strings.Contains(alertLines[0], `"reason":"`+c.fix+`"`) {
				t.Errorf("want one on_behalf_of alert line naming the fix, got %d:\n%s", len(alertLines), logs)
			}
		})
	}
}

// Each user gets a downstream token of their own through the middleware: a second user is never
// served the first one's cached token.
func TestEachUserGetsTheirOwnDownstreamToken(t *testing.T) {
	e := newOBOEnv(t, graphUserRead)
	oids := []string{fakeidp.NewGUID(), fakeidp.NewGUID()}
	var access []string
	for _, oid := range oids {
		e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: oid}))
		access = append(access, e.signIn(t)["access_token"].(string))
	}
	for _, a := range []string{access[0], access[1], access[0]} {
		if status, body := e.mcp(t, a, oboToolsCall, nil); status != http.StatusOK {
			t.Fatalf("MCP request: %d %s", status, body)
		}
	}
	headers := e.upstreamHeaders()
	for i, want := range []string{oids[0], oids[1], oids[0]} {
		tok := strings.TrimPrefix(headers[i].Get("X-Byward-Downstream-Token"), "Bearer ")
		if got := jwtClaims(t, tok)["oid"]; got != want {
			t.Fatalf("request %d: downstream token for oid %v, want %s", i, got, want)
		}
	}
	metrics := e.metrics(t)
	for _, want := range []string{`byward_downstream_tokens_total{outcome="issued"} 2`, `byward_downstream_tokens_total{outcome="cached"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// #1310: a downstream token is for the sign-in it was obtained in. When Entra refuses one for the same
// user's other sign-in, that one isn't served the first one's cached token.
func TestASignInIsNotServedTheDownstreamTokenOfTheUsersOtherSignIn(t *testing.T) {
	e := newOBOEnv(t, graphUserRead)
	e.fake.Set(fakeidp.WithUser(fakeidp.User{OID: fakeidp.NewGUID()}))
	first, second := e.signIn(t)["access_token"].(string), e.signIn(t)["access_token"].(string)
	if status, body := e.mcp(t, first, oboToolsCall, nil); status != http.StatusOK || strings.Contains(body, `"isError":true`) {
		t.Fatalf("the first sign-in's request: %d %s", status, body)
	}
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.InteractionRequired))
	if _, body := e.mcp(t, second, oboToolsCall, nil); !strings.Contains(body, "access policy requires a step") {
		t.Errorf("the second sign-in's request was answered %s, want the access policy's refusal", body)
	}
	if _, body := e.mcp(t, first, oboToolsCall, nil); strings.Contains(body, `"isError":true`) {
		t.Errorf("the first sign-in's request no longer gets its cached token: %s", body)
	}
	if got := len(e.upstreamHeaders()); got != 2 {
		t.Errorf("the upstream got %d requests, want the first sign-in's 2", got)
	}
}

// An app-only caller (ADR-0022) has no user to act on behalf of: it is relayed without a downstream
// token, and nothing is exchanged.
func TestAnAppOnlyCallerIsRelayedWithoutADownstreamToken(t *testing.T) {
	d := &downstreamTokens{
		cache: downstream.New(func(context.Context, string, string, downstream.Request) (downstream.Token, error) {
			t.Error("an exchange for an app-only caller")
			return downstream.Token{}, nil
		}, downstream.Request{Scopes: []string{graphUserRead}}, 0, time.Now),
		header: "X-Byward-Downstream-Token", resource: "https://graph.microsoft.com",
		idpToken: func(context.Context, string) (string, time.Time, error) {
			t.Error("a stored IdP token looked up for an app-only caller")
			return "", time.Time{}, nil
		},
		log: slog.New(slog.DiscardHandler),
	}
	var relayed *http.Request
	d.serve(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", strings.NewReader(oboToolsCall)),
		resource.Identity{Subject: "tid:app-oid", ClientID: "app", PrincipalType: resource.PrincipalClient}, true,
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { relayed = r }))
	if relayed == nil {
		t.Fatal("the app-only request was not relayed")
	}
	h := http.Header{}
	d.inject(relayed.Context(), h)
	if v := h.Get("X-Byward-Downstream-Token"); v != "" {
		t.Fatalf("an app-only request got a downstream token %q", v)
	}
}

// A request without a signed-in user, or whose grant holds no IdP token, is refused before
// any exchange, even when the user's token is cached, and never reaches the upstream.
func TestDownstreamRefusesARequestWithoutAUsableGrant(t *testing.T) {
	user := resource.Identity{Subject: "tid:oid", GrantID: "g", ClientID: "c"}
	cases := []struct {
		name        string
		id          resource.Identity
		ok          bool
		idpTokenErr error
	}{
		{"no identity", resource.Identity{}, false, nil},
		{"no subject", resource.Identity{GrantID: "g"}, true, nil},
		{"no grant", resource.Identity{Subject: "tid:oid"}, true, nil},
		{"no IdP token in the grant", user, true, broker.ErrNoIdPAccessToken},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exchanges := 0
			idpTokenErr := error(nil)
			d := &downstreamTokens{
				cache: downstream.New(func(context.Context, string, string, downstream.Request) (downstream.Token, error) {
					exchanges++
					return downstream.Token{AccessToken: "t", ExpiresAt: time.Now().Add(time.Hour)}, nil
				}, downstream.Request{Scopes: []string{graphUserRead}}, 0, time.Now),
				header: "X-Byward-Downstream-Token", resource: "https://graph.microsoft.com",
				idpToken: func(context.Context, string) (string, time.Time, error) {
					return "idp-token", time.Now().Add(time.Hour), idpTokenErr
				},
				log: slog.New(slog.DiscardHandler),
			}
			relayed := 0
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { relayed++ })
			call := func(id resource.Identity, ok bool) (w *httptest.ResponseRecorder, byward bool) {
				w = httptest.NewRecorder()
				ctx, marked := proxyanswer.WatchProxyAnswer(t.Context())
				d.serve(w, httptest.NewRequest("POST", "/mcp", strings.NewReader(oboToolsCall)).WithContext(ctx), id, ok, next)
				return w, marked()
			}
			if _, byward := call(user, true); byward { // warm the cache for the user
				t.Error("the relayed warm-up is marked as byward's own answer")
			}
			idpTokenErr = c.idpTokenErr
			before := exchanges
			w, byward := call(c.id, c.ok)
			if relayed != 1 || exchanges != before || !strings.Contains(w.Body.String(), `"isError":true`) {
				t.Fatalf("relayed %d (want only the warm-up), %d new exchanges, answer %s", relayed, exchanges-before, w.Body)
			}
			if !byward { // else a gateway's own request is refused again at each backoff step (#1206)
				t.Error("the refusal is not marked as byward's own answer")
			}
		})
	}
}

// A request that ends while its downstream token is being obtained, reading its grant or waiting
// for the IdP, was not refused: no refusal is logged or answered as one. An MCP client that went
// away records 499, never sent; at shutdown (shutdown.WithCancel) the MCP client, still there, gets
// 503 on a connection that closes, and can retry (#529). Both exchanges run each cell through their
// real adapter, Entra's On-Behalf-Of and an oidc IdP's token exchange; "while the IdP is asked", the
// request ends only once its token request is held at the IdP's token endpoint (ADR-0033, #672).
func TestARequestThatEndsWhileItsDownstreamTokenIsBeingObtainedIsNotARefusal(t *testing.T) {
	for _, kind := range []struct {
		name    string
		subject string
		// exchange is the kind's adapter against a fake IdP whose token endpoint holds every request
		// until release is closed, signalling arrived as each comes in.
		exchange func(t *testing.T, release, arrived chan struct{}) (downstream.Exchange, downstream.Request)
	}{
		{"On-Behalf-Of", fakeidp.NewGUID() + ":oid", func(t *testing.T, release, arrived chan struct{}) (downstream.Exchange, downstream.Request) {
			app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}}
			fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app))
			p, err := entra.New(entra.Config{Tenant: fake.TenantID(), ClientID: app.ID, ClientAuth: idp.ClientSecret("s3cret"), RedirectURL: oboPublic + "/callback/entra",
				HTTPClient: &http.Client{Transport: holdTokenRequests(fake.Transport(), release, arrived)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Ready(context.Background()); err != nil { // so the exchange goes straight to the held token request
				t.Fatal(err)
			}
			return p.Exchange, downstream.Request{Scopes: []string{graphUserRead}}
		}},
		{"token exchange", "user-key", func(t *testing.T, release, arrived chan struct{}) (downstream.Exchange, downstream.Request) {
			app := fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, TokenExchange: true, ExchangeScopes: map[string]string{"downstream-api": "downstream-api"}}
			fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app))
			p, err := oidc.New(oidc.Config{Issuer: fake.Issuer(), ClientID: app.ID, ClientAuth: idp.ClientSecret("s3cret"), RedirectURL: oboPublic + "/callback/oidc",
				AllowLoopbackHTTP: true, HTTPClient: &http.Client{Transport: holdTokenRequests(fake.Transport(), release, arrived)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Ready(context.Background()); err != nil { // so the exchange goes straight to the held token request
				t.Fatal(err)
			}
			return p.TokenExchange, downstream.Request{Audience: "downstream-api", Scopes: []string{"downstream-api"}}
		}},
	} {
		for _, stage := range []struct {
			name string
			// idpToken reads the request's grant for its IdP token, as the store does: an ended request
			// ends the read.
			idpToken func(ctx context.Context) (string, time.Time, error)
			held     bool // the request ends once its token request is held at the IdP, not before
		}{
			{"while its grant is read", func(ctx context.Context) (string, time.Time, error) { return "", time.Time{}, ctx.Err() }, false},
			{"while the IdP is asked", func(context.Context) (string, time.Time, error) { return "idp-token", time.Now().Add(time.Hour), nil }, true},
		} {
			for _, c := range []struct {
				name       string
				start      func() (context.Context, func())
				status     int
				body       string
				connection string
			}{
				{"the MCP client went away", func() (context.Context, func()) { return context.WithCancel(context.Background()) }, 499, "", ""},
				{"the proxy shuts down", func() (context.Context, func()) { return shutdown.WithCancel(context.Background()) }, http.StatusServiceUnavailable, "the proxy is shutting down\n", "close"},
			} {
				t.Run(kind.name+", "+stage.name+", "+c.name, func(t *testing.T) {
					release, arrived := make(chan struct{}), make(chan struct{}, 1)
					exchange, req := kind.exchange(t, release, arrived)
					// After the fake's own cleanup is registered, so it runs first: the held exchange ends
					// against a live IdP.
					t.Cleanup(func() { close(release) })
					logs := &logsink.Buffer{}
					d := &downstreamTokens{
						cache:  downstream.New(exchange, req, 0, time.Now),
						header: "X-Byward-Downstream-Token", resource: "the API",
						idpToken: func(ctx context.Context, _ string) (string, time.Time, error) { return stage.idpToken(ctx) },
						log:      slog.New(slog.NewJSONHandler(logs, nil)),
					}
					ctx, end := c.start()
					if !stage.held {
						end()
					}
					w := httptest.NewRecorder()
					r := httptest.NewRequestWithContext(ctx, "POST", "/mcp", strings.NewReader(oboToolsCall))
					served := make(chan struct{})
					go func() {
						defer close(served)
						d.serve(w, r, resource.Identity{Subject: kind.subject, GrantID: "g"}, true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
							t.Error("a request that ended was relayed")
						}))
					}()
					if stage.held {
						select {
						case <-arrived:
						case <-served:
							t.Fatalf("answered %d %q before the exchange reached the IdP's token endpoint", w.Code, w.Body)
						case <-time.After(10 * time.Second):
							end()
							<-served // serve never outlives the subtest
							t.Fatal("the exchange never reached the IdP's token endpoint")
						}
						end()
					}
					select {
					case <-served:
					case <-time.After(10 * time.Second):
						t.Fatal("the request ended, but serve did not return")
					}
					if w.Code != c.status || w.Body.String() != c.body || w.Header().Get("Connection") != c.connection {
						t.Fatalf("answer %d %q, Connection %q; want %d %q, %q", w.Code, w.Body, w.Header().Get("Connection"), c.status, c.body, c.connection)
					}
					if got := logs.String(); failureLogged(got) {
						t.Fatalf("logged %s; want nothing at WARN or above for a request that ended", got)
					}
				})
			}
		}
	}
}

// A downstream token that byward's own deadline cut short, such as a gateway resource's for a list, was
// refused by nobody (#1307): the answer, the log and a stdio process's answer say unavailable, which a
// user can retry, not failed.
func TestADownstreamTokenThatMissesItsDeadlineIsUnavailable(t *testing.T) {
	wait := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for name, slow := range map[string]struct{ grant, idp bool }{"while its grant is read": {grant: true}, "while the IdP is asked": {idp: true}} {
		t.Run(name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			d := &downstreamTokens{
				cache: downstream.New(func(ctx context.Context, _, _ string, _ downstream.Request) (downstream.Token, error) {
					if !slow.idp {
						t.Error("the IdP was asked")
					}
					return downstream.Token{}, wait(ctx)
				}, downstream.Request{Scopes: []string{graphUserRead}}, 0, time.Now),
				header: "X-Byward-Downstream-Token", resource: "the API",
				idpToken: func(ctx context.Context, _ string) (string, time.Time, error) {
					if slow.grant {
						return "", time.Time{}, wait(ctx)
					}
					return "idp-token", time.Now().Add(time.Hour), nil
				},
				now: time.Now,
				log: logging.New(logs, "json"),
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			w := httptest.NewRecorder()
			d.serve(w, httptest.NewRequestWithContext(ctx, "POST", "/mcp", strings.NewReader(oboToolsCall)), resource.Identity{Subject: "u", GrantID: "g"}, true,
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("relayed without its downstream token") }))
			if !strings.Contains(w.Body.String(), "temporarily unavailable") || !strings.Contains(logs.String(), `"reason":"unavailable"`) {
				t.Errorf("answered %s and logged %s; want unavailable", w.Body, logs)
			}
			if got := d.forProcess(ctx, stdio.Identity{Subject: "u", Grant: "g"}); got.Error != downstream.Unavailable {
				t.Errorf("a stdio process got %q, want %q", got.Error, downstream.Unavailable)
			}
		})
	}
}

// holdTokenRequests is next with every POST (a token request) held until release is closed or the
// request ends, signalling arrived (without blocking) as each comes in; discovery and keys pass.
func holdTokenRequests(next http.RoundTripper, release, arrived chan struct{}) http.RoundTripper {
	return heldTokenRequests{next, release, arrived}
}

type heldTokenRequests struct {
	next    http.RoundTripper
	release chan struct{}
	arrived chan struct{}
}

func (h heldTokenRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost {
		select {
		case h.arrived <- struct{}{}:
		default:
		}
		select {
		case <-h.release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return h.next.RoundTrip(r)
}

// #204: a refusal the IdP's error marks as an alert names the IdP's own fix when it has one, else
// the alert's default, on the refusal line; any other refusal is not an alert. (The count is per
// exchange, in TestDownstreamRefusalsAreAnsweredInTheProxysName.)
func TestARefusalThatNeedsTheOperatorNamesTheFix(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    *idp.Error
		reason string // the refusal line's whole reason
	}{
		{"the IdP's own hint", &idp.Error{Class: idp.Fatal, Alert: idp.AlertCredentialRejected, OperatorHint: "AADSTS7000222: the client secret has expired"},
			"failed: AADSTS7000222: the client secret has expired"},
		{"the alert's default", &idp.Error{Class: idp.Fatal, Alert: idp.AlertCredentialRejected}, "failed: " + idp.AlertCredentialRejected.Hint()},
		{"an unusable credential", &idp.Error{Class: idp.Unavailable, Alert: idp.AlertCredentialUnusable}, "unavailable: " + idp.AlertCredentialUnusable.Hint()},
		{"a protocol violation", &idp.Error{Class: idp.Fatal, Alert: idp.AlertProtocol}, "failed: " + idp.AlertProtocol.Hint()},
		{"no alert", &idp.Error{Class: idp.Unavailable}, "unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			d := &downstreamTokens{
				cache: downstream.New(func(context.Context, string, string, downstream.Request) (downstream.Token, error) {
					return downstream.Token{}, c.err
				}, downstream.Request{Scopes: []string{graphUserRead}}, 0, time.Now),
				header: "X-Byward-Downstream-Token", resource: "https://graph.microsoft.com",
				idpToken: func(context.Context, string) (string, time.Time, error) {
					return "idp-token", time.Now().Add(time.Hour), nil
				},
				idp: "entra", log: logging.New(logs, "json"),
			}
			w := httptest.NewRecorder()
			d.serve(w, httptest.NewRequest("POST", "/mcp", strings.NewReader(oboToolsCall)), resource.Identity{Subject: "tid:oid", GrantID: "g"}, true,
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a refused request was relayed") }))
			line := logs.String()
			if !strings.Contains(line, `"level":"ERROR","msg":"no downstream token`) || !strings.Contains(w.Body.String(), `"isError":true`) {
				t.Fatalf("answer %d %s, logs %s: want a logged refusal in the proxy's name", w.Code, w.Body, line)
			}
			if !strings.Contains(line, `"reason":"`+c.reason+`"`) {
				t.Errorf("the refusal's reason is not %q:\n%s", c.reason, line)
			}
			if c.err.Alert == "" {
				if strings.Contains(line, `"alert":`) {
					t.Errorf("a refusal that is not an alert carries one:\n%s", line)
				}
			} else if !strings.Contains(line, `"alert":"`+string(c.err.Alert)+`"`) {
				t.Errorf("the refusal line lacks alert %q:\n%s", c.err.Alert, line)
			}
		})
	}
}

// With On-Behalf-Of off, the header is still removed from inbound requests, whatever else the
// upstream gets: an upstream that reads it must never get a client's value (ADR-0017 §3). The access
// token keeps its usual lifetime.
func TestDownstreamHeaderIsStrippedAndTokensUncappedWhenOnBehalfOfIsOff(t *testing.T) {
	cred := filepath.Join(t.TempDir(), "upstream-credential")
	if err := os.WriteFile(cred, []byte("k-123"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		env    []string
		forged http.Header // besides the downstream header
		want   map[string]string
	}{
		{"by default", nil, nil, nil},
		{"with the operator's upstream credential", []string{"BYWARD_UPSTREAM_CREDENTIAL_FILE=" + cred, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			http.Header{"X-Api-Key": {"forged"}}, map[string]string{"X-Api-Key": "k-123"}},
		{"with plain identity headers", []string{"BYWARD_IDENTITY_HEADERS=true"},
			http.Header{config.HeaderSubject: {"forged"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newOBOEnvWith(t, "", c.env, fakeidp.WithTokenLifetime(20*time.Minute))
			tokens := e.signIn(t)
			if got := tokens["expires_in"].(float64); got != broker.DefaultAccessLifetime.Seconds() {
				t.Fatalf("expires_in %v, want the usual %v: the access token is capped at the IdP token only with On-Behalf-Of", got, broker.DefaultAccessLifetime.Seconds())
			}
			h := http.Header{"X-Byward-Downstream-Token": {"Bearer forged"}}
			for k, v := range c.forged {
				h[k] = v
			}
			if status, body := e.mcp(t, tokens["access_token"].(string), oboToolsCall, h); status != http.StatusOK {
				t.Fatalf("MCP request: %d %s", status, body)
			}
			headers := e.upstreamHeaders()
			if len(headers) != 1 {
				t.Fatalf("the upstream got %d requests, want 1", len(headers))
			}
			got := headers[0]
			if v := got.Values("X-Byward-Downstream-Token"); len(v) != 0 {
				t.Fatalf("the upstream got %q, want no downstream header", v)
			}
			for k, want := range c.want {
				if v := got.Get(k); v != want {
					t.Errorf("%s = %q, want the proxy's %q", k, v, want)
				}
			}
			for k := range c.forged {
				if v := got.Get(k); v == "forged" {
					t.Errorf("%s reached the upstream with the client's value", k)
				}
			}
		})
	}
}

// jwtClaims decodes a JWT's payload without verifying it (the fake IdP issued it).
func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// doctor names the downstream API, the header and the consent it needs.
func TestDoctorDescribesOnBehalfOf(t *testing.T) {
	cfg := &config.Config{Resources: []config.Resource{{Upstream: config.Upstream{URL: mustURL(t, "https://upstream.example/mcp"), AssertionHeader: "Authorization", OBOScopes: []string{graphUserRead}, OBOHeader: "X-Byward-Downstream-Token"}}}}
	msg := upstreamResult(cfg, &cfg.Resources[0].Upstream, noProxy).Message
	for _, want := range []string{"On-Behalf-Of", graphUserRead, "X-Byward-Downstream-Token", "admin consent"} {
		if !strings.Contains(msg, want) {
			t.Errorf("doctor says %q, missing %q", msg, want)
		}
	}
}

func TestDoctorDescribesOnBehalfOfForAStdioUpstream(t *testing.T) {
	cfg := &config.Config{Resources: []config.Resource{{Upstream: config.Upstream{Command: []string{"/usr/bin/server"}, OBOScopes: []string{graphUserRead}}}}}
	msg := upstreamResult(cfg, &cfg.Resources[0].Upstream, noProxy).Message
	for _, want := range []string{"BYWARD_DOWNSTREAM_TOKEN_SOCKET", graphUserRead, "admin consent"} {
		if !strings.Contains(msg, want) {
			t.Errorf("doctor says %q, missing %q", msg, want)
		}
	}
}

// For a token exchange, doctor names the audience and the IdP setup, never Entra's admin consent,
// for either kind of upstream.
func TestDoctorDescribesTheTokenExchange(t *testing.T) {
	for name, cfg := range map[string]*config.Config{
		"HTTP":  {Resources: []config.Resource{{Upstream: config.Upstream{URL: mustURL(t, "https://upstream.example/mcp"), AssertionHeader: "Authorization", OBOAudience: "downstream-api", OBOHeader: "X-Byward-Downstream-Token"}}}},
		"stdio": {Resources: []config.Resource{{Upstream: config.Upstream{Command: []string{"/usr/bin/server"}, OBOAudience: "downstream-api"}}}},
	} {
		msg := upstreamResult(cfg, &cfg.Resources[0].Upstream, noProxy).Message
		if !strings.Contains(msg, "a token-exchange token for downstream-api") || !strings.Contains(msg, "(set up the IdP for the token exchange") ||
			strings.Contains(msg, "admin consent") || strings.Contains(msg, "On-Behalf-Of") {
			t.Errorf("%s upstream: doctor says %q", name, msg)
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// #195: with the assertion moved, the downstream token may go in Authorization. The upstream then
// sees exactly one Authorization, the downstream token, never the client's proxy token.
func TestTheDownstreamTokenCanReplaceAuthorization(t *testing.T) {
	e := newOBOEnvWith(t, graphUserRead, []string{"BYWARD_ASSERTION_HEADER=X-Byward-Assertion", "BYWARD_OBO_HEADER=Authorization"})
	access := e.signIn(t)["access_token"].(string)
	if status, body := e.mcp(t, access, oboToolsCall, nil); status != http.StatusOK {
		t.Fatalf("MCP request: %d %s", status, body)
	}
	headers := e.upstreamHeaders()
	if len(headers) != 1 {
		t.Fatalf("the upstream got %d requests, want 1", len(headers))
	}
	got := headers[0].Values("Authorization")
	if len(got) != 1 || !strings.HasPrefix(got[0], "Bearer ") || strings.Contains(got[0], access) {
		t.Fatalf("Authorization %q: want exactly one, the downstream token, never the client's", got)
	}
	if aud := jwtClaims(t, strings.TrimPrefix(got[0], "Bearer "))["aud"]; aud != fakeidp.GraphAppID {
		t.Fatalf("Authorization carries a token for %v, want Microsoft Graph", aud)
	}
	if !strings.HasPrefix(headers[0].Get("X-Byward-Assertion"), "Bearer ") {
		t.Fatal("the identity assertion did not reach its own header")
	}
}

// #827: through New, BYWARD_OBO_HEADER_VALUE decides the downstream header's form, with Entra's
// On-Behalf-Of and with a Keycloak token exchange (argocd-mcp's setup): Bearer <token> by default, the
// token alone with bare, for an upstream such as argocd-mcp that adds Bearer itself. The client's copy
// is removed either way, and the identity assertion keeps Bearer <JWT>.
func TestTheDownstreamHeaderCarriesTheTokenInTheConfiguredForm(t *testing.T) {
	for _, c := range []struct {
		name     string
		exchange bool // a Keycloak token exchange to downstream-api, not Entra's On-Behalf-Of for Graph
		env      []string
		prefix   string
	}{
		{"by default", false, nil, "Bearer "},
		{"bearer", false, []string{"BYWARD_OBO_HEADER_VALUE=bearer"}, "Bearer "},
		{"bare", false, []string{"BYWARD_OBO_HEADER_VALUE=bare"}, ""},
		{"by default with a token exchange", true, nil, "Bearer "},
		{"bare with a token exchange", true, []string{"BYWARD_OBO_HEADER_VALUE=bare"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var e *oboEnv
			aud := any(fakeidp.GraphAppID)
			if c.exchange {
				e, aud = newExchangeEnvWithKey(t, "keycloak", nil, c.env), "downstream-api"
			} else {
				e = newOBOEnvWith(t, graphUserRead, c.env)
			}
			access := e.signIn(t)["access_token"].(string)
			forged := http.Header{"X-Byward-Downstream-Token": {"forged"}}
			if status, body := e.mcp(t, access, oboToolsCall, forged); status != http.StatusOK {
				t.Fatalf("MCP request: %d %s", status, body)
			}
			headers := e.upstreamHeaders()
			if len(headers) != 1 {
				t.Fatalf("the upstream got %d requests, want 1", len(headers))
			}
			got := headers[0].Values("X-Byward-Downstream-Token")
			if len(got) != 1 {
				t.Fatalf("downstream header %q: want exactly one, the client's removed", got)
			}
			tok, ok := strings.CutPrefix(got[0], c.prefix)
			if !ok || strings.HasPrefix(tok, "Bearer ") || strings.Contains(tok, "forged") {
				t.Fatalf("downstream header %q: want %q and the token", got[0], c.prefix)
			}
			if got := jwtClaims(t, tok)["aud"]; got != aud {
				t.Fatalf("the downstream header carries a token for %v, want %v", got, aud)
			}
			assertion, isBearer := strings.CutPrefix(headers[0].Get("Authorization"), "Bearer ")
			if !isBearer || assertion == tok {
				t.Fatalf("Authorization %q: want the identity assertion as Bearer <JWT>", headers[0].Get("Authorization"))
			}
		})
	}
}

// #827: inject writes the token as Bearer <token>, or alone when bare, replacing whatever the header held.
func TestInjectWritesTheDownstreamTokenInItsForm(t *testing.T) {
	ctx := context.WithValue(context.Background(), downstreamKey{}, "downstream-token")
	for _, c := range []struct {
		name string
		bare bool
		want string
	}{
		{"bearer", false, "Bearer downstream-token"},
		{"bare", true, "downstream-token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &downstreamTokens{header: "X-Api-Token", bare: c.bare}
			h := http.Header{"X-Api-Token": {"forged"}}
			d.inject(ctx, h)
			if got := h.Values("X-Api-Token"); !slices.Equal(got, []string{c.want}) {
				t.Fatalf("X-Api-Token %q, want %q", got, c.want)
			}
		})
	}
}

// #195: with OBO in Authorization a user's request carries the downstream token there, and an
// app-only caller's, which gets none, carries no Authorization at all; the client's copy is removed
// either way.
func TestWithOBOInAuthorizationTheUpstreamGetsTheDownstreamTokenOrNothing(t *testing.T) {
	up := fakeupstream.New()
	up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{}}`)
	}
	t.Cleanup(up.Close)
	cfg := &config.Config{Resources: []config.Resource{{Upstream: config.Upstream{URL: mustURL(t, up.URL+"/mcp"), AssertionHeader: "X-Byward-Assertion", OBOHeader: "Authorization", HeaderTimeout: time.Minute}}}}
	log := slog.New(slog.DiscardHandler)
	d := &downstreamTokens{
		cache: downstream.New(func(context.Context, string, string, downstream.Request) (downstream.Token, error) {
			return downstream.Token{AccessToken: "downstream-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
		}, downstream.Request{Scopes: []string{graphUserRead}}, 0, time.Now),
		header: cfg.Resources[0].Upstream.OBOHeader, resource: "https://graph.microsoft.com", log: log,
		idpToken: func(context.Context, string) (string, time.Time, error) {
			return "idp-token", time.Now().Add(time.Hour), nil
		},
	}
	relayTo := httpUpstream(&cfg.Resources[0].Upstream, log, relay.WithInject(d.inject))
	for _, c := range []struct {
		name string
		id   resource.Identity
		want []string
	}{
		{"a user", resource.Identity{Subject: "tid:oid", GrantID: "g", PrincipalType: resource.PrincipalUser}, []string{"Bearer downstream-token"}},
		{"an app-only caller", resource.Identity{Subject: "tid:app", ClientID: "app", PrincipalType: resource.PrincipalClient}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(up.Requests())
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, c.id, true, relayTo) }))
			defer srv.Close()
			r, err := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(oboToolsCall))
			if err != nil {
				t.Fatal(err)
			}
			r.Header = mcpHeader("the-clients-proxy-token")
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			got := up.Requests()[before:]
			if len(got) != 1 {
				t.Fatalf("the upstream got %d requests, want 1 (serve answered %d)", len(got), res.StatusCode)
			}
			if a := got[0].Header.Values("Authorization"); !slices.Equal(a, c.want) {
				t.Fatalf("Authorization %q, want %q", a, c.want)
			}
		})
	}
}

// #196: a refusal names the downstream API to the user; one addressed by its app ID is named as an
// application, so the user is not shown a bare GUID. A token exchange's audience is named as given,
// as an application when it is a client ID.
func TestRefusalsNameTheDownstreamAPI(t *testing.T) {
	for _, c := range []struct{ name, api, want string }{
		{"Microsoft Graph", entraAPI([]string{graphUserRead}), "access to https://graph.microsoft.com"},
		{"an API of one's own", entraAPI([]string{"api://00000000-0000-0000-0000-0000000000aa/Files.Read"}), "access to api://00000000-0000-0000-0000-0000000000aa"},
		{"an API addressed by its app ID", entraAPI([]string{"6dae42f8-4368-4678-94ff-3960e28e3630/.default"}), "access to the application 6dae42f8-4368-4678-94ff-3960e28e3630"},
		{"a token exchange's client ID audience", "downstream-api", "access to the application downstream-api"},
		{"a token exchange's URI audience", "https://downstream.example/api", "access to https://downstream.example/api"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The exchange fails as Entra does without admin consent (AADSTS65001).
			d := newDownstreamTokens(func(context.Context, string, string, downstream.Request) (downstream.Token, error) {
				return downstream.Token{}, &idp.Error{Class: idp.SignInAgain, Code: entra.CodeConsentRequired}
			}, downstream.Request{Scopes: []string{"s"}}, c.api, "X-Byward-Downstream-Token", entraConsentRequired, nil, "entra",
				func(context.Context, string) (string, time.Time, error) {
					return "idp-token", time.Now().Add(time.Hour), nil
				},
				slog.New(slog.DiscardHandler), Observability{})
			w := httptest.NewRecorder()
			d.serve(w, httptest.NewRequest("POST", "/mcp", strings.NewReader(oboToolsCall)), resource.Identity{Subject: "tid:oid", GrantID: "g"}, true,
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a refused request was relayed") }))
			if !strings.Contains(w.Body.String(), c.want) {
				t.Fatalf("answer %s does not name %q", w.Body, c.want)
			}
		})
	}
}
