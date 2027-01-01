package broker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/entra"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/clientsim"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
	"github.com/byward-dev/byward/internal/testutil/sealingkey"
	"github.com/byward-dev/byward/internal/token"
)

const (
	issuer        = "https://mcp.example.com"
	resourceID    = "https://mcp.example.com/mcp"
	clientID      = "static-client"
	otherClientID = "other-client"
	clientCB      = "http://127.0.0.1:43210/callback"
	webClientID   = "web-client"
	unverifiedID  = "unverified-client"
	hostileName   = "Free \u202eTools\x1b[0m Helper"
	webCB         = "https://app.example.org/oauth/callback"
	loopbackID    = "loopback-client" // registered without a port, so any loopback port matches (ADR-0009 §2)
	loopbackCB    = "http://127.0.0.1/callback"
)

var t0 = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

// errStoreDown is the failure the broker tests inject into the store (memstore.Fail, memstore.Down).
var errStoreDown = errors.New("store down")

// failingStore is an empty store whose methods return err.
func failingStore(err error, methods ...string) *memstore.Store {
	s := memstore.New()
	s.Fail(err, methods...)
	return s
}

// storeErr is errStoreDown when on, else nil: a failure a test switches on and off.
func storeErr(on bool) error {
	if on {
		return errStoreDown
	}
	return nil
}

// staticClient is a minimal in-test public client. Authenticate mirrors the client-ID checks of
// registration's client authentication: a Basic user (form-encoded) and a form client_id must
// both name this client.
type staticClient struct {
	id, redirect, name string
	trust              registration.TrustLevel
	anyPort            bool // match the redirect as ADR-0009 does, any loopback port
}

func (c staticClient) ID() string                     { return c.id }
func (c staticClient) Name() string                   { return c.name }
func (c staticClient) Trust() registration.TrustLevel { return c.trust }
func (staticClient) AllowsGrantType(string) bool      { return true }

func (staticClient) AuthMethods() []registration.AuthMethod {
	return []registration.AuthMethod{registration.None}
}
func (c staticClient) RedirectAllowed(u string) error {
	err := registration.MatchRedirect([]string{c.redirect}, u)
	if err == nil && !c.anyPort && u != c.redirect {
		return &registration.RedirectError{Reason: registration.ReasonNotRegistered, Registered: []string{c.redirect}, Sent: u}
	}
	return err
}
func (c staticClient) Authenticate(_ context.Context, f url.Values, h http.Header, _ registration.Audience, _ time.Time) (registration.AudForm, error) {
	if user, _, ok := (&http.Request{Header: h}).BasicAuth(); ok {
		if u, err := url.QueryUnescape(user); err != nil || u != c.id {
			return "", errors.New("Basic client ID mismatch")
		}
	}
	if id := f.Get("client_id"); id != "" && id != c.id {
		return "", errors.New("client_id mismatch")
	}
	// Mirrors registration's private_key_jwt rule: the assertion's sub (and iss) must be the client.
	if as := f.Get("client_assertion"); as != "" && assertionSubject(as) != c.id {
		return "", errors.New("assertion subject mismatch")
	}
	return "", nil
}

// registry knows clientID and otherClientID (loopback) and webClientID (https). A test can remove
// a client or change its redirect URI, as an operator would between page and answer.
type registry struct {
	mu       sync.Mutex
	removed  map[string]bool
	redirect map[string]string
	demoted  map[string]bool   // clients whose trust the operator withdrew: NotVerified
	named    map[string]string // a client's name as it registered it (rename): NotVerified, as a DCR client is
	down     bool              // every lookup fails, as a store outage would
}

func (r *registry) Client(_ context.Context, id string) (registration.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		return nil, errors.New("registry unavailable")
	}
	if r.removed[id] {
		return nil, registration.ErrUnknownClient
	}
	cb := map[string]string{clientID: clientCB, otherClientID: clientCB, webClientID: webCB, unverifiedID: clientCB, loopbackID: loopbackCB}[id]
	if alt, ok := r.redirect[id]; ok {
		cb = alt // a changed redirect, or a client a test added with reregister
	}
	if cb == "" {
		return nil, registration.ErrUnknownClient
	}
	if r.demoted[id] {
		return staticClient{id: id, redirect: cb, name: "Test app", trust: registration.NotVerified}, nil
	}
	if name, ok := r.named[id]; ok {
		return staticClient{id: id, redirect: cb, name: name, trust: registration.NotVerified}, nil
	}
	if id == loopbackID {
		return staticClient{id: id, redirect: loopbackCB, name: "Loopback app", trust: registration.Verified, anyPort: true}, nil
	}
	if id == unverifiedID {
		return staticClient{id: id, redirect: cb, name: hostileName, trust: registration.NotVerified}, nil
	}
	return staticClient{id: id, redirect: cb, name: "Test app", trust: registration.Verified}, nil
}

func (r *registry) fail() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = true
}

// demote withdraws a client's trust, as removing its host from the trusted list does.
func (r *registry) demote(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.demoted == nil {
		r.demoted = map[string]bool{}
	}
	r.demoted[id] = true
}

// rename gives a client the name it registered, as a DCR client chooses its own.
func (r *registry) rename(id, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.named == nil {
		r.named = map[string]string{}
	}
	r.named[id] = name
}

func (r *registry) remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removed[id] = true
}

func (r *registry) reregister(id, redirect string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.redirect[id] = redirect
}

type env struct {
	srv    *httptest.Server
	b      *Broker
	st     *memstore.Store
	sealer *token.Sealer
	cfg    Config // as passed to New
	idpBox *token.Box
	keyDir string // the broker's sealing keys; a test may rotate them (rotateKeys)
	fake   *fakeidp.IdP
	reg    *registry
	now    time.Time
	audit  *logsink.Buffer // the audit stream, JSON lines
	logs   *logsink.Buffer // the operator log, JSON lines
	idpOps []string        // "operation outcome" per IdP call
	alerts []string        // "operation reason" per IdP alert
}

// keyRing writes one sealing key, k1, into a new directory and loads it.
func keyRing(t *testing.T) (*token.KeyRing, string) {
	t.Helper()
	dir := sealingkey.Dir(t)
	r, err := token.LoadKeyRing(dir, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return r, dir
}

// newEnv builds a broker against the fake IdP; opts adjust its Config before New.
func newEnv(t *testing.T, opts ...func(*Config)) *env {
	t.Helper()
	e := &env{now: t0, st: memstore.New(), audit: &logsink.Buffer{}, logs: &logsink.Buffer{},
		reg: &registry{removed: map[string]bool{}, redirect: map[string]string{}}}
	clock := func() time.Time { return e.now }
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{issuer + "/callback/entra"}}
	e.fake = fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app), fakeidp.WithClock(clock))
	prov, err := entra.New(entra.Config{Tenant: e.fake.TenantID(), ClientID: app.ID, ClientAuth: idp.ClientSecret("s3cret"),
		RedirectURL: issuer + "/callback/entra", HTTPClient: e.fake.HTTPClient(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	ring, keyDir := keyRing(t)
	e.keyDir = keyDir
	res, _ := url.Parse(resourceID)
	e.sealer, _ = token.NewSealer(ring, resourceID)
	login, _ := token.NewBox(ring, token.PurposeLogin, clock)
	consent, _ := token.NewBox(ring, token.PurposeConsent, clock)
	e.idpBox, _ = token.NewBox(ring, token.PurposeIdPTokens, clock)
	// The production loggers, so tests see only the attributes their allowlist keeps.
	cfg := Config{Issuer: issuer, Origin: issuer, Resources: []Resource{{URL: res, Scope: "mcp", Sealer: e.sealer, Default: true}}, IdPName: "entra", IdPLabel: "Microsoft Entra",
		IdPScopes: prov.Scope(), IdP: prov, Clients: e.reg, Store: e.st, LoginBox: login, IdPTokenBox: e.idpBox,
		ConsentBox: consent, SecureCookies: true, Log: logging.New(e.logs, "json"),
		Audit: audit.New(logging.New(e.audit, "json"), nil, clock), Now: clock,
		ObserveIdP:      func(op, outcome string, _ time.Duration) { e.idpOps = append(e.idpOps, op+" "+outcome) },
		ObserveIdPAlert: func(op, reason string) { e.alerts = append(e.alerts, op+" "+reason) }}
	for _, o := range opts {
		o(&cfg)
	}
	e.start(t, cfg)
	return e
}

// start builds the broker from cfg, syncs its deny list and serves it, as the proxy does at
// startup.
func (e *env) start(t *testing.T, cfg Config) {
	t.Helper()
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Deny().Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.cfg, e.b = cfg, b
	mux := http.NewServeMux()
	e.b.Register(mux)
	// The logging middleware gives each request the ID that error pages show as the reference.
	e.srv = httptest.NewTLSServer(logging.Middleware(slog.New(slog.NewTextHandler(io.Discard, nil)), mux))
	t.Cleanup(e.srv.Close)
}

// client is the broker's test client, set not to follow redirects. It is the server's one shared
// client and each call sets it again, so concurrent requests take it once and share it.
func (e *env) client() *http.Client {
	c := e.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// send runs r against the broker without following redirects.
func (e *env) send(t *testing.T, r *http.Request) *http.Response {
	t.Helper()
	res, err := e.client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func (e *env) do(t *testing.T, method, path string, body url.Values, cookies []*http.Cookie) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(body.Encode())
	}
	r, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if body != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return e.send(t, r)
}

func (e *env) doBasic(t *testing.T, path string, body url.Values, user string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(body.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(user, "")
	return e.send(t, r)
}

const verifier = "verifier-0123456789-0123456789-0123456789-abc"

func challenge() string { return fakeidp.CodeChallenge(verifier) }

var titleRE = regexp.MustCompile(`<title>(.*?)</title>`)

// pageTitle is the title of the HTML page in res.
func pageTitle(t *testing.T, res *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(res.Body)
	m := titleRE.FindSubmatch(b)
	if m == nil {
		t.Fatalf("not an HTML page: %d %s", res.StatusCode, b)
	}
	return html.UnescapeString(string(m[1]))
}

// authorizeQuery is a valid authorization request; a nil value in extra removes that parameter.
func authorizeQuery(extra url.Values) url.Values {
	q := url.Values{"client_id": {clientID}, "redirect_uri": {clientCB}, "response_type": {"code"},
		"code_challenge": {challenge()}, "code_challenge_method": {"S256"}, "state": {"client-state"}}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// consentPage is a shown consent page: its sealed flow and the binding cookie.
type consentPage struct {
	flow      string
	binding   *http.Cookie
	body      string
	requestID string // the X-Request-Id of the page's response
}

var flowRE = regexp.MustCompile(`name="flow" value="([^"]+)"`)

// showConsent runs /authorize and returns the consent page it shows.
func (e *env) showConsent(t *testing.T, extra url.Values) consentPage {
	t.Helper()
	res := e.do(t, "GET", "/authorize?"+authorizeQuery(extra).Encode(), nil, nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize: %d %s", res.StatusCode, body)
	}
	m := flowRE.FindSubmatch(body)
	if m == nil {
		t.Fatalf("no consent form in %s", body)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("authorize set %d cookies, want the binding cookie only", len(cookies))
	}
	return consentPage{flow: html.UnescapeString(string(m[1])), binding: cookies[0], body: string(body), requestID: res.Header.Get("X-Request-Id")}
}

// answer posts the consent form as the browser would: our Origin, same-origin, the binding cookie,
// and for Allow the confirmation box ticked, as a user must (formAnswer sends a form as given).
// headers replaces request headers; an empty value removes one.
func (e *env) answer(t *testing.T, p consentPage, action string, headers http.Header) *http.Response {
	t.Helper()
	return e.send(t, e.answerRequest(p, action, headers))
}

// answerRequest is the consent page's form post of action, as answer sends it.
func (e *env) answerRequest(p consentPage, action string, headers http.Header) *http.Request {
	return e.formAnswer(p, clientsim.ConsentForm(p.flow, action), headers)
}

// formAnswer is answerRequest's request with form as given, unsent.
func (e *env) formAnswer(p consentPage, form url.Values, headers http.Header) *http.Request {
	r, _ := http.NewRequest("POST", e.srv.URL+"/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", issuer)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for k, v := range headers {
		if len(v) == 0 || v[0] == "" {
			r.Header.Del(k)
		} else {
			r.Header[http.CanonicalHeaderKey(k)] = v
		}
	}
	if p.binding != nil {
		r.AddCookie(p.binding)
	}
	return r
}

// startLogin runs /authorize → consent (Allow, after the delay) → fake Entra (auto-login) and
// returns the login cookie and the IdP's redirect to /callback/entra.
func (e *env) startLogin(t *testing.T, extra url.Values) (*http.Cookie, *url.URL) {
	t.Helper()
	p := e.showConsent(t, extra)
	e.now = e.now.Add(ConsentDelay)
	res := e.answer(t, p, "allow", nil)
	if res.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("consent: %d %s", res.StatusCode, b)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("consent set %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if !strings.HasPrefix(c.Name, "__Host-byw_login_") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("login cookie %+v: want __Host- prefix, HttpOnly, Secure, SameSite=Lax, Path=/", c)
	}
	_, cb := e.toCallback(t, res)
	if !strings.HasPrefix(cb.String(), issuer+"/callback/entra") {
		t.Fatalf("IdP redirected to %s", cb)
	}
	return c, cb
}

// signIn runs the whole login and returns the redirect to the MCP client.
func (e *env) signIn(t *testing.T, extra url.Values) *url.URL {
	t.Helper()
	c, cb := e.startLogin(t, extra)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	if res.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("callback: %d %s", res.StatusCode, b)
	}
	cleared := false
	for _, rc := range res.Cookies() {
		cleared = cleared || (rc.Name == c.Name && rc.MaxAge < 0)
	}
	if !cleared {
		t.Fatalf("callback did not clear the login cookie: %v", res.Header.Values("Set-Cookie"))
	}
	back, _ := url.Parse(res.Header.Get("Location"))
	return back
}

// redeemWithoutRefresh redeems code and fails unless the grant is mcp alone, with no refresh token.
func (e *env) redeemWithoutRefresh(t *testing.T, code string) {
	t.Helper()
	if r, body := e.redeem(t, code, nil); r.StatusCode != http.StatusOK || body["refresh_token"] != nil || body["scope"] != "mcp" {
		t.Fatalf("token: %d %v, want no refresh token and the scope mcp", r.StatusCode, body)
	}
}

// redeemForm is the /token form that redeems code as the static client, with override's fields
// in place of its own.
func redeemForm(code string, override url.Values) url.Values {
	f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {clientCB}, "client_id": {clientID}, "code_verifier": {verifier}}
	for k, v := range override {
		f[k] = v
	}
	return f
}

func (e *env) redeem(t *testing.T, code string, override url.Values) (*http.Response, map[string]any) {
	t.Helper()
	f := redeemForm(code, override)
	var res *http.Response
	if u := f.Get("__basic"); u != "" {
		f.Del("__basic")
		res = e.doBasic(t, "/token", f, u)
	} else {
		res = e.do(t, "POST", "/token", f, nil)
	}
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res, body
}

func TestStaticClientSignsInWithEntraAndGetsAProxyToken(t *testing.T) {
	e := newEnv(t)
	back := e.signIn(t, nil)
	q := back.Query()
	if !strings.HasPrefix(back.String(), clientCB+"?") || q.Get("state") != "client-state" || q.Get("iss") != issuer || !strings.HasPrefix(q.Get("code"), token.CodePrefix) {
		t.Fatalf("redirect back = %s", back)
	}
	res, body := e.redeem(t, q.Get("code"), nil)
	if res.StatusCode != 200 || body["token_type"] != "Bearer" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token: %d %v", res.StatusCode, body)
	}
	v, _ := token.NewValidator(e.sealer, e.b.Deny(), nil, func() time.Time { return e.now })
	id, err := v.Validate(context.Background(), body["access_token"].(string))
	if err != nil || !strings.Contains(id.Subject, ":") {
		t.Fatalf("validate: %+v %v", id, err)
	}
	g, err := e.st.Grant(context.Background(), firstGrant(e.st))
	if err != nil || g.Subject != id.Subject || g.ClientID != clientID {
		t.Fatalf("grant %+v err %v", g, err)
	}
	plain, err := e.idpBox.Open(string(g.IdPTokens))
	if err != nil {
		t.Fatalf("stored IdP tokens do not open with the IdP-token box: %v", err)
	}
	secrets, err := unmarshalSecrets(plain)
	toks := secrets.Tokens
	if err != nil || strings.Count(toks.IDToken, ".") != 2 || toks.AccessToken == "" {
		t.Fatalf("stored IdP tokens decode to %v (err %v), want the IdP's ID and access tokens", toks, err)
	}
	if bytes.Contains(g.IdPTokens, []byte(toks.IDToken)) {
		t.Fatal("the raw ID token is stored in the clear")
	}
}

func firstGrant(m *memstore.Store) string {
	ids := m.GrantIDs()
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

// lastGrant is the ID of the most recently created grant, or "" when there is none.
func lastGrant(m *memstore.Store) string {
	ids := m.GrantIDs()
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

func TestReusedCodeRevokesTheGrant(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	grant := firstGrant(e.st)
	_, first := e.redeem(t, code, nil)
	res, body := e.redeem(t, code, nil)
	if res.StatusCode != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", res.StatusCode, body)
	}
	v, _ := token.NewValidator(e.sealer, e.b.Deny(), nil, func() time.Time { return e.now })
	if _, err := v.Validate(context.Background(), first["access_token"].(string)); err == nil {
		t.Fatal("the first access token still works after the code was reused")
	}
	if _, err := e.st.Grant(context.Background(), grant); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("grant still in the store after the code was reused: %v", err)
	}
}

func TestTokenEndpointRechecks(t *testing.T) {
	cases := []struct {
		name     string
		override url.Values
		want     string
		status   int
	}{
		{"wrong verifier", url.Values{"code_verifier": {strings.Repeat("x", 43)}}, "invalid_grant", 400},
		{"Basic user that does not decode", url.Values{"__basic": {"%zz"}}, "invalid_client", 401},
		{"Basic user differs from the form client_id", url.Values{"__basic": {otherClientID}}, "invalid_client", 401},
		{"wrong redirect", url.Values{"redirect_uri": {"http://127.0.0.1:43210/other"}}, "invalid_grant", 400},
		{"unknown client", url.Values{"client_id": {"nope"}}, "invalid_client", 401},
		{"foreign resource", url.Values{"resource": {"https://other.example/mcp"}}, "invalid_target", 400},
		{"refresh without a refresh token", url.Values{"grant_type": {"refresh_token"}}, "invalid_grant", 400},
		{"client credentials never", url.Values{"grant_type": {"client_credentials"}}, "unsupported_grant_type", 400},
		{"garbage code", url.Values{"code": {"byw_ac_garbage"}}, "invalid_grant", 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, nil).Query().Get("code")
			res, body := e.redeem(t, code, c.override)
			if res.StatusCode != c.status || body["error"] != c.want || !strings.Contains(body["error_description"].(string), "reference") {
				t.Fatalf("got %d %v", res.StatusCode, body)
			}
		})
	}
}

func TestExpiredCodeIsRejected(t *testing.T) {
	if CodeLifetime != 60*time.Second {
		t.Fatalf("an authorization code lives %s, want the 60 s docs/quality-lenses.md and docs/security-posture.md give", CodeLifetime)
	}
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	e.now = e.now.Add(CodeLifetime + time.Second)
	if res, body := e.redeem(t, code, nil); res.StatusCode != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("got %d %v", res.StatusCode, body)
	}
}

func TestAuthorizeErrors(t *testing.T) {
	e := newEnv(t)
	// Bad client or redirect: an error page, never a redirect (no open redirector). The refusals that
	// redirect back once both are verified are authorizeRedirectErrors.
	for name, title := range map[string]string{
		"unknown client":            "This app is not registered with the proxy.",
		"unregistered redirect URI": "This app asked to return to an address the proxy does not allow.",
	} {
		p := "/authorize?" + authorizeQuery(unverifiedAuthorize[name]).Encode()
		res := e.do(t, "GET", p, nil, nil)
		if res.StatusCode != 400 || res.Header.Get("Location") != "" || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: %d location=%q", p, res.StatusCode, res.Header.Get("Location"))
		}
		if got := pageTitle(t, res); got != title {
			t.Fatalf("%s: page %q, want %q", p, got, title)
		}
	}
}

func TestAuthorizeAcceptsOurResource(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, url.Values{"resource": {resourceID}}).Query().Get("code")
	if res, body := e.redeem(t, code, url.Values{"resource": {resourceID}}); res.StatusCode != 200 {
		t.Fatalf("token: %d %v", res.StatusCode, body)
	}
}

func TestRepeatedScopesAreGrantedOnce(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, url.Values{"scope": {"mcp offline_access mcp"}}).Query().Get("code")
	if res, body := e.redeem(t, code, nil); res.StatusCode != 200 || body["scope"] != "mcp offline_access" {
		t.Fatalf("token: %d scope=%v", res.StatusCode, body["scope"])
	}
}

func TestWithoutStateTheRedirectBackHasNoState(t *testing.T) {
	e := newEnv(t)
	back := e.signIn(t, url.Values{"state": nil})
	if back.Query().Has("state") || back.Query().Get("code") == "" {
		t.Fatalf("redirect back = %s", back)
	}
}

func TestErrorPageEscapesInputAndIsLockedDown(t *testing.T) {
	e := newEnv(t)
	q := url.Values{"client_id": {clientID}, "redirect_uri": {clientCB + `"><script>x</script>`}}
	res := e.do(t, "GET", "/authorize?"+q.Encode(), nil, nil)
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 400 || bytes.Contains(b, []byte("<script>")) || !bytes.Contains(b, []byte("%3Cscript%3E")) {
		t.Fatalf("got %d %s", res.StatusCode, b)
	}
	// A host keeps the characters that a path percent-encodes, so only the page's own escaping stops these.
	q.Set("redirect_uri", `https://a"><script>x</script>`)
	inHost, _ := io.ReadAll(e.do(t, "GET", "/authorize?"+q.Encode(), nil, nil).Body)
	if bytes.Contains(inHost, []byte("<script>")) || !bytes.Contains(inHost, []byte("&lt;script&gt;")) {
		t.Fatalf("got %s, want the host's markup escaped", inHost)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %v", res.Header)
	}
}

// The error page of a refused redirect URI shows each URI by its scheme, host and path only, cleaned and
// cut: never a query, the sent one's or a registered one's, which can hold a secret or the sender's own
// message to the reader (#1309).
func TestTheErrorPageShowsOnlySchemeHostAndPathOfARedirectURI(t *testing.T) {
	const registered = "https://app.example/cb?tenant=REGISTERED"
	long := "https://app.example/" + strings.Repeat("a", 300)
	for _, tc := range []struct{ name, sent, want string }{
		{"a query and a fragment", "https://evil.example/cb?msg=Call+0800+MESSAGE#MESSAGE", "redirect URI https://evil.example/cb rejected: must not contain a fragment"},
		{"a query", "https://evil.example/cb?msg=Call+0800+MESSAGE", "redirect URI not registered: registered https://app.example/cb, sent https://evil.example/cb"},
		{"user information", "https://MESSAGE:pw@evil.example/cb", "redirect URI https://evil.example/cb rejected: must not contain user information"},
		{"only the query differs", "https://app.example/cb?MESSAGE", "sent https://app.example/cb; they differ in a part not shown here, such as the query"},
		{"text that is no URI", "MESSAGE, please call us", "redirect URI <invalid URL> rejected: not an absolute URI"},
		{"a bidi override and a Braille blank in the path", "https://evil.example/a\u202eb\u2800c", "redirect URI https://evil.example/a%E2%80%AEb%E2%A0%80c rejected: not an absolute URI"},
		{"an @ in the path", "https://evil.example/@MESSAGE/cb", "registered https://app.example/cb, sent https://evil.example/…"},
		{"a long path", long, "sent " + long[:199] + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.reg.reregister(clientID, registered)
			res := e.do(t, "GET", "/authorize?"+url.Values{"client_id": {clientID}, "redirect_uri": {tc.sent}}.Encode(), nil, nil)
			b, _ := io.ReadAll(res.Body)
			text := visibleText(string(b))
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(text, tc.want+" Reference:") {
				t.Errorf("got %d %s\nwant 400 and %q", res.StatusCode, text, tc.want)
			}
			for _, hidden := range []string{"MESSAGE", "REGISTERED", "\u202e", "\u2800"} {
				if strings.Contains(string(b), hidden) {
					t.Errorf("%q reached the page: %s", hidden, text)
				}
			}
		})
	}
}

// A registered redirect URI may have an @ in its path: the page still says which host each one names (#1309).
func TestTheErrorPageNamesTheHostsOfRedirectURIsWithAnAtSign(t *testing.T) {
	for sent, want := range map[string]string{
		"https://evil.example/@team/cb":              "registered https://app.example/…, sent https://evil.example/… Reference:",
		"https://app.example/@other/cb":              "registered https://app.example/…, sent https://app.example/…; they differ in a part not shown here, such as the query Reference:",
		"https://user:MESSAGE@evil.example/@team/cb": "redirect URI https://evil.example/… rejected: must not contain user information Reference:",
		"https://evil.example/%zz@":                  "redirect URI <invalid URL> rejected: not an absolute URI Reference:",
	} {
		e := newEnv(t)
		e.reg.reregister(clientID, "https://app.example/@team/cb")
		b, _ := io.ReadAll(e.do(t, "GET", "/authorize?"+url.Values{"client_id": {clientID}, "redirect_uri": {sent}}.Encode(), nil, nil).Body)
		if text := visibleText(string(b)); !strings.Contains(text, want) {
			t.Errorf("for %s the page says %s\nwant %q", sent, text, want)
		}
	}
}

func TestCallbackRejectsALoginItCannotTrust(t *testing.T) {
	const (
		expired  = "This sign-in has expired."
		noCookie = "This sign-in has expired or was started in another browser."
	)
	cases := []struct {
		name  string
		setup func(e *env, c *http.Cookie, q url.Values) []*http.Cookie
		title string
		spent bool // the login cookie sent is expired in the answer
	}{
		{"no login cookie", func(*env, *http.Cookie, url.Values) []*http.Cookie { return nil }, noCookie, false},
		{"login cookie expired", func(e *env, c *http.Cookie, _ url.Values) []*http.Cookie {
			e.now = e.now.Add(LoginLifetime + time.Second)
			return []*http.Cookie{c}
		}, expired, true},
		{"login cookie tampered", func(_ *env, c *http.Cookie, _ url.Values) []*http.Cookie { //nolint:gosec // G124: a client-side copy of the broker's cookie, sent back with a tampered value
			v := []byte(c.Value)
			i := len(v) / 2
			if v[i] == 'A' {
				v[i] = 'B'
			} else {
				v[i] = 'A'
			}
			c.Value = string(v)
			return []*http.Cookie{c}
		}, expired, true},
		{"state differs after the cookie-name prefix", func(_ *env, c *http.Cookie, q url.Values) []*http.Cookie {
			st := []byte(q.Get("state"))
			if st[20] == '0' {
				st[20] = '1'
			} else {
				st[20] = '0'
			}
			q.Set("state", string(st))
			return []*http.Cookie{c}
		}, expired, true},
		{"state too short", func(_ *env, c *http.Cookie, q url.Values) []*http.Cookie {
			q.Set("state", "short")
			return []*http.Cookie{c}
		}, "This sign-in link is not valid.", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			cookie, cb := e.startLogin(t, nil)
			q := cb.Query()
			cookies := c.setup(e, cookie, q)
			res := e.do(t, "GET", "/callback/entra?"+q.Encode(), nil, cookies)
			if got := pageTitle(t, res); res.StatusCode != 400 || got != c.title {
				t.Fatalf("got %d %q, want 400 %q", res.StatusCode, got, c.title)
			}
			if firstGrant(e.st) != "" {
				t.Fatal("a grant was created")
			}
			// A login cookie the state names is spent whether or not it opens (a state too short to name
			// one leaves the cookie alone); a browser deletes it only for the same name and path.
			if c.spent {
				var spent bool
				for _, set := range res.Cookies() {
					spent = spent || (set.Name == cookie.Name && set.Path == "/" && set.MaxAge < 0)
				}
				if !spent {
					t.Fatalf("the login cookie was not expired: %v", res.Cookies())
				}
			}
		})
	}
}

func TestUserDeclinedAtTheIdPGoesBackToTheClient(t *testing.T) {
	e := newEnv(t)
	f := fakeidp.UserDeclinedConsent // error=access_denied, an AADSTS code with no page of its own
	e.fake.Set(fakeidp.FailAuthorize(&f))
	c, cb := e.startLogin(t, nil)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	loc, _ := url.Parse(res.Header.Get("Location"))
	q := loc.Query()
	if res.StatusCode != 302 || !strings.HasPrefix(loc.String(), clientCB+"?") || q.Get("error") != "access_denied" || q.Get("iss") != issuer || q.Get("state") != "client-state" {
		t.Fatalf("got %d %s", res.StatusCode, loc)
	}
	e.oneAuditEvent(t, "login", map[string]any{"outcome": "failure", "reason": "the user declined to sign in", "client_id": clientID, "unconfirmed": true})
}

func TestIdPTokenExchangeFailureShowsAPageWithAReference(t *testing.T) {
	e := newEnv(t)
	f := fakeidp.TemporarilyUnavailable
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantAuthorizationCode, &f))
	c, cb := e.startLogin(t, nil)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	b, _ := io.ReadAll(res.Body)
	ref := res.Header.Get("X-Request-Id")
	if res.StatusCode != http.StatusBadGateway || ref == "" || !bytes.Contains(b, []byte("Reference: <code>"+ref+"</code>")) {
		t.Fatalf("got %d ref=%q %s", res.StatusCode, ref, b)
	}
	if firstGrant(e.st) != "" {
		t.Fatal("a grant was created")
	}
}

func TestMetadataAdvertisesTheBroker(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		res := e.do(t, "GET", p, nil, nil)
		var m map[string]any
		_ = json.NewDecoder(res.Body).Decode(&m)
		if m["issuer"] != issuer || m["token_endpoint"] != issuer+"/token" || m["authorization_response_iss_parameter_supported"] != true ||
			fmt.Sprint(m["scopes_supported"]) != "[mcp offline_access]" {
			t.Fatalf("%s: %v", p, m)
		}
	}
}

// The metadata advertises what registration accepts, and only that: the client assertion algorithms,
// the methods a client may use at /token and /revoke (a secret only with a static secret client), and
// the grant types.
func TestMetadataAdvertisesWhatRegistrationAccepts(t *testing.T) {
	// The secret methods follow only with a static secret client (ADR-0008 §1, amended for #804);
	// the revocation endpoint lists what the token endpoint does (ADR-0006 §7).
	for name, c := range map[string]struct {
		staticSecrets bool
		methods       []string
	}{
		"no static secret client": {false, []string{"none", "private_key_jwt"}},
		"a static secret client":  {true, []string{"none", "private_key_jwt", "client_secret_basic", "client_secret_post"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(cfg *Config) { cfg.StaticSecrets = c.staticSecrets })
			res := e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil)
			var md struct {
				Algs    []string `json:"token_endpoint_auth_signing_alg_values_supported"`
				Methods []string `json:"token_endpoint_auth_methods_supported"`
				Revoke  []string `json:"revocation_endpoint_auth_methods_supported"`
				Grants  []string `json:"grant_types_supported"`
			}
			if err := json.NewDecoder(res.Body).Decode(&md); err != nil {
				t.Fatal(err)
			}
			for _, f := range []struct {
				field     string
				got, want []string
			}{
				{"token_endpoint_auth_signing_alg_values_supported", md.Algs, []string{"RS256", "PS256", "ES256"}},
				{"token_endpoint_auth_methods_supported", md.Methods, c.methods},
				{"revocation_endpoint_auth_methods_supported", md.Revoke, c.methods},
				{"grant_types_supported", md.Grants, []string{"authorization_code", "refresh_token"}},
			} {
				if !slices.Equal(f.got, f.want) {
					t.Errorf("%s = %v, want %v", f.field, f.got, f.want)
				}
			}
		})
	}
}

// /token serves every grant type registration supports (and the metadata advertises): a grant type
// added there without a /token handler would be advertised and then refused. Sent without a code or
// refresh token, each reaches its handler, which refuses it as invalid_grant.
func TestTokenServesEveryGrantTypeRegistrationSupports(t *testing.T) {
	e := newEnv(t)
	for _, g := range registration.GrantTypes() {
		res := e.do(t, "POST", "/token", url.Values{"grant_type": {g}, "client_id": {clientID}}, nil)
		var body map[string]any
		_ = json.NewDecoder(res.Body).Decode(&body)
		if res.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Errorf("grant_type=%s: %d %v, want 400 invalid_grant from its handler", g, res.StatusCode, body)
		}
	}
}

func TestCORSAndMethods(t *testing.T) {
	const md, origin = "/.well-known/oauth-authorization-server", "https://app.example"
	cases := []struct {
		name, method, path string
		status             int
		headers            map[string]string // "" means the header must be absent
	}{
		{"metadata preflight", "OPTIONS", md, 204, map[string]string{"Access-Control-Allow-Origin": origin, "Vary": "Origin", "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS", "Access-Control-Allow-Credentials": ""}},
		{"metadata POST", "POST", md, 405, map[string]string{"Allow": "GET, HEAD, OPTIONS"}},
		{"metadata HEAD", "HEAD", md, 200, map[string]string{"Access-Control-Allow-Origin": origin}},
		{"token GET", "GET", "/token", 405, map[string]string{"Allow": "POST, OPTIONS"}},
		{"token preflight", "OPTIONS", "/token", 204, map[string]string{"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Credentials": ""}},
		{"revoke preflight", "OPTIONS", "/revoke", 204, map[string]string{"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST, OPTIONS"}},
		{"revoke PUT", "PUT", "/revoke", 405, map[string]string{"Allow": "POST, OPTIONS", "Access-Control-Allow-Origin": origin}},
		{"authorize POST", "POST", "/authorize", 405, map[string]string{"Allow": "GET", "Access-Control-Allow-Origin": ""}},
		{"consent GET", "GET", "/consent", 405, map[string]string{"Allow": "POST", "Access-Control-Allow-Origin": ""}},
		{"stylesheet POST", "POST", StylesheetPath, 405, map[string]string{"Allow": "GET, HEAD", "Access-Control-Allow-Origin": ""}},
	}
	e := newEnv(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, _ := http.NewRequest(c.method, e.srv.URL+c.path, nil)
			r.Header.Set("Origin", origin)
			res := e.send(t, r)
			if res.StatusCode != c.status {
				t.Fatalf("status %d, want %d", res.StatusCode, c.status)
			}
			for k, want := range c.headers {
				if got := res.Header.Get(k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			// A 405 ends the request: the endpoint's handler must not run after it.
			if b, _ := io.ReadAll(res.Body); c.status == http.StatusMethodNotAllowed && string(b) != "method not allowed\n" {
				t.Errorf("405 body %q, want only the 405's own text", b)
			}
		})
	}
}

// /token and /revoke read at most 64 KiB of form before they authenticate the client, and a form
// of up to that is read in full.
func TestTokenAndRevokeReadAFormOfUpTo64KiB(t *testing.T) {
	const unreadable = "the request body is not a valid form"
	// The fake client and token get past the form: /token refuses the grant, /revoke answers 200.
	afterTheForm := map[string]int{"/token": http.StatusBadRequest, "/revoke": http.StatusOK}
	e := newEnv(t)
	for _, c := range []struct {
		name    string
		over    int // bytes over 64 KiB
		refused bool
	}{
		{"exactly 64 KiB", 0, false},
		{"one byte over 64 KiB", 1, true},
	} {
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "token": {"x"}, "pad": {""}}
		form.Set("pad", strings.Repeat("A", 64<<10-len(form.Encode())+c.over))
		if n := len(form.Encode()); n != 64<<10+c.over {
			t.Fatalf("form is %d bytes, want %d", n, 64<<10+c.over)
		}
		for _, path := range []string{"/token", "/revoke"} {
			t.Run(c.name+path, func(t *testing.T) {
				res := e.do(t, "POST", path, form, nil)
				var body map[string]any
				_ = json.NewDecoder(res.Body).Decode(&body)
				d, _ := body["error_description"].(string)
				if c.refused {
					wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_request")
				} else if res.StatusCode != afterTheForm[path] {
					t.Fatalf("%d %q, want %d: the whole form read", res.StatusCode, d, afterTheForm[path])
				}
				if strings.HasPrefix(d, unreadable) != c.refused {
					t.Fatalf("%d %q, want the unreadable-form refusal: %t", res.StatusCode, d, c.refused)
				}
			})
		}
	}
}

func TestForeignResource(t *testing.T) {
	ours, _ := url.Parse("https://mcp.example.com/mcp")
	b := &Broker{cfg: Config{Resources: []Resource{{URL: ours, Default: true}}}}
	for res, want := range map[string]bool{"": false, "https://mcp.example.com/mcp": false, "https://mcp.example.com/mcp/": true,
		"https://other.example/mcp": true, "https://mcp.example.com": true} {
		desc, foreign := b.foreignResource(res)
		if foreign != want || (foreign && desc != "this server only issues tokens for https://mcp.example.com/mcp") {
			t.Errorf("foreignResource(%q) = %q, %v; want foreign %v", res, desc, foreign, want)
		}
	}
}

func TestWithoutOfflineLeavesItsInputAlone(t *testing.T) {
	in := []string{offlineAccess, "mcp", offlineAccess}
	if got := withoutOffline(in); !slices.Equal(got, []string{"mcp"}) {
		t.Fatalf("withoutOffline = %v, want [mcp]", got)
	}
	if !slices.Equal(in, []string{offlineAccess, "mcp", offlineAccess}) {
		t.Fatalf("the input changed to %v", in)
	}
}

func TestPKCE(t *testing.T) {
	if pkceMatches(verifier+"x", challenge()) || pkceMatches(verifier, "") {
		t.Fatal("a wrong verifier or an empty challenge matched")
	}
	for n, want := range map[int]bool{42: false, 43: true, 128: true, 129: false} {
		v := strings.Repeat("a", n)
		if got := pkceMatches(v, fakeidp.CodeChallenge(v)); got != want {
			t.Errorf("verifier of %d characters: matches=%v, want %v", n, got, want)
		}
	}
}

func TestFailedBindingAfterConsumeRevokesTheGrant(t *testing.T) {
	for name, override := range map[string]url.Values{
		"wrong verifier":                {"code_verifier": {strings.Repeat("x", 43)}},
		"wrong redirect":                {"redirect_uri": {"http://127.0.0.1:43210/other"}},
		"code issued to another client": {"client_id": {otherClientID}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, nil).Query().Get("code")
			grant := firstGrant(e.st)
			if res, body := e.redeem(t, code, override); res.StatusCode != 400 || body["error"] != "invalid_grant" {
				t.Fatalf("got %d %v", res.StatusCode, body)
			}
			if _, err := e.st.Grant(context.Background(), grant); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("grant still exists after a misused code: %v", err)
			}
			if denied, _ := e.b.Deny().Denied(grant, "", time.Time{}); !denied {
				t.Fatal("grant not on the deny list")
			}
			presenter := clientID // the audit names the client that presented the code
			if c := override.Get("client_id"); c != "" {
				presenter = c
			}
			e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": presenter, "grant_id": grant})
		})
	}
}

// A store outage at any step of a code redemption (spending the code, extending the grant, storing
// the refresh token, reading the grant's identity claims) is a server error, not the client's fault.
func TestStoreOutageAtRedemptionIsAServerError(t *testing.T) {
	for _, c := range []struct{ step, method string }{
		{"spending the code", "ConsumeCode"}, {"extending the grant", "RedeemGrant"}, {"storing the refresh token", "PutRefreshToken"},
		{"reading the grant's identity claims", "Grant"},
	} {
		t.Run(c.step, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
			e.st.Fail(errors.New("database is locked"), c.method)
			res, body := e.redeem(t, code, nil)
			if res.StatusCode != 500 || body["error"] != "server_error" {
				t.Fatalf("got %d %v", res.StatusCode, body)
			}
		})
	}
}

// Two redemptions of one code at once (#1110): the second finds the code spent and revokes the
// grant (ADR-0006 §5) while the first is still issuing. The first then finds its grant gone, and
// that is the client's invalid grant, not a store fault: both answer invalid_grant, no token leaves
// either, the grant stays revoked, and nothing is logged as an ERROR. Each row lets the second
// redemption run to its end right after one of the first's store calls returns.
func TestConcurrentRedemptionsOfOneCodeBothAnswerInvalidGrant(t *testing.T) {
	for _, c := range []struct{ after, failsAt string }{
		{"ConsumeCode", "extending a grant failed"},
		{"RedeemGrant", "storing a refresh token failed"},
		{"PutRefreshToken", "reading a grant's identity claims failed"},
	} {
		t.Run("second redemption after the first's "+c.after, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
			grant := firstGrant(e.st)
			client := e.client()
			var once atomic.Bool
			var secondStatus int
			var secondBody map[string]any
			secondErr := errors.New("the second redemption did not run")
			// The hook runs on the first request's handler goroutine, so it records rather than fails.
			e.st.AfterCall(c.after, func(context.Context) {
				if !once.CompareAndSwap(false, true) { // the second redemption's own calls run this hook too
					return
				}
				r, _ := http.NewRequest("POST", e.srv.URL+"/token", strings.NewReader(redeemForm(code, nil).Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				res, err := client.Do(r)
				if secondErr = err; err == nil {
					secondStatus = res.StatusCode
					_ = json.NewDecoder(res.Body).Decode(&secondBody)
					_ = res.Body.Close()
				}
			})
			first, firstBody := e.redeem(t, code, nil)
			if secondErr != nil {
				t.Fatal(secondErr)
			}
			for name, got := range map[string]struct {
				status int
				body   map[string]any
			}{"first": {first.StatusCode, firstBody}, "second": {secondStatus, secondBody}} {
				if got.status != 400 || got.body["error"] != "invalid_grant" {
					t.Fatalf("%s redemption: got %d %v, want 400 invalid_grant", name, got.status, got.body)
				}
				if got.body["access_token"] != nil || got.body["refresh_token"] != nil {
					t.Fatalf("%s redemption: a token left: %v", name, got.body)
				}
			}
			if !e.grantGone(t, grant) {
				t.Fatal("grant still exists after a reused code")
			}
			if denied, _ := e.b.Deny().Denied(grant, "", time.Time{}); !denied {
				t.Fatal("grant not on the deny list")
			}
			if logs := e.logs.String(); strings.Contains(logs, `"level":"ERROR"`) {
				t.Fatalf("an ERROR was logged:\n%s", logs)
			}
			if recs := e.logRecords(t, c.failsAt+": the grant ended meanwhile"); len(recs) != 1 || recs[0]["level"] != "WARN" {
				t.Fatalf("want one WARN for the first redemption's ended grant, got %v", recs)
			}
		})
	}
}

func TestAssertionSubject(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for jwt, want := range map[string]string{
		enc(`{"alg":"RS256"}`) + "." + enc(`{"sub":"static-client","iss":"static-client"}`) + ".sig": "static-client",
		"not-a-jwt":              "",
		"a.%%%.c":                "",
		"a." + enc(`[1]`) + ".c": "",
	} {
		if got := assertionSubject(jwt); got != want {
			t.Errorf("%q: got %q want %q", jwt, got, want)
		}
	}
}

func assertionFor(sub string) string {
	enc := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	return enc(`{"alg":"ES256"}`) + "." + enc(`{"iss":"`+sub+`","sub":"`+sub+`"}`) + ".sig"
}

func TestAssertionWithoutClientIDFindsTheClient(t *testing.T) {
	cases := []struct {
		name, sub, code string
		status          int
	}{
		{"assertion names the client", clientID, "", 200},
		{"assertion names another client", otherClientID, "invalid_grant", 400},
		{"assertion names nobody", "unknown", "invalid_client", 401},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			code := e.signIn(t, nil).Query().Get("code")
			res, body := e.redeem(t, code, url.Values{"client_id": nil,
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertionFor(c.sub)}})
			if res.StatusCode != c.status || (c.code != "" && body["error"] != c.code) {
				t.Fatalf("got %d %v", res.StatusCode, body)
			}
		})
	}
}

// noAuditEvent requires that no record named name was written.
func (e *env) noAuditEvent(t *testing.T, name string) {
	t.Helper()
	if recs := e.auditEvents(t, name); len(recs) != 0 {
		t.Fatalf("want no %s record, got %v", name, recs)
	}
}

// logRecords returns the log records whose msg is msg, in log order.
func (e *env) logRecords(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var recs []map[string]any
	for _, rec := range logsink.Records[map[string]any](t, e.logs.String()) {
		if rec["msg"] == msg {
			recs = append(recs, rec)
		}
	}
	return recs
}

// fieldIs reports whether rec's key is want; a nil want means key is absent, and a "key":null in the
// log matches neither.
func fieldIs(rec map[string]any, key string, want any) bool {
	got, ok := rec[key]
	if want == nil {
		return !ok
	}
	return ok && got == want
}

// auditEvents returns the audit records with the given event name.
func (e *env) auditEvents(t *testing.T, name string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, rec := range logsink.Records[map[string]any](t, e.audit.String()) {
		if rec["log.type"] != "audit" {
			t.Fatalf("audit record without log.type=audit: %v", rec)
		}
		if rec["event"] == name {
			out = append(out, rec)
		}
	}
	return out
}

// wantFields reports each audit field that differs from want, by name. A want value of "*" means
// the field must be present and non-empty.
func wantFields(t *testing.T, what string, rec map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got, ok := rec[k]
		switch {
		case v == "*" && (!ok || got == ""):
			t.Errorf("%s.%s is missing", what, k)
		case v != "*" && got != v:
			t.Errorf("%s.%s = %v, want %v", what, k, got, v)
		}
	}
}

// oneAuditEvent requires exactly one record named name, checks its fields and returns it.
func (e *env) oneAuditEvent(t *testing.T, name string, want map[string]any) map[string]any {
	t.Helper()
	recs := e.auditEvents(t, name)
	if len(recs) != 1 {
		t.Fatalf("want 1 %s record, got %d: %v", name, len(recs), recs)
	}
	wantFields(t, name, recs[0], want)
	return recs[0]
}

func TestSignInAndRedemptionAreAudited(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	if _, body := e.redeem(t, code, nil); body["access_token"] == nil {
		t.Fatalf("no token: %v", body)
	}
	grant := firstGrant(e.st)
	login := e.oneAuditEvent(t, "login", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": grant,
		"idp": "entra", "user_key": "*", "request_id": "*", "remote_ip": "*"})
	if !strings.Contains(fmt.Sprint(login["user_key"]), ":") {
		t.Errorf("login.user_key = %v, want the tid:oid form", login["user_key"])
	}
	e.oneAuditEvent(t, "token_issued", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": grant, "user_key": login["user_key"],
		"client_assertion_aud": nil}) // no client assertion, no form
	e.noAuditEvent(t, "authorization_refused")
	if strings.Contains(e.audit.String(), code) || strings.Contains(e.audit.String(), token.CodePrefix) {
		t.Fatal("the authorization code reached the audit stream")
	}
	if want := []string{"authorize success", "callback success"}; fmt.Sprint(e.idpOps) != fmt.Sprint(want) {
		t.Fatalf("IdP observations = %v, want %v", e.idpOps, want)
	}
}

func TestReusedCodeIsAuditedAsARevocation(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	grant := firstGrant(e.st)
	e.redeem(t, code, nil)
	e.redeem(t, code, nil)
	revoked := e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": grant})
	if !strings.Contains(fmt.Sprint(revoked["reason"]), "reused") {
		t.Errorf("grant_revoked.reason = %v, want it to say the code was reused", revoked["reason"])
	}
	e.oneAuditEvent(t, "token_rejected", map[string]any{"outcome": "failure", "reason": "invalid_grant"})
}

// ADR-0021 §2, §7: our request ID reaches Entra as client-request-id, comes back as correlation_id,
// and the failure is logged with the IdP's error code, trace ID and correlation ID, never its
// error_description.
func TestIdPFailureIsAuditedAndCorrelatesWithTheIdP(t *testing.T) {
	e := newEnv(t)
	f := fakeidp.InvalidClientSecret // AADSTS7000215; invalid_client counts as unavailable (ADR-0011)
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantAuthorizationCode, &f))
	c, cb := e.startLogin(t, nil)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	ref := res.Header.Get("X-Request-Id")
	// The token endpoint said it, so nothing marks it as unconfirmed (#1311).
	e.oneAuditEvent(t, "login", map[string]any{"outcome": "failure", "request_id": ref, "client_id": clientID, "unconfirmed": nil})
	if strings.Contains(e.logs.String(), "confirmed") {
		t.Errorf("the log calls the token endpoint's own error unconfirmed: %s", e.logs.String())
	}
	for _, want := range []string{`"correlation_id":"` + ref + `"`, `"trace_id":"`, `"idp_error_code":7000215`} {
		if !strings.Contains(e.logs.String(), want) {
			t.Errorf("the IdP failure log lacks %s (our request ID must come back as Entra's correlation_id): %s", want, e.logs.String())
		}
	}
	if strings.Contains(e.logs.String(), f.Description) { // ADR-0021 §7: it may carry user identifiers
		t.Errorf("the IdP's error_description %q reached the log: %s", f.Description, e.logs.String())
	}
	if want := "callback unavailable"; len(e.idpOps) != 2 || e.idpOps[1] != want {
		t.Fatalf("IdP observations = %v, want the callback to be %q", e.idpOps, want)
	}
}

func TestUserDeclinedIsAuditedAsAFailedLogin(t *testing.T) {
	e := newEnv(t)
	c, cb := e.startLogin(t, nil)
	q := url.Values{"state": {cb.Query().Get("state")}, "error": {"access_denied"}, "error_description": {"declined"}}
	res := e.do(t, "GET", "/callback/entra?"+q.Encode(), nil, []*http.Cookie{c})
	// The IdP's description may carry user identifiers or an Auth0 Action's own reason (#1034): never
	// passed on to the client.
	if loc, _ := url.Parse(res.Header.Get("Location")); loc.Query().Get("error_description") != "the user declined to sign in" {
		t.Fatalf("redirect %s, want the fixed description, not the IdP's", loc)
	}
	e.oneAuditEvent(t, "login", map[string]any{"outcome": "failure", "reason": "the user declined to sign in", "client_id": clientID, "unconfirmed": true})
}

// An access_denied that carries an IdP error code byward knows is the IdP refusing the user, not
// the user declining: Entra's assignment required (50105), Conditional Access (53003) and another
// tenant's user (50020) get their own page, never a redirect to the client, and the log line has
// the IdP's code, trace ID and correlation ID; the audit reason names the code (#1021). The log gives the fix
// only for 50105, the one Microsoft documents as coming through the browser (#1311).
// A user who cancels still declines (TestUserDeclinedAtTheIdPGoesBackToTheClient).
func TestEntrasAccessDeniedWithAPageIsTheIdPsRefusalNotTheUserDeclining(t *testing.T) {
	for _, tc := range []struct {
		failure fakeidp.Failure
		page    string // on the error page
		fix     string // in the log, after the check to make first
	}{
		{fakeidp.UserNotAssigned, "You have not been given access to this service.", ". If it did: AADSTS50105: assignment is required"},
		{fakeidp.BlockedByConditionalAccess, "access policy blocked this sign-in.", ""},
		{fakeidp.UserFromOtherTenant, "Your account is not from the organisation this service belongs to.", ""},
	} {
		t.Run(fmt.Sprintf("AADSTS%d", tc.failure.Code), func(t *testing.T) {
			e := newEnv(t)
			f := tc.failure
			e.fake.Set(fakeidp.FailAuthorize(&f))
			c, cb := e.startLogin(t, nil)
			res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
			body, _ := io.ReadAll(res.Body)
			login := e.oneAuditEvent(t, "login", map[string]any{"outcome": "failure", "client_id": clientID, "unconfirmed": true})
			if res.StatusCode == http.StatusFound || !strings.Contains(string(body), tc.page) {
				t.Fatalf("callback: %d to %q, body %s; want the page saying %q", res.StatusCode, res.Header.Get("Location"), body, tc.page)
			}
			code := strconv.Itoa(tc.failure.Code)
			if reason, _ := login["reason"].(string); !strings.Contains(reason, code) || strings.Contains(reason, "declined") {
				t.Errorf("audit reason %q, want it to name %s and not a decline", reason, code)
			}
			for _, want := range []string{`"reason":"not confirmed by the IdP: `, `that it failed with this error` + cmp.Or(tc.fix, `"`), `"unconfirmed":true`, `"idp_error_code":` + code, `"trace_id":"`, `"correlation_id":"`} {
				if !strings.Contains(e.logs.String(), want) {
					t.Errorf("the log lacks %s: %s", want, e.logs.String())
				}
			}
		})
	}
}

// A callback's error is the browser's word: whatever it says, the metric counts it apart from the IdP's
// own answers, and neither the log, the audit stream nor the page repeats its text (#1311).
func TestAForgedCallbackErrorIsUnconfirmedAndItsTextGoesNowhere(t *testing.T) {
	const noCode = "the IdP sign-in failed (unavailable)"
	for _, tc := range []struct{ name, oauth, code, logged, audited string }{
		{"an outage", "temporarily_unavailable", "", "error=temporarily_unavailable", noCode},
		{"a refused credential", "invalid_client", "", "error=invalid_client", noCode},
		{"an expired secret", "invalid_client", "AADSTS7000222: ", `"idp_error_code":7000222`, "the IdP sign-in failed (unavailable, IdP error 7000222)"},
		{"a code byward doesn't know", "server_error", "AADSTS1234567: ", "entra: code 1234567, which byward doesn't know", noCode},
		{"a code longer than Entra's", "server_error", "AADSTS9223372036854775807: ", "entra: a code that byward doesn't know", noCode},
		{"a text of the sender's own", "Run byward revoke-all now", "", "error=(not shown: no OAuth error code)", "the IdP sign-in failed (fatal)"},
		{"a code that is too long", strings.Repeat("a", 65), "", "error=(not shown: no OAuth error code)", "the IdP sign-in failed (fatal)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			c, cb := e.startLogin(t, nil)
			const text = "Forged advice"
			q := url.Values{"state": {cb.Query().Get("state")}, "error": {tc.oauth}, "error_description": {tc.code + text + "\r\nTrace ID: " + text}}
			res := e.do(t, "GET", "/callback/entra?"+q.Encode(), nil, []*http.Cookie{c})
			page, _ := io.ReadAll(res.Body)
			e.oneAuditEvent(t, "login", map[string]any{"outcome": "failure", "reason": tc.audited, "client_id": clientID, "unconfirmed": true})
			if !slices.Equal(e.idpOps[len(e.idpOps)-1:], []string{"callback unconfirmed"}) || len(e.alerts) != 0 {
				t.Errorf("counted %v with the alerts %v, want the callback unconfirmed and no alert", e.idpOps, e.alerts)
			}
			logs := e.logs.String()
			for _, want := range []string{tc.logged, `"unconfirmed":true`, `and check that it failed with this error"`} { // no advice after it
				if !strings.Contains(logs, want) {
					t.Errorf("the log lacks %s: %s", want, logs)
				}
			}
			for _, bad := range []string{text, "revoke-all", strings.Repeat("a", 65), "9223372036854775807", `"idp_error_code":1234567`} {
				if strings.Contains(logs+e.audit.String()+string(page), bad) {
					t.Errorf("the callback's text %q is repeated: %s %s %s", bad, logs, e.audit.String(), page)
				}
			}
		})
	}
}

// stubLimiter records the addresses it is asked about, refuses the endpoints it names, and returns
// err with every decision.
type stubLimiter struct {
	endpoints map[string]bool
	seenIPs   *[]string
	err       error
}

func (l stubLimiter) Allow(_ context.Context, endpoint, ip string) (bool, time.Duration, error) {
	if l.seenIPs != nil {
		*l.seenIPs = append(*l.seenIPs, endpoint+" "+ip)
	}
	if l.endpoints[endpoint] {
		return false, 1500 * time.Millisecond, l.err
	}
	return true, 0, l.err
}

// RFC 6749 §4.1.2.1: a throttled /authorize with a trusted client and redirect tells the MCP client
// at once; RFC 6585: Retry-After in whole seconds, rounded up.
func TestThrottledAuthorizeRedirectsTemporarilyUnavailableToAValidClient(t *testing.T) {
	e := newEnv(t)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"authorize": true}}
	res := e.do(t, "GET", "/authorize?"+authorizeQuery(nil).Encode(), nil, nil)
	loc, _ := res.Location()
	if res.StatusCode != http.StatusFound || loc == nil || !strings.HasPrefix(loc.String(), clientCB+"?") {
		t.Fatalf("throttled authorize = %d to %v, want a redirect to the client", res.StatusCode, loc)
	}
	q := loc.Query()
	for k, want := range map[string]string{"error": "temporarily_unavailable", "state": "client-state", "iss": issuer} {
		if q.Get(k) != want {
			t.Errorf("redirect %s = %q, want %q", k, q.Get(k), want)
		}
	}
	if got := res.Header.Get("Retry-After"); got != "2" {
		t.Errorf("Retry-After = %q, want 2 (1.5 s rounded up)", got)
	}
	if len(res.Cookies()) != 0 {
		t.Error("a throttled authorize must not start a sign-in (no login cookie)")
	}
	e.oneAuditEvent(t, "rate_limited", map[string]any{"outcome": "failure", "reason": "authorize", "remote_ip": "*"})
}

// unverifiedAuthorize are the overrides of authorizeQuery that /authorize cannot trust a redirect for:
// whatever else is wrong with such a request, it gets a page, never a redirect (no open redirector).
var unverifiedAuthorize = map[string]url.Values{
	"unknown client":            {"client_id": {"nobody"}},
	"unregistered redirect URI": {"redirect_uri": {"https://evil.example/cb"}},
}

// Without a client and redirect URI we trust there is nowhere safe to send the error: a throttled
// /authorize must never become an open redirect.
func TestThrottledAuthorizeWithoutATrustedRedirectShowsThe429Page(t *testing.T) {
	for name, override := range unverifiedAuthorize {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"authorize": true}}
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(override).Encode(), nil, nil)
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Location") != "" {
				t.Fatalf("throttled authorize = %d (Location %q), want 429 with no redirect", res.StatusCode, res.Header.Get("Location"))
			}
			if res.Header.Get("Retry-After") != "2" || res.Header.Get("Cache-Control") != "no-store" || !bytes.Contains(body, []byte("Too many sign-in attempts")) {
				t.Fatalf("429 page: Retry-After %q, Cache-Control %q, body %s", res.Header.Get("Retry-After"), res.Header.Get("Cache-Control"), body)
			}
		})
	}
}

func TestThrottledCallbackShowsThe429PageWithoutCallingTheIdPAndKeepsTheLoginForARetry(t *testing.T) {
	e := newEnv(t)
	c, cb := e.startLogin(t, nil)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
	before := len(e.idpOps)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "2" {
		t.Fatalf("throttled callback = %d, Retry-After %q; want 429 and 2", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if len(e.idpOps) != before {
		t.Errorf("the IdP was called for a throttled callback: %v", e.idpOps[before:])
	}
	if firstGrant(e.st) != "" {
		t.Error("a grant was created by a throttled callback")
	}
	e.oneAuditEvent(t, "rate_limited", map[string]any{"outcome": "failure", "reason": "callback"})
	// An interactive login is not spent by the 429: the user's retry once the limit lifts finishes it.
	for _, set := range res.Cookies() {
		if set.Name == c.Name {
			t.Fatalf("the 429 touched the login cookie: %+v", set)
		}
	}
	e.b.cfg.Limiter = nil
	if retry := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); retry.StatusCode != http.StatusFound || !strings.Contains(retry.Header.Get("Location"), "code=") {
		t.Fatalf("the retry after the limit lifted: %d to %q, want a code", retry.StatusCode, retry.Header.Get("Location"))
	}
}

// The user's decision (#55 follow-up design): /token answers 429 + Retry-After + no-store with a
// JSON temporarily_unavailable, before the body is read.
func TestThrottledTokenIsRefusedBeforeItsBodyIsRead(t *testing.T) {
	e := newEnv(t)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"token": true}}
	// A body ParseForm rejects: a 400 would mean it was read before the limit.
	r, _ := http.NewRequest("POST", e.srv.URL+"/token", strings.NewReader("grant_type=%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := e.send(t, r)
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("throttled token with a malformed body = %d, want 429 (the limit comes before parsing)", res.StatusCode)
	}
	if rejected := e.auditEvents(t, "token_rejected"); len(rejected) != 0 {
		t.Errorf("the malformed body was parsed and audited: %v", rejected)
	}
}

func TestRetrySecondsRoundsUpToWholeSecondsAtLeastOne(t *testing.T) {
	for wait, want := range map[time.Duration]int{0: 1, time.Millisecond: 1, time.Second: 1, 1500 * time.Millisecond: 2,
		2 * time.Second: 2, 2*time.Second + time.Nanosecond: 3, 20 * time.Second: 20} {
		if got := retrySeconds(wait); got != want {
			t.Errorf("retrySeconds(%v) = %d, want %d", wait, got, want)
		}
	}
}

func TestThrottledTokenAnswers429JSONAndLeavesTheCodeUnused(t *testing.T) {
	e := newEnv(t)
	code := e.signIn(t, nil).Query().Get("code")
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"token": true}}
	res, body := e.redeem(t, code, nil)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "2" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("throttled token = %d, Retry-After %q, Cache-Control %q; want 429, 2, no-store",
			res.StatusCode, res.Header.Get("Retry-After"), res.Header.Get("Cache-Control"))
	}
	if body["error"] != "temporarily_unavailable" || !strings.Contains(fmt.Sprint(body["error_description"]), "reference ") {
		t.Errorf("throttled token body = %v, want temporarily_unavailable with a reference", body)
	}
	e.oneAuditEvent(t, "rate_limited", map[string]any{"outcome": "failure", "reason": "token"})
	if rejected := e.auditEvents(t, "token_rejected"); len(rejected) != 0 {
		t.Errorf("a throttled request was also audited as token_rejected: %v", rejected)
	}
	// The code was never redeemed, so it still works once the limit lifts.
	e.b.cfg.Limiter = nil
	if res, body := e.redeem(t, code, nil); res.StatusCode != 200 {
		t.Fatalf("after the limit the code must still redeem: %d %v", res.StatusCode, body)
	}
}

func TestEveryOAuthEndpointAsksTheLimiterByClientAddress(t *testing.T) {
	e := newEnv(t)
	var seen []string
	e.b.cfg.Limiter = stubLimiter{seenIPs: &seen}
	code := e.signIn(t, nil).Query().Get("code")
	_, body := e.redeem(t, code, nil)
	e.revokeToken(t, fmt.Sprint(body["access_token"]), clientID)
	want := []string{"authorize 127.0.0.1", "consent 127.0.0.1", "callback 127.0.0.1", "token 127.0.0.1", "revoke 127.0.0.1"}
	if fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("limiter asked %q, want %q (each endpoint once, by client address)", seen, want)
	}
}

// A throttled consent answer is neither read nor recorded: the user starts again after Retry-After.
func TestThrottledConsentShowsThe429PageWithoutReadingTheAnswer(t *testing.T) {
	e := newEnv(t)
	p := e.showConsent(t, nil)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"consent": true}}
	res := e.answer(t, p, "allow", nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "2" || !bytes.Contains(body, []byte("Too many sign-in attempts")) {
		t.Fatalf("throttled consent = %d, Retry-After %q; want 429, 2 and the throttle page: %s", res.StatusCode, res.Header.Get("Retry-After"), body)
	}
	e.noAuditEvent(t, "consent_granted")
	e.noAuditEvent(t, "consent_denied")
	if firstGrant(e.st) != "" {
		t.Error("a throttled consent answer led to a grant")
	}
	e.oneAuditEvent(t, "rate_limited", map[string]any{"outcome": "failure", "reason": "consent"})
}

// The method comes first: a GET to /consent is a 405 and never spends the answer budget.
func TestConsentRejectsOtherMethodsBeforeAskingTheLimiter(t *testing.T) {
	e := newEnv(t)
	var seen []string
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"consent": true}, seenIPs: &seen}
	res := e.do(t, "GET", "/consent", nil, nil)
	if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "POST" {
		t.Fatalf("GET /consent = %d, Allow %q; want 405 with Allow: POST", res.StatusCode, res.Header.Get("Allow"))
	}
	if len(seen) != 0 {
		t.Fatalf("the limiter was asked %v for a GET /consent, want not at all", seen)
	}
}

// The user's decision: /revoke answers as /token does, 429 + Retry-After + no-store + JSON
// temporarily_unavailable, before the body is read.
func TestThrottledRevokeIsRefusedBeforeItsBodyIsRead(t *testing.T) {
	e := newEnv(t)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"revoke": true}}
	r, _ := http.NewRequest("POST", e.srv.URL+"/revoke", strings.NewReader("token=%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := e.send(t, r)
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "2" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("throttled revoke = %d, Retry-After %q, Cache-Control %q; want 429, 2, no-store (and the body unread)",
			res.StatusCode, res.Header.Get("Retry-After"), res.Header.Get("Cache-Control"))
	}
	if body["error"] != "temporarily_unavailable" {
		t.Errorf("throttled revoke body = %v, want temporarily_unavailable", body)
	}
	e.noAuditEvent(t, "token_rejected")
	e.oneAuditEvent(t, "rate_limited", map[string]any{"outcome": "failure", "reason": "revoke"})
}

// A limiter that reports an error with its decision (the shared budgets slow or down, #902) is
// obeyed as if it had none: a refusal still refuses, and a request it lets through is served.
func TestALimiterErrorNeverChangesItsDecision(t *testing.T) {
	e := newEnv(t)
	e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"revoke": true}, err: errors.New("store down")}
	post := func(path string) int {
		r, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader("token=x"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return e.send(t, r).StatusCode
	}
	if got := post("/revoke"); got != http.StatusTooManyRequests {
		t.Errorf("refused revoke with an error = %d, want 429", got)
	}
	if got := post("/token"); got == http.StatusTooManyRequests {
		t.Errorf("allowed token with an error = %d, want it served", got)
	}
}

// Browsers drop a cookie over 4096 bytes (name, value and attributes); the sign-in would then fail
// at the callback as an expired login (#94).
func TestTheLargestRequestsFitTheLoginCookieAndComeBackUnchanged(t *testing.T) {
	prefix := "https://app.example.org/"
	maxID, maxRedirect := strings.Repeat("c", registration.MaxClientIDLen), prefix+strings.Repeat("a", registration.MaxRedirectURILen-len(prefix))
	for _, c := range []struct {
		name, redirect string
		setup          func(*env)
		query          url.Values
	}{
		// Not HTML-escaped: one byte each.
		{"a 512-character state of HTML characters", clientCB, nil, url.Values{"state": {strings.Repeat("<", maxState)}}},
		// JSON escapes each to two bytes.
		{"a 512-character state of quotes and backslashes", clientCB, nil, url.Values{"state": {strings.Repeat(`"\`, maxState/2)}}},
		{"every field at its registration limit", maxRedirect, func(e *env) { e.reg.reregister(maxID, maxRedirect) },
			url.Values{"client_id": {maxID}, "redirect_uri": {maxRedirect}, "scope": {"mcp offline_access"}, "state": {strings.Repeat("&", maxState)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if c.setup != nil {
				c.setup(e)
			}
			cookie, cb := e.startLogin(t, c.query)
			if set := cookie.String(); len(set) >= 4096 {
				t.Fatalf("login cookie is %d bytes with its attributes, want under 4096", len(set))
			}
			res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{cookie})
			back, _ := url.Parse(res.Header.Get("Location"))
			if res.StatusCode != http.StatusFound || back.Scheme+"://"+back.Host+back.Path != c.redirect ||
				back.Query().Get("state") != c.query.Get("state") || back.Query().Get("code") == "" {
				t.Fatalf("callback: %d, Location %q", res.StatusCode, res.Header.Get("Location"))
			}
		})
	}
}

// The bound itself: a login of exactly maxLoginJSON bytes, sealed with the longest key ID, gives a
// login cookie (as startLogin sets it, name and attributes included) under 4096 bytes.
func TestALoginAtTheSizeBoundFitsTheBrowserCookieLimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys") // made 0700 by Write; a TempDir is world-writable under umask 000
	sealingkey.Write(t, dir, strings.Repeat("k", 64))
	ring, err := token.LoadKeyRing(dir, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(c *Config) { c.LoginBox, _ = token.NewBox(ring, token.PurposeLogin, c.Now) })
	l := login{ClientID: clientID, RedirectURI: clientCB, Challenge: challenge(), Scopes: []string{"mcp", "offline_access"},
		IdPState: randomID() + randomID(), Nonce: randomID(), Verifier: randomID() + randomID(), State: "a"}
	base, err := encodeLogin(l)
	if err != nil {
		t.Fatal(err)
	}
	l.State = strings.Repeat("a", maxLoginJSON-len(base)+1)
	if plain, err := encodeLogin(l); err != nil || len(plain) != maxLoginJSON {
		t.Fatalf("padded login is %d bytes (%v), want exactly %d", len(plain), err, maxLoginJSON)
	}
	rec := httptest.NewRecorder()
	e.b.startLogin(rec, httptest.NewRequest("POST", issuer+"/consent", nil), l, e.now)
	set := rec.Header().Get("Set-Cookie")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(set, "__Host-byw_login_") {
		t.Fatalf("startLogin: %d, Set-Cookie %.40q", rec.Code, set)
	}
	if len(set) >= 4096 {
		t.Fatalf("a %d-byte login makes a %d-byte cookie, want under 4096", maxLoginJSON, len(set))
	}
}

func TestALoginIsKeptUpToTheSizeBoundAndRefusedOneByteOver(t *testing.T) {
	// A one-character state, so the state key is present; each further character adds one byte.
	base, err := encodeLogin(login{State: "a"})
	if err != nil {
		t.Fatal(err)
	}
	pad := maxLoginJSON - len(base) + 1
	if _, err := encodeLogin(login{State: strings.Repeat("a", pad)}); err != nil {
		t.Fatalf("a login of exactly %d bytes was refused: %v", maxLoginJSON, err)
	}
	if _, err := encodeLogin(login{State: strings.Repeat("a", pad+1)}); !errors.Is(err, errLoginTooLarge) {
		t.Fatalf("a login of %d bytes: %v, want errLoginTooLarge", maxLoginJSON+1, err)
	}
}

func TestAStateMayHoldOnlyVisibleASCIIAndSpacesOrBeEmpty(t *testing.T) {
	for s, want := range map[string]bool{"": true, " ": true, "~": true, "a b~!": true,
		"\x1f": false, "\t": false, "\x7f": false, "é": false, "\u2028": false} {
		if got := validState(s); got != want {
			t.Errorf("validState(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestAuthorizeRefusesARequestItCannotKeepInTheLoginCookie(t *testing.T) {
	prefix := "https://app.example.org/"
	// The longest client ID and redirect URI, made of characters JSON escapes.
	id, redirect := strings.Repeat(`\`, registration.MaxClientIDLen), prefix+strings.Repeat(`\`, registration.MaxRedirectURILen-len(prefix))
	for _, c := range []struct {
		name, desc string
		setup      func(*env)
		query      url.Values
	}{
		{"an invisible character in state", "state may only contain visible ASCII characters and spaces (RFC 6749 Appendix A.5)", nil,
			url.Values{"state": {"a\x01b"}}},
		{"state over 512 bytes", "state is longer than 512 bytes", nil, url.Values{"state": {strings.Repeat("a", maxState+1)}}},
		{"every field at its limit, made of characters JSON escapes", "the request is too large", func(e *env) { e.reg.reregister(id, redirect) },
			url.Values{"client_id": {id}, "redirect_uri": {redirect}, "state": {strings.Repeat(`"`, maxState)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if c.setup != nil {
				c.setup(e)
			}
			res := e.do(t, "GET", "/authorize?"+authorizeQuery(c.query).Encode(), nil, nil)
			q := func() url.Values { loc, _ := url.Parse(res.Header.Get("Location")); return loc.Query() }()
			if res.StatusCode != http.StatusFound || q.Get("error") != "invalid_request" || q.Get("error_description") != c.desc ||
				q.Get("iss") != issuer || len(res.Cookies()) != 0 {
				t.Fatalf("%d %v, cookies %v", res.StatusCode, q, res.Cookies())
			}
		})
	}
}

// Collect drops a revocation after its retention, which must outlive what it still guards. A grant's:
// access tokens of the longest configurable lifetime (validated without a store read, so only the deny
// list refuses them, until exp plus the validator's leeway). A cut-off's: logins in flight when
// revoke-user ran (a retained cut-off refuses their grant); the tokens it covers are the apptoken
// package's TestACutOffOutlivesTheTokensItCovers. Refresh tokens need no revocation row: revoking
// deletes them with the grant (storetest RevokeGrantDeletesItsRowsAndRecordsARevocation,
// RevokeSubjectCutsOffEarlierGrants).
func TestRevocationsOutliveTheTokensAndLoginsTheyCover(t *testing.T) {
	if store.ClockMargin != 5*time.Minute { // the docs give it, and the retentions made with it, in minutes
		t.Errorf("store.ClockMargin is %v, want 5m", store.ClockMargin)
	}
	if lifetime := MaxAccessLifetime + token.Leeway; store.GrantRevocationRetention < lifetime+store.ClockMargin {
		t.Errorf("store.GrantRevocationRetention %v does not outlast the access token lifetime %v by the clock margin", store.GrantRevocationRetention, lifetime)
	}
	if store.CutOffRetention <= LoginLifetime {
		t.Errorf("store.CutOffRetention %v is not longer than the login lifetime %v", store.CutOffRetention, LoginLifetime)
	}
}

// Two replicas that are each just within the clock warning's limit of the database still accept each other's
// tokens (#1317).
func TestReplicasWithinTheClockLimitAreWithinTheLeewayOfEachOther(t *testing.T) {
	if between := 2 * store.ClockLimit; between > token.Leeway || between > idp.Leeway {
		t.Errorf("two replicas can be %v apart without a warning, over the leeway %v or %v", between, token.Leeway, idp.Leeway)
	}
}

// The IdP's redirect is a GET: any other method at the callback gets 405 with Allow, and the login it
// carries stays unused, so the user's GET still finishes the sign-in (#734).
func TestACallbackWithAMethodOtherThanGetOrHeadIs405AndLeavesTheLoginUnused(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		t.Run(method, func(t *testing.T) {
			e := newEnv(t)
			c, cb := e.startLogin(t, nil)
			before, logins := len(e.idpOps), len(e.auditEvents(t, "login"))
			res := e.do(t, method, "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
			if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" {
				t.Fatalf("%s callback = %d, Allow %q; want 405 with Allow: GET, HEAD", method, res.StatusCode, res.Header.Get("Allow"))
			}
			if body, _ := io.ReadAll(res.Body); string(body) != "method not allowed\n" || res.Header.Get("Location") != "" {
				t.Errorf("405 body %q, Location %q; want only the 405's own text and no redirect", body, res.Header.Get("Location"))
			}
			if len(res.Cookies()) != 0 {
				t.Errorf("the 405 set cookies: %v", res.Header.Values("Set-Cookie"))
			}
			if len(e.idpOps) != before || firstGrant(e.st) != "" || len(e.auditEvents(t, "login")) != logins {
				t.Fatalf("the 405 reached the IdP (%v), created a grant (%q) or recorded a login", e.idpOps[before:], firstGrant(e.st))
			}
			if got := answerOf(t, e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})); got.error != "" || got.code == "" {
				t.Fatalf("the GET after the 405: %+v, want a code", got)
			}
		})
	}
}

// HEAD is answered as GET, as before #734: the sign-in finishes with a code.
func TestACallbackByHeadFinishesTheSignInAsAGetDoes(t *testing.T) {
	e := newEnv(t)
	c, cb := e.startLogin(t, nil)
	if got := answerOf(t, e.do(t, "HEAD", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})); got.error != "" || got.code == "" {
		t.Fatalf("HEAD callback: %+v, want a code", got)
	}
}

// A login is used once on the server (#150): replaying a callback with a kept copy of the login
// cookie after it signed in, at any time the cookie still opens, gets the expired-sign-in page, not
// a second answer, and never reaches the IdP.
func TestACallbackReplayedWithAKeptLoginCookieGetsTheExpiredPageAndNeverReachesTheIdP(t *testing.T) {
	e := newEnv(t)
	c, cb := e.startLogin(t, nil)
	if res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); res.StatusCode != http.StatusFound {
		t.Fatalf("first callback: %d", res.StatusCode)
	}
	before, logins := len(e.idpOps), len(e.auditEvents(t, "login"))
	e.now = e.now.Add(LoginLifetime / 2) // the sealed login still opens
	replay := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c})
	if got := pageTitle(t, replay); replay.StatusCode != http.StatusBadRequest || got != "This sign-in has expired." {
		t.Fatalf("replay: %d %q, want 400 This sign-in has expired.", replay.StatusCode, got)
	}
	// The replay attempt is audited, as every refused sign-in state is.
	if recs := e.auditEvents(t, "login")[logins:]; len(recs) != 1 || recs[0]["outcome"] != "failure" || recs[0]["reason"] != "sign-in state missing, invalid or expired" {
		t.Fatalf("login records for the replay: %v, want one failure", recs)
	}
	if len(e.idpOps) != before {
		t.Fatalf("the replay reached the IdP: %v", e.idpOps[before:])
	}
}

// The same when a replica whose clock is a minute fast sealed the login, and so its cookie opens for longer than
// LoginLifetime after it was used: the replay is refused on any replica, for as long as the cookie opens (#1317).
func TestALoginSealedByAFastReplicaIsUsedOnceForAsLongAsItsCookieOpens(t *testing.T) {
	const fast, atTheIdP = time.Minute, 20 * time.Second
	var box *token.Box
	e := newEnv(t, func(c *Config) { box = c.LoginBox })
	start := e.now.Add(700 * time.Millisecond) // the cookie's expiry is in whole seconds
	e.now = start.Add(fast)
	c, cb := e.startLogin(t, nil)
	e.now = start.Add(atTheIdP)
	if res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); res.StatusCode != http.StatusFound {
		t.Fatalf("first callback: %d", res.StatusCode)
	}
	before := len(e.idpOps)
	lastMoment := start.Add(fast + LoginLifetime).Truncate(time.Second).Add(-time.Nanosecond)
	for _, at := range []time.Time{start.Add(atTheIdP + LoginLifetime), lastMoment} {
		e.now = at
		if err := e.st.Collect(t.Context(), e.now); err != nil {
			t.Fatal(err)
		}
		if _, err := box.Open(c.Value); err != nil {
			t.Fatalf("%v after the start the cookie no longer opens: %v", at.Sub(start), err)
		}
		if res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); res.StatusCode != http.StatusBadRequest || len(e.idpOps) != before {
			t.Errorf("replay %v after the start: %d, IdP calls %v; want 400 and none", at.Sub(start), res.StatusCode, e.idpOps[before:])
		}
	}
}

// When the used login cannot be spent, the callback goes no further: the server-error page, no IdP
// call and no grant.
func TestACallbackWhoseLoginCannotBeSpentIsAServerErrorAndNeverReachesTheIdP(t *testing.T) {
	e := newEnv(t)
	c, cb := e.startLogin(t, nil)
	e.st.Fail(errStoreDown, "SpendLogin")
	before := len(e.idpOps)
	if res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}); res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("callback with the store down: %d, want 500", res.StatusCode)
	}
	if len(e.idpOps) != before || firstGrant(e.st) != "" {
		t.Fatalf("the callback went on: IdP calls %v, grant %q", e.idpOps[before:], firstGrant(e.st))
	}
}

// The identity assertion's JWKS is advertised as jwks_uri, at both metadata paths, only when the
// proxy has assertion keys (an HTTP upstream), so a verifier using OIDC discovery finds it (#207).
func TestMetadataAdvertisesTheAssertionKeysOnlyWithThem(t *testing.T) {
	for name, tc := range map[string]struct {
		jwksURI string
	}{"with assertion keys": {"https://mcp.example.com/.well-known/jwks.json"}, "without": {""}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.JWKSURI = tc.jwksURI })
			for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
				var md map[string]any
				if err := json.NewDecoder(e.do(t, "GET", path, nil, nil).Body).Decode(&md); err != nil {
					t.Fatal(err)
				}
				got, ok := md["jwks_uri"]
				if tc.jwksURI == "" && ok || tc.jwksURI != "" && got != tc.jwksURI {
					t.Fatalf("%s: jwks_uri %v (present %v), want %q", path, got, ok, tc.jwksURI)
				}
			}
		})
	}
}
