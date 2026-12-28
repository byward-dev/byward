package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// The two resources of severalServer: a at /a, named "Files", with the scope files, its wording
// filesWording and the name claim in its identity assertion; b at /b/mcp, unnamed, with the scope
// mail and the default claims. Each has its own HTTP upstream and credential.
const (
	severalPublic = "https://mcp.example.com"
	resourceA     = severalPublic + "/a"
	resourceB     = severalPublic + "/b/mcp"
	filesWording  = "Read and change your files"
)

// severalEnv is a wired server with two HTTP resources from a resources file, its fake IdP (Entra,
// or Keycloak with severalOptions.exchange) and a browser at it.
type severalEnv struct {
	t      *testing.T
	fake   *fakeidp.IdP
	srv    *Servers
	b      *testBrowser
	ups    map[string]*fakeupstream.Server // by resource URL
	public http.Handler
	// internal is the internal listener's handler, with internalListen among severalOptions.env.
	internal http.Handler
	logs     *logsink.Buffer
	cfg      *config.Config
	// down turns a gateway upstream off, by resourceA or resourceB (severalOptions.gateway).
	down map[string]*atomic.Bool
}

func severalServer(t *testing.T) *severalEnv {
	t.Helper()
	return severalServerWith(t, severalOptions{})
}

// severalOptions vary severalServer.
type severalOptions struct {
	// shared makes both resources front one upstream, which opens an MCP session (Mcp-Session-Id)
	// on every answer.
	shared bool
	// keys adds keys to a resource's entry in the file, by resource name (a or b).
	keys map[string]map[string]any
	// idp are more options for the fake IdP.
	idp []fakeidp.Option
	// exchange signs in at a fake Keycloak instead of Entra, whose client byward may exchange a
	// token for each of exchangeAudiences, each by the client scope of the same name (ADR-0033).
	exchange bool
	// stdio makes both resources stdio, each the fake stdio upstream (legacy MCP) with its own
	// environment file, which sets SECRET_A or SECRET_B (stdioSecret); ups is then empty. With
	// gateway, a and b are the gateway resource's stdio upstreams, whose probes are the tools env,
	// open, tokenat and elicit (fakestdio's -tools), and keys["g"] are the gateway resource's own keys.
	stdio bool
	// env are more of the proxy's own settings.
	env []string
	// gateway puts a's and b's upstreams, as upstreams a and b, behind the one gateway resource at
	// gatewayResource (ADR-0036), each a 2026-07-28 MCP server with one tool (gatewayUpstream); ups
	// stay keyed by resourceA and resourceB, and down turns each off.
	gateway bool
	// top adds keys to the file's top level, beside resources, such as callers.
	top map[string]any
}

// stdioSecret is the value a stdio resource's environment file of severalOptions.stdio sets, as
// SECRET_<NAME>.
func stdioSecret(name string) string { return "secret-of-" + name }

// internalListen opens the internal listener, for /metrics, given in severalOptions.env.
const internalListen = "BYWARD_INTERNAL_LISTEN=127.0.0.1:0"

// exchangeAudiences are the downstream APIs the fake Keycloak of severalOptions.exchange exchanges for.
var exchangeAudiences = map[string]string{"api-a": "api-a", "api-b": "api-b"}

// severalServerWith is severalServer, varied by o.
func severalServerWith(t *testing.T, o severalOptions) *severalEnv {
	t.Helper()
	shared := o.shared
	var fake *fakeidp.IdP
	env := authEnv(t)
	if o.stdio { // no HTTP resource reads the assertion's keys
		env = stdioAuthEnv(t)
	}
	if o.exchange { // as newExchangeEnvWithKey's keycloak case sets the fake up
		app := fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, RedirectURIs: []string{severalPublic + "/callback/keycloak"},
			TokenExchange: true, ExchangeScopes: exchangeAudiences}
		fake = fakeidp.New(t, fakeidp.Generic, append([]fakeidp.Option{fakeidp.WithClient(app)}, o.idp...)...)
		fake.Set(fakeidp.WithIssuer(fake.URL() + "/realms/byward"))
		// The fake serves http on loopback, which only development mode accepts for an issuer.
		env = oidcEnv(t, "keycloak", fake.Issuer(), app.ID, app.Secrets[0], "BYWARD_DEV=true")
	} else {
		app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{severalPublic + "/callback/entra"}}
		fake = fakeidp.New(t, fakeidp.Entra, append([]fakeidp.Option{fakeidp.WithClient(app)}, o.idp...)...)
		useFakeEntra(t, fake, app)
	}
	ups := map[string]*fakeupstream.Server{}
	dir := t.TempDir()
	var bin string
	if o.stdio {
		var err error
		if bin, err = fakeStdio(); err != nil {
			t.Fatal(err)
		}
		// Each process's token socket lives under the temporary directory, which a long TMPDIR would
		// push over the socket path limit (#307).
		t.Setenv("TMPDIR", faketokensocket.Dir(t))
	}
	var entries, gatewayUps []map[string]any
	down := map[string]*atomic.Bool{}
	for _, r := range []struct {
		url, name, path, scope, credential, display, wording string
		claims                                               []string
	}{
		{resourceA, "a", "/a", "files", "key-for-a", "Files", filesWording, []string{"name"}},
		{resourceB, "b", "/b/mcp", "mail", "key-for-b", "", "", nil},
	} {
		if o.stdio {
			envFile := filepath.Join(dir, r.name+".env")
			if err := os.WriteFile(envFile, []byte("SECRET_"+strings.ToUpper(r.name)+"="+stdioSecret(r.name)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			e := map[string]any{"name": r.name, "path": r.path, "scope": r.scope, "upstream-command": []string{bin, "-mcp"}, "upstream-env-file": envFile}
			if o.gateway {
				e = map[string]any{"name": r.name, "upstream-command": []string{bin, "-tools", "-mcp"}, "upstream-env-file": envFile}
			}
			maps.Copy(e, o.keys[r.name])
			if o.gateway {
				gatewayUps = append(gatewayUps, e)
				continue
			}
			entries = append(entries, e)
			continue
		}
		up := ups[resourceA]
		if up == nil || !shared {
			up = fakeupstream.New()
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if shared {
					w.Header().Set("Mcp-Session-Id", "upstream-session")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
			}
			if o.gateway {
				down[r.url] = &atomic.Bool{}
				up.Handler = gatewayUpstream(down[r.url], gatewayTools[r.name])
			}
			t.Cleanup(up.Close)
		}
		ups[r.url] = up
		cred := filepath.Join(dir, r.name+"-credential")
		if err := os.WriteFile(cred, []byte(r.credential), 0o600); err != nil {
			t.Fatal(err)
		}
		e := map[string]any{"name": r.name, "path": r.path, "upstream-url": up.URL + "/mcp", "scope": r.scope, "assertion-header": "X-Byward-Identity",
			"upstream-credential-file": cred, "upstream-credential-header": "X-Api-Key"}
		if r.display != "" {
			e["resource-name"] = r.display
		}
		if r.wording != "" {
			e["scope-description"] = r.wording
		}
		if r.claims != nil {
			e["assertion-claims"] = r.claims
		}
		maps.Copy(e, o.keys[r.name])
		if o.gateway { // the resource's keys go on the gateway resource, once
			for _, k := range []string{"path", "scope", "resource-name", "scope-description"} {
				delete(e, k)
			}
			gatewayUps = append(gatewayUps, e)
			continue
		}
		entries = append(entries, e)
	}
	if o.gateway {
		g := map[string]any{"name": "g", "path": "/g", "scope": "tools", "upstreams": gatewayUps}
		maps.Copy(g, o.keys["g"])
		entries = []map[string]any{g}
	}
	file := filepath.Join(dir, "resources.json")
	top := map[string]any{"resources": entries}
	maps.Copy(top, o.top)
	raw, _ := json.Marshal(top)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadResourcesFile(t, append(env, o.env...), file)
	logs := &logsink.Buffer{}
	srv, err := New(t.Context(), cfg, logging.New(logs, "json")) // a gateway's background retries end with the test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if srv.closeUpstream != nil { // before the store: as Run stops them
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.closeUpstream(ctx)
		}
		_ = srv.closeStore()
	})
	h := httptest.NewServer(srv.Public.Handler)
	t.Cleanup(h.Close)
	e := &severalEnv{t: t, fake: fake, srv: srv, b: newTestBrowser(t, h.URL, severalPublic), ups: ups, public: srv.Public.Handler, logs: logs, cfg: cfg, down: down}
	if srv.Internal != nil {
		e.internal = srv.Internal.Handler
	}
	return e
}

// authorize sends an authorization request with extra parameters (resource, scope) and the cookies.
func (e *severalEnv) authorize(extra url.Values, cookies []*http.Cookie) *http.Response {
	e.t.Helper()
	return e.b.send(http.MethodGet, "/authorize?"+authorizeQuery(extra).Encode(), nil, cookies)
}

// signIn signs in with the authorization request extra and returns the code and the
// remembered-consent hint cookies the callback set.
func (e *severalEnv) signIn(extra url.Values) (code string, hint []*http.Cookie) {
	e.t.Helper()
	back := e.b.signIn(e.fake, extra)
	loc, _ := url.Parse(back.Header.Get("Location"))
	return loc.Query().Get("code"), hintCookies(back)
}

// token posts form, with the test client's binding, to /token and returns the status and body.
func (e *severalEnv) token(form url.Values) (int, map[string]any) { return e.post("/token", form) }

// post posts form, with the test client's binding, to the broker's endpoint and returns the status
// and body, as postRefresh does for a refresh at /token.
func (e *severalEnv) post(endpoint string, form url.Values) (int, map[string]any) {
	e.t.Helper()
	form.Set("client_id", "test-app")
	r := httptest.NewRequest(http.MethodPost, severalPublic+endpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	e.public.ServeHTTP(w, r)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}

// redeem redeems code, naming resource when it is not "", and returns the access and refresh tokens.
func (e *severalEnv) redeem(code, res string) (access, refresh string) {
	e.t.Helper()
	body := e.redeemed(code, res)
	refresh, _ = body["refresh_token"].(string)
	return body["access_token"].(string), refresh
}

// redeemed redeems code as redeem does and returns the whole token response, which has an access token.
func (e *severalEnv) redeemed(code, res string) map[string]any {
	e.t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}}
	if res != "" {
		form.Set("resource", res)
	}
	status, body := e.token(form)
	if access, _ := body["access_token"].(string); status != http.StatusOK || access == "" {
		e.t.Fatalf("redeeming the code: %d %v", status, body)
	}
	return body
}

// tokenFor signs in for the resource res and returns its access and refresh tokens.
func (e *severalEnv) tokenFor(res string) (access, refresh string) {
	e.t.Helper()
	code, _ := e.signIn(url.Values{"resource": {res}})
	return e.redeem(code, "")
}

// anotherUsersToken signs in as a new user of the fake IdP, who from then on is the one signing in,
// for the resource res and returns their access token.
func (e *severalEnv) anotherUsersToken(res string) string {
	e.t.Helper()
	other := e.fake.User()
	other.OID = fakeidp.NewGUID()
	e.fake.Set(fakeidp.WithUser(other))
	access, _ := e.tokenFor(res)
	return access
}

// call posts an MCP request with the bearer token to the resource URL res and returns the response.
func (e *severalEnv) call(res, bearer string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.callWith(res, mcpHeader(bearer))
}

// callWith is call with the request header h.
func (e *severalEnv) callWith(res string, h http.Header) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.rpcWith(res, h, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
}

// A token for one resource opens at that resource only (ADR-0035 §4, invariant 6): at the other it
// gets 401 and never reaches the other's upstream. Each upstream gets its own resource's credential
// and an identity assertion with its own URL as aud and its own claims, never the other's.
func TestATokenForOneResourceIsRefusedAtAnotherAndEachUpstreamGetsOnlyItsOwn(t *testing.T) {
	e := severalServer(t)
	set := jwks(t, e.public, "mcp.example.com")
	for _, c := range []struct {
		own, other, credential string
		name                   bool // the assertion carries the name claim: a's claims, not b's
	}{
		{resourceA, resourceB, "key-for-a", true},
		{resourceB, resourceA, "key-for-b", false},
	} {
		access, _ := e.tokenFor(c.own)
		if w := e.call(c.own, access); w.Code != http.StatusOK {
			t.Fatalf("%s's token at %s: %d, want 200", c.own, c.own, w.Code)
		}
		last, ok := e.ups[c.own].Last()
		if !ok || last.Header.Get("X-Api-Key") != c.credential {
			t.Fatalf("%s's upstream got the credential %q, want its own", c.own, last.Header.Get("X-Api-Key"))
		}
		raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
		claims := verified(t, set, raw, e.ups[c.own].URL+"/mcp") // aud is this resource's upstream
		if _, has := claims["name"]; has != c.name {
			t.Errorf("%s's identity assertion carries the name claim: %v, want %v", c.own, has, c.name)
		}
		before := len(e.ups[c.other].Requests())
		w := e.call(c.other, access)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") {
			t.Errorf("%s's token at %s: %d %q, want 401 invalid_token", c.own, c.other, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if len(e.ups[c.other].Requests()) != before {
			t.Errorf("%s's token reached %s's upstream", c.own, c.other)
		}
	}
}

// A refresh stays on its grant's resource (ADR-0035 §4): naming another resource gets
// invalid_target, naming none or its own mints a token that opens at its own resource only. A code
// redeemed naming another resource is refused too, and is not spent by the refusal.
func TestARefreshOrCodeStaysOnItsGrantsResource(t *testing.T) {
	e := severalServer(t)
	code, _ := e.signIn(url.Values{"resource": {resourceA}})
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://127.0.0.1/callback"},
		"code_verifier": {testVerifier}, "resource": {resourceB}}
	if status, body := e.token(form); status != http.StatusBadRequest || body["error"] != "invalid_target" {
		t.Fatalf("A's code naming B: %d %v, want invalid_target", status, body)
	}
	_, refresh := e.redeem(code, resourceA)
	if refresh == "" {
		t.Fatal("no refresh token")
	}
	for _, tc := range []struct {
		name, resource, error string
		status                int
	}{
		{"naming the other resource", resourceB, "invalid_target", http.StatusBadRequest},
		{"naming one the server does not serve", severalPublic + "/c", "invalid_target", http.StatusBadRequest},
		{"naming its own", resourceA, "", http.StatusOK},
		{"naming none", "", "", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
			if tc.resource != "" {
				form.Set("resource", tc.resource)
			}
			status, body := e.token(form)
			if status != tc.status || tc.error != "" && body["error"] != tc.error {
				t.Fatalf("%d %v, want %d %s", status, body, tc.status, tc.error)
			}
			if tc.status != http.StatusOK {
				return
			}
			refresh = body["refresh_token"].(string)
			access := body["access_token"].(string)
			if a, b := e.call(resourceA, access).Code, e.call(resourceB, access).Code; a != http.StatusOK || b != http.StatusUnauthorized {
				t.Errorf("the refreshed token: %d at A, %d at B; want 200 and 401", a, b)
			}
		})
	}
	// B's grant, not the first resource's, mints B's token: a refresh mints for its grant's resource,
	// with that resource's claims (B's assertion carries no name claim; A's does).
	set := jwks(t, e.public, "mcp.example.com")
	_, refreshB := e.tokenFor(resourceB)
	status, body := postRefresh(t, e.srv, refreshB)
	access, _ := body["access_token"].(string)
	if status != http.StatusOK || access == "" {
		t.Fatalf("refreshing B's grant: %d %v", status, body["error"])
	}
	if a, b := e.call(resourceA, access).Code, e.call(resourceB, access).Code; a != http.StatusUnauthorized || b != http.StatusOK {
		t.Errorf("B's refreshed token: %d at A, %d at B; want 401 and 200", a, b)
	}
	last, _ := e.ups[resourceB].Last()
	raw, _ := strings.CutPrefix(last.Header.Get("X-Byward-Identity"), "Bearer ")
	if _, has := verified(t, set, raw, e.ups[resourceB].URL+"/mcp")["name"]; has {
		t.Error("B's refreshed token asserts A's name claim")
	}
}

// Consent is remembered per resource (ADR-0035 §4): after the user allows the app for A, a sign-in
// for A goes straight to the IdP, while one for B shows the page again. Each page names its
// resource: A by its resource-name, the unnamed B by its host and path.
func TestOneResourcesConsentDoesNotCoverAnother(t *testing.T) {
	e := severalServer(t)
	page := e.authorize(url.Values{"resource": {resourceA}}, nil)
	if body := answerbody.Read(t, page); !strings.Contains(body, "Files") || strings.Contains(body, "mcp.example.com/b/mcp") {
		t.Errorf("A's consent page does not name A alone: %.600s", body)
	}
	_, hint := e.signIn(url.Values{"resource": {resourceA}})
	if len(hint) != 1 {
		t.Fatalf("hint cookies %d, want 1", len(hint))
	}
	if again := e.authorize(url.Values{"resource": {resourceA}}, hint); again.StatusCode != http.StatusSeeOther {
		t.Fatalf("A again: %d, want straight to the IdP", again.StatusCode)
	}
	other := e.authorize(url.Values{"resource": {resourceB}}, hint)
	body := answerbody.Read(t, other)
	if other.StatusCode != http.StatusOK || !consentFlow.MatchString(body) {
		t.Fatalf("B after A's consent: %d, want B's consent page", other.StatusCode)
	}
	if !strings.Contains(body, "mcp.example.com/b/mcp") || strings.Contains(body, "Files") {
		t.Errorf("B's consent page does not name B alone: %.600s", body)
	}
}

// With a resources file, each resource serves its own path-inserted metadata, with its own scope,
// and its 401 names that metadata; the root metadata answers 404, since no one resource owns it
// (ADR-0035 §5). Each MCP endpoint is matched exactly. The authorization server's metadata lists
// every resource's scope.
func TestEachResourceHasItsOwnMetadataAndTheRootHasNone(t *testing.T) {
	e := severalServer(t)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		e.public.ServeHTTP(w, httptest.NewRequest(http.MethodGet, severalPublic+path, nil))
		return w
	}
	if w := get(resource.WellKnownPath); w.Code != http.StatusNotFound {
		t.Errorf("the root metadata: %d, want 404", w.Code)
	}
	for _, c := range []struct{ res, path, scope string }{{resourceA, "/a", "files"}, {resourceB, "/b/mcp", "mail"}} {
		w := get(resource.WellKnownPath + c.path)
		var doc struct {
			Resource string   `json:"resource"`
			Scopes   []string `json:"scopes_supported"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != http.StatusOK || doc.Resource != c.res || !slices.Equal(doc.Scopes, []string{c.scope}) {
			t.Errorf("%s's metadata: %d %+v, want its own", c.res, w.Code, doc)
		}
		want := `Bearer resource_metadata="` + severalPublic + resource.WellKnownPath + c.path + `", scope="` + c.scope + `"`
		if w := e.call(c.res, ""); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != want {
			t.Errorf("%s without a token: %d %q, want 401 %q", c.res, w.Code, w.Header().Get("WWW-Authenticate"), want)
		}
	}
	for _, p := range []string{"/a/", "/a/x", "/b", "/b/mcp/", "/mcp"} {
		if w := e.call(severalPublic+p, ""); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404: only each resource's path is an MCP endpoint", p, w.Code)
		}
	}
	w := get("/.well-known/oauth-authorization-server")
	var as struct {
		Scopes []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &as); err != nil || !slices.Equal(as.Scopes, []string{"files", "mail", "offline_access"}) {
		t.Errorf("authorization server metadata scopes %v, want every resource's and offline_access", as.Scopes)
	}
}

// A missing resource at /authorize (ADR-0035 §4): with a resources file it is inferred from a
// requested scope only one resource has, never a default; any other request without it, one naming a
// resource the server does not serve, and a scope of another resource are refused at the client's
// redirect URI.
func TestAMissingResourceAtAuthorizeIsInferredFromTheScopeOrRefused(t *testing.T) {
	e := severalServer(t)
	for _, tc := range []struct {
		name  string
		extra url.Values
		page  []string // what the consent page for this resource shows, or nil for a refusal
		error string
	}{
		{"the scope of A", url.Values{"scope": {"files"}}, []string{"Files", filesWording}, ""},
		{"the scope of B with offline_access", url.Values{"scope": {"offline_access mail"}}, []string{"mcp.example.com/b/mcp"}, ""},
		{"no scope", nil, nil, "invalid_target"},
		{"only offline_access", url.Values{"scope": {"offline_access"}}, nil, "invalid_target"},
		{"the scopes of both", url.Values{"scope": {"files mail"}}, nil, "invalid_target"},
		{"a resource the server does not serve", url.Values{"resource": {severalPublic + "/c"}, "scope": {"files"}}, nil, "invalid_target"},
		{"a resource and another resource's scope", url.Values{"resource": {resourceA}, "scope": {"mail"}}, nil, "invalid_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := e.authorize(tc.extra, nil)
			body := answerbody.Read(t, res)
			if tc.page != nil {
				for _, want := range tc.page {
					if res.StatusCode != http.StatusOK || !strings.Contains(body, want) {
						t.Fatalf("%d, want the consent page showing %q: %.300s", res.StatusCode, want, body)
					}
				}
				if tc.page[0] != "Files" && strings.Contains(body, filesWording) {
					t.Errorf("B's consent page shows A's wording %q", filesWording)
				}
				return
			}
			loc, err := url.Parse(res.Header.Get("Location"))
			if res.StatusCode != http.StatusFound || err != nil || loc.Query().Get("error") != tc.error {
				t.Fatalf("%d to %q, want %s at the redirect URI", res.StatusCode, res.Header.Get("Location"), tc.error)
			}
		})
	}
	// A sign-in inferred from the scope is for that resource: its token opens there alone.
	code, _ := e.signIn(url.Values{"scope": {"mail"}})
	access, _ := e.redeem(code, "")
	if a, b := e.call(resourceA, access).Code, e.call(resourceB, access).Code; a != http.StatusUnauthorized || b != http.StatusOK {
		t.Errorf("a token inferred for B: %d at A, %d at B; want 401 and 200", a, b)
	}
}

// Each resource's endpoint has its own admission (ADR-0035 §11): requests held by one resource's
// stuck upstream take none of another's slots. Each request carries its resource's name in its
// context from the first layer on.
func TestOneResourcesAdmissionDoesNotStallAnother(t *testing.T) {
	cfg := &config.Config{PublicURL: mustURL(t, severalPublic), NoAuth: true,
		Resources: []config.Resource{{Name: "a", Path: "/a"}, {Name: "b", Path: "/b/mcp"}}}
	release, held := make(chan struct{}), make(chan struct{}, MaxInFlight)
	stuck := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { held <- struct{}{}; <-release })
	names := make(chan string, 1)
	answers := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { names <- logging.Resource(r.Context()) })
	h := Handler(cfg, discard, []mount{{resource: &cfg.Resources[0], up: stuck, validator: resource.NoTokens{}},
		{resource: &cfg.Resources[1], up: answers, validator: resource.NoTokens{}}}, nil, Observability{})
	post := func(path string) int {
		r := httptest.NewRequest(http.MethodPost, severalPublic+path, strings.NewReader(`{}`))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	var wg sync.WaitGroup
	for range MaxInFlight {
		wg.Go(func() { post("/a") })
	}
	t.Cleanup(func() { close(release); wg.Wait() })
	for range MaxInFlight {
		<-held
	}
	if code := post("/a"); code != http.StatusServiceUnavailable {
		t.Errorf("a's next request: %d, want 503 with its slots taken", code)
	}
	if code := post("/b/mcp"); code != http.StatusOK {
		t.Errorf("b's request beside a full a: %d, want 200", code)
	}
	select { // post serves synchronously: b's upstream has answered by now, or never will
	case got := <-names:
		if got != "b" {
			t.Errorf("b's upstream saw the resource %q in the request context, want b", got)
		}
	default:
		t.Error("b's upstream was not reached")
	}
}

// The upstream ID sealed in an MCP session ID names its upstream; with a resources file it names the
// resource too, and an upstream's own name when it has one (TestTwoResourcesOnOneUpstreamRefuseEachOthersSessions shows the refusal it gives).
// The flat settings keep the ID they had before resources files, so sessions outlive an upgrade.
func TestTheUpstreamIDInSessionIDsNamesTheResourceAndKeepsTheFlatOne(t *testing.T) {
	mail, _ := url.Parse("https://mail.internal/mcp")
	for _, c := range []struct {
		name string
		u    config.Upstream
		want string
	}{
		{"flat HTTP", config.Upstream{URL: mail}, "https://mail.internal/mcp"},
		{"flat stdio", config.Upstream{Command: []string{"/usr/bin/mail-mcp"}}, "stdio:mail-mcp"},
		{"resource a", config.Upstream{Resource: "a", URL: mail}, "resource a: https://mail.internal/mcp"},
		{"resource b", config.Upstream{Resource: "b", URL: mail}, "resource b: https://mail.internal/mcp"},
		{"stdio resource", config.Upstream{Resource: "c", Command: []string{"/usr/bin/mail-mcp"}}, "resource c: stdio:mail-mcp"},
		{"named upstream", config.Upstream{Resource: "g", Name: "mail", URL: mail}, "resource g, upstream mail: https://mail.internal/mcp"},
		{"named stdio upstream", config.Upstream{Resource: "g", Name: "mail", Command: []string{"/usr/bin/mail-mcp"}}, "resource g, upstream mail: stdio:mail"}, // its own name, as its logs; a gateway seals the resource's (resourceUpstreamID)
	} {
		if got := upstreamID(&c.u); got != c.want {
			t.Errorf("%s: upstreamID = %q, want %q", c.name, got, c.want)
		}
	}
}

// The upstream IDs that loaded settings give are the ones byward has sealed into MCP session IDs since
// resources files came (#955 keeps them, invariants 13 and 21): the flat settings' HTTP and stdio
// upstreams, and each resource of a resources file, by its name. A change here would refuse every
// session a client holds across an upgrade.
func TestLoadedSettingsKeepTheUpstreamIDsSealedInSessionIDs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "resources.json")
	entries := `{"resources":[{"name":"a","path":"/a","upstream-url":"https://mail.internal/mcp"},` +
		`{"name":"c","path":"/c","upstream-command":["/usr/bin/mail-mcp","--flag"]}]}`
	if err := os.WriteFile(file, []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	noAuth := "BYWARD_INSECURE_NO_AUTH=true"
	for _, c := range []struct {
		name string
		args []string
		env  []string
		want []string
	}{
		{"flat HTTP", nil, []string{noAuth, "BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_UPSTREAM_URL=https://mail.internal/mcp"},
			[]string{"https://mail.internal/mcp"}},
		{"flat stdio", []string{"--", "/usr/bin/mail-mcp", "--flag"}, []string{noAuth, "BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp"},
			[]string{"stdio:mail-mcp"}},
		{"resources file", nil, []string{noAuth, "BYWARD_PUBLIC_URL=http://127.0.0.1:8080", "BYWARD_RESOURCES_FILE=" + file},
			[]string{"resource a: https://mail.internal/mcp", "resource c: stdio:mail-mcp"}},
	} {
		cfg, _, err := config.Load(c.args, c.env, os.ReadFile)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, u := range cfg.Upstreams() {
			got = append(got, upstreamID(u))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: upstream IDs = %q, want %q", c.name, got, c.want)
		}
	}
}

// Revocation finds a token of any resource (each is sealed for its own): revoking A's or B's access
// token ends its grant, so the token gets 401 at its resource and its refresh token invalid_grant.
func TestRevokingAnAccessTokenOfAnyResourceEndsItsGrant(t *testing.T) {
	e := severalServer(t)
	for _, res := range []string{resourceA, resourceB} {
		access, refresh := e.tokenFor(res)
		if status, body := e.post("/revoke", url.Values{"token": {access}}); status != http.StatusOK {
			t.Fatalf("revoking %s's access token: %d %v", res, status, body)
		}
		if w := e.call(res, access); w.Code != http.StatusUnauthorized {
			t.Errorf("%s's revoked access token: %d, want 401", res, w.Code)
		}
		if status, body := postRefresh(t, e.srv, refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Errorf("refreshing %s's revoked grant: %d %v, want 400 invalid_grant", res, status, body["error"])
		}
	}
}

// Two resources fronting one upstream never accept each other's MCP sessions (ADR-0035 §4): A's
// sealed session ID, presented at B by the same user with B's token, gets 404 and never reaches the
// upstream; at A it is accepted.
func TestTwoResourcesOnOneUpstreamRefuseEachOthersSessions(t *testing.T) {
	e := severalServerWith(t, severalOptions{shared: true})
	accessA, _ := e.tokenFor(resourceA)
	accessB, _ := e.tokenFor(resourceB)
	opened := e.call(resourceA, accessA)
	session := opened.Header().Get("Mcp-Session-Id")
	if opened.Code != http.StatusOK || session == "" || session == "upstream-session" {
		t.Fatalf("opening a session at A: %d, Mcp-Session-Id %q; want 200 and a sealed ID", opened.Code, session)
	}
	inSession := func(res, bearer string) int {
		r := httptest.NewRequest(http.MethodPost, res, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
		r.Header = mcpHeader(bearer)
		r.Header.Set("Mcp-Session-Id", session)
		w := httptest.NewRecorder()
		e.public.ServeHTTP(w, r)
		return w.Code
	}
	before := len(e.ups[resourceA].Requests())
	if code := inSession(resourceB, accessB); code != http.StatusNotFound {
		t.Errorf("A's session at B: %d, want 404", code)
	}
	if n := len(e.ups[resourceA].Requests()); n != before {
		t.Errorf("A's session at B reached the upstream (%d requests, want %d)", n, before)
	}
	if code := inSession(resourceA, accessA); code != http.StatusOK {
		t.Errorf("A's session at A: %d, want 200", code)
	}
}
