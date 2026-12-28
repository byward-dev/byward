//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/entra"
	"github.com/byward-dev/byward/internal/testutil/clientsim"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
)

// realClientID is the static client the real open-source clients use: public (no secret), with
// loopback redirects on any port (ADR-0009 §2), as a native client registers.
const realClientID = "real-client"

// staticClient is the static client a real client signs in as (ADR-0008): its
// token_endpoint_auth_method and, for a secret method, its secret, or for private_key_jwt, its key.
type staticClient struct {
	ID, Method, Secret string
	Key                *ecdsa.PrivateKey
}

// publicClient is realClientID, public with no secret.
var publicClient = staticClient{ID: realClientID, Method: "none"}

// tokenAuthMethods are the token endpoint methods a static client registers (ADR-0008 §1); each
// real client has a row per method.
var tokenAuthMethods = []string{"none", "client_secret_basic", "client_secret_post", "private_key_jwt"}

// staticClientFor is a static client registered with method: a random secret for a secret method,
// a P-256 key for private_key_jwt.
func staticClientFor(t *testing.T, method string) staticClient {
	t.Helper()
	if method == "none" {
		return publicClient
	}
	c := staticClient{ID: realClientID + "-" + strings.ReplaceAll(method, "_", "-"), Method: method}
	switch method {
	case "client_secret_basic", "client_secret_post":
		// Above registration.MinSecretBytes, with the characters form-encoding changes: a client that
		// sends Basic unencoded (the TypeScript SDK) differs from one that encodes it (#1001).
		c.Secret = rand.Text() + "+/=%2B" + rand.Text()
	case "private_key_jwt":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c.Key = k
	default:
		t.Fatalf("no static client for method %q", method)
	}
	return c
}

// entry is c's entry in the static clients file, its secret in a file of its own in dir.
func (c staticClient) entry(t *testing.T, dir string) map[string]any {
	t.Helper()
	e := map[string]any{"client_id": c.ID, "client_name": "Real client", "token_endpoint_auth_method": c.Method,
		"redirect_uris": []string{"http://127.0.0.1/callback", "http://127.0.0.1/oauth/callback", "http://localhost/callback"}}
	switch {
	case c.Secret != "":
		p := filepath.Join(dir, c.ID+".secret")
		if err := os.WriteFile(p, []byte(c.Secret), 0o600); err != nil {
			t.Fatal(err)
		}
		e["client_secret_file"] = p
	case c.Key != nil:
		e["jwks"] = map[string]any{"keys": []any{c.jwk(false)}}
	}
	return e
}

// jwk is c's key as an ES256 JWK, its private key when private.
func (c staticClient) jwk(private bool) jose.JSONWebKey {
	k := jose.JSONWebKey{Key: &c.Key.PublicKey, KeyID: "real-client-key", Algorithm: "ES256", Use: "sig"}
	if private {
		k.Key = c.Key
	}
	return k
}

// tokenAuthMethod is how a /token request authenticated its client, from what it carries.
func tokenAuthMethod(h http.Header, form url.Values) string {
	switch {
	case strings.HasPrefix(h.Get("Authorization"), "Basic "):
		return "client_secret_basic"
	case form.Has("client_assertion"):
		return "private_key_jwt"
	case form.Has("client_secret"):
		return "client_secret_post"
	}
	return "none"
}

// echoTool is the upstream's one tool; a client that calls it through byward gets its text back.
// Every client asks it for realClientText.
const (
	echoTool       = "echo"
	realClientText = "hello through byward"
)

// realClientEnv is byward running in-process on a loopback port, signed in through the fake IdP
// (the Entra adapter reaches it through its HTTP client, never a configurable endpoint), in front
// of a real MCP server (go-sdk) with one tool.
type realClientEnv struct {
	// MCPURL is the protected MCP endpoint, e.g. http://127.0.0.1:41234/mcp.
	MCPURL string
	fake   *fakeidp.IdP
	public string
	client staticClient // the static client the real client signs in as

	// upstreamURL is BYWARD_UPSTREAM_URL, the audience of the identity assertion; proxy serves
	// the JWKS that verifies it.
	upstreamURL string
	proxy       http.Handler

	up        *fakeupstream.Server // records every request the upstream received
	mu        sync.Mutex
	echoed    []string // the text of every echo call the upstream answered
	tokenAuth []string // each /token request's grant type and client auth method, e.g. "refresh_token client_secret_basic"
	auds      []string // the aud form of each client assertion byward accepted (broker.Config.ObserveAssertionAud)
}

// requireAssertionAuds fails the test unless byward accepted exactly the client assertions whose aud
// has the forms want, "issuer" or "token_endpoint" alone, in order (#997, #1062).
func (e *realClientEnv) requireAssertionAuds(t *testing.T, want ...string) {
	t.Helper()
	e.mu.Lock()
	got := slices.Clone(e.auds)
	e.mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("client assertions with aud %q, want %q", got, want)
	}
}

// requireTokenRequests fails the test unless byward's /token saw exactly want, each request as its
// grant type and client auth method: the method a real client chose from byward's metadata and
// its own client record (#990).
func (e *realClientEnv) requireTokenRequests(t *testing.T, want ...string) {
	t.Helper()
	e.mu.Lock()
	got := slices.Clone(e.tokenAuth)
	e.mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("/token requests %q, want %q", got, want)
	}
}

// signInAndRefresh are the /token requests of a sign-in and one refresh, both authenticated with
// method.
func signInAndRefresh(method string) []string {
	return []string{"authorization_code " + method, "refresh_token " + method}
}

// recordTokenAuth records how each /token request authenticated, then serves it with next.
func (e *realClientEnv) recordTokenAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/token" {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			form, _ := url.ParseQuery(string(body))
			e.mu.Lock()
			e.tokenAuth = append(e.tokenAuth, form.Get("grant_type")+" "+tokenAuthMethod(r.Header, form))
			e.mu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

// requireOneToolCallWithOnlyTheAssertion fails the test unless the upstream itself answered exactly
// one echo call with realClientText (what a client prints is not proof the call went through
// byward), unless every request reached it with byward's identity assertion and never the client's
// own token (AGENTS.md security rules, ADR-0016 §2), and unless byward still refuses requests
// without a token it issued.
func (e *realClientEnv) requireOneToolCallWithOnlyTheAssertion(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	echoed := append([]string(nil), e.echoed...)
	e.mu.Unlock()
	var auth []string
	for _, r := range e.up.Requests() {
		auth = append(auth, r.Header.Get("Authorization"))
	}
	if len(echoed) != 1 || echoed[0] != realClientText {
		t.Fatalf("the upstream answered echo calls %q, want exactly one with %q", echoed, realClientText)
	}
	u, err := url.Parse(e.MCPURL)
	if err != nil {
		t.Fatal(err)
	}
	set := jwks(t, e.proxy, u.Host)
	for _, h := range auth {
		raw, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || strings.HasPrefix(raw, "byw_") {
			t.Fatalf("the upstream got Authorization of %d chars that is not byward's assertion; the client's token must never pass through", len(h))
		}
		if c := verified(t, set, raw, e.upstreamURL); c["client_id"] != e.client.ID {
			t.Fatalf("assertion for client %v, want %s", c["client_id"], e.client.ID)
		}
	}
	e.requireTokenStillRequired(t)
}

// requireTokenStillRequired checks that after the sign-in byward still refuses a request with no
// token or a token it did not issue (401 with the discovery challenge), and that neither reaches
// the upstream: a lane where every client passes must not pass with token validation switched off.
func (e *realClientEnv) requireTokenStillRequired(t *testing.T) {
	t.Helper()
	before := len(e.up.Requests())
	for name, bearer := range map[string]string{"no token": "", "a token byward did not issue": "garbage"} {
		req, _ := http.NewRequest(http.MethodPost, e.MCPURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header = mcpHeader(bearer)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), "resource_metadata") {
			t.Fatalf("%s: %d %q, want 401 with the resource_metadata challenge", name, res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
	}
	if n := len(e.up.Requests()) - before; n != 0 {
		t.Fatalf("%d refused requests reached the upstream, want none", n)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.echoed) != 1 {
		t.Fatalf("after the refused requests the upstream has answered %d echo calls, want still 1", len(e.echoed))
	}
}

// newRealClientEnv is a realClientEnv whose clients sign in as publicClient.
func newRealClientEnv(t *testing.T) *realClientEnv {
	t.Helper()
	return newRealClientEnvAs(t, publicClient)
}

// newRealClientEnvAs is a realClientEnv whose static clients file registers client alone.
func newRealClientEnvAs(t *testing.T, client staticClient) *realClientEnv {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public := "http://" + ln.Addr().String()
	env := &realClientEnv{MCPURL: public + "/mcp", public: public, client: client}

	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/entra"}}
	env.fake = fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app))
	captureBroker(t, func(c broker.Config) broker.Config {
		prov, err := entra.New(entra.Config{Tenant: env.fake.TenantID(), ClientID: app.ID, ClientAuth: idp.ClientSecret("s3cret"),
			RedirectURL: public + "/callback/entra", HTTPClient: env.fake.HTTPClient()})
		if err != nil {
			t.Fatal(err)
		}
		c.IdP, c.IdPScopes = prov, prov.Scope()
		observe := c.ObserveAssertionAud
		c.ObserveAssertionAud = func(form string) {
			env.mu.Lock()
			env.auds = append(env.auds, form)
			env.mu.Unlock()
			observe(form)
		}
		return c
	})

	upstream := mcp.NewServer(&mcp.Implementation{Name: "byward-test-upstream", Version: "1.0.0"}, nil)
	type echoIn struct {
		Text string `json:"text"`
	}
	mcp.AddTool(upstream, &mcp.Tool{Name: echoTool, Description: "returns its text"},
		func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, any, error) {
			env.mu.Lock()
			env.echoed = append(env.echoed, in.Text)
			env.mu.Unlock()
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: in.Text}}}, nil, nil
		})
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return upstream }, nil)
	up := fakeupstream.New()
	up.Handler = mcpHandler.ServeHTTP // set before the first request
	t.Cleanup(up.Close)
	env.up = up

	settings := authEnv(t)
	clients := setting(settings, "BYWARD_STATIC_CLIENTS_FILE")
	file, err := json.Marshal(map[string]any{"clients": []any{client.entry(t, filepath.Dir(clients))}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clients, file, 0o600); err != nil {
		t.Fatal(err)
	}
	// http on loopback needs --dev (ADR-0010); the relaxations it brings are irrelevant here.
	cfg, _, err := config.Load([]string{"--dev"}, append(settings, "BYWARD_PUBLIC_URL="+env.MCPURL, "BYWARD_UPSTREAM_URL="+up.URL+"/mcp"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, discard)
	if err != nil {
		t.Fatal(err)
	}
	env.upstreamURL, env.proxy = cfg.Resources[0].Upstream.URL.String(), s.Public.Handler
	t.Cleanup(func() {
		if s.closeStore != nil {
			_ = s.closeStore()
		}
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: env.recordTokenAuth(s.Public.Handler), ReadHeaderTimeout: 10 * time.Second}}
	srv.Start()
	t.Cleanup(srv.Close)
	return env
}

// browse is what a user's browser does with an authorization URL: show the consent page, allow
// after the consent delay, sign in at the IdP (the fake IdP signs in at once) and follow the
// callback. It returns the client's redirect URL, with the code, without following it.
func (e *realClientEnv) browse(authorize string) (string, error) {
	if !strings.HasPrefix(authorize, e.public+"/") {
		return "", fmt.Errorf("authorization URL %q is not on byward (%s)", authorize, e.public)
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	page, err := c.Get(authorize) //nolint:gosec // G704: checked above to be on byward's own loopback address
	if err != nil {
		return "", fmt.Errorf("authorize: %w", err)
	}
	body, _ := io.ReadAll(page.Body)
	_ = page.Body.Close()
	flow := consentFlow.FindSubmatch(body)
	if page.StatusCode != http.StatusOK || flow == nil {
		return "", fmt.Errorf("consent page: %d %s", page.StatusCode, body)
	}
	form := clientsim.ConsentForm(html.UnescapeString(string(flow[1])), "allow")
	allowed, err := clientsim.AnswerAllow(broker.ConsentDelay, func() (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodPost, e.public+"/consent", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", e.public)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		return c.Do(req)
	})
	if err != nil {
		return "", err
	}
	_ = allowed.Body.Close()
	toIdP := allowed.Header.Get("Location")
	toCallback, err := redirect("IdP sign-in", http.StatusFound)(e.fake.HTTPClient().Get(toIdP))
	if err != nil {
		return "", err
	}
	return redirect("callback", http.StatusFound)(c.Get(toCallback)) //nolint:gosec // G704: the fake IdP's redirect to byward
}

// redirect checks that a browser step answered with status and a Location, and returns it; any
// other answer is an error naming the step, with the response body.
func redirect(step string, status int) func(*http.Response, error) (string, error) {
	return func(res *http.Response, err error) (string, error) {
		if err != nil {
			return "", fmt.Errorf("%s: %w", step, err)
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		_ = res.Body.Close()
		if res.StatusCode != status || res.Header.Get("Location") == "" {
			return "", fmt.Errorf("%s: %d, want %d with a Location: %s", step, res.StatusCode, status, body)
		}
		return res.Header.Get("Location"), nil
	}
}
