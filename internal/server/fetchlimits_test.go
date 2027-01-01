package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/ssrfguard"
	"github.com/byward-dev/byward/internal/testutil/clientdocs"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// siteServer is New's server with its default settings, which reaches target.example and claude.ai at
// site instead of through the SSRF guard's address rule. The CIMD registry's clock stands still, but
// for what the test adds to shift. It is clientdocs.Serve with serveCIMDFrom for a site that answers as
// the test likes, and it keeps the wired limits of the key fetches, which serveCIMDFrom replaces.
func siteServer(t *testing.T, site http.HandlerFunc, logs io.Writer, shift *atomic.Int64) *Servers {
	t.Helper()
	b := testcert.Issue(t, testcert.Options{Hosts: []string{"target.example", "claude.ai"}, Leaf: testcert.Valid(time.Now(), 1)})
	ts := httptest.NewUnstartedServer(site)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{b.Pair(t)}, MinVersion: tls.VersionTLS12}
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	guard := ssrfguard.New(ssrfguard.Config{RootCAs: b.Roots, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}})
	origSources, origCIMD, start := clientSources, newCIMDRegistry, time.Now()
	clientSources = []func(*wiring) (registration.Registry, broker.Registrar, error){
		func(w *wiring) (registration.Registry, broker.Registrar, error) { w.guard = guard; return wireCIMD(w) }, wireDCR}
	newCIMDRegistry = func(c registration.CIMDConfig) *registration.CIMDRegistry {
		c.Now = func() time.Time { return start.Add(time.Duration(shift.Load())) }
		return origCIMD(c)
	}
	t.Cleanup(func() { clientSources, newCIMDRegistry = origSources, origCIMD })
	srv, err := New(context.Background(), loadConfig(t, "https://mcp.example.com/mcp"), logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.closeStore() })
	return srv
}

// from sends r without a credential from the client address ip.
func from(srv *Servers, ip string, r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = ip + ":4000"
	rec := httptest.NewRecorder()
	srv.Public.Handler.ServeHTTP(rec, r)
	return rec
}

// authorizeFrom starts a sign-in with clientID from the client address ip.
func authorizeFrom(srv *Servers, ip, clientID string) *httptest.ResponseRecorder {
	return from(srv, ip, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/authorize?"+authorizeQuery(url.Values{"client_id": {clientID}}).Encode(), nil))
}

// Sign-ins nobody completes, each naming a new client document on one third-party site, make byward
// send that site 60 requests a minute, not one each, and the rest count as rate_limited (#1308).
func TestMadeUpClientIDsDoNotFloodOneSite(t *testing.T) {
	var got atomic.Int32
	srv := siteServer(t, func(w http.ResponseWriter, r *http.Request) { got.Add(1); http.NotFound(w, r) }, io.Discard, new(atomic.Int64))
	for i := range 90 {
		authorizeFrom(srv, fmt.Sprintf("198.51.100.%d", 1+i/30), fmt.Sprintf("https://target.example/any/path-%d", i))
	}
	if n := got.Load(); n != 60 {
		t.Errorf("the site got %d requests for 90 sign-ins, want 60", n)
	}
	if m := internalMetrics(t, srv.Internal.Handler); !strings.Contains(m, `byward_cimd_fetches_total{outcome="rate_limited"} 30`) {
		t.Error("the 30 other lookups are not counted as rate_limited")
	}
}

// A document host that answers 403, as one does that blocks byward's address after a flood, does not
// cost a signed-in user the grant: the refresh succeeds from the held document, and again once the
// host answers (#1308).
func TestAClientHostThatBlocksBywardDoesNotEndAUsersGrant(t *testing.T) {
	const public = "https://mcp.example.com"
	doc := clientdocs.Load(t, "claude-ai")
	var blocked atomic.Bool
	var refused atomic.Int32
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/entra"}}
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app))
	useFakeEntra(t, fake, app)
	var logs bytes.Buffer
	shift := new(atomic.Int64)
	srv := siteServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case blocked.Load():
			refused.Add(1)
			http.Error(w, "blocked", http.StatusForbidden)
		case "https://"+r.Host+r.URL.RequestURI() == doc.ClientID:
			w.Header().Set("Cache-Control", "public, max-age=300")
			_, _ = w.Write(doc.Body)
		default:
			http.NotFound(w, r)
		}
	}, &logs, shift)
	web := httptest.NewServer(srv.Public.Handler)
	t.Cleanup(web.Close)

	b := newTestBrowser(t, web.URL, public)
	page, body, _ := b.consent(url.Values{"client_id": {doc.ClientID}, "redirect_uri": {doc.Redirect}, "state": {"s"}, "scope": {"mcp offline_access"}})
	back := b.viaIdP(fake, b.allow(page, body))
	ret, _ := url.Parse(back.Header.Get("Location"))
	post := func(form url.Values) (int, string) {
		t.Helper()
		res := b.send(http.MethodPost, "/token", form, nil)
		defer func() { _ = res.Body.Close() }()
		var answer struct {
			Error   string `json:"error"`
			Refresh string `json:"refresh_token"`
		}
		_ = json.NewDecoder(res.Body).Decode(&answer)
		if res.StatusCode != http.StatusOK {
			t.Logf("/token: %d %s", res.StatusCode, answer.Error)
		}
		return res.StatusCode, answer.Refresh
	}
	code, rt := post(url.Values{"grant_type": {"authorization_code"}, "code": {ret.Query().Get("code")}, "client_id": {doc.ClientID}, "redirect_uri": {doc.Redirect}, "code_verifier": {testVerifier}})
	if code != http.StatusOK || rt == "" {
		t.Fatalf("sign-in: %d", code)
	}
	refresh := func() {
		t.Helper()
		code, next := post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {doc.ClientID}})
		if code != http.StatusOK || next == "" {
			t.Fatalf("refresh: %d, want the user still signed in", code)
		}
		rt = next
	}

	blocked.Store(true)
	shift.Store(int64(6 * time.Minute)) // the held document has expired
	refresh()
	if refused.Load() == 0 {
		t.Fatal("the document was not fetched again: the host never got to answer 403")
	}
	blocked.Store(false)
	shift.Store(int64(20 * time.Minute))
	refresh()
	if strings.Contains(logs.String(), "grant_revoked") {
		t.Error("the grant was revoked")
	}
}

// anyDocument answers every URL with a valid client document.
type anyDocument struct{}

func (anyDocument) Get(_ context.Context, url string, _ int64) (*ssrfguard.Response, error) {
	return &ssrfguard.Response{Header: http.Header{"Cache-Control": {"max-age=3600"}}, Body: fmt.Appendf(nil,
		`{"client_id":%q,"client_name":"App","redirect_uris":["https://app.example/callback"],"token_endpoint_auth_method":"none"}`, url)}, nil
}

// A sign-in through the wired broker marks the client's document as in use, so that a full cache of
// clients nobody signed in with does not drop it (#1308).
func TestASignInKeepsTheClientsDocumentInAFullCache(t *testing.T) {
	const public, clientID, callback = "https://mcp.example.com", "https://app.example/client.json", "https://app.example/callback"
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/entra"}}
	fake := fakeidp.New(t, fakeidp.Entra, fakeidp.WithClient(app))
	useFakeEntra(t, fake, app)
	wired := captureBroker(t, nil)
	orig := newCIMDRegistry
	newCIMDRegistry = func(c registration.CIMDConfig) *registration.CIMDRegistry { c.Fetch = anyDocument{}; return orig(c) }
	t.Cleanup(func() { newCIMDRegistry = orig })
	srv, err := New(context.Background(), loadConfig(t, public+"/mcp"), logging.New(io.Discard, "json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.closeStore() })
	web := httptest.NewServer(srv.Public.Handler)
	t.Cleanup(web.Close)

	b := newTestBrowser(t, web.URL, public)
	page, body, _ := b.consent(url.Values{"client_id": {clientID}, "redirect_uri": {callback}, "state": {"s"}, "scope": {"mcp"}})
	ret, _ := url.Parse(b.viaIdP(fake, b.allow(page, body)).Header.Get("Location"))
	res := b.send(http.MethodPost, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {ret.Query().Get("code")}, "client_id": {clientID}, "redirect_uri": {callback}, "code_verifier": {testVerifier}}, nil)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}

	const unused = "https://c0.example/client.json"
	for i := range registration.MaxCIMDEntries { // one more than fit beside it, all looked up later
		if _, err := wired.Clients.Client(context.Background(), fmt.Sprintf("https://c%d.example/client.json", i)); err != nil {
			t.Fatal(err)
		}
	}
	held := registration.WithoutFetch(context.Background())
	if _, err := wired.Clients.Client(held, clientID); err != nil {
		t.Errorf("the client someone signed in with: %v, want its document kept", err)
	}
	if _, err := wired.Clients.Client(held, unused); err == nil {
		t.Error("the oldest unused document was kept: the cache was not full")
	}
}

// One slow site holds 2 key-set requests at once, however many clients keep their keys there and
// whether they are registered or have a client document. The others get 503 at once (#1308).
func TestASlowKeyHostHoldsFewRequests(t *testing.T) {
	const each = 10 // clients of either kind
	var mu sync.Mutex
	var open, peak int
	entered, release := make(chan struct{}, 2*each), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	srv := siteServer(t, func(w http.ResponseWriter, r *http.Request) {
		if n, ok := strings.CutPrefix(r.URL.Path, "/doc/"); ok {
			i, _ := strconv.Atoi(n)
			w.Header().Set("Cache-Control", "max-age=3600")
			_, _ = fmt.Fprintf(w, `{"client_id":"https://target.example/doc/%[1]d","client_name":"App","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://target.example/keys/doc-%[1]d"}`, i)
			return
		}
		mu.Lock()
		open++
		peak = max(peak, open)
		mu.Unlock()
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		mu.Lock()
		open--
		mu.Unlock()
		_, _ = io.WriteString(w, `{"keys":[]}`)
	}, io.Discard, new(atomic.Int64))
	t.Cleanup(letGo) // before the site closes, so that a failing test does not wait for a held request

	var ids []string
	for i := range each {
		// registerAt's request, at this server's host and from a client address.
		r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/register", strings.NewReader(fmt.Sprintf(
			`{"client_name":"App","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://target.example/keys/%d"}`, i)))
		r.Header.Set("Content-Type", "application/json")
		rec := from(srv, "198.51.100.1", r)
		var reg struct {
			ID string `json:"client_id"`
		}
		if _ = json.Unmarshal(rec.Body.Bytes(), &reg); rec.Code != http.StatusCreated {
			t.Fatalf("register: %d %s", rec.Code, rec.Body)
		}
		doc := fmt.Sprintf("https://target.example/doc/%d", i)
		if rec := authorizeFrom(srv, "198.51.100.1", doc); rec.Code != http.StatusOK {
			t.Fatalf("authorize: %d %s", rec.Code, rec.Body)
		}
		ids = append(ids, reg.ID, doc)
	}

	codes := make(chan int, len(ids))
	for _, id := range ids {
		go func() { codes <- from(srv, "203.0.113.1", unverifiedAssertion(id)).Code }()
	}
	count := map[int]int{}
	for range len(ids) - 2 { // all but the two the site holds
		count[<-codes]++
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("the site did not get two key-set requests; answers %v", count)
		}
	}
	letGo()
	for range 2 {
		count[<-codes]++
	}
	mu.Lock()
	defer mu.Unlock()
	if peak != 2 || count[http.StatusServiceUnavailable] != len(ids)-2 || count[http.StatusUnauthorized] != 2 {
		t.Errorf("%d key-set requests at once at one site, answers %v; want 2, and 503 for the other %d", peak, count, len(ids)-2)
	}
}

// unverifiedAssertion is a /token request of client id with an assertion nobody signed, whose key ID
// byward has to look up.
func unverifiedAssertion(id string) *http.Request {
	enc := base64.RawURLEncoding.EncodeToString
	assertion := enc([]byte(`{"alg":"ES256","kid":"made-up"}`)) + "." + enc([]byte(`{"iss":"`+id+`","sub":"`+id+`"}`)) + "." + enc(make([]byte, 64))
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/token", strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {id},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}
