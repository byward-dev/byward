package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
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
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/clientsim"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// goodToken is distinctive so a leak check cannot match ordinary text.
const goodToken = "tok-good-7f3a"

// identities is a token validator that knows each token's whole identity.
type identities map[string]resource.Identity

func (u identities) Validate(_ context.Context, tok string) (resource.Identity, error) {
	if id, ok := u[tok]; ok {
		return id, nil
	}
	return resource.Identity{}, resource.ErrInvalid
}

type acceptGood struct{}

func (acceptGood) Validate(_ context.Context, tok string) (resource.Identity, error) {
	if tok == goodToken {
		return resource.Identity{Subject: "tid:oid"}, nil
	}
	return resource.Identity{}, resource.ErrInvalid
}

type env struct {
	srv  *httptest.Server
	up   *fakeupstream.Server
	logs *logsink.Buffer
}

// start runs the proxy on a test listener; the public URL's host is set as the request Host.
func start(t *testing.T, extraEnv ...string) env {
	t.Helper()
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	extra := append([]string{"BYWARD_UPSTREAM_URL=" + up.URL + "/mcp", "BYWARD_ALLOWED_ORIGINS=https://app.example"}, extraEnv...)
	cfg := loadConfig(t, "https://mcp.example.com/mcp", extra...)
	logs := &logsink.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	srv := httptest.NewServer(Handler(cfg, log, []mount{{resource: &cfg.Resources[0], up: httpUpstream(&cfg.Resources[0].Upstream, log), validator: acceptGood{}}}, nil, Observability{Audit: audit.New(log, nil, time.Now)}))
	t.Cleanup(srv.Close)
	return env{srv, up, logs}
}

func (e env) do(t *testing.T, method, path string, body io.Reader, hdr map[string]string) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "mcp.example.com"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestUnauthenticatedPostGets401WhoseMetadataResolves(t *testing.T) {
	e := start(t)
	res := e.do(t, "POST", "/mcp", strings.NewReader(`{}`), nil)
	www := res.Header.Get("WWW-Authenticate")
	if res.StatusCode != 401 || !strings.Contains(www, `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("code=%d www=%q", res.StatusCode, www)
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		res := e.do(t, "GET", p, nil, nil)
		var d struct{ Resource string }
		if err := json.NewDecoder(res.Body).Decode(&d); err != nil || res.StatusCode != 200 || d.Resource != "https://mcp.example.com/mcp" {
			t.Fatalf("%s: code=%d resource=%q err=%v", p, res.StatusCode, d.Resource, err)
		}
	}
	if len(e.up.Requests()) != 0 {
		t.Fatal("unauthenticated request reached the upstream")
	}
}

func TestValidTokenIsRelayedWithoutIt(t *testing.T) {
	e := start(t)
	res := e.do(t, "POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`), map[string]string{"Authorization": "Bearer " + goodToken, "Content-Type": "application/json"})
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != `{"jsonrpc":"2.0"}` {
		t.Fatalf("code=%d body=%s", res.StatusCode, b)
	}
	got, _ := e.up.Last()
	if got.Header.Get("Authorization") != "" {
		t.Fatal("token passed through to the upstream")
	}
	if strings.Contains(e.logs.String(), goodToken) {
		t.Fatalf("token logged: %s", e.logs)
	}
}

// An allowed origin given with its scheme's default port admits the Origin header a browser sends
// for it, which has none (401 is past the origin check, 403 refused there); the forms config stores
// are TestAllowedOriginsAreStoredAsBrowsersSendThem's.
func TestAnAllowedOriginAdmitsTheOriginABrowserSends(t *testing.T) {
	e := start(t, "BYWARD_ALLOWED_ORIGINS=https://App.example.com:443")
	for origin, want := range map[string]int{
		"https://app.example.com": 401,
		"http://app.example.com":  403,
	} {
		if res := e.do(t, "POST", "/mcp", nil, map[string]string{"Origin": origin}); res.StatusCode != want {
			t.Errorf("Origin %s: %d, want %d", origin, res.StatusCode, want)
		}
	}
}

func TestChecksRunBeforeAuthentication(t *testing.T) {
	e := start(t)
	// Wrong Origin: 403 even without a token.
	if res := e.do(t, "POST", "/mcp", nil, map[string]string{"Origin": "https://evil.example"}); res.StatusCode != 403 {
		t.Fatalf("origin: got %d", res.StatusCode)
	}
	if res := e.do(t, "POST", "/mcp", nil, map[string]string{"Origin": "https://app.example"}); res.StatusCode != 401 {
		t.Fatalf("allowed origin without token: got %d", res.StatusCode)
	}
	// Wrong Host: 421 on every route.
	for _, p := range []string{"/mcp", "/.well-known/oauth-protected-resource"} {
		r, _ := http.NewRequest("GET", e.srv.URL+p, nil)
		r.Host = "attacker.example"
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("%s host: got %d", p, res.StatusCode)
		}
	}
}

// A browser's preflight from an allowed origin is answered by the Origin check, before the method
// gate and authentication, its Mcp-Param-* names allowed on top of the fixed ones and nothing else,
// the answer varying on Origin and Access-Control-Request-Headers; it never reaches the upstream.
func TestABrowserPreflightIsAnsweredBeforeAuthenticationWithItsMcpParamHeaders(t *testing.T) {
	e := start(t)
	preflight := func(requestHeaders string) *http.Response {
		res := e.do(t, "OPTIONS", "/mcp", nil, map[string]string{"Origin": "https://app.example",
			"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": requestHeaders})
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("preflight for %q: status %d, want 204", requestHeaders, res.StatusCode)
		}
		return res
	}
	// No name requested: the fixed list alone, so a request's names echoed unfiltered cannot hide in it.
	fixed := preflight("").Header.Values("Access-Control-Allow-Headers")
	res := preflight("authorization,mcp-param-region")
	got := res.Header.Values("Access-Control-Allow-Headers")
	if len(fixed) != 1 || len(got) != 1 || got[0] != fixed[0]+", mcp-param-region" {
		t.Fatalf("Access-Control-Allow-Headers %q; want the fixed list %q plus mcp-param-region, in one value", got, fixed)
	}
	if v := res.Header.Values("Vary"); !slices.Equal(v, []string{"Origin", "Access-Control-Request-Headers"}) {
		t.Fatalf("Vary %q; want [Origin Access-Control-Request-Headers]", v)
	}
	if n := len(e.up.Requests()); n != 0 {
		t.Fatalf("the preflight reached the upstream (%d requests)", n)
	}
}

func TestAllowedHostsAccepted(t *testing.T) {
	e := start(t, "BYWARD_ALLOWED_HOSTS=proxy.internal:8080")
	r, _ := http.NewRequest("GET", e.srv.URL+"/.well-known/oauth-protected-resource", nil)
	r.Host = "proxy.internal:8080"
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("got %d", res.StatusCode)
	}
}

func TestBodyOverLimitIs413AndAtLimitPasses(t *testing.T) {
	// The cases below are sized from the constant, so the documented limit is pinned as a literal
	// here: an edit cannot quietly stretch the 8 MiB ADR-0018 §5 gives (#1176).
	if MaxMCPBody != 8<<20 {
		t.Fatalf("MaxMCPBody %d, want 8 MiB (ADR-0018 §5)", MaxMCPBody)
	}
	cases := []struct {
		name    string
		size    int
		chunked bool
		want    int
	}{
		{"at the limit, content-length", MaxMCPBody, false, http.StatusOK},
		{"over the limit, content-length", MaxMCPBody + 1, false, http.StatusRequestEntityTooLarge},
		{"at the limit, chunked", MaxMCPBody, true, http.StatusOK},
		{"over the limit, chunked", MaxMCPBody + 1, true, http.StatusRequestEntityTooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := start(t)
			var body io.Reader = bytes.NewReader(make([]byte, c.size))
			if c.chunked {
				body = io.NopCloser(body) // hides the length, so the client sends chunked
			}
			r, _ := http.NewRequest("POST", e.srv.URL+"/mcp", body)
			r.Host = "mcp.example.com"
			r.Header.Set("Authorization", "Bearer "+goodToken)
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != c.want {
				t.Fatalf("got %d want %d", res.StatusCode, c.want)
			}
			if c.want == http.StatusRequestEntityTooLarge && !c.chunked && len(e.up.Requests()) != 0 {
				t.Fatal("a body declared over the limit reached the upstream")
			}
		})
	}
}

// go-sdk servers reject a Host other than their own (DNS-rebinding protection, verified with
// go-sdk v1.8.0), so the public Host must never reach the upstream.
func TestUpstreamSeesItsOwnHost(t *testing.T) {
	e := start(t)
	e.do(t, "POST", "/mcp", strings.NewReader(`{}`), map[string]string{"Authorization": "Bearer " + goodToken})
	got, ok := e.up.Last()
	if !ok || got.Host != strings.TrimPrefix(e.up.URL, "http://") {
		t.Fatalf("upstream saw Host %q, want %q", got.Host, strings.TrimPrefix(e.up.URL, "http://"))
	}
}

func TestUnknownOrAmbiguousPathsNeverReachTheUpstream(t *testing.T) {
	e := start(t)
	cases := map[string]int{
		"/":             http.StatusNotFound,
		"/mcp/extra":    http.StatusNotFound,
		"/debug/pprof/": http.StatusNotFound,
		"/mcp;x":        http.StatusNotFound,
		"/MCP":          http.StatusNotFound,
		"/mcp/":         http.StatusNotFound,
		"/mcp%2F..":     http.StatusNotFound,
	}
	for p, want := range cases {
		if res := e.do(t, "GET", p, nil, map[string]string{"Authorization": "Bearer " + goodToken}); res.StatusCode != want {
			t.Errorf("%s: got %d want %d", p, res.StatusCode, want)
		}
	}
	if len(e.up.Requests()) != 0 {
		t.Fatal("an unknown or ambiguous path reached the upstream")
	}
}

func TestOnlyStreamableHTTPMethodsReachTheUpstream(t *testing.T) {
	e := start(t)
	for _, m := range []string{"TRACE", "PUT", "PATCH", "OPTIONS"} {
		res := e.do(t, m, "/mcp", nil, map[string]string{"Authorization": "Bearer " + goodToken})
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: got %d want 405", m, res.StatusCode)
		}
	}
	if len(e.up.Requests()) != 0 {
		t.Fatal("a disallowed method reached the upstream")
	}
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if res := e.do(t, m, "/mcp", nil, map[string]string{"Authorization": "Bearer " + goodToken}); res.StatusCode != 200 {
			t.Errorf("%s: got %d", m, res.StatusCode)
		}
	}
}

// Each listener has the limits ADR-0018 §4 and docs/quality-lenses.md give, as literals, not the
// constants New reads: an edit to a constant cannot quietly stretch a bound the docs promise (#1176).
func TestNewConfiguresHardenedLimitsAndLoopbackBind(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for name, srv := range map[string]*http.Server{"public": s.Public, "internal": s.Internal} {
		for field, d := range map[string]struct{ got, want time.Duration }{
			"ReadHeaderTimeout": {srv.ReadHeaderTimeout, 10 * time.Second},
			"ReadTimeout":       {srv.ReadTimeout, 30 * time.Second},
			"IdleTimeout":       {srv.IdleTimeout, 120 * time.Second},
			"WriteTimeout":      {srv.WriteTimeout, 0}, // 0 so streams run (ADR-0018 §4)
			"WriteByteTimeout":  {srv.HTTP2.WriteByteTimeout, 30 * time.Second},
		} {
			if d.got != d.want {
				t.Errorf("%s listener: %s %v, want %v", name, field, d.got, d.want)
			}
		}
		if srv.MaxHeaderBytes != 64<<10 {
			t.Errorf("%s listener: MaxHeaderBytes %d, want 64 KiB", name, srv.MaxHeaderBytes)
		}
	}
	if s.Internal.Addr != "127.0.0.1:9090" {
		t.Fatalf("default internal bind = %q", s.Internal.Addr)
	}
	if s.Public.Addr != "127.0.0.1:8080" {
		t.Fatalf("default bind = %q", s.Public.Addr)
	}
}

func TestRecovererHidesPanicDetails(t *testing.T) {
	var logs bytes.Buffer
	h := recoverer(slog.New(slog.NewJSONHandler(&logs, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer secret")
	h.ServeHTTP(w, r)
	if w.Code != 500 || strings.Contains(w.Body.String(), "boom") || strings.Contains(logs.String(), "secret") {
		t.Fatalf("code=%d body=%q logs=%s", w.Code, w.Body, logs.String())
	}
}

func TestRecovererLetsAbortedHandlersAbort(t *testing.T) {
	var logs bytes.Buffer
	h := recoverer(slog.New(slog.NewJSONHandler(&logs, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // sentinel compared as net/http does
			t.Fatalf("panic = %v, want http.ErrAbortHandler", p)
		}
		if logs.Len() != 0 {
			t.Fatalf("an aborted handler was logged: %s", logs.String())
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestRunShutsDownOnCancel(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN=127.0.0.1:0")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	srv, err := New(context.Background(), cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	go func() { done <- Run(ctx, srv, log) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestAdmitCapsRequestsAndStreamsSeparately(t *testing.T) {
	// A GET stream and a subscriptions/listen POST are long-lived and share the stream cap; every
	// other POST takes a request slot. Neither kind uses the other's.
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	m := metrics.New()
	h := admit(1, 2, m, metrics.Upstream{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	client := &http.Client{Timeout: 5 * time.Second}
	request := func(method, mcpMethod string) *http.Request {
		r, _ := http.NewRequest(method, srv.URL, nil)
		if mcpMethod != "" {
			r.Header.Set("Mcp-Method", mcpMethod)
		}
		return r
	}
	hold := func(method, mcpMethod, what string) {
		t.Helper()
		go func() {
			if res, err := client.Do(request(method, mcpMethod)); err == nil {
				_ = res.Body.Close()
			}
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s was refused", what)
		}
	}
	hold("GET", "", "the first stream")
	hold("POST", "tools/call", "a request while only a stream slot was taken")
	hold("POST", "subscriptions/listen", "a subscription while the only request slot was taken")
	for _, want := range []string{`byward_upstream_in_flight{kind="request"} 1`, `byward_upstream_in_flight{kind="stream"} 2`} {
		if got := scrapeMetrics(t, m); !strings.Contains(got, want) {
			t.Fatalf("metrics lack %s:\n%s", want, got)
		}
	}
	for _, c := range [][2]string{{"GET", ""}, {"POST", "subscriptions/listen"}, {"POST", "tools/call"}} {
		res, err := client.Do(request(c[0], c[1]))
		if err != nil {
			t.Fatalf("%s %s over its cap: %v", c[0], c[1], err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
			t.Fatalf("%s %s over its cap: got %d, Retry-After %q", c[0], c[1], res.StatusCode, res.Header.Get("Retry-After"))
		}
	}
	for _, want := range []string{`byward_upstream_busy_total{kind="request"} 1`, `byward_upstream_busy_total{kind="stream"} 2`} {
		if got := scrapeMetrics(t, m); !strings.Contains(got, want) {
			t.Fatalf("metrics lack %s:\n%s", want, got)
		}
	}
}

func TestServerSentEventsStreamThroughTheWholeChain(t *testing.T) {
	e := start(t)
	next := make(chan struct{})
	e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-next
	}
	t.Cleanup(func() { close(next) })
	res := e.do(t, "GET", "/mcp", nil, map[string]string{"Authorization": "Bearer " + goodToken, "Accept": "text/event-stream"})
	buf := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != "data: one\n\n" {
		t.Fatalf("first event not flushed through the middleware chain: %q %v", buf, err)
	}
}

func TestNoAuthServesTheUpstreamWithoutMetadataOrChallenge(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	cfg := loadNoAuthConfig(t, up.URL+"/mcp", "BYWARD_PUBLIC_URL=http://localhost:8080/mcp")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(Handler(cfg, log, []mount{{resource: &cfg.Resources[0], up: httpUpstream(&cfg.Resources[0].Upstream, log), validator: resource.NoTokens{}}}, nil, Observability{}))
	t.Cleanup(srv.Close)
	do := func(method, path, host string, hdr map[string]string) *http.Response {
		r, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(`{"jsonrpc":"2.0"}`))
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res
	}
	if res := do("POST", "/mcp", "localhost:8080", map[string]string{"Authorization": "Bearer anything"}); res.StatusCode != 200 || res.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("anonymous POST: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	if got, _ := up.Last(); got.Header.Get("Authorization") != "" {
		t.Fatal("an inbound Authorization header reached the upstream")
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		if res := do("GET", p, "localhost:8080", nil); res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: got %d, want 404 (no metadata without auth)", p, res.StatusCode)
		}
	}
	if res := do("POST", "/mcp", "evil.example", nil); res.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("DNS rebinding Host: got %d", res.StatusCode)
	}
	if res := do("POST", "/mcp", "localhost:8080", map[string]string{"Origin": "https://evil.example"}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Origin: got %d", res.StatusCode)
	}
	// The conformance rebinding scenario sends the server's own origin and expects success.
	if res := do("POST", "/mcp", "localhost:8080", map[string]string{"Origin": "http://localhost:8080"}); res.StatusCode != 200 {
		t.Fatalf("own Origin: got %d", res.StatusCode)
	}
	do("POST", "/mcp?access_token=leak&x=1", "localhost:8080", nil)
	if got, _ := up.Last(); strings.Contains(got.RawQuery, "access_token") || got.RawQuery != "x=1" {
		t.Fatalf("query token reached the upstream: %q", got.RawQuery)
	}
}

func TestOwnOriginIsAlwaysAllowed(t *testing.T) {
	e := start(t)
	if res := e.do(t, "POST", "/mcp", nil, map[string]string{"Origin": "https://mcp.example.com", "Authorization": "Bearer " + goodToken}); res.StatusCode != 200 {
		t.Fatalf("same-origin request: got %d", res.StatusCode)
	}
	if res := e.do(t, "POST", "/mcp", nil, map[string]string{"Origin": "https://mcp.example.com.evil.example"}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("look-alike origin: got %d", res.StatusCode)
	}
}

// When apps can register themselves (CIMD or DCR), byward starts without static clients: the
// default clients file may be absent and a named one may list none. A named file must exist, so a
// typo still fails; with CIMD and DCR both off nothing could sign in, so the old refusals stay. The
// startup log says which client sources are active.
func TestStaticClientsAreOptionalOnlyWhenAppsCanRegister(t *testing.T) {
	const absent, empty, one, dangling = "absent", "empty", "one client", "a dangling symlink"
	off := []string{"BYWARD_CIMD=false", "BYWARD_DCR=false"}
	for _, tc := range []struct {
		name    string
		env     []string
		file    string
		named   bool
		wantLog string // the client-sources line when it starts
		wantErr string // the reason, in a startup error naming BYWARD_STATIC_CLIENTS_FILE, when it is refused
	}{
		{"CIMD and DCR on, the default file absent: starts", nil, absent, false, "static_clients=0 cimd=true dcr=true", ""},
		{"DCR only, a named file listing no clients: starts", []string{"BYWARD_CIMD=false"}, empty, true, "static_clients=0 cimd=false dcr=true", ""},
		{"CIMD only, the default file absent: starts", []string{"BYWARD_DCR=false"}, absent, false, "static_clients=0 cimd=true dcr=false", ""},
		{"CIMD and DCR on, the default file listing one client: starts", nil, one, false, "static_clients=1 cimd=true dcr=true", ""},
		{"CIMD and DCR off, a named file listing one client: starts", off, one, true, "static_clients=1 cimd=false dcr=false", ""},
		{"CIMD and DCR on, a named file absent: refused (a typo)", nil, absent, true, "", "no such file"},
		{"CIMD and DCR off, the default file absent: refused", off, absent, false, "", "no such file"},
		{"CIMD and DCR on, the default file a dangling symlink: refused (a broken mount)", nil, dangling, false, "", "no such file"},
		{"CIMD and DCR off, a named file listing no clients: refused", off, empty, true, "", "no clients"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			path := filepath.Join(data, "clients.json")
			content := map[string]string{empty: `{"clients":[]}`,
				one: `{"clients":[{"client_id":"app","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]}]}`}[tc.file]
			if tc.file == dangling {
				if err := os.Symlink(filepath.Join(data, "gone.json"), path); err != nil {
					t.Fatal(err)
				}
			}
			if content != "" {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			environ := []string{"BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp", "BYWARD_DATA_DIR=" + data}
			for _, kv := range authEnv(t) {
				if !strings.HasPrefix(kv, "BYWARD_STATIC_CLIENTS_FILE=") {
					environ = append(environ, kv)
				}
			}
			if tc.named {
				environ = append(environ, "BYWARD_STATIC_CLIENTS_FILE="+path)
			}
			cfg, _, err := config.Load(nil, append(environ, tc.env...), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			a, err := buildAuth(context.Background(), cfg, logging.New(&logs, "text"), Observability{}) // the proxy's logger, with its key allowlist
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "BYWARD_STATIC_CLIENTS_FILE") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want a startup error naming BYWARD_STATIC_CLIENTS_FILE: %s", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { stop(t, a) })
			if !strings.Contains(logs.String(), `msg="client sources" `+tc.wantLog) {
				t.Fatalf("startup log has no %q line:\n%s", tc.wantLog, logs.String())
			}
		})
	}
}

// A file setting refused at wiring is named by its setting and the cause, never its path (security
// invariant 2, #575): the path may hold a secret pasted where it belongs.
func TestNewNamesTheSettingAtFault(t *testing.T) {
	missing := func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent") }
	cases := []struct {
		name, setting, want string
		value               func(t *testing.T) string
	}{
		{"empty keys dir", "BYWARD_KEYS_DIR", "BYWARD_KEYS_DIR: token: key directory has no key files (see docs/how-to/sealing-keys.md)",
			func(t *testing.T) string { // 0700 whatever the umask: t.TempDir() is 0777 under umask 000
				d := filepath.Join(t.TempDir(), "keys")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				return d
			}},
		{"missing keys dir", "BYWARD_KEYS_DIR", "BYWARD_KEYS_DIR: token: key directory: no such file or directory (see docs/how-to/sealing-keys.md)", missing},
		{"malformed clients file", "BYWARD_STATIC_CLIENTS_FILE",
			"BYWARD_STATIC_CLIENTS_FILE: static clients: the file does not parse at line 1, column 12 (see docs/reference/static-clients.md)",
			func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "clients.json")
				if err := os.WriteFile(p, []byte(`{"clients":`), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}},
		{"missing clients file", "BYWARD_STATIC_CLIENTS_FILE",
			"BYWARD_STATIC_CLIENTS_FILE: static clients: no such file or directory (see docs/reference/static-clients.md)", missing},
		{"clients file with a key given twice", "BYWARD_STATIC_CLIENTS_FILE",
			"BYWARD_STATIC_CLIENTS_FILE: static clients: c: redirect_uris: given twice; give each key once (see docs/reference/static-clients.md)",
			func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "clients.json")
				entry := `{"clients":[{"client_id":"c","token_endpoint_auth_method":"none","redirect_uris":["https://a.example/cb"],"redirect_uris":["https://b.example/cb"]}]}`
				if err := os.WriteFile(p, []byte(entry), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}},
		{"missing assertion keys dir", "BYWARD_ASSERTION_KEYS_DIR",
			"BYWARD_ASSERTION_KEYS_DIR: assertion key directory: no such file or directory (see docs/how-to/identity-assertion.md)", missing},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			environ := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp")
			path := c.value(t)
			for i, kv := range environ {
				if strings.HasPrefix(kv, c.setting+"=") {
					environ[i] = c.setting + "=" + path
				}
			}
			cfg, _, err := config.Load(nil, environ, os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			_, err = New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err == nil || err.Error() != c.want {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// With authentication, New must hand the revocation-list sync to Run (background_test.go shows
// that Run runs it and that it keeps tokens valid); without it every token is refused 30 s after
// startup.
func TestNewInAuthModeHandsTheRevocationSyncToRun(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if s.background == nil {
		t.Fatal("New in auth mode gives Run no background work")
	}
}

func TestNewServesTheBrokerRoutes(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Public.Handler)
	t.Cleanup(ts.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) *http.Response {
		r, _ := http.NewRequest("GET", ts.URL+path, nil)
		r.Host = "mcp.example.com"
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res
	}
	res := get("/.well-known/oauth-authorization-server")
	var m struct {
		Issuer  string
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil || res.StatusCode != 200 || m.Issuer != "https://mcp.example.com" {
		t.Fatalf("metadata: %d issuer=%q err=%v", res.StatusCode, m.Issuer, err)
	}
	// The only static client is public, so no secret method is advertised (ADR-0008 §1).
	if !slices.Equal(m.Methods, []string{"none", "private_key_jwt"}) {
		t.Fatalf("token_endpoint_auth_methods_supported = %v, want none and private_key_jwt", m.Methods)
	}
	// Without PKCE the broker answers itself (no IdP call): a redirect back to the registered client.
	res = get("/authorize?" + authorizeQuery(url.Values{"code_challenge": nil, "code_challenge_method": nil}).Encode())
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), "http://127.0.0.1/callback?") ||
		loc.Query().Get("error") != "invalid_request" || loc.Query().Get("iss") != "https://mcp.example.com" {
		t.Fatalf("authorize: %d %s", res.StatusCode, loc)
	}
}

func getBody(t *testing.T, h http.Handler, host, path string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// ADR-0018 §2 on the internal listener: listed names pass (Prometheus by a Service name), foreign
// names get 421 and are counted as host_rejected.
func TestInternalListenerAcceptsListedHostsAndAuditsRejections(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ALLOWED_HOSTS=byward-metrics.monitoring.svc")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := getBody(t, s.Internal.Handler, "byward-metrics.monitoring.svc:9090", "/metrics"); code != 200 {
		t.Errorf("internal /metrics by a BYWARD_ALLOWED_HOSTS name = %d, want 200", code)
	}
	if code, _ := getBody(t, s.Internal.Handler, "rebind.attacker.example:9090", "/metrics"); code != http.StatusMisdirectedRequest {
		t.Errorf("internal /metrics for a foreign host name = %d, want 421", code)
	}
	metrics := internalMetrics(t, s.Internal.Handler)
	if !strings.Contains(metrics, `byward_audit_events_total{event="host_rejected",outcome="failure"} 1`) {
		t.Errorf("the internal listener's rejection must be audited as host_rejected:\n%s", metrics)
	}
}

// #325: a bare IPv6 entry in BYWARD_ALLOWED_HOSTS matches the Host header a client sends for it,
// which always brackets the address; before, the public listener compared it unbracketed (421).
func TestABareIPv6AllowedHostMatchesItsBracketedHostHeaderOnThePublicListener(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ALLOWED_HOSTS=::1,2001:db8::1")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"[::1]": true, "[2001:db8::1]": true, "[2001:DB8::1]": true, "[::2]": false} {
		code, _ := getBody(t, s.Public.Handler, host, "/.well-known/oauth-protected-resource/mcp")
		if wantCode := map[bool]int{true: http.StatusOK, false: http.StatusMisdirectedRequest}[want]; code != wantCode {
			t.Errorf("Host %s on the public listener: %d, want %d", host, code, wantCode)
		}
	}
}

// #447: the public URL's IPv6 host matches a Host header in any spelling of the address, as a Go
// client sends what it was given and a browser the canonical form.
func TestAnIPv6PublicURLMatchesAnySpellingOfItsAddressAndNoOtherHostOnThePublicListener(t *testing.T) {
	cfg := loadConfig(t, "https://[2001:db8::1]/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"[2001:db8::1]": http.StatusOK, "[2001:DB8:0:0::1]": http.StatusOK, "[2001:db8::1]:443": http.StatusOK,
		"[2001:db8::2]": http.StatusMisdirectedRequest, "evil.example": http.StatusMisdirectedRequest} {
		if code, _ := getBody(t, s.Public.Handler, host, "/.well-known/oauth-protected-resource/mcp"); code != want {
			t.Errorf("Host %s on the public listener: %d, want %d", host, code, want)
		}
	}
}

// ADR-0018 §10, ADR-0021 §8 and §10: metrics and probes only on the internal listener.
func TestInternalListenerServesProbesAndMetricsAndThePublicOneDoesNot(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := getBody(t, s.Internal.Handler, "127.0.0.1:9090", "/livez"); code != 200 {
		t.Errorf("internal /livez = %d, want 200", code)
	}
	if code, _ := getBody(t, s.Internal.Handler, "rebind.attacker.example:9090", "/metrics"); code != http.StatusMisdirectedRequest {
		t.Errorf("internal /metrics for a foreign host name = %d, want 421 (DNS rebinding)", code)
	}
	if code, _ := getBody(t, s.Internal.Handler, "127.0.0.1:9090", "/readyz"); code != 200 {
		t.Errorf("internal /readyz = %d, want 200", code)
	}
	// A public request is timed under its fixed route name.
	getBody(t, s.Public.Handler, "mcp.example.com", "/mcp")
	body := internalMetrics(t, s.Internal.Handler)
	for _, want := range []string{"byward_build_info", `route="/mcp",status_class="4xx"`} {
		if !strings.Contains(body, want) {
			t.Errorf("internal /metrics lacks %s (the public request must be timed under its route)", want)
		}
	}
	for _, p := range []string{"/metrics", "/livez", "/readyz"} {
		if code, _ := getBody(t, s.Public.Handler, "mcp.example.com", p); code != http.StatusNotFound {
			t.Errorf("public %s = %d, want 404", p, code)
		}
	}
}

func TestEmptyInternalListenTurnsTheInternalListenerOff(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp", "BYWARD_INTERNAL_LISTEN=")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil || s.Internal != nil {
		t.Fatalf("internal server = %v, err %v; want none", s.Internal, err)
	}
}

func TestStartupAuditsKeysAndStaticClients(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp")
	var logs bytes.Buffer
	if _, err := New(context.Background(), cfg, logging.New(&logs, "json")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"event":"key_loaded","outcome":"success","reason":"signing","key_id":"2026-11-06"`, `"event":"client_registered","outcome":"success","reason":"static","client_id":"test-app"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("startup audit lacks %s:\n%s", want, logs.String())
		}
	}
}

var listenLine = regexp.MustCompile(`"msg":"listening","listen":"([^"]+)"`)

// listenWatcher is a log sink that closes listening when the public listener's address is logged.
type listenWatcher struct {
	*logsink.Watch
	listening chan struct{}
}

func newListenWatcher() *listenWatcher {
	listening := make(chan struct{})
	return &listenWatcher{logsink.NewWatch(listenLine.Match, func() { close(listening) }), listening}
}

// ADR-0021 §10: on shutdown /readyz fails before the public listener closes, and the internal
// listener (probes, metrics) closes only after the public one, so the drain is visible.
// Shutdown runs RegisterOnShutdown callbacks in goroutines, so each asserts the state it sees.
func TestRunDrainsReadinessBeforeShutdownAndClosesTheInternalListenerLast(t *testing.T) {
	cfg := loadConfig(t, "https://m.example/mcp", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN=127.0.0.1:0")
	logs := newListenWatcher()
	log := logging.New(logs, "json")
	s, err := New(context.Background(), cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	probes := http.NewServeMux()
	s.Health.Register(probes)
	var wg sync.WaitGroup
	wg.Add(2)
	var readyzAtPublicShutdown int
	var publicDialAtInternalShutdown error
	s.Public.RegisterOnShutdown(func() {
		defer wg.Done()
		readyzAtPublicShutdown, _ = getBody(t, probes, "x", "/readyz")
	})
	s.Internal.RegisterOnShutdown(func() {
		defer wg.Done()
		m := listenLine.FindStringSubmatch(logs.String())
		if m == nil {
			publicDialAtInternalShutdown = errors.New("no listening line")
			return
		}
		c, err := net.DialTimeout("tcp", m[1], time.Second)
		if err == nil {
			_ = c.Close()
			publicDialAtInternalShutdown = errors.New("the public listener still accepts connections")
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, s, log) }()
	select {
	case <-logs.listening:
	case err := <-done:
		t.Fatalf("Run returned before listening: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not log its listening address within 5s")
	}
	// One completed connection proves Serve is accepting, so Shutdown has a listener to close.
	addr := listenLine.FindStringSubmatch(logs.String())[1]
	if c, err := net.DialTimeout("tcp", addr, 5*time.Second); err != nil {
		t.Fatalf("public listener %s not accepting before cancel: %v", addr, err)
	} else {
		_ = c.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	callbacks := make(chan struct{})
	go func() { wg.Wait(); close(callbacks) }()
	select {
	case <-callbacks:
	case <-time.After(5 * time.Second):
		t.Fatal("a server's Shutdown never ran its RegisterOnShutdown callback")
	}
	if readyzAtPublicShutdown != http.StatusServiceUnavailable {
		t.Errorf("/readyz was %d when the public listener began shutting down, want 503 (drain first)", readyzAtPublicShutdown)
	}
	if publicDialAtInternalShutdown != nil {
		t.Errorf("internal listener shut down before the public one was closed: %v", publicDialAtInternalShutdown)
	}
}

// ADR-0021 §5 through the real handler: rejections from one source are logged up to the burst and
// counted in metrics beyond it.
func TestRejectionsFromOneSourceAreRateLimitedButStillCounted(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	var logs bytes.Buffer
	s, err := New(context.Background(), cfg, logging.New(&logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	logs.Reset() // startup records
	for range 15 {
		getBody(t, s.Public.Handler, "evil.example", "/mcp")
	}
	if n := strings.Count(logs.String(), `"event":"host_rejected"`); n != 10 {
		t.Errorf("logged %d host_rejected records from one source, want the burst of 10", n)
	}
	metrics := internalMetrics(t, s.Internal.Handler)
	if !strings.Contains(metrics, `byward_audit_events_total{event="host_rejected",outcome="failure"} 15`) {
		t.Errorf("metrics must count all 15 rejections:\n%s", metrics)
	}
}

// ADR-0021 §8: label values come from the route table, never from the request.
func TestRouteLabelsNeverCarryRequestDetails(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	s, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/mcp?user=alice", "/no-such-route-alice", "/callback/entra?state=alice"} {
		getBody(t, s.Public.Handler, "mcp.example.com", p)
	}
	metrics := internalMetrics(t, s.Internal.Handler)
	if strings.Contains(metrics, "alice") {
		t.Fatalf("a request detail reached a label:\n%s", metrics)
	}
	for _, want := range []string{`route="/mcp"`, `route="other"`, `route="/callback/entra"`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

type pingStore struct{ err error }

func (p pingStore) Ping(context.Context) error { return p.err }

// ADR-0021 §10: /readyz is the keys and the store, never the IdP; a store that cannot be reached
// makes it fail without putting the error in the body.
func TestReadinessIsKeysAndStoreOnly(t *testing.T) {
	ring := keyRing(t, loadConfig(t, "https://m.example/mcp"))
	for _, c := range []struct {
		name     string
		st       pinger
		wantCode int
		wantBody string
	}{
		{"store reachable", pingStore{nil}, 200, `{"checks":{"keys":"ok","store":"ok"},"status":"ok"}`},
		{"store down", pingStore{errors.New("dial /var/lib/db: refused")}, 503, `{"checks":{"keys":"ok","store":"fail"},"status":"unavailable"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			mux := http.NewServeMux()
			health.New(slog.New(slog.DiscardHandler), readiness(ring, c.st)...).Register(mux)
			code, body := getBody(t, mux, "x", "/readyz")
			if code != c.wantCode || strings.TrimSpace(body) != c.wantBody {
				t.Fatalf("readyz = %d %s, want %d %s (exactly keys and store, no IdP, no error text)", code, body, c.wantCode, c.wantBody)
			}
		})
	}
}

// The wired broker shows the consent page with the operator's wording and accepts an answer that
// carries the public origin: a wrong Origin wiring would refuse every real Allow.
func TestTheServerShowsTheOperatorsConsentPageAndDenyReturnsToTheApp(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp",
		"BYWARD_OPERATOR_NAME=Contoso IT", "BYWARD_SCOPE_DESCRIPTION=Read your dashboards.", "BYWARD_RESOURCE_NAME=Team dashboards")
	s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Public.Handler)
	t.Cleanup(ts.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := authorizeQuery(url.Values{"code_challenge": {strings.Repeat("A", 43)}, "state": {"s"}})
	r, _ := http.NewRequest("GET", ts.URL+"/authorize?"+q.Encode(), nil)
	r.Host = "mcp.example.com"
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	m := consentFlow.FindSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil || len(res.Cookies()) != 1 {
		t.Fatalf("authorize: %d, cookies %v: %s", res.StatusCode, res.Cookies(), body)
	}
	text := strings.Join(strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(body), " "))), " ")
	for _, want := range []string{"Read your dashboards.", "Run by Contoso IT.", "wants to use Team dashboards as you", "openid"} {
		if !strings.Contains(text, want) {
			t.Errorf("consent page lacks %q in %q", want, text)
		}
	}
	css, _ := http.NewRequest("GET", ts.URL+"/assets/page.css", nil)
	css.Host = "mcp.example.com"
	cres, err := client.Do(css)
	if err != nil {
		t.Fatal(err)
	}
	_ = cres.Body.Close()
	if cres.StatusCode != http.StatusOK || cres.Header.Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("stylesheet through the server: %d %q", cres.StatusCode, cres.Header.Get("Content-Type"))
	}
	form := clientsim.ConsentForm(html.UnescapeString(string(m[1])), "deny")
	r, _ = http.NewRequest("POST", ts.URL+"/consent", strings.NewReader(form.Encode()))
	r.Host = "mcp.example.com"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://mcp.example.com")
	r.AddCookie(res.Cookies()[0])
	res, err = client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if loc, _ := url.Parse(res.Header.Get("Location")); res.StatusCode != http.StatusFound || loc.Query().Get("error") != "access_denied" ||
		loc.Scheme+"://"+loc.Host+loc.Path != "http://127.0.0.1/callback" || loc.Query().Get("state") != "s" {
		t.Fatalf("deny: %d %s, want the app's callback with access_denied and its state", res.StatusCode, loc)
	}
}

func TestNewWarnsAboutGenericWordingOnlyWithoutAScopeDescription(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra []string
		warn  bool
	}{
		{"no scope description warns", nil, true},
		{"a scope description is quiet", []string{"BYWARD_SCOPE_DESCRIPTION=Read your dashboards."}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := loadConfig(t, "https://mcp.example.com/mcp", c.extra...)
			logs := &logsink.Buffer{}
			if _, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(logs, nil))); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(logs.String(), `"setting":"BYWARD_SCOPE_DESCRIPTION"`); got != c.warn {
				t.Fatalf("warning logged: %v, want %v: %s", got, c.warn, logs)
			}
		})
	}
}

// ADR-0018 §6 and §8 end to end: behind a trusted proxy each forwarded client has its own
// /authorize budget; from an untrusted peer, X-Forwarded-For cannot buy a fresh budget.
func TestOAuthRateLimitsKeyOnTheResolvedClientAddress(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_TRUSTED_PROXIES=10.0.0.0/8", "BYWARD_OAUTH_RATE_LIMITS=authorize=2")
	logs := &logsink.Buffer{}
	s, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	// An unknown client: the broker rejects it (400) after the limit and before any IdP call, so the
	// test makes no network request.
	q := url.Values{"client_id": {"nobody"}}
	authorize := func(peer, xff string) string {
		r := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
		r.Host = "mcp.example.com"
		r.RemoteAddr = peer + ":4000"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		s.Public.Handler.ServeHTTP(w, r)
		switch w.Code {
		case http.StatusTooManyRequests:
			return "limited"
		case http.StatusBadRequest:
			return "passed"
		}
		return fmt.Sprintf("unexpected %d", w.Code)
	}
	got := []string{
		authorize("10.0.0.1", "198.51.100.1"), authorize("10.0.0.1", "198.51.100.1"), authorize("10.0.0.1", "198.51.100.1"),
		authorize("10.0.0.1", "198.51.100.2"),
		authorize("203.0.113.5", "1.1.1.1"), authorize("203.0.113.5", "2.2.2.2"), authorize("203.0.113.5", "3.3.3.3"),
		// IPv6 clients behind the proxy share their /64 (ADR-0018 §8).
		authorize("10.0.0.1", "2001:db8:1:2::1"), authorize("10.0.0.1", "2001:db8:1:2::2"), authorize("10.0.0.1", "2001:db8:1:2:ffff::3"),
	}
	want := []string{"passed", "passed", "limited", "passed", "passed", "passed", "limited", "passed", "passed", "limited"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("authorize results = %v, want %v (budget 2 per resolved client address)", got, want)
	}
	var limitedLine string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, `"event":"rate_limited"`) && strings.Contains(line, `"remote_ip":"198.51.100.1"`) {
			limitedLine = line
		}
	}
	if limitedLine == "" || !strings.Contains(limitedLine, `"reason":"authorize"`) || !strings.Contains(limitedLine, `"outcome":"failure"`) {
		t.Errorf("no rate_limited audit record for authorize from the forwarded client 198.51.100.1:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), `"remote_ip":"3.3.3.3"`) {
		t.Error("a forwarded address from an untrusted peer reached the log")
	}
	metrics := internalMetrics(t, s.Internal.Handler)
	if !strings.Contains(metrics, `byward_rate_limited_total{endpoint="authorize"} 3`) {
		t.Errorf("metrics must count all three refusals:\n%s", metrics)
	}
}
