package server

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// cacheHeaders are response headers, besides Cache-Control, that tell any cache or CDN to store an answer,
// as literals so the test cannot follow a change in the relay. steeringHeaders has one product's own.
var cacheHeaders = []string{"Expires", "Pragma", "CDN-Cache-Control", "Surrogate-Control"}

// wantNoStore fails unless res says Cache-Control: no-store, once, and nothing else a cache reads.
func wantNoStore(t *testing.T, res *http.Response) {
	t.Helper()
	if got := res.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
		t.Fatalf("%d: Cache-Control %q, want no-store only", res.StatusCode, got)
	}
	for _, h := range cacheHeaders {
		if v := res.Header.Get(h); v != "" {
			t.Fatalf("%d: %s %q reached the client", res.StatusCode, h, v)
		}
	}
}

// #811 (ASVS 5.0.0 14.3.2): every answer of the MCP endpoint is Cache-Control: no-store, and nothing
// else tells a cache to keep it. That covers an HTTP upstream's answer and stream, whatever cache
// headers the upstream sent, and byward's own refusals, from the Host check to the relay. The 401 row
// would pass without noStore too, since resource.Guard sets no-store on its refusals itself.
func TestEveryMCPEndpointAnswerIsNoStore(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	cacheable := func(contentType string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=600")
			w.Header().Set("Expires", "Thu, 01 Dec 2099 16:00:00 GMT")
			w.Header().Set("Pragma", "cache")
			w.Header().Set("CDN-Cache-Control", "max-age=600")
			w.Header().Set("Surrogate-Control", "max-age=600")
			w.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(w, "{}")
		}
	}
	for _, tc := range []struct {
		name, method, host, body string
		header                   map[string]string
		upstream                 http.HandlerFunc
		want                     int
	}{
		{"an HTTP upstream's answer, with cache headers of its own", http.MethodPost, "", ping, nil, cacheable("application/json"), http.StatusOK},
		{"an HTTP upstream's stream, with cache headers of its own", http.MethodGet, "", "", map[string]string{"Accept": "text/event-stream"}, cacheable("text/event-stream"), http.StatusOK},
		{"401 without a token", http.MethodPost, "", ping, map[string]string{"Authorization": ""}, nil, http.StatusUnauthorized},
		{"403 for an origin not allowed", http.MethodPost, "", ping, map[string]string{"Origin": "https://evil.example"}, nil, http.StatusForbidden},
		{"405 for a method MCP has no use for", http.MethodPut, "", ping, nil, nil, http.StatusMethodNotAllowed},
		{"413 for a body over the limit", http.MethodPost, "", strings.Repeat("x", MaxMCPBody+1), nil, nil, http.StatusRequestEntityTooLarge},
		{"421 for another host", http.MethodPost, "attacker.example", ping, nil, nil, http.StatusMisdirectedRequest},
		{"502 when the upstream hangs up", http.MethodPost, "", ping, nil, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := start(t)
			if tc.upstream != nil {
				e.up.Handler = tc.upstream
			}
			r := mcpRequest(context.Background(), e.srv, goodToken, tc.body)
			r.Method = tc.method
			if tc.host != "" {
				r.Host = tc.host
			}
			for k, v := range tc.header { // an empty value drops the header
				if r.Header.Del(k); v != "" {
					r.Header.Set(k, v)
				}
			}
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			if res.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", res.StatusCode, tc.want)
			}
			wantNoStore(t, res)
		})
	}
}

// #811: the 503 byward answers when every request slot is taken is no-store too. Filling the slots
// follows TestAdmitCapsRequestsAndStreamsSeparately.
func TestABusyMCPEndpointsRefusalIsNoStore(t *testing.T) {
	// The cap is filled from the constant, so the documented cap is pinned as a literal here: an
	// edit cannot quietly raise the 64 ADR-0018 §7 gives (#1176).
	if MaxInFlight != 64 {
		t.Fatalf("MaxInFlight %d, want 64 (ADR-0018 §7)", MaxInFlight)
	}
	e := start(t)
	release := make(chan struct{})
	entered := make(chan struct{}, MaxInFlight)
	e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
	}
	t.Cleanup(func() { close(release) })
	post := func() (*http.Response, error) {
		return http.DefaultClient.Do(mcpRequest(context.Background(), e.srv, goodToken, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	}
	for range MaxInFlight {
		go func() {
			if res, err := post(); err == nil {
				_ = res.Body.Close()
			}
		}()
	}
	for i := range MaxInFlight {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d requests reached the upstream", i, MaxInFlight)
		}
	}
	res, err := post()
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d with every slot taken, want 503", res.StatusCode)
	}
	wantNoStore(t, res)
}

// #811: a stdio upstream's answers are no-store: a request's answer, a notification's 202 and a
// stream alike, where its streams used to say no-cache.
func TestEveryStdioAnswerIsNoStore(t *testing.T) {
	srv, _, _ := stdioProxy(t)
	res, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initialize: %d", res.StatusCode)
	}
	wantNoStore(t, res)
	session := res.Header.Get("Mcp-Session-Id")
	note, _ := mcpPost(t, srv, "tok-alice", session, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if note.StatusCode != http.StatusAccepted {
		t.Fatalf("notification: %d", note.StatusCode)
	}
	wantNoStore(t, note)
	r, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	r.Host = "mcp.example.com"
	r.Header = mcpHeader("tok-alice")
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set("Mcp-Session-Id", session)
	stream, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Body.Close() }()
	if stream.StatusCode != http.StatusOK || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("GET stream: %d %q", stream.StatusCode, stream.Header.Get("Content-Type"))
	}
	wantNoStore(t, stream)
}
