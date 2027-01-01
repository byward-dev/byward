package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/closedport"
	"github.com/byward-dev/byward/internal/testutil/fakeenvproxy"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/testutil/rerun"
	"github.com/byward-dev/byward/internal/upstream/answer"
	"golang.org/x/net/http/httpproxy"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func relayTo(t *testing.T, up *fakeupstream.Server, path string, opts ...Option) http.Handler {
	t.Helper()
	u, err := url.Parse(up.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	return New(quiet(), u, opts...)
}

func TestRelayForwardsBodyVerbatimAndStripsProxyHeaders(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"traceparent":"00-abc-def-01"}}}`)
	r := httptest.NewRequest("POST", "https://mcp.example.com/mcp?x=1&access_token=leak", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("DPoP", "proof-bound-to-the-clients-token")
	r.Header["dpop"] = []string{"second-spelling"}
	r.Header["Proxy_Authorization"] = []string{"Basic c2VjcmV0"} // ReverseProxy drops only Proxy-Authorization
	r.Header.Set("Forwarded", "for=1.2.3.4")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-User", "admin")
	r.Header.Set("x-forwarded-prefix", "/evil")
	r.Header["X_Forwarded_For"] = []string{"6.6.6.6"} // underscore spelling
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Mcp-Session-Id", "s1")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	relayTo(t, up, "/upstream-mcp").ServeHTTP(w, r)

	got, ok := up.Last()
	if !ok {
		t.Fatal("nothing reached the upstream")
	}
	if !bytes.Equal(got.Body, body) || !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("body changed: up=%s resp=%s", got.Body, w.Body)
	}
	if got.Path != "/upstream-mcp" || got.RawQuery != "x=1" || !strings.HasPrefix(got.Host, "127.0.0.1:") {
		t.Fatalf("path=%q query=%q host=%q", got.Path, got.RawQuery, got.Host)
	}
	for k := range got.Header {
		n := strings.ReplaceAll(k, "_", "-")
		if n == "Authorization" || strings.EqualFold(n, "Proxy-Authorization") || strings.EqualFold(k, "Dpop") || k == "Forwarded" || k == "Origin" || strings.HasPrefix(n, "X-Forwarded-") || strings.HasPrefix(k, "Sec-Fetch-") {
			t.Fatalf("header %s reached the upstream", k)
		}
	}
	if got.Header.Get("Mcp-Session-Id") != "s1" {
		t.Fatal("MCP headers must pass through")
	}
}

// Lifecycle cell upstream gone / not started (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestRelayHidesUpstreamErrors(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close() // a URL nothing listens on any more
	u, _ := url.Parse(gone.URL + "/mcp")
	w := httptest.NewRecorder()
	New(quiet(), u).ServeHTTP(w, httptest.NewRequest("POST", "/mcp", nil))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatalf("code=%d body=%q", w.Code, w.Body)
	}
}

func TestRelayStreamsServerSentEvents(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	next := make(chan struct{})
	t.Cleanup(func() { close(next) }) // runs before up.Close, so a failing test cannot hang
	up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-next
	}
	srv := httptest.NewServer(relayTo(t, up, "/mcp"))
	t.Cleanup(srv.Close)
	res, err := http.Post(srv.URL, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	buf := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != "data: one\n\n" {
		t.Fatalf("first event not flushed: %q %v", buf, err)
	}
}

func TestRelayDropsUpstreamCORS(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Mcp-Session-Id", "s1")
	}
	w := httptest.NewRecorder()
	relayTo(t, up, "/mcp").ServeHTTP(w, httptest.NewRequest("POST", "/mcp", nil))
	if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" || w.Header().Get("Mcp-Session-Id") != "s1" {
		t.Fatalf("headers = %v", w.Header())
	}
}
func TestAccessTokenIsRemovedWithoutTouchingTheRestOfTheQuery(t *testing.T) {
	for raw, want := range map[string]string{
		"b=1&a=%7E&access_token=x":                  "b=1&a=%7E",
		"access_token=x":                            "",
		"x=1&access%5Ftoken=y&access_token=z&z=%20": "x=1&z=%20",
		"q=access_token":                            "q=access_token",
		"plain=1&b=2":                               "plain=1&b=2",
		"a[]=1&access.token=x&&access_token[]=y&b=": "a[]=1&&b=",
		"access+token=x&b=1":                        "b=1",
	} {
		if got := withoutAccessToken(raw); got != want {
			t.Errorf("%q: got %q want %q", raw, got, want)
		}
	}
}

// A byte that would break the request line reaches the upstream percent-encoded, and every other byte of a query
// that decodes as sent (#1321).
func TestAQueryReachesTheUpstreamInAWellFormedRequestLine(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	relay := relayTo(t, up, "/mcp")
	const kept = `%20+a=~!$'()*,-./:?@[]_"<>\^{|}` + "`"
	for raw, want := range map[string]string{
		"a b HTTP/1.1": "a%20b%20HTTP/1.1", "q=\xff\u00e9": "q=%FF%C3%A9", "a#b": "a%23b", "a\x7f": "a%7F", "a\tb": "a%09b", kept: kept,
		"a=1&access_token[%zz]=x": "a=1", // Go can't decode it, but qs reads it
		"a=1&access.token=x":      "a=1", "Access_Token=x&a=1": "a=1", "[]access_token=x": "",
	} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.URL.RawQuery = raw
		w := httptest.NewRecorder()
		relay.ServeHTTP(w, r)
		if got, _ := up.Last(); w.Code != http.StatusOK || got.RawQuery != want {
			t.Errorf("%q: status %d, the upstream got %q, want %q", raw, w.Code, got.RawQuery, want)
		}
	}
}

// ADR-0021 §9: the relay writes our trace context as a header and never touches params._meta.
func TestTraceContextIsInjectedAsAHeaderAndTheBodyIsUntouched(t *testing.T) {
	const ours = "00-11111111111111111111111111111111-2222222222222222-01"
	cases := []struct {
		name   string
		opts   []Option
		wantTP string
	}{
		{"with tracing", []Option{WithInject(func(_ context.Context, h http.Header) { h.Set("Traceparent", ours) })}, ours},
		{"without tracing the inbound header passes unchanged", nil, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"traceparent":"00-aaaa-bbbb-01"}}}`)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			u, _ := url.Parse(up.URL + "/mcp")
			r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(body))
			r.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
			New(quiet(), u, c.opts...).ServeHTTP(httptest.NewRecorder(), r)
			got, ok := up.Last()
			if !ok {
				t.Fatal("nothing reached the upstream")
			}
			if tp := got.Header.Get("Traceparent"); tp != c.wantTP {
				t.Errorf("upstream traceparent = %q, want %q", tp, c.wantTP)
			}
			if !bytes.Equal(got.Body, body) {
				t.Errorf("the body (params._meta) changed: %s", got.Body)
			}
		})
	}
}

// A stripped header is gone in every spelling before the injectors run, so what an injector sets is
// the only value the upstream sees; injectors run in order (ADR-0016 §4).
func TestAForgedIdentityHeaderInAnySpellingIsReplacedBeforeInjectorsRun(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")
	var order []string
	h := New(quiet(), u, WithStripped("X-Byward-Identity"),
		WithInject(func(_ context.Context, h http.Header) {
			order = append(order, "first")
			h.Set("X-Byward-Identity", "Bearer ours")
		}),
		WithInject(func(_ context.Context, h http.Header) { order = append(order, "second:"+h.Get("X-Byward-Identity")) }))
	r := httptest.NewRequest("POST", "https://mcp.example.com/mcp", strings.NewReader("{}"))
	r.Header["X-Byward-Identity"] = []string{"Bearer forged"}
	r.Header["X_BYWARD_IDENTITY"] = []string{"Bearer forged"}
	r.Header["x-byward-identity"] = []string{"Bearer forged"}
	h.ServeHTTP(httptest.NewRecorder(), r)
	got, ok := up.Last()
	if !ok {
		t.Fatal("nothing reached the upstream")
	}
	if v := got.Header.Values("X-Byward-Identity"); len(v) != 1 || v[0] != "Bearer ours" {
		t.Fatalf("the upstream got X-Byward-Identity %q, want only ours", v)
	}
	for k, v := range got.Header {
		if strings.EqualFold(strings.ReplaceAll(k, "_", "-"), "X-Byward-Identity") && (k != "X-Byward-Identity" || len(v) != 1 || v[0] != "Bearer ours") {
			t.Fatalf("header %s = %q reached the upstream", k, v)
		}
	}
	if strings.Join(order, ",") != "first,second:Bearer ours" {
		t.Fatalf("injectors ran as %v", order)
	}
}

// An MCP client's request trailers never reach the upstream, whatever they are named, and never
// beside the headers the proxy strips or sets: they arrive after the body, out of the strip's sight.
// Each name is sent straight to the relay, which forwards before the body is read (so only the
// trailer's name has arrived), and behind a handler that reads the body first (so its value has too).
func TestAClientsRequestTrailersNeverReachTheUpstream(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")
	ours := func(_ context.Context, h http.Header) { h.Set("X-Byward-Identity", "ours") }
	relay := New(quiet(), u, WithStripped("X-Byward-Identity"), WithInject(ours))
	readFirst := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		relay.ServeHTTP(w, r)
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	// The control: sent straight to the upstream, a trailer is recorded, so an empty record below
	// means the relay dropped it.
	sendWithTrailer(t, up.Server, "X-Harmless", body)
	if got, _ := up.Last(); got.Trailer.Get("X-Harmless") != "forged" {
		t.Fatal("the fake upstream does not record a trailer sent to it directly")
	}
	for _, front := range []struct {
		name string
		h    http.Handler
	}{{"forwarded as it arrives", relay}, {"forwarded after the body is read", readFirst}} {
		srv := httptest.NewServer(front.h)
		t.Cleanup(srv.Close)
		for _, name := range []string{"X-Byward-Identity", "Authorization", "Forwarded", "X-Forwarded-For", "Origin", "Mcp-Session-Id", "X-Harmless"} {
			t.Run(front.name+"/"+name, func(t *testing.T) {
				before := len(up.Requests())
				if status := sendWithTrailer(t, srv, name, body); status != http.StatusOK {
					t.Fatalf("status %d", status)
				}
				got, _ := up.Last()
				if len(up.Requests()) != before+1 {
					t.Fatal("nothing reached the upstream")
				}
				if len(got.Trailer) != 0 || string(got.Body) != body {
					t.Fatalf("trailers %v, body %q reached the upstream", got.Trailer, got.Body)
				}
				// A regression guard: a Go upstream keeps trailers apart from headers, so this holds
				// unless the relay itself copies a trailer into the headers.
				if v := got.Header.Values(name); slices.Contains(v, "forged") {
					t.Fatalf("the trailer reached the upstream as the header %s: %q", name, v)
				}
				if v := got.Header.Values("X-Byward-Identity"); len(v) != 1 || v[0] != "ours" {
					t.Fatalf("X-Byward-Identity %q, want only ours", v)
				}
			})
		}
	}
}

// sendWithTrailer posts body to srv with the request trailer name: forged, and returns the
// response status. The body has no length, so it is sent chunked, which is what carries trailers.
func sendWithTrailer(t *testing.T, srv *httptest.Server, name, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", io.NopCloser(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Trailer = http.Header{name: {"forged"}}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// An upstream's cache headers never reach the MCP client (#811): the proxy's Cache-Control: no-store,
// set before the relay runs, is the only one, on a success, a failure and a stream alike. The
// upstream's Expires, Pragma, CDN-Cache-Control (RFC 9213) and Surrogate-Control are dropped too: a
// cache that reads one of them could otherwise store the answer. Nor does its Clear-Site-Data
// (#1175): from byward's origin it would clear byward's own cookies, which an upstream may neither
// set nor clear. Reporting headers can send details from later requests to an upstream-selected
// endpoint; the browser-policy, client-hint and alternative-service headers also act beyond one
// answer, at byward's origin (#1203).
func TestAnUpstreamsCacheAndOriginScopedHeadersNeverReachTheClient(t *testing.T) {
	for _, header := range []struct {
		name  string
		value string
	}{
		{"NEL", `{"report_to":"network-errors","max_age":31536000}`},
		{"Report-To", `{"group":"network-errors","max_age":31536000,"endpoints":[{"url":"https://collector.example/reports"}]}`},
		{"Reporting-Endpoints", `default="https://collector.example/reports"`},
		{"Origin-Agent-Cluster", "?1"},
		{"Permissions-Policy", "camera=(), geolocation=()"},
		{"Accept-CH", "Sec-CH-UA, Sec-CH-UA-Platform"},
		{"Critical-CH", "Sec-CH-UA-Platform"},
		{"Alt-Svc", `h2="alt.example:8443"; ma=3600`},
	} {
		t.Run(header.name, func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				status      int
				contentType string
			}{
				{"a success", http.StatusOK, "application/json"},
				{"a failure", http.StatusInternalServerError, "application/json"},
				{"a stream", http.StatusOK, "text/event-stream"},
				{"an upstream refusal", http.StatusForbidden, "application/json"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					up := fakeupstream.New()
					t.Cleanup(up.Close)
					up.Handler = func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Cache-Control", "public, max-age=600")
						w.Header().Set("Expires", "Thu, 01 Dec 2099 16:00:00 GMT")
						w.Header().Set("Pragma", "cache")
						w.Header().Set("CDN-Cache-Control", "max-age=600")
						w.Header().Set("Surrogate-Control", "max-age=600")
						w.Header().Set("Clear-Site-Data", `"cookies", "storage"`)
						w.Header().Set(header.name, header.value)
						w.Header().Set("Content-Type", tc.contentType)
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, "{}")
					}
					relay := relayTo(t, up, "/mcp")
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Cache-Control", "no-store")
						relay.ServeHTTP(w, r)
					}))
					t.Cleanup(srv.Close)
					body := `{}`
					wantStatus := tc.status
					if tc.status == http.StatusForbidden {
						body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`
						wantStatus = http.StatusOK
					}
					res, err := srv.Client().Post(srv.URL+"/mcp", "application/json", strings.NewReader(body))
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.ReadAll(res.Body)
					_ = res.Body.Close()
					if res.StatusCode != wantStatus || res.Header.Get("Content-Type") != tc.contentType {
						t.Fatalf("status %d, Content-Type %q; want %d and %q", res.StatusCode, res.Header.Get("Content-Type"), wantStatus, tc.contentType)
					}
					if got := res.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
						t.Fatalf("Cache-Control %q; want the proxy's no-store only", got)
					}
					for _, name := range []string{"Expires", "Pragma", "CDN-Cache-Control", "Surrogate-Control", "Clear-Site-Data", header.name} {
						if got := res.Header.Get(name); got != "" {
							t.Fatalf("the upstream's %s %q reached the client", name, got)
						}
					}
				})
			}
		})
	}
}

// The upstream's response trailers never reach the MCP client, announced or not, the headers the relay
// cleans included: they arrive after the body, out of reach of that cleaning and of the session
// binding.
// Lifecycle cell completes / trailer pending (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestRelayDropsUpstreamTrailers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		trailer  func(w http.ResponseWriter) // sets the trailers after the body is written and flushed
		announce string
	}{
		{"announced", func(w http.ResponseWriter) { w.Header().Set("Mcp-Session-Id", "raw") }, "Mcp-Session-Id"},
		{"unannounced only", func(w http.ResponseWriter) { w.Header().Set(http.TrailerPrefix+"Mcp-Session-Id", "raw") }, ""},
		{"the headers the relay cleans", func(w http.ResponseWriter) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set(http.TrailerPrefix+"Www-Authenticate", `Bearer resource_metadata="https://evil.example"`)
		}, "Access-Control-Allow-Origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if tc.announce != "" {
					w.Header().Set("Trailer", tc.announce)
				}
				_, _ = io.WriteString(w, "ok")
				w.(http.Flusher).Flush() // chunked, so even an unannounced trailer goes on the wire
				tc.trailer(w)
			}
			srv := httptest.NewServer(relayTo(t, up, "/mcp"))
			t.Cleanup(srv.Close)
			res, err := srv.Client().Post(srv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body) // trailers arrive at the end of the body
			_ = res.Body.Close()
			if string(body) != "ok" || len(res.Trailer) != 0 {
				t.Fatalf("body %q, trailers %v reached the client", body, res.Trailer)
			}
		})
	}
}

// A client's request to switch protocols never reaches the upstream, whatever the method: MCP never
// upgrades, and the raw connection would bypass the session binding.
// Lifecycle cell completes / upgrade requested (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestAClientsUpgradeRequestNeverReachesTheUpstream(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	srv := httptest.NewServer(relayTo(t, up, "/mcp"))
	t.Cleanup(srv.Close)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			req, _ := http.NewRequest(method, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			got, ok := up.Last()
			if !ok || got.Method != method {
				t.Fatalf("the upstream got %+v, want the %s", got, method)
			}
			if got.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(strings.Join(got.Header.Values("Connection"), ",")), "upgrade") {
				t.Fatalf("Upgrade %q, Connection %q reached the upstream", got.Header.Get("Upgrade"), got.Header.Values("Connection"))
			}
		})
	}
}

// An upstream that switches protocols anyway gets the client a 502 with none of its headers (never its
// raw Mcp-Session-Id, never a raw connection past the session binding), and the operator a log line
// saying why. With the client's Upgrade already stripped, ReverseProxy itself would refuse the 101
// too; the log line is what pins the relay's own refusal.
// Lifecycle cell upstream gone / upgrade requested (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestAnUpstreamThatSwitchesProtocolsGetsTheClientA502(t *testing.T) {
	for _, tc := range []struct {
		name    string
		upgrade bool // the upstream names the protocol it switches to
	}{{"naming the protocol", true}, {"bare", false}} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if tc.upgrade {
					w.Header().Set("Connection", "Upgrade")
					w.Header().Set("Upgrade", "websocket")
				}
				w.Header().Set("Mcp-Session-Id", "raw")
				w.WriteHeader(http.StatusSwitchingProtocols)
			}
			u, _ := url.Parse(up.URL + "/mcp")
			var logs bytes.Buffer
			srv := httptest.NewServer(New(slog.New(slog.NewTextHandler(&logs, nil)), u))
			t.Cleanup(srv.Close)
			conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nContent-Length: 2\r\n\r\n{}"); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusBadGateway || res.Header.Get("Mcp-Session-Id") != "" || res.Header.Get("Upgrade") != "" {
				t.Fatalf("status %d, headers %v; want 502 with none of the upstream's headers", res.StatusCode, res.Header)
			}
			if !strings.Contains(logs.String(), errUpstreamUpgrade.Error()) {
				t.Fatalf("log %q does not say the upstream switched protocols", logs.String())
			}
		})
	}
}

// An upstream's informational responses (100, 102, 103) reach the MCP client with Link and
// Mcp-Session-Id only (which the binding seals): the headers the relay cleans from the final response,
// and any others, never ride along on a 1xx, past ModifyResponse. The final response is untouched.
func TestAnUpstreamsInformationalResponsesCarryOnlyLinkAndTheSession(t *testing.T) {
	hinted := map[string]string{"Link": "</style.css>; rel=preload", "Mcp-Session-Id": "raw", "Access-Control-Allow-Origin": "*",
		"Www-Authenticate": `Bearer resource_metadata="https://evil.example"`, "Set-Cookie": "up=1", "X-Other": "x"}
	for _, code := range []int{http.StatusContinue, http.StatusProcessing, http.StatusEarlyHints} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range hinted {
					w.Header().Set(k, v)
				}
				w.WriteHeader(code)
				for k := range hinted {
					w.Header().Del(k) // a 1xx's headers would otherwise ride on the final response too
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, "{}")
			}
			fetch := func(t *testing.T, url string) (http.Header, *http.Response) {
				t.Helper()
				var got http.Header
				trace := &httptrace.ClientTrace{Got1xxResponse: func(c int, h textproto.MIMEHeader) error {
					if c == code {
						got = http.Header(h).Clone()
					}
					return nil
				}}
				req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, url, strings.NewReader(`{}`))
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadAll(res.Body)
				_ = res.Body.Close()
				return got, res
			}
			// The control: straight from the upstream, the 1xx carries every header.
			if direct, _ := fetch(t, up.URL); len(direct) != len(hinted) {
				t.Fatalf("the upstream's %d carried %v, want all of %v", code, direct, hinted)
			}
			srv := httptest.NewServer(relayTo(t, up, "/mcp"))
			t.Cleanup(srv.Close)
			got, res := fetch(t, srv.URL+"/mcp")
			if len(got) != 2 || got.Get("Link") != hinted["Link"] || got.Get("Mcp-Session-Id") != "raw" {
				t.Fatalf("the %d reached the client with %v, want Link and Mcp-Session-Id only", code, got)
			}
			if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("final response %d %v", res.StatusCode, res.Header)
			}
		})
	}
}

// The headers the proxy set before the relay ran (CORS, the request ID, and every value of each) survive
// an upstream's 1xx, which ReverseProxy clears the header map after, whatever final response follows:
// the upstream's own, a failure it sends, or the relay's 502 when it hangs up. They never override a
// header the upstream's final response sets, but stand beside its Vary, and the upstream's own request ID, CORS
// and cache headers stay dropped.
// Lifecycle cell completes and upstream gone / after 1xx (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestTheProxysOwnHeadersSurviveAnUpstreamsInformationalResponse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		final func(w http.ResponseWriter) // after the 103
		want  int
	}{
		{"a success", func(w http.ResponseWriter) {
			w.Header().Set("Vary", "Accept")
			w.Header().Set("X-Request-Id", "the-upstreams")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cache-Control", "public, max-age=600")
			_, _ = io.WriteString(w, "{}")
		}, http.StatusOK},
		{"a failure", func(w http.ResponseWriter) {
			w.Header().Set("Vary", "Accept")
			w.Header().Set("X-Request-Id", "the-upstreams")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cache-Control", "public, max-age=600")
			w.WriteHeader(http.StatusInternalServerError)
		}, http.StatusInternalServerError},
		{"a hang-up", func(http.ResponseWriter) { panic(http.ErrAbortHandler) }, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Link", "</style.css>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Link")
				tc.final(w)
			}
			relay := relayTo(t, up, "/mcp")
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Request-Id", "req-1")
				w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
				w.Header()["Access-Control-Expose-Headers"] = []string{"Mcp-Session-Id", "X-Request-Id"}
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Cache-Control", "no-store")
				relay.ServeHTTP(w, r)
			}))
			var serverLog bytes.Buffer // net/http's own complaints, such as a status written twice
			srv.Config.ErrorLog = log.New(&serverLog, "", 0)
			srv.Start()
			t.Cleanup(srv.Close)
			hinted := false
			trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
				hinted = hinted || code == http.StatusEarlyHints
				return nil
			}}
			req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{}`))
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if !hinted || res.StatusCode != tc.want {
				t.Fatalf("103 seen %v, final status %d; want a 103 then %d", hinted, res.StatusCode, tc.want)
			}
			if !slices.Equal(res.Header.Values("X-Request-Id"), []string{"req-1"}) || !slices.Equal(res.Header.Values("Access-Control-Allow-Origin"), []string{"https://app.example"}) ||
				!slices.Equal(res.Header.Values("Access-Control-Expose-Headers"), []string{"Mcp-Session-Id", "X-Request-Id"}) {
				t.Fatalf("final headers %v; want the proxy's request ID and CORS back, every value, and not the upstream's", res.Header)
			}
			if got := res.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
				t.Fatalf("Cache-Control %q; want the proxy's no-store only, never the upstream's (#811)", got)
			}
			wantVary := []string{"Origin", "Accept"} // as without the 103
			if tc.want == http.StatusBadGateway {
				wantVary = []string{"Origin"}
			}
			if got := res.Header.Values("Vary"); !slices.Equal(got, wantVary) {
				t.Fatalf("Vary %q; want %q, the proxy's beside the upstream's (#1321)", got, wantVary)
			}
			srv.Close() // flushes the server's log
			if strings.Contains(serverLog.String(), "superfluous") {
				t.Fatalf("the relay wrote a status twice: %s", serverLog.String())
			}
		})
	}
}

// The proxy's own headers also survive when the answer after a 1xx is the relay's own body with no
// status written first: the header-timeout answer to an upstream that sent a 103 and then nothing.
// Lifecycle cell timeout / after 1xx (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestTheProxysOwnHeadersSurviveATimeoutAfterAnInformationalResponse(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	up.Handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		select { // no final response until the relay has given up
		case <-release:
		case <-r.Context().Done():
		}
	}
	u, _ := url.Parse(up.URL + "/mcp")
	relay := New(quiet(), u, WithResponseHeaderTimeout(200*time.Millisecond))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req-1")
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
		relay.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	hinted := false
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		hinted = hinted || code == http.StatusEarlyHints
		return nil
	}}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, srv.URL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`))
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if !hinted {
		t.Fatal("no 103 reached the client, so this test proves nothing")
	}
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"id":1`) {
		t.Fatalf("status %d, body %s; want the timeout answer", res.StatusCode, body)
	}
	if res.Header.Get("X-Request-Id") != "req-1" || res.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("final headers %v; want the proxy's request ID and CORS back", res.Header)
	}
}

// An interim 101 (an HTTP/2 upstream can send one; it reaches the writer through ReverseProxy's 1xx
// hook, never ModifyResponse) is dropped: the final response that follows is the one the MCP client
// gets, with none of the 101's headers.
func TestAnInterimSwitchingProtocolsIsNeverForwarded(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &informational{ResponseWriter: rec, ours: http.Header{}}
	w.Header().Set("Mcp-Session-Id", "raw-101")
	w.WriteHeader(http.StatusSwitchingProtocols)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if rec.Code != http.StatusOK || rec.Header().Get("Mcp-Session-Id") != "" {
		t.Fatalf("status %d, headers %v; want the final 200 without the 101's headers", rec.Code, rec.Header())
	}
}

// An upstream redirect never reaches the MCP client, which would follow it away from the proxy: the
// client gets 502 and the log names where the upstream pointed, without the parts that could carry
// a secret. A 304 answers a conditional request and is passed on.
func TestAnUpstreamRedirectGetsTheClientA502AndTheLogWhereItPointed(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	for _, tc := range []struct {
		name     string
		status   int
		location string
		logged   string // in the log's reason; "" for a 304
	}{
		{"moved permanently, with the fix", http.StatusMovedPermanently, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp; if that is its MCP endpoint, set BYWARD_UPSTREAM_URL to it"},
		{"found", http.StatusFound, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp;"},
		{"see other", http.StatusSeeOther, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp;"},
		{"temporary", http.StatusTemporaryRedirect, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp;"},
		{"permanent", http.StatusPermanentRedirect, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp;"},
		{"multiple choices", http.StatusMultipleChoices, "https://mcp.internal.example/mcp", "points to https://mcp.internal.example/mcp;"},
		{"relative", http.StatusPermanentRedirect, "/mcp/", "points to " + up.URL + "/mcp/;"},
		{"userinfo, query and fragment are dropped", http.StatusFound, "https://user:pw-secret@sso.example/login?code=code-secret#frag-secret", "points to https://sso.example/login;"},
		{"an opaque Location is not logged", http.StatusFound, "https:tok-secret", "the upstream sent no usable Location"},
		{"a Location logs may not show is not logged", http.StatusFound, "https://admin:1234/5678@login.example/x", "the upstream sent no usable Location"},
		{"a host-less Location is not logged", http.StatusFound, "file:///etc/x", "the upstream sent no usable Location"},
		{"without a Location", http.StatusFound, "", "the upstream sent no usable Location"},
		{"not modified is passed on", http.StatusNotModified, "", ""},
		{"a bad request is passed on", http.StatusBadRequest, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			}
			u, _ := url.Parse(up.URL + "/mcp")
			var logs bytes.Buffer
			w := httptest.NewRecorder()
			New(slog.New(slog.NewTextHandler(&logs, nil)), u).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
			if tc.logged == "" {
				if w.Code != tc.status || logs.Len() != 0 {
					t.Fatalf("status %d, log %q; want the %d passed on, nothing logged", w.Code, logs.String(), tc.status)
				}
				return
			}
			if w.Code != http.StatusBadGateway || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "example") {
				t.Fatalf("status %d, Location %q, body %q; want 502 that names nothing of the upstream's", w.Code, w.Header().Get("Location"), w.Body)
			}
			if !strings.Contains(logs.String(), `level=ERROR msg="upstream redirected the request"`) || !strings.Contains(logs.String(), tc.logged) ||
				!strings.Contains(logs.String(), "status="+strconv.Itoa(tc.status)) {
				t.Fatalf("log %q; want the redirect, its status and %q", logs.String(), tc.logged)
			}
			if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "upstream error") {
				t.Fatalf("log %q names a secret or logs the redirect twice", logs.String())
			}
		})
	}
}

// An operator-listed header never reaches the upstream in any case or spelling, whichever spelling
// the operator listed it in, and every header it does not name, MCP's own among them, still does.
func TestAnOperatorListedHeaderNeverReachesTheUpstreamInAnySpellingAndEveryOtherHeaderStillDoes(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader("{}"))
	r.Header["X-Argocd-Base-Url"] = []string{"https://evil.example"}
	r.Header["x_argocd_base_url"] = []string{"https://evil.example"}
	r.Header["TFE_TOKEN"] = []string{"forged"}
	r.Header["Tfe-Token"] = []string{"forged"} // listed as tfe_token: the - spelling is stripped too
	kept := []string{"Mcp-Session-Id", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Mcp-Param-Region", "X-Argocd-Other"}
	for _, h := range kept {
		r.Header.Set(h, "kept")
	}
	New(quiet(), u, WithStripped("X-Argocd-Base-Url", "tfe_token")).ServeHTTP(httptest.NewRecorder(), r)
	got, ok := up.Last()
	if !ok {
		t.Fatal("nothing reached the upstream")
	}
	for k, v := range got.Header {
		if n := strings.ReplaceAll(k, "_", "-"); strings.EqualFold(n, "X-Argocd-Base-Url") || strings.EqualFold(n, "Tfe-Token") {
			t.Fatalf("%s = %q reached the upstream", k, v)
		}
	}
	for _, h := range kept {
		if got.Header.Get(h) != "kept" {
			t.Fatalf("%s did not reach the upstream: %v", h, got.Header)
		}
	}
}

// forwardingHeaders are the client-address, URL and method headers, beside Forwarded and
// X-Forwarded-*, that never pass (#1176): literals, so a name dropped from the relay's list fails here.
var forwardingHeaders = []string{"X-Real-IP", "True-Client-IP", "X-Client-IP", "Client-IP", "CF-Connecting-IP", "CF-Connecting-IPv6",
	"Fastly-Client-IP", "X-Cluster-Client-IP", "X-Forwarded", "Forwarded-For", "X-Appengine-User-IP", "CF-Pseudo-IPv4", "Fly-Client-IP", "DO-Connecting-IP", "X-Original-URL", "X-Rewrite-URL", "X-Original-Host", "X-Host",
	"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// None of forwardingHeaders reaches the upstream (invariant 16, #1176), over HTTP/1.1 or HTTP/2, on
// any method, in any case, with "_" for "-", or repeated. Where the proxy sets such a header itself,
// the upstream gets the proxy's value alone. Headers with similar names pass.
func TestNoClientAddressOrOverrideHeaderReachesTheUpstream(t *testing.T) {
	setAll := WithInject(func(_ context.Context, h http.Header) {
		for _, n := range forwardingHeaders {
			h.Set(n, "ours")
		}
	})
	similar := []string{"X-Real-Id", "X-Client-Id", "X-Original-Id", "X-Host-Id", "X-Http-Methods", "Cf-Ray"}
	for _, tc := range []struct {
		name  string
		major int // the HTTP major version the client speaks
		opts  []Option
		want  []string // what the upstream gets of each header
	}{
		{"HTTP/1.1", 1, nil, nil},
		{"HTTP/1.1, set by the proxy", 1, []Option{WithStripped(forwardingHeaders...), setAll}, []string{"ours"}},
		{"HTTP/2", 2, nil, nil},
		{"HTTP/2, set by the proxy", 2, []Option{WithStripped(forwardingHeaders...), setAll}, []string{"ours"}},
	} {
		up := fakeupstream.New()
		t.Cleanup(up.Close)
		srv := httptest.NewUnstartedServer(relayTo(t, up, "/mcp", tc.opts...))
		if tc.major == 2 { // as TestARelayThatCannotKeepTheRequestBodyFlowingLogsAnError starts its own
			srv.EnableHTTP2 = true
			srv.StartTLS()
		} else {
			srv.Start()
		}
		t.Cleanup(srv.Close)
		for _, form := range []struct {
			name      string
			http1Only bool // HTTP/2 lower-cases every name
			send      func(h http.Header, name string)
		}{
			{"as documented", false, func(h http.Header, n string) { h[n] = []string{"forged"} }},
			{"lower case", true, func(h http.Header, n string) { h[strings.ToLower(n)] = []string{"forged"} }},
			{"upper case", true, func(h http.Header, n string) { h[strings.ToUpper(n)] = []string{"forged"} }},
			{"underscores", false, func(h http.Header, n string) { h[strings.ReplaceAll(n, "-", "_")] = []string{"forged"} }},
			{"repeated", false, func(h http.Header, n string) { h[n] = []string{"forged", "forged again"} }},
			{"repeated in two spellings", false, func(h http.Header, n string) {
				h[n], h[strings.ReplaceAll(strings.ToLower(n), "-", "_")] = []string{"forged"}, []string{"forged again"}
			}},
		} {
			if form.http1Only && tc.major != 1 {
				continue
			}
			for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
				t.Run(tc.name+"/"+form.name+"/"+method, func(t *testing.T) {
					req, err := http.NewRequest(method, srv.URL+"/mcp", strings.NewReader("{}"))
					if err != nil {
						t.Fatal(err)
					}
					for _, n := range forwardingHeaders {
						form.send(req.Header, n)
					}
					for _, n := range similar {
						req.Header.Set(n, "kept")
					}
					before := len(up.Requests())
					res, err := srv.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = res.Body.Close()
					if n := len(up.Requests()) - before; res.StatusCode != http.StatusOK || res.ProtoMajor != tc.major || n != 1 {
						t.Fatalf("status %d over HTTP/%d, %d requests upstream; want 200 over HTTP/%d and one", res.StatusCode, res.ProtoMajor, n, tc.major)
					}
					got, _ := up.Last()
					for _, n := range forwardingHeaders {
						var arrived []string
						for k, v := range got.Header {
							if strings.EqualFold(strings.ReplaceAll(k, "_", "-"), n) {
								arrived = append(arrived, v...)
							}
						}
						if !slices.Equal(arrived, tc.want) {
							t.Errorf("the upstream got %s %q, want %q", n, arrived, tc.want)
						}
					}
					for _, n := range similar {
						if got.Header.Get(n) != "kept" {
							t.Errorf("%s did not reach the upstream", n)
						}
					}
				})
			}
		}
	}
}

// Strips answers as the relay strips: the built-in names and families, every hop-by-hop header
// (not Te, whose "trailers" ReverseProxy keeps), and the names given, in any spelling.
func TestStripsReportsWhatTheRelayRemoves(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []string
		want  bool
	}{
		{"authorization", nil, true}, {"DPoP", nil, true},
		{"Connection", nil, true}, {"proxy_connection", nil, true}, {"Keep-Alive", nil, true}, {"Proxy-Authenticate", nil, true},
		{"proxy_authorization", nil, true}, {"trailer", nil, true}, {"Upgrade", nil, true},
		{"Te", nil, false}, {"X-Argocd-Base-Url", []string{"X-Api-Key"}, false}, {"x_forwarded_host", nil, true}, {"Sec-Fetch-Site", nil, true},
		{"origin", nil, true}, {"Forwarded", nil, true},
		{"X_Api_Key", []string{"X-Api-Key"}, true}, {"X-Api-Key", []string{"x_api_key"}, true}, {"X-Api-Key", nil, false}, {"Mcp-Session-Id", nil, false},
		{"x_real_ip", nil, true}, {"X-HTTP-Method-Override", nil, true}, {"X-Real-Id", nil, false},
	} {
		if got := Strips(tc.name, tc.extra...); got != tc.want {
			t.Errorf("Strips(%q, %q) = %v, want %v", tc.name, tc.extra, got, tc.want)
		}
	}
}

// #225: Strict-Transport-Security is the proxy's: an upstream's own, which would come first (or
// alone, after an informational response) and so be the one browsers keep, never reaches the
// client; the proxy's, set before the relay runs, does.
func TestAnUpstreamsStrictTransportSecurityNeverReachesTheClient(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hint  bool   // the upstream sends 103 Early Hints first
		ours  string // the proxy's own value, "" when its public URL is http
		wants []string
	}{
		{"the proxy's own", false, "max-age=31536000", []string{"max-age=31536000"}},
		{"the proxy's own after early hints", true, "max-age=31536000", []string{"max-age=31536000"}},
		{"none when the proxy sends none", false, "", nil},
		{"none after early hints when the proxy sends none", true, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				if tc.hint {
					w.Header().Set("Link", "</style.css>; rel=preload")
					w.WriteHeader(http.StatusEarlyHints)
					w.Header().Del("Link")
				}
				w.Header().Set("Strict-Transport-Security", "max-age=0; includeSubDomains")
				_, _ = io.WriteString(w, "{}")
			}
			relay := relayTo(t, up, "/mcp")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.ours != "" {
					w.Header().Set("Strict-Transport-Security", tc.ours)
				}
				relay.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			res, err := srv.Client().Post(srv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if got := res.Header.Values("Strict-Transport-Security"); res.StatusCode != http.StatusOK || !slices.Equal(got, tc.wants) {
				t.Fatalf("status %d, Strict-Transport-Security %q, want 200 and %q", res.StatusCode, got, tc.wants)
			}
		})
	}
}

// everyProxySetting is a proxy setting Go misreads, a well-formed one and none, each aimed at the
// listener at addr; with none (nil) the listener is the upstream.
var everyProxySetting = []struct {
	name    string
	setting func(addr string) string
	misread bool
}{
	{"a misread proxy", func(addr string) string { return addr + "/pw-secret@egress.example:3128" }, true},
	{"a well-formed proxy", func(addr string) string { return "http://" + addr }, false},
	{"no proxy", nil, false},
}

// relayTarget is the relay's upstream URL and proxy for a listener at addr: through the proxy
// setting(addr) to an upstream named mcp.upstream.example, or with a nil setting straight to addr.
func relayTarget(addr string, setting func(addr string) string) (*url.URL, func(*http.Request) (*url.URL, error)) {
	if setting == nil {
		u, _ := url.Parse("http://" + addr + "/mcp")
		return u, func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	u, _ := url.Parse("http://mcp.upstream.example/mcp")
	pf := (&httpproxy.Config{HTTPProxy: setting(addr)}).ProxyFunc()
	return u, func(r *http.Request) (*url.URL, error) { return pf(r.URL) }
}

// withProxy gives the relay a proxy in place of the environment's, which Go reads once per process.
func withProxy(proxy func(*http.Request) (*url.URL, error)) Option {
	return func(o *options) { o.proxy = proxy }
}

// A request through a proxy whose setting Go misread never logs the transport error: it quotes the
// address Go dialled, which is part of the proxy's credentials. The log names the cause instead,
// and the client still gets 502. A well-formed proxy's error is logged as before, and it shows the
// address Go dialled, which is what makes the error unsafe to log for a misread setting.
func TestAMisreadProxySettingNeverReachesTheUpstreamErrorLogAndAWellFormedProxysErrorStillDoes(t *testing.T) {
	addr := closedport.Addr(t)
	for _, tc := range []struct {
		name    string
		setting string
		leaks   []string // the parts of the credentials that must not be logged
		misread bool
	}{
		// The settings of #185's proxy table, aimed at the closed port: Go dials user:password-prefix,
		// which the transport error would quote.
		{"a slash", addr + "/pw-secret@egress.example:3128", []string{addr}, true},
		{"a question mark", "http://" + addr + "?pw-secret@egress.example:3128", []string{addr}, true},
		{"a setting that ends at a question mark", "http://" + addr + "?", []string{addr}, true},
		{"a hash", addr + "#pw-secret@egress.example:3128", []string{addr}, true},
		// An opaque URL with no host: Go dials ":0", so only the named cause shows it was caught.
		{"a password Go cannot retry", "ops:pw/secret@egress.example:3128", nil, true},
		{"a well-formed proxy's error is logged", "http://" + addr, nil, false},
		{"a trailing slash is well formed", "http://" + addr + "/", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := (&httpproxy.Config{HTTPProxy: tc.setting}).ProxyFunc()
			u, _ := url.Parse("http://mcp.upstream.example/mcp")
			var logs bytes.Buffer
			log := logging.New(&logs, "text") // the proxy's logger, which adds the request's ID
			w := httptest.NewRecorder()
			// Behind the request log, as wired: the line carries the request's ID.
			logging.Middleware(slog.New(slog.DiscardHandler), New(log, u, withProxy(func(r *http.Request) (*url.URL, error) { return pf(r.URL) }))).
				ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
			if w.Code != http.StatusBadGateway || !regexp.MustCompile(`msg="upstream error" .*request_id=[^"\s]+`).MatchString(logs.String()) {
				t.Fatalf("status %d, log %q; want 502 and the upstream error logged with the request ID", w.Code, logs.String())
			}
			if got := strings.Contains(logs.String(), `error="`+envproxy.Cause+`"`); got != tc.misread {
				t.Fatalf("log %q names the misread setting's cause: %v, want %v", logs.String(), got, tc.misread)
			}
			if !tc.misread && (!strings.Contains(logs.String(), "proxyconnect") || !strings.Contains(logs.String(), addr)) {
				t.Fatalf("log %q; want the transport error of a well-formed proxy, with the address Go dialled", logs.String())
			}
			for _, leak := range tc.leaks {
				if strings.Contains(logs.String(), leak) {
					t.Fatalf("log %q shows %q", logs.String(), leak)
				}
			}
		})
	}
}

// A chunked request body over the server's limit is answered 413 whatever the proxy setting, none
// included: through a misread one too, whose redaction must keep the limit error (it quotes no
// address) for the relay to see it.
func TestABodyOverTheLimitIsAnswered413WhateverTheProxySetting(t *testing.T) {
	for _, tc := range everyProxySetting {
		t.Run(tc.name, func(t *testing.T) {
			addr := fakeenvproxy.Start(t, 1, nil).Addr // the proxy, or with none the upstream: it reads the request, so the body is sent
			u, proxy := relayTarget(addr, tc.setting)
			var logs bytes.Buffer
			rl := New(slog.New(slog.NewTextHandler(&logs, nil)), u, withProxy(proxy))
			limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Body = http.MaxBytesReader(w, r.Body, 16) // as the server's body limit does
				rl.ServeHTTP(w, r)
			})
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolsCall))
			r.ContentLength = -1 // chunked: a declared length over the limit is refused before the relay
			w := httptest.NewRecorder()
			limited.ServeHTTP(w, r)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status %d, want 413; log %q", w.Code, logs.String())
			}
			if strings.Contains(logs.String(), addr) {
				t.Fatalf("log %q quotes the address Go dialled", logs.String())
			}
		})
	}
}

// ReverseProxy's own error lines, such as a body that breaks off mid-copy, reach the structured log
// as one warning per request, carrying that request's ID (#387). The relay runs under a server
// behind logging.Middleware, as wired, where the response is aborted and no request line ties the
// warning to the request. Two requests at once on one relay each get their own ID. Through a proxy
// whose setting Go misread the warning names the cause, never the address Go dialled; through a
// well-formed proxy, or none, it shows ReverseProxy's line, which quotes that address.
// Lifecycle cell upstream gone / streaming (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestABodyThatBreaksOffLogsOneWarningWithItsRequestsIDAndNeverQuotesAMisreadProxysAddress(t *testing.T) {
	const requests = 2
	for _, tc := range everyProxySetting {
		t.Run(tc.name, func(t *testing.T) {
			// The proxy, or with none the upstream: it answers, then resets mid-body. Every request is in
			// the relay before any body breaks off, so a relay that shared one error log between requests
			// would log both with the same ID, or none.
			p := fakeenvproxy.Start(t, requests, func(c net.Conn) {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial")
				fakeenvproxy.Reset(c) // so the read error names the addresses
			})
			// The first request to finish closes the listener, so one the relay answers without dialling
			// fails the test instead of leaving the other waiting for its answer.
			stop := p.Close
			addr := p.Addr
			u, proxy := relayTarget(addr, tc.setting)
			var logs bytes.Buffer
			log := logging.New(&logs, "text")
			srv := httptest.NewServer(logging.Middleware(log, New(log, u, withProxy(proxy))))
			t.Cleanup(srv.Close)
			ids := make([]string, requests)
			var wg sync.WaitGroup
			for i := range ids {
				wg.Go(func() {
					defer stop()
					// A bound for a relay that hangs, such as one that sends one request at a time, where
					// neither is answered.
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader("{}"))
					res, err := srv.Client().Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					_, readErr := io.ReadAll(res.Body)
					_ = res.Body.Close()
					// The upstream answered, so the error is the body copy's: a failed round trip (#272) would
					// also log the cause, and pass the misread row for the wrong reason.
					if res.StatusCode != http.StatusOK || readErr == nil {
						t.Errorf("status %d, body error %v; want the upstream's 200, then the body cut off", res.StatusCode, readErr)
					}
					ids[i] = res.Header.Get("X-Request-Id")
				})
			}
			wg.Wait()
			srv.Close() // waits for the handlers, so the log is complete
			if t.Failed() {
				t.Fatalf("log %q", logs.String())
			}
			warnings := regexp.MustCompile(`(?m)^.*msg="upstream error".*$`).FindAllString(logs.String(), -1)
			if len(warnings) != requests {
				t.Fatalf("log %q; want one upstream error warning per request", logs.String())
			}
			for _, id := range ids {
				carries := regexp.MustCompile(`(^| )request_id=` + regexp.QuoteMeta(id) + `( |$)`)
				if n := len(slices.DeleteFunc(slices.Clone(warnings), func(l string) bool { return !carries.MatchString(l) })); id == "" || n != 1 {
					t.Fatalf("log %q; want the request ID %q the client got in exactly one warning, not %d", logs.String(), id, n)
				}
			}
			for _, l := range warnings {
				if !strings.Contains(l, "level=WARN ") {
					t.Fatalf("line %q; want a warning", l)
				}
			}
			if tc.misread && (strings.Contains(logs.String(), addr) ||
				!strings.Contains(logs.String(), `error="httputil: ReverseProxy read error during body copy: `+envproxy.Cause+`"`)) {
				t.Fatalf("log %q; want the cause, not the address Go dialled", logs.String())
			}
			if !tc.misread && (!strings.Contains(logs.String(), `error="httputil: ReverseProxy read error during body copy: `) ||
				!strings.Contains(logs.String(), addr) || strings.Contains(logs.String(), `\n"`)) {
				t.Fatalf("log %q; want ReverseProxy's line, with the address Go dialled", logs.String())
			}
		})
	}
}

// A client that cancels a stream it is reading logs only its request line, cut off with
// error_type=client_closed (#533), and no failure, whatever the proxy setting: through a
// misread one too, whose redaction must keep the body read's bare context.Canceled, which quotes no
// address. ReverseProxy compares that error with context.Canceled by identity to stay quiet when the
// client went away; any other error is logged as an upstream error (#388).
// Lifecycle cell client gone / streaming (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestAClientThatCancelsAStreamLogsOnlyItsCutOffRequestLineWhateverTheProxySetting(t *testing.T) {
	const event = "data: {}\n\n"
	for _, tc := range everyProxySetting {
		t.Run(tc.name, func(t *testing.T) {
			// The proxy, or with none the upstream: it starts a stream, sends one event, then holds the
			// connection open until the relay closes it, so the relay's body read ends only by the
			// client's cancellation.
			addr := fakeenvproxy.Start(t, 1, func(c net.Conn) {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
				_, _ = fmt.Fprintf(c, "%x\r\n%s\r\n", len(event), event)
				_, _ = io.Copy(io.Discard, c)
			}).Addr
			u, proxy := relayTarget(addr, tc.setting)
			var logs bytes.Buffer
			log := logging.New(&logs, "text")
			srv := httptest.NewServer(logging.Middleware(log, New(log, u, withProxy(proxy))))
			t.Cleanup(srv.Close)
			// A bound for a relay that never streams the event, so the test fails instead of hanging.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader("{}"))
			req.Header.Set("Accept", "text/event-stream")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(res.Body).ReadString('\n')
			if res.StatusCode != http.StatusOK || line != "data: {}\n" {
				t.Fatalf("status %d, first line %q, error %v; want the stream's first event", res.StatusCode, line, err)
			}
			cancel() // the client goes away mid-stream
			_ = res.Body.Close()
			srv.Close() // waits for the handler, so the log is complete
			// Only the request line, with the status the client got and why it was cut off (#533).
			lines := strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n")
			fields := strings.Fields(lines[0])
			if len(lines) != 1 || !slices.Contains(fields, "level=INFO") || !slices.Contains(fields, "msg=request") ||
				!slices.Contains(fields, "status=200") || !slices.Contains(fields, "error_type=client_closed") {
				t.Fatalf("log %q; want only the request line, status 200 with error_type=client_closed, for a client that went away", logs.String())
			}
		})
	}
}

// A client that goes away before the upstream answers is not an upstream error, whatever the proxy
// setting: nothing is logged as one, and the request records 499, nginx's "client closed request",
// so the request log, the metrics and the span do not count an upstream failure (#527). Before #527
// the relay logged "upstream error" with context canceled and recorded 502.
// Lifecycle cell client gone / awaiting headers (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestAClientThatGoesAwayBeforeTheUpstreamAnswersRecords499AndLogsNoUpstreamErrorWhateverTheProxySetting(t *testing.T) {
	for _, tc := range everyProxySetting {
		t.Run(tc.name, func(t *testing.T) {
			// The proxy, or with none the upstream: it has read the request and holds the connection
			// without answering until the test ends.
			arrived, release := make(chan struct{}), make(chan struct{})
			addr := fakeenvproxy.Start(t, 1, func(net.Conn) { close(arrived); <-release }).Addr
			t.Cleanup(func() { close(release) })
			u, proxy := relayTarget(addr, tc.setting)
			var logs bytes.Buffer
			log := logging.New(&logs, "text")
			srv := httptest.NewServer(logging.Middleware(log, New(log, u, withProxy(proxy))))
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader("{}"))
			errc := make(chan error, 1)
			go func() {
				res, err := srv.Client().Do(req)
				if err == nil {
					_ = res.Body.Close()
				}
				errc <- err
			}()
			select {
			case <-arrived: // the relay waits for the upstream's headers
			case <-time.After(10 * time.Second):
				t.Fatal("the request never reached the upstream")
			}
			cancel() // the client goes away before the upstream answers
			select {
			case err := <-errc:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("client error %v; want context.Canceled", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the client never returned after it cancelled")
			}
			srv.Close() // waits for the handler, so the log is complete
			if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=INFO msg=request ") ||
				!strings.Contains(got, " status=499 ") {
				t.Fatalf("log %q; want only the request line, with status 499", got)
			}
		})
	}
}

// A request still waiting for the upstream when the proxy shuts down, whose context the server ends
// through shutdown.WithCancel while the client is still there, is answered 503 on a connection
// that closes, so the client can retry, and nothing is logged as an upstream error (#527). Before
// #527 it was answered 502 and logged.
// Lifecycle cell shutdown / awaiting headers (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestARequestWaitingForTheUpstreamWhenTheProxyShutsDownIsAnswered503AndLogsNoUpstreamError(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	addr := fakeenvproxy.Start(t, 1, func(net.Conn) { close(arrived); <-release }).Addr
	t.Cleanup(func() { close(release) })
	u, proxy := relayTarget(addr, nil)
	var logs bytes.Buffer
	log := logging.New(&logs, "text")
	srv, shutDown := lifecycle.NewShutdownServer(t, logging.Middleware(log, New(log, u, withProxy(proxy))))
	srv.Start()
	t.Cleanup(srv.Close)
	type answer struct {
		status int
		body   string
		closes bool // Connection: close, which the client takes out of the header into Response.Close
		err    error
	}
	answers := make(chan answer, 1)
	go func() {
		res, err := srv.Client().Post(srv.URL+"/mcp", "application/json", strings.NewReader("{}"))
		if err != nil {
			answers <- answer{err: err}
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		answers <- answer{res.StatusCode, string(b), res.Close, err}
	}()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached the upstream")
	}
	shutDown() // as the server does on shutdown (internal/server Run)
	var got answer
	select {
	case got = <-answers:
	case <-time.After(10 * time.Second):
		t.Fatal("the client got no answer")
	}
	if got.err != nil || got.status != http.StatusServiceUnavailable || got.body != "the proxy is shutting down\n" || !got.closes {
		t.Fatalf("answer %+v; want 503 %q with Connection: close", got, "the proxy is shutting down\n")
	}
	srv.Close() // waits for the handler, so the log is complete
	if l := logs.String(); strings.Count(l, "\n") != 1 || !strings.Contains(l, "level=INFO msg=request ") || !strings.Contains(l, " status=503 ") {
		t.Fatalf("log %q; want only the request line, with status 503", l)
	}
}

// ReverseProxy's own error line about a failed read of the upstream's body is not logged once the
// client went away, whatever error the read gave: it has also been seen to get the closed
// connection's own error (#527), by a stdlib path that was not identified, so this pins the rule
// here. While the client is still there, the line is logged as an upstream error.
func TestAnUpstreamBodyReadErrorIsLoggedOnlyWhileTheClientIsThere(t *testing.T) {
	const line = "httputil: ReverseProxy read error during body copy: read tcp 127.0.0.1:1->127.0.0.1:2: use of closed network connection\n"
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"client gone", gone, ""},
		{"client still there", t.Context(), `level=WARN msg="upstream error" error="httputil: ReverseProxy read error during body copy: read tcp 127.0.0.1:1->127.0.0.1:2: use of closed network connection"` + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			}}))
			if n, err := (proxyErrorLog{log: log, ctx: c.ctx}).Write([]byte(line)); n != len(line) || err != nil {
				t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(line))
			}
			if logs.String() != c.want {
				t.Fatalf("log %q; want %q", logs.String(), c.want)
			}
		})
	}
}

// An upstream may start its response before the MCP client has sent all of its request body. The
// body keeps flowing to the upstream, and the response is relayed whole. By default Go's HTTP/1
// server, once the handler starts its response, drains and closes an unread request body of
// unknown length, or with less than 256 KiB left (#527):
// here, where the MCP client sends the rest of its body only once the stream has started, the
// response then never starts; and where the rest comes while the response starts, the transport's
// next read of the closed body fails and it closes the upstream connection, cutting the stream with
// "upstream error … use of closed network connection" (the merge-queue flake's line).
// Lifecycle cell completes / body in flight (TestTheRelayLifecycleMatrix); kept for what it pins beyond the cell.
func TestAStreamTheUpstreamStartsBeforeTheRequestBodyEndsIsRelayedWhole(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	bodies := make(chan string, 1)
	go func() { // the upstream: answers on the request's headers, then waits for its whole body
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			bodies <- "no request: " + err.Error()
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n")
		b, err := io.ReadAll(req.Body)
		if err != nil {
			bodies <- "body cut: " + err.Error()
			return
		}
		bodies <- string(b)
		_, _ = io.WriteString(c, "9\r\ndata: 2\n\n\r\n0\r\n\r\n")
	}()
	u, _ := url.Parse("http://" + ln.Addr().String() + "/mcp")
	var logs bytes.Buffer
	log := logging.New(&logs, "text")
	srv := httptest.NewServer(logging.Middleware(log, New(log, u, withProxy(func(*http.Request) (*url.URL, error) { return nil, nil }))))
	t.Cleanup(srv.Close)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "POST /mcp HTTP/1.1\r\nHost: m.example\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{}")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no response before the body ended: %v", err)
	}
	events := bufio.NewReader(res.Body)
	if first, err := events.ReadString('\n'); res.StatusCode != http.StatusOK || first != "data: 1\n" {
		t.Fatalf("status %d, first line %q, error %v; want the stream's first event", res.StatusCode, first, err)
	}
	_, _ = io.WriteString(c, "  ") // the rest of the body, once the stream has started
	rest, err := io.ReadAll(events)
	if err != nil || string(rest) != "\ndata: 2\n\n" {
		t.Fatalf("after the first event %q, error %v; want the second event and the stream's end", rest, err)
	}
	if got := <-bodies; got != "{}  " {
		t.Fatalf("the upstream got the body %q; want all of it", got)
	}
	srv.Close() // waits for the handler, so the log is complete
	if l := logs.String(); strings.Count(l, "\n") != 1 || !strings.Contains(l, "level=INFO msg=request ") || !strings.Contains(l, " status=200 ") {
		t.Fatalf("log %q; want only the request line, with status 200", l)
	}
}

// hidingWriter is a writer in front of the relay without Unwrap, which hides the server's from
// http.ResponseController.
type hidingWriter struct{ http.ResponseWriter }

// A writer in front of the relay that hides the server's keeps it from keeping the request body
// flowing (full duplex), which can cut a stream: a byward bug, so the relay logs it as an error, with
// the request's ID, rather than pass unseen (#527). Over HTTP/2 too, where nothing is cut, since a
// hiding writer is a bug either way.
func TestARelayThatCannotKeepTheRequestBodyFlowingLogsAnError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		proto int // the HTTP major version the server is started with, and must answer with
	}{{"HTTP/1", 1}, {"HTTP/2", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
			t.Cleanup(up.Close)
			u, _ := url.Parse(up.URL + "/mcp")
			var logs bytes.Buffer
			log := logging.New(&logs, "text")
			relay := New(log, u, withProxy(func(*http.Request) (*url.URL, error) { return nil, nil }))
			srv := httptest.NewUnstartedServer(logging.Middleware(log, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				relay.ServeHTTP(hidingWriter{w}, r)
			})))
			if tc.proto == 2 {
				srv.EnableHTTP2 = true
				srv.StartTLS()
			} else {
				srv.Start()
			}
			t.Cleanup(srv.Close)
			res, err := srv.Client().Post(srv.URL+"/mcp", "application/json", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.ProtoMajor != tc.proto {
				t.Fatalf("served over HTTP/%d; want HTTP/%d", res.ProtoMajor, tc.proto)
			}
			srv.Close() // waits for the handler, so the log is complete
			if l := logs.String(); !regexp.MustCompile(`level=ERROR msg="relay cannot keep the request body flowing once the response starts" error=.* request_id=\S+`).MatchString(l) {
				t.Fatalf("log %q; want the relay's error with the request's ID", l)
			}
		})
	}
}

// The relay, as production builds it, reads the environment's proxy (once per process, so the check
// runs in a child process): through a setting Go misread, the upstream error names the cause; through
// a well-formed one it is the transport's own.
func TestTheRelayReadsTheEnvironmentProxyAndNamesAMisreadOnesCause(t *testing.T) {
	if rerun.Child() {
		u, _ := url.Parse("http://mcp.upstream.example/mcp")
		w := httptest.NewRecorder()
		New(slog.New(slog.NewTextHandler(os.Stdout, nil)), u).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
		fmt.Printf("STATUS=%d\n", w.Code)
		return
	}
	rerun.EachProxySetting(t, "TestTheRelayReadsTheEnvironmentProxyAndNamesAMisreadOnesCause", func(t *testing.T, got, addr string, misread bool) {
		if !strings.Contains(got, "STATUS=502") || !strings.Contains(got, `msg="upstream error"`) {
			t.Fatalf("child output %q; want 502 and the upstream error logged", got)
		}
		rerun.CauseOnlyIfMisread(t, got, addr, misread)
		if strings.Contains(got, `error="`+envproxy.Cause+`"`) != misread {
			t.Fatalf("child output %q; want the cause as the upstream error only when misread (%v)", got, misread)
		}
	})
}

// A client's request trailer that the server refused fails the relay, and the log names the
// failure without the line, which the client may have put a token or cookie in.
func TestAClientsRefusedTrailerIsLoggedWithoutItsLine(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")
	var logs bytes.Buffer
	// The body ends as Go's server ends it when it refuses a trailer line (pinned over a real connection
	// by logging's TestARealServersRefusedRequestTrailerIsNotQuoted): a bare textproto.ProtocolError.
	body := io.MultiReader(strings.NewReader("{}"), iotest.ErrReader(textproto.ProtocolError(`malformed MIME header: missing colon: "Cookie session=SECRET"`)))
	req := httptest.NewRequest(http.MethodPost, "/mcp", body)
	rec := httptest.NewRecorder()
	New(slog.New(slog.NewTextHandler(&logs, nil)), u).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || strings.Contains(logs.String(), "SECRET") || !strings.Contains(logs.String(), "malformed header or trailer line") {
		t.Fatalf("status %d, log %q, want 502 and the refused line named without its text", rec.Code, logs.String())
	}
}

// ReverseProxy quotes the protocol a client asks to switch to when it can't be one; the log doesn't (#1304).
func TestAClientsInvalidUpgradeIsLoggedWithoutItsValue(t *testing.T) {
	u, _ := url.Parse("http://upstream.invalid/mcp")
	var logs bytes.Buffer
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "SECRET\xff")
	rec := httptest.NewRecorder()
	New(slog.New(slog.NewTextHandler(&logs, nil)), u).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || strings.Contains(logs.String(), "SECRET") || !strings.Contains(logs.String(), "client tried to switch to invalid protocol … (not shown") {
		t.Fatalf("status %d, log %q, want 502 and the failure named without the value", rec.Code, logs.String())
	}
}

// ours are the broker's cookie names as broker.CookieNames gives them, pinned here as literals.
var ours = []string{"byw_login_", "byw_consent_", "byw_hint_"}

// Invariant 16 (#1111): the proxy's own cookies never reach the upstream, with or without the __Host-
// prefix and with `_` read as `-` in any case, as the strip list compares headers; every other
// cookie, a load balancer's stickiness cookie among them, reaches it as the client sent it.
func TestTheProxysOwnCookiesNeverReachTheUpstreamAndEveryOtherCookieDoes(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent []string // the client's Cookie headers
		want []string // the upstream's, nil for none
	}{
		{"a login cookie beside a stickiness cookie", []string{"__Host-byw_login_0123456789abcdef=sealed; lb=sticky"}, []string{"lb=sticky"}},
		{"without __Host-, as on loopback http", []string{"lb=sticky; byw_login_0123456789abcdef=sealed"}, []string{"lb=sticky"}},
		{"the consent binding and hint cookies", []string{"__Host-byw_consent_1a2b3c4d=s; __Host-byw_hint_1a2b3c4d=s; app=1"}, []string{"app=1"}},
		{"with - for _ and in another case", []string{"__host-BYW-HINT-1a2b3c4d=s;lb=1;Byw_Consent-1a2b3c4d=s"}, []string{"lb=1"}},
		{"only the proxy's: no Cookie header", []string{"__Host-byw_hint_1a2b3c4d=s"}, nil},
		{"split over two headers, as HTTP/2 sends them", []string{"__Host-byw_login_0123456789abcdef=s", "lb=1; __Host-app=2"}, []string{"lb=1; __Host-app=2"}},
		{"a name that only begins like the proxy's", []string{"byw_session=1; byw_loginx=2"}, []string{"byw_session=1; byw_loginx=2"}},
		{"the proxy's name in a value", []string{"lb=byw_login_0123456789abcdef"}, []string{"lb=byw_login_0123456789abcdef"}},
		{"no cookies", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader("{}"))
			r.Header["Cookie"] = tc.sent
			relayTo(t, up, "/mcp", WithoutCookies(ours...)).ServeHTTP(httptest.NewRecorder(), r)
			got, ok := up.Last()
			if !ok {
				t.Fatal("nothing reached the upstream")
			}
			if c := got.Header.Values("Cookie"); !slices.Equal(c, tc.want) {
				t.Fatalf("the upstream got Cookie %q, want %q", c, tc.want)
			}
		})
	}
}

// Invariant 16 (#1111): an upstream's Set-Cookie of one of the proxy's own cookies never reaches the
// client, so the upstream can neither set nor clear the proxy's state on its origin; any other
// Set-Cookie still does (dropping them all is deferred, ADR-0018).
func TestAnUpstreamsSetCookieOfTheProxysOwnCookieNeverReachesTheClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  []string // the upstream's Set-Cookie headers
		want []string // the client's
	}{
		{"setting a login cookie", []string{"__Host-byw_login_0123456789abcdef=forged; Path=/; Secure; HttpOnly"}, nil},
		{"clearing the hint cookie", []string{"__Host-byw_hint_1a2b3c4d=; Path=/; Max-Age=0; Secure"}, nil},
		{"without __Host-, with - for _, in another case", []string{"BYW-CONSENT-1a2b3c4d=x; Path=/"}, nil},
		{"a name with no value", []string{"byw_login_0123456789abcdef; Path=/"}, nil},
		{"beside the upstream's own", []string{"lb=1; Path=/", "__Host-byw_login_0123456789abcdef=x; Path=/; Secure", "__Host-app=2; Path=/; Secure"},
			[]string{"lb=1; Path=/", "__Host-app=2; Path=/; Secure"}},
		{"a name that only begins like the proxy's", []string{"byw_session=1"}, []string{"byw_session=1"}},
		{"a nameless cookie, which a browser sends back as the proxy's", []string{"=byw_login_0123456789abcdef=forged; Path=/", " = byw_hint_1a2b3c4d=x"}, nil},
		{"a nameless cookie of the upstream's own", []string{"=lb=1; Path=/"}, []string{"=lb=1; Path=/"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := fakeupstream.New()
			t.Cleanup(up.Close)
			up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["Set-Cookie"] = tc.set
				_, _ = io.WriteString(w, "{}")
			}
			w := httptest.NewRecorder()
			relayTo(t, up, "/mcp", WithoutCookies(ours...)).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
			if got := w.Result().Header.Values("Set-Cookie"); w.Code != http.StatusOK || !slices.Equal(got, tc.want) {
				t.Fatalf("status %d, the client got Set-Cookie %q, want 200 and %q", w.Code, got, tc.want)
			}
		})
	}
}

// #1175: a spelling with "_" of a header the proxy, the transport or MCP relies on never reaches
// the upstream. Go keeps Mcp_Session_Id apart from Mcp-Session-Id, so session binding never reads
// it, but an upstream that folds "_" into "-" (Python's wsgiref) would serve it as the session. The
// "-" spellings, a header of the client's own with a "_", and an Mcp-Param- header whose parameter's
// name has one (its "x-mcp-header", in any case), still reach it.
func TestAnUnderscoreSpellingOfAHeaderTheProxyReliesOnNeverReachesTheUpstream(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader("{}"))
	forged := []string{"Mcp_Session_Id", "mcp_session_id", "Mcp-Session_Id", "Mcp_Method", "Mcp_Name", "Mcp_Protocol_Version",
		"Mcp_Param_Region", "Mcp_Param-Region", "Mcp-Param_Region", "Last_Event_Id", "Transfer_Encoding", "Content_Length", "Content_Type",
		"Accept_Encoding", "Access_Control_Request_Method", "X_Forwarded_Host", "Sec_Fetch_Site", "Proxy_Authorization"}
	for _, h := range forged {
		r.Header[h] = []string{"forged"}
	}
	kept := map[string]string{"Mcp-Session-Id": "the client's", "Mcp-Method": "tools/call", "X_Tenant_Hint": "the client's own",
		"Mcp-Param-user_id": "42", "mcp-param-repo_name": "byward"}
	for h, v := range kept {
		r.Header[h] = []string{v}
	}
	relayTo(t, up, "/mcp").ServeHTTP(httptest.NewRecorder(), r)
	got, ok := up.Last()
	if !ok {
		t.Fatal("nothing reached the upstream")
	}
	keptAs := map[string]bool{} // as the upstream reads them
	for h := range kept {
		keptAs[textproto.CanonicalMIMEHeaderKey(h)] = true
	}
	for k, v := range got.Header {
		if strings.Contains(k, "_") && !keptAs[k] {
			t.Errorf("%s = %q reached the upstream", k, v)
		}
	}
	for h, v := range kept {
		if vs := got.Header.Values(h); !slices.Equal(vs, []string{v}) {
			t.Errorf("%s = %q at the upstream, want %q", h, vs, v)
		}
	}
}

// The relay bounds the dial and the TLS handshake at 10 s each, as
// docs/reference/outbound-connections.md says.
func TestTheRelayBoundsTheDialAndTheTLSHandshakeAt10s(t *testing.T) {
	if dialer.Timeout != 10*time.Second {
		t.Errorf("the relay's dial is bounded at %s, want 10s", dialer.Timeout)
	}
	// A relay's dial gets the 10 s: a copy of dialer that records each dial's deadline and refuses
	// the dial stands in while a request is relayed. No test in this package runs in parallel.
	saved, marked, left := dialer, false, time.Duration(0)
	t.Cleanup(func() { dialer = saved })
	d := *saved
	d.ControlContext = func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
		dl, _ := ctx.Deadline()
		marked, left = true, time.Until(dl)
		return net.ErrClosed
	}
	dialer = &d
	New(quiet(), &url.URL{Scheme: "http", Host: "127.0.0.1:9", Path: "/mcp"}).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if !marked {
		t.Error("the relay does not dial with dialer, so the 10 s dial bound is not its")
	} else if left <= 9*time.Second || left > 10*time.Second {
		t.Errorf("the relay's dial has %s left, want the 10 s bound", left)
	}
	if got := transport(options{}).TLSHandshakeTimeout; got != 10*time.Second {
		t.Errorf("the relay's TLS handshake is bounded at %s, want 10s", got)
	}
}

// An upstream's own answer, an error included, is not marked as byward's (answer.WatchProxyAnswer):
// the gateway's era probe reads it as the upstream's (#1205).
func TestAnUpstreamsOwnAnswerIsNotMarkedAsBywards(t *testing.T) {
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`))
	}
	ctx, byward := answer.WatchProxyAnswer(t.Context())
	r := httptest.NewRequestWithContext(ctx, "POST", "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	relayTo(t, up, "/mcp").ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "-32601") {
		t.Fatalf("answer %q, want the upstream's -32601", w.Body)
	}
	if byward() {
		t.Error("the upstream's own answer is marked as byward's")
	}
}
