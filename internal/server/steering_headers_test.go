package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/token"
)

// steeringHeaders are response headers that a reverse proxy, a CDN or a cache in front of byward obeys,
// and Refresh, which a browser does (#1305), as literals so the test cannot follow a change in the
// relay. ADR-0018's amendment of 2026-12-30 gives the source of each.
var steeringHeaders = map[string]string{
	"Cloudflare-CDN-Cache-Control": "max-age=600", "Vercel-CDN-Cache-Control": "max-age=600", "Netlify-CDN-Cache-Control": "max-age=600",
	"Akamai-Cache-Control": "max-age=600", "X-LiteSpeed-Cache-Control": "public,max-age=600",
	"ExampleCDN-Cache-Control": "max-age=600", // RFC 9213 §2.2's own example of a cache's own field: any name with that ending
	"Edge-Control":             "max-age=600", "Cf-Edge-Cache": "cache,platform=wordpress",
	"X-Accel-Expires": "600", "X-Accel-Redirect": "/internal/x", "X-Accel-Limit-Rate": "1", "X-Accel-Charset": "utf-7",
	"X-Accel-Example": "x", "X-LIGHTTPD-Example": "x", "X-Reproxy-Example": "x", "X-LiteSpeed-Example": "x", // the whole family, not only the names in use
	"X-Sendfile": "/srv/x", "X-Sendfile2": "/srv/x 0-1", "X-LIGHTTPD-send-file": "/srv/x", "X-LIGHTTPD-KBytes-per-second": "1",
	"X-Reproxy-URL": "http://internal.example/x", "X-Reproxy-File": "/srv/x",
	"X-LiteSpeed-Location": "/internal/x", "X-LiteSpeed-Purge": "*", "X-LiteSpeed-Tag": "t", "X-LiteSpeed-Vary": "cookie=x",
	"Surrogate-Key": "t", "Cache-Tag": "t", "Edge-Cache-Tag": "t", "Netlify-Cache-Tag": "t", "Vercel-Cache-Tag": "t", "CDN-Tag": "t", "xkey": "t",
	"Cache-Groups": `"g"`, "Cache-Group-Invalidation": `"g"`,
	"Netlify-Cache-ID": "t", "Netlify-Vary": "query=x",
	"X-Envoy-Immediate-Health-Check-Fail": "true", "X-Envoy-Ratelimited": "true", "X-Envoy-Upstream-Canary": "true",
	"X-Envoy-Decorator-Operation": "x",
	"Fly-Replay":                  "app=other", "Fly-Replay-Cache": "/*", "Fly-Replay-Cache-TTL-Secs": "600", "Fly-Replay-Cache-Allow-Bypass": "yes",
	"Grip-Hold": "stream", "Grip-Channel": "c", "Grip-Link": "<https://elsewhere.example>; rel=next",
	"Endpoint-Load-Metrics": "TEXT cpu_utilization=0.1", "Endpoint-Load-Metrics-JSON": `{"cpu_utilization":0.1}`, "Endpoint-Load-Metrics-Bin": "x",
	"Refresh": "0; url=https://elsewhere.example",
}

// keptHeaders are response headers of an upstream that still reach the client: a streaming server needs
// X-Accel-Buffering, and the others only resemble a dropped one.
var keptHeaders = map[string]string{"X-Accel-Buffering": "no", "Vary": "Accept", "X-RateLimit-Remaining": "7", "X-Cache-Status": "none",
	"X-Envoy-Upstream-Service-Time": "3"}

// wantNoSteering fails for each of steeringHeaders in h, which is what of an answer.
func wantNoSteering(t *testing.T, what string, h http.Header) {
	t.Helper()
	for k := range steeringHeaders {
		if v := h.Values(k); len(v) > 0 {
			t.Errorf("the upstream's %s %q reached the client in the %s", k, v, what)
		}
	}
}

// An HTTP upstream cannot steer the proxy or cache in front of byward (#1305): none of steeringHeaders
// reaches the client of a direct resource, in an answer, a failure or a stream, nor in a 1xx before it or
// a trailer after it. keptHeaders do. The 1xx and the trailer were clean before #1305 too: the relay lets
// only two headers through on the one, and drops the other.
func TestAnUpstreamCannotSteerAProxyInFrontOfByward(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, tc := range []struct {
		name, method, body, contentType string
		status                          int
	}{
		{"an answer", http.MethodPost, ping, "application/json", http.StatusOK},
		{"a failure", http.MethodPost, ping, "application/json", http.StatusInternalServerError},
		{"a stream", http.MethodGet, "", "text/event-stream", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAsserting(t)
			a.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range steeringHeaders {
					w.Header().Set(k, v)
				}
				w.WriteHeader(http.StatusEarlyHints) // net/http sends the same headers with the final answer
				for k, v := range keptHeaders {
					w.Header().Set(k, v)
				}
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "{}")
				w.(http.Flusher).Flush()
				for k, v := range steeringHeaders {
					w.Header().Set(http.TrailerPrefix+k, v)
				}
			}
			srv := httptest.NewServer(a.public)
			t.Cleanup(srv.Close)
			now := time.Now()
			tok, err := a.sealer.Seal(token.Access, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code",
				Roles: []string{"byward.user"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			var hints http.Header
			ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
				hints = http.Header(h).Clone()
				return nil
			}})
			req := mcpRequest(ctx, srv, tok, tc.body)
			req.Method = tc.method
			req.Header.Set("Accept", "application/json, text/event-stream")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || res.StatusCode != tc.status || string(got) != "{}" || hints == nil {
				t.Fatalf("status %d, body %q, 1xx %v, %v; want the upstream's %d, its body and its 103", res.StatusCode, got, hints, err, tc.status)
			}
			wantNoSteering(t, "answer", res.Header)
			wantNoSteering(t, "1xx", hints)
			wantNoSteering(t, "trailer", res.Trailer)
			wantNoStore(t, res)
			for k, want := range keptHeaders {
				if v := res.Header.Get(k); v != want {
					t.Errorf("%s %q reached the client, want the upstream's %q", k, v, want)
				}
			}
		})
	}
}

// Nor through a gateway resource, which writes its answers' headers itself (#1305): this passes without
// the relay's drop too. The 2nd copy of TestAGatewayDropsOriginScopedHeadersFromItsUpstream's setup.
func TestAGatewayUpstreamCannotSteerAProxyInFrontOfByward(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	e.ups[resourceB].Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range steeringHeaders {
			w.Header().Set(k, v)
		}
		gatewayUpstream(e.down[resourceB], gatewayTools["b"]).ServeHTTP(w, r)
	})
	call := e.modern(access, "tools/call", "b_y")
	if answer := readAnswer(t, call); len(answer.Result.Content) != 1 || answer.Result.Content[0].Text != "called y" {
		t.Fatalf("answer %+v; want the gateway's response from upstream b", answer)
	}
	wantNoSteering(t, "answer", call.Header())
}

// Nor by its answer's body: a type that makes a front proxy read the body as instructions never reaches
// the client of a direct resource, however it is written, while the body and every other type do (#1305).
// want "" is no Content-Type.
func TestAnUpstreamsAnswerIsNeverTypedAsInstructionsToAFrontProxy(t *testing.T) {
	for _, tc := range []struct{ name, sent, want string }{
		{"Fly's replay", "application/vnd.fly.replay+json", ""},
		{"a GRIP hold", "application/grip-instruct", ""},
		{"another case, with a parameter", " Application/VND.fly.Replay+JSON ; charset=utf-8", ""},
		{"JSON", "application/json; charset=utf-8", "application/json; charset=utf-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := start(t)
			e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.sent)
				_, _ = io.WriteString(w, `{"app":"other"}`)
			}
			res, err := e.srv.Client().Do(mcpRequest(t.Context(), e.srv, goodToken, `{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if types := res.Header.Values("Content-Type"); err != nil || string(got) != `{"app":"other"}` || strings.Join(types, ", ") != tc.want {
				t.Fatalf("types %q, body %q, %v; want %q and the upstream's body", types, got, err, tc.want)
			}
		})
	}
}
