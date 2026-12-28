package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/testcert"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// shortenWriteDeadline sets the write deadline to d until the test ends.
func shortenWriteDeadline(t *testing.T, d time.Duration) {
	t.Helper()
	old := writeDeadline
	writeDeadline = d
	t.Cleanup(func() { writeDeadline = old })
}

// #1171: every answer has a write deadline WriteDeadline from its start, on both listeners: the
// broker's, the metadata, an unknown path, each refusal at the MCP endpoint, the internal
// listener's. Only an MCP request admitted to its upstream has it lifted, before the upstream
// answers, so a relayed stream or a slow answer is not cut.
func TestEveryAnswerButTheUpstreamsHasAWriteDeadline(t *testing.T) {
	wired, _ := newWired(t)
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var atUpstream []time.Time // the deadlines set when the upstream was reached
	var rec *writedeadlines.Recorder
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atUpstream = append([]time.Time(nil), rec.Set...)
		w.WriteHeader(http.StatusOK)
	})
	mcp := Handler(cfg, log, []mount{{resource: &cfg.Resources[0], up: up, validator: acceptGood{}}}, nil, Observability{Audit: audit.New(log, nil, time.Now)})
	postBody := func(host, bearer, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://"+host+"/mcp", strings.NewReader(body))
		r.Header = mcpHeader(bearer)
		return r
	}
	post := func(host, bearer string) *http.Request {
		return postBody(host, bearer, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	}
	for _, tc := range []struct {
		name   string
		h      http.Handler
		r      *http.Request
		status int
		lifted bool // the upstream is reached, with the deadline lifted
	}{
		{"the authorization server's metadata", wired.Public.Handler, httptest.NewRequest(http.MethodGet, "https://m.example/.well-known/oauth-authorization-server", nil), http.StatusOK, false},
		{"the protected resource's metadata", mcp, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/.well-known/oauth-protected-resource/mcp", nil), http.StatusOK, false},
		{"an unknown path", wired.Public.Handler, httptest.NewRequest(http.MethodGet, "https://m.example/nothing-here", nil), http.StatusNotFound, false},
		{"another Host", mcp, post("other.example", goodToken), http.StatusMisdirectedRequest, false},
		{"no access token", mcp, post("mcp.example.com", ""), http.StatusUnauthorized, false},
		{"a body over the limit, once authenticated", mcp, postBody("mcp.example.com", goodToken, strings.Repeat(" ", MaxMCPBody+1)), http.StatusRequestEntityTooLarge, false},
		{"an admitted MCP request", mcp, post("mcp.example.com", goodToken), http.StatusOK, true},
		{"the internal listener's metrics", wired.Internal.Handler, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/metrics", nil), http.StatusOK, false},
		{"another Host at the internal listener", wired.Internal.Handler, httptest.NewRequest(http.MethodGet, "http://other.example:9090/metrics", nil), http.StatusMisdirectedRequest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			atUpstream = nil
			w := httptest.NewRecorder()
			rec = &writedeadlines.Recorder{ResponseWriter: w}
			start := time.Now()
			tc.h.ServeHTTP(rec, tc.r)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body)
			}
			// 30 s as a literal, as ADR-0018 §4 (amended 2026-12-27) gives it, so moving WriteDeadline or the
			// value boundsWrites applies fails here (#1213).
			if len(rec.Set) == 0 || rec.Set[0].Before(start.Add(30*time.Second)) || rec.Set[0].After(time.Now().Add(30*time.Second)) {
				t.Fatalf("deadlines %v, want the first 30 s after the request's start", rec.Set)
			}
			want := 1
			if tc.lifted {
				want = 2
			}
			if len(rec.Set) != want || (tc.lifted && !rec.Set[1].IsZero()) {
				t.Fatalf("deadlines %v, want %d, the second (if any) lifting it", rec.Set, want)
			}
			if tc.lifted != (len(atUpstream) == 2) {
				t.Fatalf("deadlines when the upstream was reached: %v (reached: %t), want it lifted before: %t", atUpstream, atUpstream != nil, tc.lifted)
			}
		})
	}
}

// zeroWindowStreams opens n GET streams to path at the HTTP/2 listener addr, as a client that
// grants no flow-control window, so no answer's body can be sent, and returns how many of them the
// server ended within wait by resetting them, and how many by ending its answer. The first such
// hand-written HTTP/2 client is answerOverHTTP2 (internal/origin/authority_test.go).
func zeroWindowStreams(t *testing.T, addr string, c *tls.Config, authority, path string, n int, wait time.Duration) (reset, answered int) {
	t.Helper()
	c = c.Clone()
	c.NextProtos = []string{"h2"}
	cn, err := tls.Dial("tcp", addr, c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cn.Close() }()
	if _, err := io.WriteString(cn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(cn, cn)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		var block bytes.Buffer
		enc := hpack.NewEncoder(&block)
		for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", authority}, {":path", path}} {
			_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
	}
	_ = cn.SetReadDeadline(time.Now().Add(wait))
	ended := map[uint32]bool{} // each ended stream: true when reset
	count := func() (reset, answered int) {
		for _, r := range ended {
			if r {
				reset++
			} else {
				answered++
			}
		}
		return reset, answered
	}
	for len(ended) < n {
		f, err := fr.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return count()
			}
			t.Fatalf("after %d ended streams: %v", len(ended), err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame: // the server waits for its settings' ack before it applies the client's
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.RSTStreamFrame:
			ended[f.StreamID] = true
		case *http2.HeadersFrame:
			if f.StreamEnded() {
				ended[f.StreamID] = false
			}
		case *http2.DataFrame:
			if f.StreamEnded() {
				ended[f.StreamID] = false
			}
		case *http2.GoAwayFrame:
			t.Fatalf("GOAWAY %v after %d ended streams", f.ErrCode, len(ended))
		}
	}
	return count()
}

// #1171, the auditors' case against the running proxy's own TLS listener: an HTTP/2 client that
// grants no flow-control window holds every stream whose answer has a body (the metadata, a 404, a
// Host refusal, a gateway resource's own refusal) only until the write deadline, which resets it;
// one without a body (the MCP endpoint's 401) is answered whole, never reset. Without the deadline
// the first four are held for good; the gateway's, also when its mount lifts the deadline as a
// direct resource's does.
func TestAZeroWindowHTTP2ClientHoldsAStreamOnlyUntilTheWriteDeadline(t *testing.T) {
	shortenWriteDeadline(t, time.Second)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"mcp.example.com", "localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, tlsModes[0].load)
	g := tlsServer(t, cert, gatewayOverTLS("http://127.0.0.1:1/mcp"))
	c := &tls.Config{RootCAs: cert.Roots, ServerName: "mcp.example.com", MinVersion: tls.VersionTLS12}
	const streams = 20
	for _, tc := range []struct {
		name, authority, path string
		answered              bool   // the answer has no body, so it ends whole; else the deadline resets it
		addr                  string // the listener: the proxy of tlsModes, or of a gateway resource without authentication
	}{
		{"the authorization server's metadata", "mcp.example.com", "/.well-known/oauth-authorization-server", false, l.addr},
		{"an unknown path", "mcp.example.com", "/nothing-here", false, l.addr},
		{"another Host", "other.example", "/.well-known/oauth-authorization-server", false, l.addr},
		{"the MCP endpoint without a token", "mcp.example.com", "/mcp", true, l.addr},
		{"a gateway resource's own refusal of a GET without a session", "localhost:8443", "/g", false, g.addr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset, answered := zeroWindowStreams(t, tc.addr, c, tc.authority, tc.path, streams, writeDeadline+5*time.Second)
			want := [2]int{streams, 0}
			if tc.answered {
				want = [2]int{0, streams}
			}
			if got := [2]int{reset, answered}; got != want {
				t.Fatalf("of %d streams, %d reset and %d answered within %s of the write deadline; want %d and %d", streams, reset, answered, 5*time.Second, want[0], want[1])
			}
		})
	}
}

// #1171: an MCP stream that runs well past the write deadline reaches the client whole over
// HTTP/2 and HTTP/1.1, on the connection that first served an answer the deadline bounds: the
// upstream sends its second event three deadlines after the first, with nothing in between.
func TestAnMCPStreamRunsPastTheWriteDeadline(t *testing.T) {
	shortenWriteDeadline(t, time.Second)
	up := streamingUpstream{next: make(chan struct{})}
	upstream := httptest.NewServer(up)
	t.Cleanup(upstream.Close)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, func(t *testing.T, settings ...string) *config.Config {
		return anonymous(t, append(settings, "BYWARD_UPSTREAM_URL="+upstream.URL+"/mcp")...)
	})
	c := &tls.Config{RootCAs: cert.Roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	for _, tc := range []struct {
		name      string
		transport *http.Transport
		proto     int
	}{
		{"HTTP/2", &http.Transport{TLSClientConfig: c.Clone(), ForceAttemptHTTP2: true, MaxConnsPerHost: 1}, 2},
		{"HTTP/1.1", &http.Transport{TLSClientConfig: c.Clone(), TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, MaxConnsPerHost: 1}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: tc.transport}
			t.Cleanup(client.CloseIdleConnections)
			reused := false
			do := func(method, path, body string) *http.Response {
				t.Helper()
				r, err := http.NewRequest(method, "https://"+l.addr+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
				r.Host = "localhost:8443"
				r.Header = mcpHeader("")
				res, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = res.Body.Close() })
				if res.ProtoMajor != tc.proto {
					t.Fatalf("answered over %s, want HTTP/%d", res.Proto, tc.proto)
				}
				return res
			}
			bounded := do(http.MethodGet, "/nothing-here", "")
			_, _ = io.Copy(io.Discard, bounded.Body)
			_ = bounded.Body.Close()
			if bounded.StatusCode != http.StatusNotFound {
				t.Fatalf("unknown path: %d", bounded.StatusCode)
			}
			res := do(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`)
			if res.StatusCode != http.StatusOK || !reused {
				t.Fatalf("MCP request: %d, on the bounded answer's connection: %t", res.StatusCode, reused)
			}
			stream := bufio.NewReader(res.Body)
			for i := range 3 {
				if i == 1 { // three deadlines with nothing written
					time.Sleep(3 * writeDeadline)
				}
				if i > 0 {
					select {
					case up.next <- struct{}{}:
					case <-time.After(5 * time.Second):
						t.Fatalf("the upstream stopped streaming before event %d: the stream was cut", i)
					}
				}
				line, err := stream.ReadString('\n')
				for err == nil && !strings.HasPrefix(line, "data:") {
					line, err = stream.ReadString('\n')
				}
				if err != nil || !strings.Contains(line, fmt.Sprintf(`"progress":%d`, i)) {
					t.Fatalf("event %d: %q %v", i, line, err)
				}
			}
			if rest, err := io.ReadAll(stream); err != nil {
				t.Fatalf("the stream was cut after its last event: %v (%q)", err, rest)
			}
		})
	}
}

// gatewayOverTLS loads, for tlsServer, a gateway resource g at /g of one upstream a at upstreamURL,
// without authentication, for the public URL https://localhost:8443.
func gatewayOverTLS(upstreamURL string) func(*testing.T, ...string) *config.Config {
	return func(t *testing.T, settings ...string) *config.Config {
		t.Helper()
		file := gatewayFile(t, map[string]any{"name": "a", "upstream-url": upstreamURL})
		return loadNoAuthResources(t, file, append([]string{"BYWARD_PUBLIC_URL=https://localhost:8443"}, settings...)...)
	}
}

// stillOpen fails t if the stream s ends, or is cut, within one write deadline. It reads all s has:
// what a bufio.Reader still holds, or one more event, does not show that s is open.
func stillOpen(t *testing.T, s io.Reader) {
	t.Helper()
	ended := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, s)
		ended <- err
	}()
	select {
	case err := <-ended:
		t.Fatalf("the stream ended (error: %v)", err)
	case <-time.After(writeDeadline):
	}
}

// #1171: a gateway resource bounds its own answers (the zero-window test's gateway row), but lifts
// the write deadline where it relays to an upstream or holds a stream open (a listen's writes set a
// deadline of their own): a call its upstream answers three deadlines late is answered whole, and a
// listen and a 2025-11-25 session's GET stream are still open three deadlines after they start.
// Over HTTP/1.1 a passed deadline fails only the next write, and a quiet stream writes nothing until
// its first keep-alive, so there only the call can fail; HTTP/2 resets a stream when it passes.
func TestAGatewayResourcesCallsAndStreamsRunPastTheWriteDeadline(t *testing.T) {
	shortenWriteDeadline(t, time.Second)
	next := make(chan struct{})
	catalog := catalogUpstream(&atomic.Bool{}, []string{"x"}, nil, nil)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"tools/call"`) {
			select {
			case <-next:
			case <-r.Context().Done():
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		catalog(w, r)
	}))
	t.Cleanup(upstream.Close)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, gatewayOverTLS(upstream.URL+"/mcp"))
	c := &tls.Config{RootCAs: cert.Roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	modern := func(method string) http.Header {
		h := mcpHeader("")
		h.Set("MCP-Protocol-Version", gateway.Version)
		h.Set("Mcp-Method", method)
		return h
	}
	for _, tc := range []struct {
		name      string
		transport *http.Transport
		proto     int
	}{
		{"HTTP/2", &http.Transport{TLSClientConfig: c.Clone(), ForceAttemptHTTP2: true}, 2},
		{"HTTP/1.1", &http.Transport{TLSClientConfig: c.Clone(), TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: tc.transport}
			t.Cleanup(client.CloseIdleConnections)
			do := func(method string, h http.Header, body string) *http.Response {
				t.Helper()
				r, err := http.NewRequest(method, "https://"+l.addr+"/g", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r.Host, r.Header = "localhost:8443", h
				res, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = res.Body.Close() })
				if res.ProtoMajor != tc.proto || res.StatusCode != http.StatusOK {
					t.Fatalf("%s over %s: %d, want 200 over HTTP/%d", method, res.Proto, res.StatusCode, tc.proto)
				}
				return res
			}

			released := make(chan bool, 1)
			go func() {
				time.Sleep(3 * writeDeadline)
				select {
				case next <- struct{}{}:
					released <- true
				case <-time.After(5 * time.Second): // the call was cut, so its upstream gave up
					released <- false
				}
			}()
			h := modern("tools/call")
			h.Set("Mcp-Name", "a_x")
			call := do(http.MethodPost, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+
				gateway.Version+`"},"name":"a_x","arguments":{}}}`)
			body, err := io.ReadAll(call.Body)
			if err != nil || !strings.Contains(string(body), "called x") || !<-released {
				t.Fatalf("the call answered three deadlines late: %q %v", body, err)
			}

			listen := bufio.NewReader(do(http.MethodPost, modern("subscriptions/listen"), toolsListen).Body)
			if line, err := listen.ReadString('\n'); err != nil {
				t.Fatalf("the listen's acknowledgement: %q %v", line, err)
			}
			time.Sleep(3 * writeDeadline)
			stillOpen(t, listen)

			init := do(http.MethodPost, mcpHeader(""), legacyInitialize)
			_, _ = io.Copy(io.Discard, init.Body)
			h = mcpHeader("")
			h.Set("Accept", "text/event-stream")
			h.Set(mcpsession.Header, init.Header.Get(mcpsession.Header))
			h.Set("MCP-Protocol-Version", gateway.LegacyVersion)
			stream := do(http.MethodGet, h, "")
			time.Sleep(3 * writeDeadline)
			stillOpen(t, stream.Body)
		})
	}
}
