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
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// shortenWriteDeadline sets the write deadline to d until the test ends.
func shortenWriteDeadline(t *testing.T, d time.Duration) {
	t.Helper()
	old := writeDeadline
	writeDeadline = d
	t.Cleanup(func() { writeDeadline = old })
}

// deadlines is a response recorder that keeps every write deadline set on it, in order, as the
// server's writers take them through http.ResponseController. The first such writer is
// mcpstream_test.go's failingWriter; this one keeps the recorder's status and body.
type deadlines struct {
	*httptest.ResponseRecorder
	set []time.Time
}

func (d *deadlines) SetWriteDeadline(at time.Time) error {
	d.set = append(d.set, at)
	return nil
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
	var rec *deadlines
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atUpstream = append([]time.Time(nil), rec.set...)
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
			rec = &deadlines{ResponseRecorder: httptest.NewRecorder()}
			start := time.Now()
			tc.h.ServeHTTP(rec, tc.r)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if len(rec.set) == 0 || rec.set[0].Before(start.Add(WriteDeadline)) || rec.set[0].After(time.Now().Add(WriteDeadline)) {
				t.Fatalf("deadlines %v, want the first %s after the request's start", rec.set, WriteDeadline)
			}
			want := 1
			if tc.lifted {
				want = 2
			}
			if len(rec.set) != want || (tc.lifted && !rec.set[1].IsZero()) {
				t.Fatalf("deadlines %v, want %d, the second (if any) lifting it", rec.set, want)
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
// Host refusal) only until the write deadline, which resets it; one without a body (the MCP
// endpoint's 401) is answered whole, never reset. Without the deadline the first three are held
// for good.
func TestAZeroWindowHTTP2ClientHoldsAStreamOnlyUntilTheWriteDeadline(t *testing.T) {
	shortenWriteDeadline(t, time.Second)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"mcp.example.com"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, tlsModes[0].load)
	c := &tls.Config{RootCAs: cert.Roots, ServerName: "mcp.example.com", MinVersion: tls.VersionTLS12}
	const streams = 20
	for _, tc := range []struct {
		name, authority, path string
		answered              bool // the answer has no body, so it ends whole; else the deadline resets it
	}{
		{"the authorization server's metadata", "mcp.example.com", "/.well-known/oauth-authorization-server", false},
		{"an unknown path", "mcp.example.com", "/nothing-here", false},
		{"another Host", "other.example", "/.well-known/oauth-authorization-server", false},
		{"the MCP endpoint without a token", "mcp.example.com", "/mcp", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset, answered := zeroWindowStreams(t, l.addr, c, tc.authority, tc.path, streams, writeDeadline+5*time.Second)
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
