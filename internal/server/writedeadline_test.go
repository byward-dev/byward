package server

import (
	"bufio"
	"bytes"
	"context"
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
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/rawhttp2"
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
// answers, so a relayed stream or a slow answer is not cut. Once its handler is done, every answer has
// WriteDeadline again for what net/http still has to write of it (#1200).
func TestEveryAnswerButTheUpstreamsHasAWriteDeadline(t *testing.T) {
	wired, _ := newWired(t)
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var atUpstream []time.Time // the deadlines set by the time the upstream had answered
	var answered time.Time     // when it had
	var rec *writedeadlines.Recorder
	up := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		atUpstream, answered = append([]time.Time(nil), rec.Set...), time.Now()
	})
	gw := started(t, gatewayOverTLS("http://127.0.0.1:1/mcp")(t), log).Public.Handler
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
		{"a gateway resource's own refusal", gw, httptest.NewRequest(http.MethodGet, "https://localhost:8443/g", nil), http.StatusMethodNotAllowed, false},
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
			bounds := func(at, from time.Time) bool {
				return !at.Before(from.Add(30*time.Second)) && !at.After(time.Now().Add(30*time.Second))
			}
			want, done := 2, start // from its start, and again once its handler is done
			if tc.lifted {
				want, done = 3, answered // and lifted in between, for the upstream's answer
			}
			if len(rec.Set) != want || !bounds(rec.Set[0], start) || !bounds(rec.Set[want-1], done) || rec.Set[want-1].Before(rec.Set[0]) {
				t.Fatalf("deadlines %v, want %d: the first 30 s after the request's start (%v), the last 30 s after its handler was done", rec.Set, want, start)
			}
			if tc.lifted != (len(atUpstream) == 2 && writedeadlines.IsLift(atUpstream[1])) {
				t.Fatalf("deadlines when the upstream had answered: %v (reached: %t), want the last one lifting it: %t", atUpstream, atUpstream != nil, tc.lifted)
			}
		})
	}
}

// zeroWindowStreams sends r n times to the HTTP/2 listener addr, each once the one before has its
// answer's headers, as a client that grants no flow-control window, so no answer's body can be sent.
// It returns how many of them the server ended within wait by resetting them, and how many by ending
// its answer. The first such hand-written HTTP/2 client is answerOverHTTP2 (internal/origin/authority_test.go).
func zeroWindowStreams(t *testing.T, addr string, c *tls.Config, r *http.Request, body string, n int, wait time.Duration) (reset, answered int) {
	t.Helper()
	c = c.Clone()
	c.NextProtos = []string{"h2"}
	cn, err := tls.Dial("tcp", addr, c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cn.Close() }()
	fr := rawhttp2.Open(t, cn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	send := func(id uint32) { fr.Send(t, id, r, body) }
	send(1)
	sent := 1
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
			if sent < n {
				send(f.StreamID + 2)
				sent++
				_ = cn.SetReadDeadline(time.Now().Add(wait))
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
// the first four are held for good.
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
			r := httptest.NewRequest(http.MethodGet, "https://"+tc.authority+tc.path, nil)
			reset, answered := zeroWindowStreams(t, tc.addr, c, r, "", streams, writeDeadline+5*time.Second)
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

// #1171: a call its upstream answered holds its in-flight slot only until its handler returns, and
// net/http sends a small answer after that. So a client that grants no window, calling one at a time,
// passes the in-flight cap: the write deadline must end those answers too, or they are held for good.
func TestAZeroWindowHTTP2ClientHoldsAnsweredCallsOnlyUntilTheWriteDeadline(t *testing.T) {
	shortenWriteDeadline(t, time.Second)
	upstream := fakeupstream.New()
	t.Cleanup(upstream.Close)
	upstream.Handler = catalogUpstream(&atomic.Bool{}, []string{"x"}, nil, nil)
	cert := testcert.Issue(t, testcert.Options{Hosts: []string{"localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
	l := tlsServer(t, cert, gatewayOverTLS(upstream.URL+"/mcp"))
	c := &tls.Config{RootCAs: cert.Roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	r := httptest.NewRequest(http.MethodPost, "https://localhost:8443/g", nil)
	r.Header = callAXHeader()
	const n = MaxInFlight + 10
	reset, answered := zeroWindowStreams(t, l.addr, c, r, callAX, n, writeDeadline+5*time.Second)
	if got := len(methodRequests(upstream, "tools/call")); got != n {
		t.Fatalf("%d of %d calls reached the upstream, want all: each is sent once the one before is answered", got, n)
	}
	if reset != n || answered != 0 {
		t.Fatalf("of %d answered calls, %d reset and %d ended within %s of the write deadline; want all reset, none held", n, reset, answered, 5*time.Second)
	}
}

// pipes is a listener whose connections are net.Pipes, which buffer nothing: a write waits until the
// client reads it. They work in a synctest bubble, so its tests run the real 30 s.
type pipes chan net.Conn

func (p pipes) Accept() (net.Conn, error) {
	c, ok := <-p
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (p pipes) Close() error   { close(p); return nil } // once: net/http's Server sees to it
func (p pipes) Addr() net.Addr { return &net.UnixAddr{Name: "pipe"} }

// dial is a new connection's client end.
func (p pipes) dial() net.Conn {
	client, server := net.Pipe()
	p <- server
	return client
}

// #1200: over HTTP/2 the deadline set once a handler is done sends nothing on a stream its client has
// cancelled: the stream is closed, and RFC 9113 §5.1 forbids it. The handlers' own deadline was lifted, last
// by a stream's start and by its write, and a lift to no deadline at all is what would send it.
func TestAStreamItsClientCancelledIsNotResetLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		l, done := make(pipes), make(chan struct{})
		srv := &http.Server{Protocols: &protocols, ReadHeaderTimeout: time.Minute, Handler: boundsWrites(unbounded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s := mcpstream.Start(r.Context(), w); r.URL.Path == "/written" {
				_ = s.Write([]byte(`1`))
			}
			<-r.Context().Done()
			done <- struct{}{}
		})))}
		go func() { _ = srv.Serve(l) }()
		c := l.dial()
		defer func() { _, _ = c.Close(), srv.Close() }()
		ready := make(chan rawhttp2.Client, 1)
		var resets atomic.Int32
		answered := make(chan struct{}, 1)
		go func() { // a pipe holds the server's writes until they are read
			fr := <-ready
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					return
				}
				switch f.(type) {
				case *http2.HeadersFrame:
					answered <- struct{}{}
				case *http2.RSTStreamFrame:
					resets.Add(1)
				}
			}
		}()
		fr := rawhttp2.Open(t, c)
		ready <- fr
		id := uint32(1)
		for _, path := range []string{"/quiet", "/written"} {
			fr.Send(t, id, httptest.NewRequest(http.MethodGet, "http://x"+path, nil), "")
			<-answered
			synctest.Wait() // its first event too
			if err := fr.WriteRSTStream(id, http2.ErrCodeCancel); err != nil {
				t.Fatal(err)
			}
			<-done
			time.Sleep(3 * WriteDeadline)
			synctest.Wait()
			if n := resets.Swap(0); n != 0 {
				t.Errorf("%s: %d resets on the stream after its client cancelled it, want none", path, n)
			}
			id += 2
		}
	})
}

// largeAnswers is catalogUpstream's one tool x, answering a call with size bytes of text.
func largeAnswers(size int) http.HandlerFunc {
	catalog := catalogUpstream(&atomic.Bool{}, []string{"x"}, nil, nil)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") != "tools/call" {
			catalog(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"`+strings.Repeat("a", size)+`"}]}}`)
	}
}

// overHTTP2 serves h as a listener does (hardened), over unencrypted HTTP/2 on the pipes it returns.
func overHTTP2(h http.Handler) (pipes, *http.Server) {
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	srv := hardened("", h, slog.New(slog.DiscardHandler))
	srv.Protocols = &protocols
	l := make(pipes)
	go func() { _ = srv.Serve(l) }()
	return l, srv
}

// #1239: an HTTP/2 client that grants all the window its answers need but stops reading its socket holds
// back the frame that would end its streams too. The connection is closed once a write to it has taken
// no byte for 30 s, which ends every handler on it, whatever deadline its answer has.
func TestAnHTTP2ClientThatStopsReadingItsSocketCannotHoldItsHandlers(t *testing.T) {
	answer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 64<<10)) })
	for name, h := range map[string]http.Handler{
		"an answer of byward's own":  answer,
		"a direct resource's answer": unbounded(answer),
		"an event stream": unbounded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s := mcpstream.Start(r.Context(), w)
			for s.KeepAlive() == nil {
				time.Sleep(mcpstream.KeepAliveInterval)
			}
		})),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var held atomic.Int32
				l, srv := overHTTP2(boundsWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					held.Add(1)
					defer held.Add(-1)
					h.ServeHTTP(w, r)
				})))
				c := l.dial()
				defer func() { _, _ = c.Close(), srv.Close() }()
				fr := rawhttp2.Open(t, c)
				send := func(id uint32) { fr.Send(t, id, httptest.NewRequest(http.MethodGet, "http://x/", nil), "") }
				send(1)
				for { // the first answer's header, then nothing more
					f, err := fr.ReadFrame()
					if err != nil {
						t.Fatal(err)
					}
					if _, ok := f.(*http2.HeadersFrame); ok {
						break
					}
				}
				send(3)
				send(5)
				time.Sleep(29 * time.Second)
				synctest.Wait()
				if got := held.Load(); got != 3 {
					t.Fatalf("%d handlers held after 29 s, want all 3 until the connection has taken no byte for 30 s", got)
				}
				time.Sleep(32 * time.Second) // the first answer's write was partly taken, so it had 30 s twice
				synctest.Wait()
				if got := held.Load(); got != 0 {
					t.Fatalf("%d handlers still held after 61 s, want none: the connection has taken no byte for a minute", got)
				}
			})
		})
	}
}

// #1239: closing a connection that takes no byte for 30 s cuts no stream with nothing to write.
func TestAnHTTP2StreamQuietForMinutesIsNotCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, srv := overHTTP2(boundsWrites(unbounded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s := mcpstream.Start(r.Context(), w)
			_ = s.Write([]byte(`1`))
			time.Sleep(5 * time.Minute)
			_ = s.Write([]byte(`2`))
		}))))
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return l.dial(), nil }}
		defer func() { tr.CloseIdleConnections(); _ = srv.Close() }()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://x/", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil || string(body) != "event: message\ndata: 1\n\nevent: message\ndata: 2\n\n" {
			t.Fatalf("a stream quiet for 5 minutes: %q %v, want both its events", body, err)
		}
	})
}

// #1200: a gateway's call gives its in-flight slot back before its answer is written, and an answer too
// large for net/http's buffer (4 KiB) is written inside the handler, which a client that stops
// reading then holds. So each MiB of it has the write deadline of its own: such a client holds the
// handler for 30 s, and one that takes each MiB in time gets the whole answer however long it takes.
func TestALargeGatewayAnswerIsHeldOnlyWhileItsClientReads(t *testing.T) {
	const large = 3 << 20
	http1, http2 := func(p *http.Protocols) { p.SetHTTP1(true) }, func(p *http.Protocols) { p.SetUnencryptedHTTP2(true) }
	for _, tc := range []struct {
		name      string
		protocols func(*http.Protocols)
		size      int
		reads     bool // slowly; else the client reads nothing of the body
	}{
		{"HTTP/1.1, a client that stops reading", http1, 64 << 10, false}, // past what the pipe's two ends buffer
		{"HTTP/2, a client that stops reading", http2, 6 << 20, false},    // past the window Go's client grants
		{"HTTP/1.1, a slow client", http1, large, true},
		{"HTTP/2, a slow client", http2, 3 * large, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lifetime, end := context.WithCancel(t.Context())
				defer end()
				g := gateway.New(gateway.Config{
					Upstreams:   []gateway.Upstream{{Name: "a", Handler: largeAnswers(tc.size), URL: "https://a.example/mcp"}},
					ListTimeout: time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxListItems: 10, MaxCallBytes: 16 << 20, Lifetime: lifetime,
				})
				var held atomic.Bool // the server over pipes is TestAnAnswersWriteDeadlineReachesNoOtherRequest's, its handler the gateway's
				var protocols http.Protocols
				tc.protocols(&protocols)
				l := make(pipes)
				srv := hardened("", boundsWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					held.Store(true)
					defer held.Store(false)
					g.ServeHTTP(w, r)
				})), slog.New(slog.DiscardHandler)) // as a listener's, but without TLS, where a frame taken in part gets another 30 s
				srv.Protocols = &protocols
				go func() { _ = srv.Serve(l) }()
				tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return l.dial(), nil }}
				defer func() { tr.CloseIdleConnections(); _ = srv.Close() }()
				r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://x/g", strings.NewReader(callAX))
				if err != nil {
					t.Fatal(err)
				}
				r.Header = callAXHeader()
				res, err := tr.RoundTrip(r)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = res.Body.Close() }()
				if !tc.reads {
					time.Sleep(29 * time.Second)
					synctest.Wait()
					if !held.Load() {
						t.Fatal("the handler returned within 29 s, want it held by the unread answer until the write deadline, 30 s")
					}
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if held.Load() {
						t.Fatal("the unread answer still holds the handler after 31 s, want it ended at the write deadline, 30 s")
					}
					return
				}
				start, got := time.Now(), 0
				for err == nil { // 512 KiB every 10 s: 1 MiB in 20 s, within the deadline; the whole answer takes longer
					var n int64
					n, err = io.CopyN(io.Discard, res.Body, 512<<10)
					got += int(n)
					time.Sleep(10 * time.Second)
				}
				if !errors.Is(err, io.EOF) || got <= tc.size {
					t.Fatalf("read %d bytes, then %v; want the whole answer, over %d bytes", got, err, tc.size)
				}
				if took := time.Since(start); took <= WriteDeadline {
					t.Fatalf("the answer took %v, want longer than one write deadline, or the row shows nothing", took)
				}
			})
		})
	}
}

// #1200: what net/http writes of an answer once its handler is done is bounded too, over HTTP/1.1
// here: a stream's last chunk, a small answer never flushed, and what an aborted handler left
// buffered. Each handler lifted the deadline, as for an upstream's answer.
func TestAClientThatStopsReadingHoldsAnAnswersEndOnlyUntilTheWriteDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		read string // what the client reads up to, before it stops
	}{
		{"a stream's last chunk", func(w http.ResponseWriter, r *http.Request) {
			_ = mcpstream.Start(r.Context(), w).Write([]byte(`{}`))
		}, "data: {}\n\n\r\n"},
		{"a small answer", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "{}")
		}, ""},
		{"an aborted answer", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, 3000)) // past the answer's own buffer, within the connection's
			panic(http.ErrAbortHandler)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := make(pipes)
				var closed atomic.Bool
				srv := &http.Server{Handler: boundsWrites(unbounded(tc.h)), ReadHeaderTimeout: time.Minute, ConnState: func(_ net.Conn, s http.ConnState) {
					if s == http.StateClosed {
						closed.Store(true)
					}
				}}
				go func() { _ = srv.Serve(l) }()
				c := l.dial()
				defer func() { _, _ = c.Close(), srv.Close() }()
				if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				var got strings.Builder
				for b := make([]byte, 1); !strings.HasSuffix(got.String(), tc.read); {
					if _, err := c.Read(b); err != nil {
						t.Fatalf("after %q: %v", got.String(), err)
					}
					got.Write(b)
				}
				time.Sleep(29 * time.Second)
				synctest.Wait()
				if closed.Load() {
					t.Fatal("the connection was closed within 29 s of the handler's return, want it to have the write deadline, 30 s")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if !closed.Load() {
					t.Fatal("the answer's end still holds the connection 31 s after the handler's return, want it closed at the write deadline, 30 s")
				}
			})
		})
	}
}

// #1200: the deadline set once a handler is done reaches no other request: on the same connection, a
// request sent three deadlines later is answered as a stream that is itself quiet for three, over
// HTTP/1.1 and HTTP/2. Over HTTP/2 the streams beside it are untouched: one answered while it is quiet, and
// one its client left before its handler was done.
func TestAnAnswersWriteDeadlineReachesNoOtherRequest(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocols func(*http.Protocols)
		major     int
		beside    bool // other requests share the connection with a stream
	}{
		{"HTTP/1.1", func(p *http.Protocols) { p.SetHTTP1(true) }, 1, false},
		{"HTTP/2", func(p *http.Protocols) { p.SetUnencryptedHTTP2(true) }, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				next, left := make(chan struct{}), make(chan struct{})
				h := unbounded(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/stream":
						s := mcpstream.Start(r.Context(), w)
						_ = s.Write([]byte(`1`))
						select {
						case <-next:
						case <-r.Context().Done(): // the test failed; its message, not a deadlock, must show
						}
						_ = s.Write([]byte(`2`))
					case "/left":
						_ = mcpstream.Start(r.Context(), w).Write([]byte(`1`))
						<-r.Context().Done()
						close(left)
					default:
						_, _ = io.WriteString(w, "short")
					}
				}))
				var protocols http.Protocols
				tc.protocols(&protocols)
				l, dials := make(pipes), 0
				srv := &http.Server{Handler: boundsWrites(h), Protocols: &protocols, ReadHeaderTimeout: time.Minute}
				go func() { _ = srv.Serve(l) }()
				tr := &http.Transport{Protocols: &protocols, DialContext: func(context.Context, string, string) (net.Conn, error) {
					dials++
					return l.dial(), nil
				}}
				defer func() { tr.CloseIdleConnections(); _ = srv.Close() }()
				get := func(ctx context.Context, path string) *http.Response {
					t.Helper()
					r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://x"+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					res, err := tr.RoundTrip(r)
					if err != nil {
						t.Fatalf("%s: %v", path, err)
					}
					if res.ProtoMajor != tc.major {
						t.Fatalf("answered over %s, want HTTP/%d", res.Proto, tc.major)
					}
					return res
				}
				short := func(when string) {
					t.Helper()
					res := get(t.Context(), "/short")
					if body, err := io.ReadAll(res.Body); err != nil || string(body) != "short" {
						t.Fatalf("the answer %s: %q %v", when, body, err)
					}
					_ = res.Body.Close()
				}
				short("before the stream")
				if tc.beside {
					ctx, leave := context.WithCancel(t.Context())
					res := get(ctx, "/left")
					leave()
					<-left
					_ = res.Body.Close()
				}
				time.Sleep(3 * WriteDeadline)
				stream := get(t.Context(), "/stream")
				first := make([]byte, len("event: message\ndata: 1\n\n")) // read before the quiet: a pipe holds a write until then
				if _, err := io.ReadFull(stream.Body, first); err != nil {
					t.Fatalf("the stream's first event: %q %v", first, err)
				}
				if tc.beside {
					short("beside the stream")
				}
				time.Sleep(3 * WriteDeadline)
				close(next)
				if body, err := io.ReadAll(stream.Body); err != nil || string(body) != "event: message\ndata: 2\n\n" {
					t.Fatalf("the stream quiet for three deadlines: %q %v, want its second event and its end", body, err)
				}
				_ = stream.Body.Close()
				short("after the stream")
				if dials != 1 {
					t.Fatalf("%d connections, want every answer on one", dials)
				}
			})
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

// callAX is a 2026-07-28 tools/call of a_x, for gatewayOverTLS's resource.
var callAX = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + gateway.Version + `"},"name":"a_x","arguments":{}}}`

// callAXHeader is the header a 2026-07-28 client sends with callAX.
func callAXHeader() http.Header {
	h := mcpHeader("")
	h.Set("MCP-Protocol-Version", gateway.Version)
	h.Set("Mcp-Method", "tools/call")
	h.Set("Mcp-Name", "a_x")
	return h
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

// #1171: a gateway resource bounds its own answers (the gateway row of
// TestEveryAnswerButTheUpstreamsHasAWriteDeadline), but lifts the write deadline where it relays to an upstream or holds a stream open (a listen's writes set a
// deadline of their own): a call its upstream answers three deadlines late is answered whole, and a
// listen and a 2025-11-25 session's GET stream are still open three deadlines after they start.
// Over HTTP/1.1 a passed deadline fails only the next write, and a quiet stream writes nothing between
// its first event and its first keep-alive, so there only the call can fail; HTTP/2 resets a stream when it passes.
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
	listenHeader := mcpHeader("")
	listenHeader.Set("MCP-Protocol-Version", gateway.Version)
	listenHeader.Set("Mcp-Method", "subscriptions/listen")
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
			call := do(http.MethodPost, callAXHeader(), callAX)
			body, err := io.ReadAll(call.Body)
			if err != nil || !strings.Contains(string(body), "called x") || !<-released {
				t.Fatalf("the call answered three deadlines late: %q %v", body, err)
			}

			listen := bufio.NewReader(do(http.MethodPost, listenHeader, toolsListen).Body)
			if line, err := listen.ReadString('\n'); err != nil {
				t.Fatalf("the listen's acknowledgement: %q %v", line, err)
			}
			time.Sleep(3 * writeDeadline)
			stillOpen(t, listen)

			init := do(http.MethodPost, mcpHeader(""), legacyInitialize)
			_, _ = io.Copy(io.Discard, init.Body)
			h := mcpHeader("")
			h.Set("Accept", "text/event-stream")
			h.Set(mcpsession.Header, init.Header.Get(mcpsession.Header))
			h.Set("MCP-Protocol-Version", gateway.LegacyVersion)
			stream := do(http.MethodGet, h, "")
			time.Sleep(3 * writeDeadline)
			stillOpen(t, stream.Body)
		})
	}
}
