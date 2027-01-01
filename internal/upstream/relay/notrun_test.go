package relay

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/closedport"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// A request that fails without an answer is marked as not run only when it never had a connection to
// the upstream: once it had one, over HTTP/1.1 or HTTP/2, the upstream may have got it (#1373).
func TestAFailedRequestIsMarkedNotRunOnlyWhenItHadNoConnection(t *testing.T) {
	breaksOff := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	secure := func(t *testing.T) *fakeupstream.Server {
		up := fakeupstream.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
		up.Handler = breaksOff
		t.Cleanup(up.Close)
		return up
	}
	for _, c := range []struct {
		name   string
		start  func(t *testing.T) (target string, opts []Option)
		notRun bool
	}{
		{"nothing listens", func(t *testing.T) (string, []Option) { return "http://" + closedport.Addr(t), nil }, true},
		{"its certificate is not trusted", func(t *testing.T) (string, []Option) { return secure(t).URL, nil }, true},
		{"it breaks off over HTTP/1.1", func(t *testing.T) (string, []Option) {
			up := fakeupstream.New()
			up.Handler = breaksOff
			t.Cleanup(up.Close)
			return up.URL, nil
		}, false},
		{"it breaks off over HTTP/2", func(t *testing.T) (string, []Option) {
			up := secure(t)
			up.Handler = func(_ http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("the upstream got HTTP/%d, want 2", r.ProtoMajor)
				}
				panic(http.ErrAbortHandler)
			}
			roots := x509.NewCertPool()
			roots.AddCert(up.Certificate())
			return up.URL, []Option{WithTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			target, opts := c.start(t)
			u, err := url.Parse(target + "/mcp")
			if err != nil {
				t.Fatal(err)
			}
			ctx, notRun := answer.WatchNotRun(t.Context())
			w := httptest.NewRecorder()
			New(quiet(), u, opts...).ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(toolsCall)))
			if w.Code != http.StatusBadGateway || notRun() != c.notRun {
				t.Errorf("answered %d, marked as not run: %v; want 502, %v", w.Code, notRun(), c.notRun)
			}
		})
	}
}

// Nor is one marked that went out on a connection kept from an earlier request, as most do, or that the
// upstream read only a part of: byward has then not finished writing it, but the upstream may run it (#1373).
func TestARequestItsUpstreamGotAPartOfIsNotMarkedNotRun(t *testing.T) {
	for _, c := range []struct {
		name string
		kept bool // an earlier request was answered on the same connection
		body string
	}{
		{"on a kept connection", true, toolsCall},
		{"with only a part of it read", false, strings.Repeat("x", 16<<20)},
	} {
		t.Run(c.name, func(t *testing.T) {
			conns := make(chan string, 2) // each request's client address
			up := fakeupstream.New()
			up.Live = true
			up.Handler = func(_ http.ResponseWriter, r *http.Request) {
				conns <- r.RemoteAddr
				if c.kept && len(conns) == 1 {
					_, _ = io.Copy(io.Discard, r.Body)
					return
				}
				_, _ = io.ReadFull(r.Body, make([]byte, 16))
				panic(http.ErrAbortHandler)
			}
			t.Cleanup(up.Close)
			u, err := url.Parse(up.URL + "/mcp")
			if err != nil {
				t.Fatal(err)
			}
			h := New(quiet(), u)
			if c.kept {
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolsCall)))
			}
			ctx, notRun := answer.WatchNotRun(t.Context())
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(c.body)))
			if w.Code != http.StatusBadGateway || notRun() {
				t.Errorf("answered %d, marked as not run: %v; want 502, false", w.Code, notRun())
			}
			if !c.kept {
				return
			}
			if n := len(conns); n != 2 {
				t.Fatalf("the upstream got %d requests, want 2", n)
			}
			if first, second := <-conns, <-conns; first != second {
				t.Errorf("sent from %s and %s, want one connection", first, second)
			}
		})
	}
}
