package ssrfguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// The production guard waits at most 5 s for each step of a fetch, and Get at most 5 s in all, as
// docs/reference/outbound-connections.md gives them (#1253). The bounds are literals, so moving one
// fails here. Fake time in the bubble. The first three go through HTTPClient, which a jwks_uri fetch
// uses and Get's own deadline does not cover.
func TestEachStepOfAFetchEndsAfterFiveSeconds(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler()) // for its certificate alone
	defer srv.Close()
	roots, certs := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, srv.TLS.Certificates
	const target = "https://example.com/doc"
	// The resolver keeps state for the whole process, which its first lookup makes: outside a bubble,
	// so that no bubble owns it.
	replaceLookups(t, func() {})
	_, _ = net.DefaultResolver.LookupHost(t.Context(), "example.com")
	viaClient := func(f *Fetcher) error {
		res, err := f.HTTPClient().Get(target)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	viaGet := func(f *Fetcher) error { _, err := f.Get(context.Background(), target, 1024); return err }
	for _, tc := range []struct {
		name  string
		serve func(net.Conn) // the server's end; nil: the dial itself never ends
		fetch func(*Fetcher) error
	}{
		{"the dial", nil, viaClient},
		{"the TLS handshake", func(net.Conn) {}, viaClient},
		{"the response headers", func(c net.Conn) { _, _ = io.Copy(io.Discard, readRequest(c, certs)) }, viaClient},
		{"Get in all, headers after 3 s and no body", func(c net.Conn) {
			s := readRequest(c, certs)
			time.Sleep(3 * time.Second)
			_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
			_, _ = io.Copy(io.Discard, s)
		}, viaGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := Config{RootCAs: roots}
				if tc.serve == nil {
					replaceLookups(t, func() { <-t.Context().Done() })
					t.Cleanup(synctest.Wait) // the hung lookups end before the resolver is put back
				} else {
					client, server := net.Pipe()
					t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
					cfg.Dial = func(context.Context, string, string) (net.Conn, error) { go tc.serve(server); return client, nil }
				}
				start := time.Now()
				err := tc.fetch(New(cfg))
				if took := time.Since(start); err == nil || took != 5*time.Second {
					t.Fatalf("ended after %v with %v, want a timeout after 5s", took, err)
				}
			})
		})
	}
}

// readRequest is the server's side of the TLS connection c, once it has read one request. The caller
// reads on: the client's Close waits, up to 5 s more, for its closing alert to be taken.
func readRequest(c net.Conn, certs []tls.Certificate) *tls.Conn {
	s := tls.Server(c, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12})
	_, _ = http.ReadRequest(bufio.NewReader(s))
	return s
}

// replaceLookups makes each query to a name server call wait and then fail, for the test: a dial by
// name never connects, and nothing leaves this machine.
func replaceLookups(t *testing.T, wait func()) {
	r := net.DefaultResolver
	preferGo, dial := r.PreferGo, r.Dial
	t.Cleanup(func() { r.PreferGo, r.Dial = preferGo, dial })
	r.PreferGo = true
	r.Dial = func(context.Context, string, string) (net.Conn, error) { wait(); return nil, net.ErrClosed }
}
