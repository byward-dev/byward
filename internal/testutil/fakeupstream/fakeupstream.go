// Package fakeupstream is a test HTTP upstream: it records every request it receives (method,
// path, query, headers, body, trailers) and echoes the body back, so tests can assert what the proxy
// forwarded.
package fakeupstream

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
)

// Request is one recorded request.
type Request struct {
	Method, Path, RawQuery, Host string
	Header                       http.Header
	Body                         []byte
	// Trailer is every trailer the request announced (nil when no value arrived) and every trailer
	// field it sent after the body, as a Go upstream reads them once the body is read.
	Trailer http.Header
	// ClientCert is the subject of the client certificate the request's connection presented, ""
	// for none or over plain HTTP.
	ClientCert string
}

// Server is a running fake upstream.
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	requests []Request
	// Handler, if set, answers instead of the echo, after recording. It reads the request as sent:
	// its body is restored once recorded.
	Handler http.HandlerFunc
	// Live, with Handler, hands Handler the request as it arrives, its body unread and nothing
	// recorded, so it can answer while the request body is still in flight (#672).
	Live bool
}

// New starts a fake upstream; close it with t.Cleanup(s.Close).
func New() *Server {
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// NewTLS starts a fake upstream that serves HTTPS, and HTTP/2, with c: its certificate and whether
// it asks for or requires a client certificate. Close it with t.Cleanup(s.Close).
func NewTLS(c *tls.Config) *Server {
	s := &Server{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.EnableHTTP2 = true
	s.TLS = c.Clone()
	s.StartTLS()
	return s
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	live, h := s.Live, s.Handler
	s.mu.Unlock()
	if live && h != nil {
		h(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var cert string
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cert = r.TLS.PeerCertificates[0].Subject.String()
	}
	s.mu.Lock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Host: r.Host, Header: r.Header.Clone(), Body: body, Trailer: r.Trailer.Clone(), ClientCert: cert})
	s.mu.Unlock()
	if h != nil {
		r.Body = io.NopCloser(bytes.NewReader(body))
		h(w, r)
		return
	}
	w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
	_, _ = w.Write(body)
}

// Requests returns a copy of what was received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Last returns the most recent request; it fails the test helper's caller by returning ok=false
// when none arrived.
func (s *Server) Last() (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		return Request{}, false
	}
	return s.requests[len(s.requests)-1], true
}
