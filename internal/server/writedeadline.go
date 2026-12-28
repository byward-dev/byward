package server

import (
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/mcpstream"
)

// WriteDeadline bounds the writing of every answer but an upstream's, counted from the
// request's start, and of what is left of any answer, counted from its handler's end (ADR-0018 §4 as
// amended, #1171, #1200). Over HTTP/2 the stream is reset when it passes, written to or not. The
// routes it bounds call the IdP and fetch client metadata under shorter bounds of their own
// (idp.DefaultTimeout, ssrfguard.DefaultTimeout, broker.CallbackTimeout, broker.RefreshTimeout).
const WriteDeadline = 30 * time.Second

// writeDeadline is WriteDeadline, a variable so a test can shorten it.
var writeDeadline = WriteDeadline

// boundsWrites gives every request h serves a write deadline writeDeadline from its start, and again
// from when h is done, for what net/http writes after that (#1200): a small answer not yet flushed, a
// stream's last chunk. By then the request's in-flight slot is free, and h may have lifted the first
// deadline (unbounded, the gateway's clientWriter.unbounded, a stream's writes). It is deferred, so an
// aborted answer's buffered rest is bounded too. The second reaches no other request: net/http clears
// it before an HTTP/1.1 connection's next one, and over HTTP/2 it is the stream's own and stops with it
// (mcpstream.LiftWriteDeadline keeps it so), unless the stream ended before net/http had taken even
// the first: such a stream gets one more reset when it passes.
//
// So where h did not lift the first, a client that stops reading its answer holds the handler that
// long at most: an HTTP/2 client with a zero flow-control window holds each of its streams' handlers
// until then, as an HTTP/1 client that stops reading holds its connection's. A writer that cannot take
// a deadline (a test's recorder) is served without one.
func boundsWrites(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := writeDeadline // read once: a test may restore it while an HTTP/2 handler is still returning
		bound := func() { _ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d)) }
		bound()
		defer bound()
		h.ServeHTTP(w, r)
	})
}

// unbounded lifts the deadline boundsWrites set, for the upstream's answer to an admitted MCP request
// at a direct resource: a relayed stream or a slow answer may take longer, and a stream bounds each
// of its own writes (mcpstream.WriteTimeout). Every refusal before it (Host, Origin, authentication,
// body, capacity) is still bounded. A gateway resource lifts it itself, where it relays a call or
// holds a session's GET stream open (the gateway's clientWriter.unbounded), so its own answers stay bounded.
func unbounded(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mcpstream.LiftWriteDeadline(http.NewResponseController(w))
		h.ServeHTTP(w, r)
	})
}
