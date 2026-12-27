package server

import (
	"net/http"
	"time"
)

// WriteDeadline bounds the writing of every answer but an upstream's, counted from the
// request's start (ADR-0018 §4 as amended, #1171). Over HTTP/2 it is the stream's whole time: the
// stream is reset when it passes, written to or not. The routes it bounds call the IdP and fetch
// client metadata under shorter bounds of their own (idp.DefaultTimeout, ssrfguard.DefaultTimeout,
// broker.CallbackTimeout).
const WriteDeadline = 30 * time.Second

// writeDeadline is WriteDeadline, a variable so a test can shorten it.
var writeDeadline = WriteDeadline

// boundsWrites gives every request h serves a write deadline writeDeadline from its start, so a
// client that stops reading its answer holds the handler that long at most: an HTTP/2 client with a
// zero flow-control window holds each of its streams' handlers until then, as an HTTP/1 client that
// stops reading holds its connection's. A writer that cannot take a deadline (a test's recorder) is
// served without one.
func boundsWrites(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeDeadline))
		h.ServeHTTP(w, r)
	})
}

// unbounded lifts the deadline boundsWrites set, for the upstream's answer to an admitted MCP request
// at a direct resource: a relayed stream or a slow answer may take longer, and a stream bounds each
// of its own writes (mcpstream.WriteTimeout). Every refusal before it (Host, Origin, authentication,
// body, capacity) is still bounded. A gateway resource lifts it itself, where it relays a call or
// holds a session's GET stream open (the gateway's request.unbounded), so its own answers stay bounded.
func unbounded(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		h.ServeHTTP(w, r)
	})
}
