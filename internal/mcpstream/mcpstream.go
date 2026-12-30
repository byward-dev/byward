// Package mcpstream writes the server-sent events of an MCP stream: a stdio upstream's answer streams,
// and a gateway's list-change streams (2025-11-25 GET, 2026-07-28 subscriptions/listen).
package mcpstream

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/logging"
)

var (
	eventPrefix = []byte("event: message\ndata: ")
	eventEnd    = []byte("\n\n")
	comment     = []byte(":\r\n") // an SSE comment line: clients ignore it (WHATWG HTML, server-sent events)
)

// KeepAliveInterval is how long a long-lived stream may stay quiet before a comment line goes out,
// as 2026-07-28 streamable-http encourages for subscriptions/listen. It is under the idle cut-offs
// of common intermediaries: nginx proxy_read_timeout and an AWS ALB's idle timeout (60 s by
// default), Cloudflare's proxy read timeout (125 s).
const KeepAliveInterval = 15 * time.Second

// WriteTimeout bounds each write to a stream, its flush included. The deadline is lifted once the
// write is done, so it bounds only the write: over HTTP/2 a deadline left set resets the stream
// when it passes, written to or not, and a stdio answer stream sends no keep-alives (#1200).
const WriteTimeout = 30 * time.Second

// LiftWriteDeadline lets rc's answer take as long as it needs until its next write deadline is set. It
// sets one a century away instead of none: over HTTP/2, net/http stops a stream's deadline when the
// stream ends only if it has one, and a deadline set later, as the server's is once every handler is
// done, would then send a reset on the closed stream, which RFC 9113 §5.1 forbids, and keep the
// stream's state until it passes.
func LiftWriteDeadline(rc *http.ResponseController) {
	_ = rc.SetWriteDeadline(time.Now().Add(100 * 365 * 24 * time.Hour))
}

// Writer writes server-sent events, each flushed and bounded by WriteTimeout. A write that fails has
// lost its MCP client, so it records the stream of ctx, its request's, as cut off
// (logging.StreamEnded, #533): whatever the write was, and wherever it was written from.
type Writer struct {
	w   http.ResponseWriter
	rc  *http.ResponseController
	ctx context.Context
}

// Start answers 200 with an event stream and flushes the headers, within WriteTimeout as each write.
func Start(ctx context.Context, w http.ResponseWriter) Writer {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream") // Cache-Control is the MCP endpoint's: no-store (internal/server/nostore.go, #811)
	h.Set("X-Accel-Buffering", "no")           // reverse proxies must not buffer a stream (2026-07-28 streamable-http)
	w.WriteHeader(http.StatusOK)
	s := Writer{w: w, rc: http.NewResponseController(w), ctx: ctx}
	_ = s.rc.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer LiftWriteDeadline(s.rc)
	_ = s.rc.Flush()
	return s
}

// KeepAlive writes a comment line, which carries no event: it keeps a quiet stream open.
func (s Writer) KeepAlive() error {
	_ = s.rc.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer LiftWriteDeadline(s.rc)
	if _, err := s.w.Write(comment); err != nil {
		return s.cutOff(err)
	}
	return s.cutOff(s.rc.Flush())
}

// Prime writes a priming event (PrimingEvent) that resumes no other stream.
func (s Writer) Prime() error {
	_ = s.rc.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer LiftWriteDeadline(s.rc)
	if _, err := s.w.Write(PrimingEvent("")); err != nil {
		return s.cutOff(err)
	}
	return s.cutOff(s.rc.Flush())
}

// Write sends msg, one JSON-RPC message, as one event. A bare CR ends an SSE line, and in JSON it
// can only be whitespace, so a message holding one is compacted first.
func (s Writer) Write(msg []byte) error {
	if bytes.IndexByte(msg, '\r') >= 0 {
		var b bytes.Buffer
		if json.Compact(&b, msg) == nil {
			msg = b.Bytes()
		}
	}
	_ = s.rc.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer LiftWriteDeadline(s.rc)
	for _, part := range [][]byte{eventPrefix, msg, eventEnd} { // buffered by net/http; no copy of msg
		if _, err := s.w.Write(part); err != nil {
			return s.cutOff(err)
		}
	}
	return s.cutOff(s.rc.Flush())
}

// cutOff records the stream as cut off when err, a write's, is not nil, and returns err.
func (s Writer) cutOff(err error) error {
	if err != nil {
		logging.StreamEnded(s.ctx)
	}
	return err
}
