// Package mcpstream writes the server-sent events of an MCP stream: a stdio upstream's answer streams,
// and a gateway's list-change streams (2025-11-25 GET, 2026-07-28 subscriptions/listen).
package mcpstream

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/shutdown"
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
func (s Writer) KeepAlive() error { return s.send(comment) }

// Prime writes a priming event (PrimingEvent) that resumes no other stream.
func (s Writer) Prime() error { return s.send(PrimingEvent("")) }

// Write sends msg, one JSON-RPC message, as one event. A bare CR or LF ends an SSE line, and in JSON it
// can only be whitespace, so it is left out.
func (s Writer) Write(msg []byte) error { return s.WriteUntil(context.Background(), msg) }

// WriteUntil is Write, cut short when ctx ends: a client that does not read then holds msg no longer.
func (s Writer) WriteUntil(ctx context.Context, msg []byte) error {
	return s.cutOff(within(ctx, s.rc, func() error {
		// In pieces: a copy of msg would be held, uncounted, as long as the write takes (#1324). Small pieces are
		// gathered, because a gateway's legacy upstream hands each write over through a pipe.
		w := bufio.NewWriter(s.w)
		_, _ = w.Write(eventPrefix) // a failed write fails all later ones, the Flush included
		for line := range bytes.SplitSeq(msg, []byte("\r")) {
			for part := range bytes.SplitSeq(line, []byte("\n")) {
				if _, err := w.Write(part); err != nil {
					return err
				}
			}
		}
		_, _ = w.Write(eventEnd)
		return w.Flush()
	}))
}

// send writes b and flushes it, within WriteTimeout.
func (s Writer) send(b []byte) error {
	return s.cutOff(within(context.Background(), s.rc, func() error { _, err := s.w.Write(b); return err }))
}

// WriteWhole writes b, an answer that is no stream, as WriteUntil writes an event: within WriteTimeout and
// until ctx ends.
func WriteWhole(ctx context.Context, w http.ResponseWriter, b []byte) error {
	w.Header().Set("Content-Length", strconv.Itoa(len(b))) // the flush would otherwise leave it out
	return within(ctx, http.NewResponseController(w), func() error { _, err := w.Write(b); return err })
}

// within runs write, whose writes net/http buffers, and flushes them, within WriteTimeout and until ctx ends.
func within(ctx context.Context, rc *http.ResponseController, write func() error) error {
	_ = rc.SetWriteDeadline(time.Now().Add(WriteTimeout))
	defer LiftWriteDeadline(rc)
	defer shutdown.CutAtEnd(ctx, func() { _ = rc.SetWriteDeadline(time.Unix(1, 0)) })() // released before the lift
	if err := write(); err != nil {
		return err
	}
	return rc.Flush()
}

// cutOff records the stream as cut off when err, a write's, is not nil, and returns err.
func (s Writer) cutOff(err error) error {
	if err != nil {
		logging.StreamEnded(s.ctx)
	}
	return err
}
