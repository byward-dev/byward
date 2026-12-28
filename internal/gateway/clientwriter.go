package gateway

import (
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/mcpstream"
)

// answerSlice is how much of an answer one write deadline covers, once the server's is lifted: a
// client that reads slowly can still get a large answer whole. Reading 1 MiB in mcpstream.WriteTimeout
// is not enough for that: ADR-0018 §4, as amended, has the measurements.
const answerSlice = 1 << 20

// clientWriter is the writer of a client's own request. Once unbounded has lifted the server's write
// deadline from it, it gives every write one of its own: an upstream's answer is written after its
// call has given its in-flight slot back, so nothing else bounds a client that stops reading it
// (ADR-0018 §4 as amended, #1200). Every answer goes through it, so no place that writes one whole has
// to remember to. The last write's deadline stays: an answer written in parts, with waits between
// them, goes through mcpstream, which lifts it after each.
type clientWriter struct {
	http.ResponseWriter
	lifted bool
}

// Unwrap gives http.ResponseController the server's writer.
func (w *clientWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Write writes b, each answerSlice of it within mcpstream.WriteTimeout once the deadline was lifted.
func (w *clientWriter) Write(b []byte) (int, error) {
	if !w.lifted {
		return w.ResponseWriter.Write(b) // within the server's deadline, from the request's start
	}
	rc := http.NewResponseController(w.ResponseWriter)
	for n := 0; ; {
		_ = rc.SetWriteDeadline(time.Now().Add(mcpstream.WriteTimeout))
		k, err := w.ResponseWriter.Write(b[n:min(n+answerSlice, len(b))])
		if n += k; err != nil || n == len(b) {
			return n, err
		}
	}
}

// unbounded lifts the write deadline (ADR-0018 §4 as amended, #1171) from the answer once the gateway
// relays it to an upstream or holds a session's GET stream open: the server bounds every answer of
// its own, this resource's refusals and lists included, but no call to an upstream nor a stream that
// may be quiet. Only the wait is unbounded: each write has a deadline again (Write). No write may be
// under way: the lift would take its deadline (clientStream.unbounded). A listen writes its
// acknowledgement at once, and each write of a stream sets a deadline of its own
// (mcpstream.WriteTimeout), so it needs no lift. server.unbounded is a direct resource's.
func (w *clientWriter) unbounded() {
	w.lifted = true
	mcpstream.LiftWriteDeadline(http.NewResponseController(w.ResponseWriter))
}
