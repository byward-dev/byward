package gateway

import (
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// The server-sent events of a 2025-11-25 client's GET stream, as the stdio bridge writes them
// (internal/upstream/stdio/sse.go; this is the 2nd copy).
var (
	eventPrefix = []byte("event: message\ndata: ")
	eventEnd    = []byte("\n\n")
	comment     = []byte(":\r\n") // an SSE comment line: clients ignore it (WHATWG HTML, server-sent events)
)

// keepAliveInterval is how long a GET stream may stay quiet before a comment line goes out, under the
// idle cut-offs of common intermediaries (internal/upstream/stdio/sse.go), and writeTimeout bounds one
// write, as the stdio bridge's.
const (
	keepAliveInterval = 15 * time.Second
	writeTimeout      = 30 * time.Second
)

// serveStream opens a 2025-11-25 client's GET stream, which carries the list changes of its caller's
// lists (ADR-0036 §10), and reports whether it did. It opens none, and r gets 405 from ServeHTTP,
// unless r presents one session of this resource and its caller and this replica has a hub: a GET
// opens no session, and a refused session ID is told to Rejected as a POST's is (invariant 13).
func (g *Gateway) serveStream(w http.ResponseWriter, r *http.Request) bool {
	ids := r.Header.Values(mcpsession.Header)
	if g.c.Sessions.Box == nil || g.c.Changes == nil || len(ids) != 1 {
		return false
	}
	st, reason := g.openSession(r, ids[0])
	if reason != "" {
		if g.c.Sessions.Rejected != nil {
			g.c.Sessions.Rejected(r, reason)
		}
		return false
	}
	if v := r.Header.Get(mcpheader.ProtocolVersion); v != "" && v != st.Version {
		http.Error(w, "unsupported "+mcpheader.ProtocolVersion+": this session speaks "+st.Version, http.StatusBadRequest)
		return true
	}
	changes, cancel := g.c.Changes.Subscribe(g.c.Resource, st.Caller)
	defer cancel()
	id, authed := resource.IdentityFrom(r.Context())
	var expired <-chan time.Time // the caller's token ends the stream when it expires, as a retry for it ends (retry.go)
	if authed && !id.ExpiresAt.IsZero() {
		t := time.NewTimer(id.ExpiresAt.Sub(g.c.Now()))
		defer t.Stop()
		expired = t.C
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream") // Cache-Control is the MCP endpoint's: no-store (internal/server/nostore.go, #811)
	h.Set("X-Accel-Buffering", "no")           // reverse proxies must not buffer a stream (2026-07-28 streamable-http)
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	quiet := time.NewTicker(keepAliveInterval)
	defer quiet.Stop()
	for {
		var out [][]byte
		select {
		case <-r.Context().Done():
			return true
		case <-expired:
			return true
		case c, ok := <-changes:
			if !ok {
				return true
			}
			out = notices(c)
		case <-quiet.C:
			out = [][]byte{comment}
		}
		if authed && g.c.Revoked != nil && g.c.Revoked(id) {
			return true
		}
		if err := write(w, rc, out); err != nil {
			logging.StreamEnded(r.Context())
			return true
		}
	}
}

// notices are the events that tell a client of c: one list_changed of its kind, or of every kind for
// a change that stands for every list (Hub's coalescing).
func notices(c ListChange) [][]byte {
	var out [][]byte
	for _, k := range []*Kind{Tools, Prompts, Resources} {
		if c.Kind == "" || c.Kind == k.field {
			msg := answer.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/" + k.field + "/list_changed"})
			out = append(out, append(append(append([]byte{}, eventPrefix...), msg...), eventEnd...))
		}
	}
	return out
}

// write writes each of out, then flushes, within writeTimeout.
func write(w http.ResponseWriter, rc *http.ResponseController, out [][]byte) error {
	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	for _, b := range out {
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return rc.Flush()
}
