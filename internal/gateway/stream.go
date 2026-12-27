package gateway

import (
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// serveStream opens a 2025-11-25 client's GET stream, which carries the list changes of its caller's
// lists (ADR-0036 §10), and reports whether it did. It opens none, and r gets 405 from ServeHTTP,
// unless r presents one session of this resource and its caller and this replica has a hub: a GET
// opens no session, and a refused session ID is told to Rejected as a POST's is (invariant 13).
func (g *Gateway) serveStream(w *clientWriter, r *http.Request) bool {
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
	w.unbounded() // quiet until its first change or keep-alive, whose write sets its own deadline
	changes, cancel := g.c.Changes.Subscribe(g.c.Resource, st.Caller)
	defer cancel()
	defer g.holdListens(request{r: r, caller: st.Caller, version: Version})() // as a listen's (serveListen)
	g.streamChanges(r, mcpstream.Start(r.Context(), w), changes, func(c ListChange) [][]byte { return notices(c, kinds, nil) })
	return true
}

// streamChanges writes the events of each change on changes to s, and a keep-alive every keepAlive, until the
// stream ends; the caller's token is checked against the deny list at each. It reports whether byward
// ended it (the caller's token expired or was revoked, or byward is shutting down) rather than its
// client, who went away, or whose stream could not be written: a write that fails records the stream
// as cut off (#533).
func (g *Gateway) streamChanges(r *http.Request, s mcpstream.Writer, changes <-chan ListChange, events func(ListChange) [][]byte) bool {
	id, authed := resource.IdentityFrom(r.Context())
	var expired <-chan time.Time // wakes the stream when the caller's token expires (ended)
	if authed && !id.ExpiresAt.IsZero() {
		t := time.NewTimer(id.ExpiresAt.Sub(g.c.Now()))
		defer t.Stop()
		expired = t.C
	}
	quiet := time.NewTicker(g.c.keepAlive)
	defer quiet.Stop()
	for {
		var out [][]byte
		select {
		case <-r.Context().Done():
			if shutdown.ShuttingDown(r.Context()) {
				return true
			}
			logging.StreamEnded(r.Context())
			return false
		case <-expired:
			return true
		case c := <-changes: // the hub never closes it: only cancel does (hub.go)
			out = events(c)
		case <-quiet.C:
			out = nil
		}
		if authed && ended(id, g.c.Now(), g.c.Revoked) {
			return true // a change ready at the same moment as the expiry is not told: the token has ended
		}
		if len(out) == 0 {
			if s.KeepAlive() != nil {
				return false
			}
			continue
		}
		for _, msg := range out {
			if s.Write(msg) != nil {
				return false
			}
		}
	}
}

// notices are the messages that tell a client of c, for each of kinds: one list_changed of its kind, or
// of every one of kinds for a change that stands for every list (Hub's coalescing). A listen's carry its
// subscription in params._meta (2026-07-28 subscriptions); meta nil: none, as a 2025-11-25 stream's.
func notices(c ListChange, kinds []*Kind, meta map[string]any) [][]byte {
	var out [][]byte
	for _, k := range kinds {
		if c.Kind == "" || c.Kind == k.field {
			msg := map[string]any{"jsonrpc": "2.0", "method": "notifications/" + k.field + "/list_changed"}
			if meta != nil {
				msg["params"] = map[string]any{"_meta": meta}
			}
			out = append(out, answer.Encode(msg))
		}
	}
	return out
}
