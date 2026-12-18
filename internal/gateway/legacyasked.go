package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// A 2025-11-25 upstream's request to a 2025-11-25 client (ADR-0036 §3's last build step): an
// elicitation/create sent in a sealed session during a call passes to the client on its POST stream,
// its ID namespaced per upstream (relayID). The client's answer, a POST of its own, may reach any
// replica: it goes into the sealed session it names, from the client's own session state, so no
// replica holds anything for it.

// upstreamCaps are the capabilities a session sealed for a 2025-11-25 client declares to its upstream:
// the client's own elicitation, its form and url modes as the client declared them, and nothing else.
// Sampling and roots are never offered (§3).
func upstreamCaps(client json.RawMessage) map[string]json.RawMessage {
	var caps map[string]json.RawMessage
	if json.Unmarshal(client, &caps) != nil {
		return nil
	}
	var modes map[string]json.RawMessage
	if json.Unmarshal(caps["elicitation"], &modes) != nil || modes == nil { // absent, null or not an object
		return nil
	}
	kept := map[string]json.RawMessage{}
	for _, mode := range []string{"form", "url"} {
		if v, ok := modes[mode]; ok {
			kept[mode] = v
		}
	}
	e, _ := json.Marshal(kept)
	return map[string]json.RawMessage{"elicitation": e}
}

// acceptsStream reports whether r's client reads an event stream in answer to its POST, as a
// 2025-11-25 client must say it does.
func acceptsStream(r *http.Request) bool {
	for _, v := range r.Header.Values("Accept") {
		for _, part := range strings.Split(v, ",") {
			t, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err == nil && (t == "text/event-stream" || t == "text/*" || t == "*/*") {
				return true
			}
		}
	}
	return false
}

// clientStream is a 2025-11-25 client's answer to one POST: JSON, as before, until an upstream's
// request is relayed on it; an event stream from then on, the answer its last event.
type clientStream struct {
	w       http.ResponseWriter
	id      json.RawMessage // the client's request, for an answer the stream cannot carry as it is
	mu      sync.Mutex
	started bool // the answer is an event stream
	ended   bool // the answer is written: a later relay is refused
}

var errAnswered = errors.New("gateway: the client's answer is written")

// relay writes the request msg from upstream on the stream, its ID namespaced.
func (cs *clientStream) relay(upstream string, msg []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(msg, &m); err != nil {
		return err
	}
	m["id"] = relayID(upstream, m["id"])
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.ended {
		return errAnswered
	}
	if !cs.started {
		cs.w.Header().Set("Content-Type", "text/event-stream") // Cache-Control is the MCP endpoint's: no-store (internal/server/nostore.go, #811)
		cs.w.Header().Set("X-Accel-Buffering", "no")           // reverse proxies must not buffer a stream, as internal/upstream/stdio/sse.go
		cs.w.WriteHeader(http.StatusOK)
		cs.started = true
	}
	if err := writeEvent(cs.w, answer.Encode(m)); err != nil {
		return err
	}
	return http.NewResponseController(cs.w).Flush()
}

// end stops relaying: the client's request is answered.
func (cs *clientStream) end() {
	cs.mu.Lock()
	cs.ended = true
	cs.mu.Unlock()
}

// Header is the answer's header, until a stream under way has sent it: then a header nothing sends.
// Its caller writes the map unlocked, so the answer has begun: no relay may write it too.
func (cs *clientStream) Header() http.Header {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.started {
		return http.Header{}
	}
	cs.ended = true
	return cs.w.Header()
}

// WriteHeader is the answer's status, which a stream already under way has sent as 200.
func (cs *clientStream) WriteHeader(status int) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if !cs.started {
		cs.ended = true // the answer's header is sent: a relay now would put events in it
		cs.w.WriteHeader(status)
	}
}

// Write writes the answer, b: as it is, or as the stream's last event. On a stream, an answer that is
// not a JSON message (an HTTP error's text) becomes -32603.
func (cs *clientStream) Write(b []byte) (int, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.ended = true
	if !cs.started {
		return cs.w.Write(b)
	}
	if !json.Valid(b) {
		b = answer.Error(cs.id, mcpmessage.CodeInternalError, "Internal error")
	}
	if err := writeEvent(cs.w, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// writeEvent writes msg as one event of an event stream, on one data line.
func writeEvent(w http.ResponseWriter, msg []byte) error {
	var one bytes.Buffer
	if err := json.Compact(&one, msg); err != nil {
		return err
	}
	_, err := w.Write([]byte("event: message\ndata: " + one.String() + "\n\n"))
	return err
}

// relayID is the ID the client sees for an upstream's request: a string naming the upstream, then the
// upstream's own ID, any JSON, base64url, so two upstreams' IDs never meet. An upstream's name holds
// no ".", base64url none either.
func relayID(upstream string, id json.RawMessage) json.RawMessage {
	return json.RawMessage(`"` + upstream + "." + base64.RawURLEncoding.EncodeToString(id) + `"`)
}

// parseRelayID is relayID's upstream and ID, the ID as the upstream sent it, byte for byte; ok is
// false for an ID relayID did not make.
func parseRelayID(id json.RawMessage) (upstream string, raw json.RawMessage, ok bool) {
	var s string
	if json.Unmarshal(id, &s) != nil {
		return "", nil, false
	}
	upstream, enc, found := strings.Cut(s, ".")
	if !found || upstream == "" {
		return "", nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || !json.Valid(b) || !mcpmessage.ValidID(b) { // ValidID reads only the first byte
		return "", nil, false
	}
	return upstream, b, true
}

// answerUpstream passes a 2025-11-25 client's answer msg, to the request env.ID names, into the
// session sealed in st for that upstream, with the upstream's own ID: 202 once the upstream takes
// it. An ID that names no upstream with a session sealed in st for its URL is refused, and the answer
// sent nowhere (invariants 13, 21). An upstream that does not take it is 502, never 404, which would
// tell the client its own session ended. The answer is never logged: it may be sensitive (§3).
func (g *Gateway) answerUpstream(w http.ResponseWriter, r *http.Request, st sessionState, id json.RawMessage, msg []byte) {
	name, raw, ok := parseRelayID(id)
	var u Upstream // Gateway.upstream panics on a name the catalogue never gave; this one is the client's
	for _, v := range g.c.Upstreams {
		if v.Name == name {
			u = v
		}
	}
	e, sealed := st.Up[name]
	if !ok || u.st == nil || !sealed || e.URLHash != u.st.urlHash {
		writeJSON(w, http.StatusBadRequest, answer.Error(nil, mcpmessage.CodeInvalidRequest, "Invalid Request: this server sent no request to answer"))
		return
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(msg, &m) // Parse has read it
	m["id"] = raw
	body := answer.Encode(m) // before adopt: nothing between adopt and release may panic
	req := request{r: coreRequest(r), caller: st.Caller}
	c := conn{u: u, log: g.c.Log}
	s, err := u.st.adopt(req, e.ID)
	if err == nil && s == nil {
		err = errors.New("it ended the session")
	}
	if err == nil {
		err = u.st.postAck(c, req.r.Context(), s, body)
		u.st.release(s)
	}
	if err != nil {
		g.c.Log.WarnContext(r.Context(), "gateway upstream did not take the client's answer to its request", "upstream", u.Name, "error", err)
		http.Error(w, "the upstream did not take the answer", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
