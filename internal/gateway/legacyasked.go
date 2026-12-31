package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// A 2025-11-25 upstream's request to a 2025-11-25 client (ADR-0036 §3's last build step): an
// elicitation/create sent in a sealed session during a call passes to the client on its POST stream,
// its ID namespaced per upstream (relayID). The client's answer, a POST of its own, may reach any
// replica: it goes into the sealed session it names, from the client's own session state, so no
// replica holds anything for it.

// upstreamCaps are the capabilities a session sealed for a 2025-11-25 client declares to its upstream:
// the client's own elicitation, and of its form and url modes those the client declared (any value,
// as canElicit reads a 2026-07-28 client's), each as {}, and nothing else. Sampling and roots are never offered (§3). The client's
// own values are never sent: 2025-11-25 defines no member of either mode, and a value a strict
// upstream refuses would fail the sealed initialize and drop the era verdict every caller shares
// (#1205).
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
		if _, ok := modes[mode]; ok {
			kept[mode] = json.RawMessage(`{}`)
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
// request is relayed on it; an event stream from then on (mcpstream), the answer its last event.
type clientStream struct {
	w     http.ResponseWriter
	ctx   context.Context // the POST's: a stream cut off is recorded in its request's record (mcpstream)
	id    json.RawMessage // the client's request, for an answer the stream cannot carry as it is
	every time.Duration   // the stream's keep-alive period (Config.keepAlive), while the client answers
	log   *slog.Logger
	mu    sync.Mutex
	out   *mcpstream.Writer // the event stream, once a relay started it
	ended bool              // the answer is written: a later relay is refused
	done  chan struct{}     // closed once ended, with a stream: its keep-alives stop
}

var (
	errAnswered    = errors.New("gateway: the client's answer is written")
	errNotDeclared = errors.New("gateway: the client declared no elicitation in this mode")
)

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
	if cs.out == nil {
		out := mcpstream.Start(cs.ctx, cs.w)
		cs.out, cs.done = &out, make(chan struct{})
		go func() { _ = contain(cs.ctx, cs.log, "", cs.keepAlive) }()
	}
	return cs.out.Write(answer.Encode(m))
}

// keepAlive writes a keep-alive every cs.every until the answer is written or the stream fails: a
// person may take longer to answer than a proxy lets a quiet stream live (mcpstream.KeepAliveInterval),
// as streamChanges' streams.
func (cs *clientStream) keepAlive() {
	quiet := time.NewTicker(cs.every)
	defer quiet.Stop()
	for {
		select {
		case <-cs.done:
			return
		case <-quiet.C:
		}
		if cs.beat() != nil {
			return
		}
	}
}

// beat writes one keep-alive, unless the answer is written. cs.mu is freed even when the write panics,
// for the answer that waits for it.
func (cs *clientStream) beat() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.ended {
		return errAnswered
	}
	return cs.out.KeepAlive()
}

// unbounded lifts the write deadline from w, cs's writer, once a relay or keep-alive under way is
// written: during it, the lift would take that write's own deadline, and a client that does not read
// would hold it, and the answer waiting for cs.mu behind it, for good.
func (cs *clientStream) unbounded(w *clientWriter) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	w.unbounded()
}

// answered marks the answer as begun: no relay may write after it, and a stream's keep-alives stop;
// cs.mu is held.
func (cs *clientStream) answered() {
	if !cs.ended && cs.done != nil {
		close(cs.done)
	}
	cs.ended = true
}

// end stops relaying: the client's request is answered.
func (cs *clientStream) end() {
	cs.mu.Lock()
	cs.answered()
	cs.mu.Unlock()
}

// Header is the answer's header, until a stream under way has sent it: then a header nothing sends.
// Its caller writes the map unlocked, so the answer has begun: no relay may write it too.
func (cs *clientStream) Header() http.Header {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.out != nil {
		return http.Header{}
	}
	cs.answered()
	return cs.w.Header()
}

// WriteHeader is the answer's status, which a stream already under way has sent as 200.
func (cs *clientStream) WriteHeader(status int) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.out == nil {
		cs.answered() // the answer's header is sent: a relay now would put events in it
		cs.w.WriteHeader(status)
	}
}

// Write writes the answer, b: as it is, or as the stream's last event, on one data line. On a stream,
// an answer that is not a JSON message (an HTTP error's text) becomes -32603.
func (cs *clientStream) Write(b []byte) (int, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.answered()
	if cs.out == nil {
		return cs.w.Write(b)
	}
	var one bytes.Buffer
	if json.Compact(&one, b) != nil { // not JSON; compacted, a JSON answer holds no line break
		one.Reset()
		one.Write(answer.Error(cs.id, mcpmessage.CodeInternalError, "Internal error"))
	}
	if err := cs.out.Write(one.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

// declares wraps relay, the client's stream, so it passes on only an elicitation in a mode the client
// declared, modes upstreamCaps' elicitation (2025-11-25: none given is form, and an empty object
// declares form only); any other is refused, as an upstream that sends a mode its session never
// declared is answered in a session of the replica's own (refuse).
func declares(modes json.RawMessage, relay func(string, []byte) error) func(string, []byte) error {
	var declared map[string]json.RawMessage
	_ = json.Unmarshal(modes, &declared)
	return func(upstream string, msg []byte) error {
		var m struct {
			Params struct {
				Mode string `json:"mode"`
			} `json:"params"`
		}
		_ = json.Unmarshal(msg, &m)
		mode := m.Params.Mode
		if mode == "" {
			mode = "form"
		}
		if _, ok := declared[mode]; !ok && (len(declared) > 0 || mode != "form") {
			return errNotDeclared
		}
		return relay(upstream, msg)
	}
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
	e, sealed := u.sealedIn(st.Up)
	// an upstream that no longer serves the caller is never reached, not even through a session
	// sealed before (invariant 26)
	if !ok || !sealed || !g.serves(r, name) {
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
		err = u.st.postAck(c, req.r.Context(), s, req.r, body)
		u.st.release(s)
	}
	if err != nil {
		g.c.Log.WarnContext(r.Context(), "gateway upstream did not take the client's answer to its request", "upstream", u.Name, "error", err)
		http.Error(w, "the upstream did not take the answer", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
