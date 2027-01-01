package gateway

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// LegacyVersion is the protocol version of the 2025-11-25 client adapter (ADR-0036 §3). Such a client
// opens a session with initialize; the session's resumable part is sealed in its Mcp-Session-Id, so
// any replica serves it (§10: a legacy client with modern upstreams). It is also the version the
// upstream adapter (legacyup.go) speaks to an upstream that does not speak Version: the core works
// in Version's terms, and each adapter translates at the edge.
const LegacyVersion = "2025-11-25"

// Sessions seals and opens the 2025-11-25 client sessions of a gateway resource.
type Sessions struct {
	// Box seals the session state, with authentication or without (§17, P5-6), under a purpose of its
	// own (token.PurposeGatewaySession), so a direct resource's session ID never opens as one.
	Box *token.Box
	// Lifetime bounds a session: past it, its ID gets 404 and the client initializes again.
	Lifetime time.Duration
	// Rejected is told of each session ID refused, and why: the audit's session_rejected (invariant 13).
	Rejected func(r *http.Request, reason string)
}

// Why a session ID is refused, on the audit stream; the client only ever sees 404.
const (
	RejectedInvalid       = "invalid or expired session ID"
	RejectedOtherCaller   = "session of another caller"
	RejectedOtherResource = "session of another resource"
)

// maxSessionState bounds the session state before it is sealed, its upstream sessions aside, so a
// client's info and capabilities cannot push the Mcp-Session-Id past what proxies in front of byward
// take (§10's 8 KB header budget). The upstream sessions are bounded by maxSealedSessionID each.
const maxSessionState = 2 << 10

// sessionState is a 2025-11-25 client session's resumable part (§10), sealed as raw JSON (§17, P5-4):
// the resource and caller it is bound to (invariants 13, 21), the protocol version, and what the
// client's initialize gave, and the sessions opened then with its 2025-11-25 upstreams, by upstream
// name (§3 as amended, P5-1). ID tells two sessions of one caller apart.
type sessionState struct {
	ID       string                   `json:"id"`
	Resource string                   `json:"r"`
	Caller   string                   `json:"k"`
	Version  string                   `json:"v"`
	Info     json.RawMessage          `json:"i,omitempty"`
	Caps     json.RawMessage          `json:"c,omitempty"`
	Up       map[string]sealedSession `json:"u,omitempty"`
}

// sealedSession is a session with a 2025-11-25 upstream, opened at the client's initialize: its
// Mcp-Session-Id, "" when it gave none, and hashURL of the upstream's URL, so it is sent to that
// upstream only, and to no other one later given its name (invariant 21).
type sealedSession struct {
	ID      string `json:"s,omitempty"`
	URLHash string `json:"h"`
}

// legacyClient reports whether r comes from a 2025-11-25 client: one that opens a session, or presents
// one. A 2026-07-28 client does neither.
func (g *Gateway) legacyClient(r *http.Request, method string) bool {
	return g.c.Sessions.Box != nil && (method == "initialize" || len(r.Header.Values(mcpsession.Header)) > 0)
}

// legacy serves a 2025-11-25 client's message msg: initialize opens a session; any other message needs
// one, opened from its Mcp-Session-Id, and goes to the core in 2026-07-28 terms; an answer goes to the
// upstream request it names (answerUpstream). A GET opens the session's stream of list changes
// (stream.go), and a DELETE is answered 405 before this (ServeHTTP): a sealed session cannot be ended
// early, which 2025-11-25 allows.
func (g *Gateway) legacy(w *clientWriter, r *http.Request, env mcpmessage.Envelope, msg []byte) {
	ids := r.Header.Values(mcpsession.Header)
	if env.Method == "initialize" {
		switch {
		case len(ids) > 0:
			http.Error(w, "initialize opens a session: send it without "+mcpsession.Header, http.StatusBadRequest)
		case env.Kind() != mcpmessage.KindRequest:
			writeJSON(w, http.StatusBadRequest, answer.Error(nil, mcpmessage.CodeInvalidRequest, "Invalid Request: initialize is a request"))
		case refusedAmbiguous(w, env, msg):
		default:
			g.initialize(w, r, env.ID, msg)
		}
		return
	}
	if len(ids) > 1 {
		http.Error(w, "send one "+mcpsession.Header, http.StatusBadRequest)
		return
	}
	st, reason := g.openSession(r, ids[0])
	if reason != "" {
		if g.c.Sessions.Rejected != nil {
			g.c.Sessions.Rejected(r, reason)
		}
		http.Error(w, "session not found", http.StatusNotFound) // 2025-11-25: the client initializes again
		return
	}
	if v := r.Header.Get(mcpheader.ProtocolVersion); v != "" && v != st.Version {
		http.Error(w, "unsupported "+mcpheader.ProtocolVersion+": this session speaks "+st.Version, http.StatusBadRequest)
		return
	}
	switch env.Kind() {
	case mcpmessage.KindNotification: // notifications/initialized, a cancellation: nothing is held open for them
		w.WriteHeader(http.StatusAccepted)
		return
	case mcpmessage.KindResponse: // to an upstream's request relayed on one of its POST streams
		if !refusedAmbiguous(w, env, msg) {
			g.answerUpstream(w, r, st, env.ID, msg)
		}
		return
	}
	var p struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(msg, &p) // Parse has read it
	if refusedAmbiguous(w, env, msg) {
		return
	}
	if env.Method == "server/discover" || env.Method == mcpmessage.MethodListen { // 2026-07-28 methods: this client's initialize discovered, its GET stream listens
		writeJSON(w, http.StatusOK, answer.Error(env.ID, mcpmessage.CodeMethodNotFound, "Method not found"))
		return
	}
	held := &capture{header: http.Header{}, limit: math.MaxInt64}
	out := &clientStream{w: w, ctx: r.Context(), id: env.ID, every: g.c.keepAlive, log: g.c.Log}
	defer out.end() // a retry after the answer relays nothing
	var relay func(string, []byte) error
	if caps := upstreamCaps(st.Caps); caps != nil && acceptsStream(r) {
		relay = declares(caps["elicitation"], out.relay)
	}
	g.dispatch(held, request{r: coreRequest(r), caller: st.Caller, id: env.ID, method: env.Method, params: modernParams(p.Params, st), version: Version, sealed: st.Up, relay: relay, lift: func() { out.unbounded(w) }})
	legacyAnswer(out, held, env.Method, env.ID)
}

// initialize opens a 2025-11-25 session for r's caller, from the client's initialize msg, and answers
// with its sealed ID, which holds the sessions opened with its 2025-11-25 upstreams. Its capabilities
// are tools, prompts and resources, each with listChanged (§5: always advertised), which its GET
// stream carries; no resource subscriptions, which are not served.
func (g *Gateway) initialize(w http.ResponseWriter, r *http.Request, id json.RawMessage, msg []byte) {
	var p struct {
		Params struct {
			Info json.RawMessage `json:"clientInfo"`
			Caps json.RawMessage `json:"capabilities"`
		} `json:"params"`
	}
	if json.Unmarshal(msg, &p) != nil {
		writeJSON(w, http.StatusOK, answer.Error(id, mcpmessage.CodeInvalidParams, "Invalid params"))
		return
	}
	st := sessionState{ID: randomID(), Resource: g.c.Resource, Caller: callerOf(r), Version: LegacyVersion, Info: p.Params.Info, Caps: p.Params.Caps}
	plain, err := json.Marshal(st)
	if err != nil || len(plain) > maxSessionState {
		writeJSON(w, http.StatusOK, answer.Error(id, mcpmessage.CodeInvalidParams, "Invalid params: the client's info and capabilities are too large"))
		return
	}
	if st.Up = g.openUpstreams(r, st); len(st.Up) > 0 {
		plain, _ = json.Marshal(st) // strings added to what marshalled
	}
	sealed, err := g.c.Sessions.Box.Seal(plain, g.c.Now().Add(g.c.Sessions.Lifetime))
	if err != nil {
		g.c.Log.ErrorContext(r.Context(), "sealing the gateway session failed", "error", err)
		writeJSON(w, http.StatusOK, answer.Error(id, mcpmessage.CodeInternalError, "Internal error"))
		return
	}
	w.Header().Set(mcpsession.Header, mcpsession.Prefix+sealed)
	writeResult(w, id, g.initializeResult(r))
}

// openUpstreams opens a session with each 2025-11-25 upstream for the client initializing st, to be
// sealed into its session (§3 as amended, P5-1): all at once, within ListTimeout, each declaring the
// client's elicitation, which its POST streams carry (upstreamCaps). An upstream that
// fails, speaks Version, or has not answered in time is left out, and served in a session of the
// replica's own; a session opened that cannot be sealed, or past the bound, is ended. One without a
// URL (stdio) is never opened here: its session would start a process no other replica can end.
func (g *Gateway) openUpstreams(r *http.Request, st sessionState) map[string]sealedSession {
	ups := slices.DeleteFunc(slices.Clone(g.c.Upstreams), Upstream.stdio)
	ctx, cancel := context.WithTimeout(r.Context(), g.c.ListTimeout)
	defer cancel()
	req := request{r: coreRequest(r).WithContext(ctx), caller: st.Caller, params: modernParams(nil, st), version: Version}
	caps := upstreamCaps(st.Caps)
	type opened struct {
		u Upstream
		s *legacySession
	}
	got := make(chan opened, len(ups))
	left := 0
	for _, u := range ups {
		if !g.serves(r, u.Name) { // never opened for a caller it does not serve
			continue
		}
		left++
		go func() {
			var s *legacySession
			var err error
			_ = contain(ctx, g.c.Log, u.Name, func() { s, err = u.st.open(conn{u: u, log: g.c.Log}, req, caps) }) // none opened, after a panic
			if err != nil {
				g.c.Log.WarnContext(ctx, "gateway upstream session not opened at initialize", "upstream", u.Name, "error", err)
			}
			got <- opened{u, s}
		}()
	}
	out := map[string]sealedSession{}
	for ; left > 0; left-- {
		select {
		case o := <-got:
			switch {
			case o.s == nil:
			case !sealable(o.s.id):
				o.u.st.closeLater([]*legacySession{o.s})
			default:
				out[o.u.Name] = sealedSession{ID: o.s.id, URLHash: o.u.st.urlHash}
				if a, err := o.u.st.adopt(req, o.s.id); err == nil && a != nil { // so this replica listens in it from now (§10)
					o.u.st.release(a)
				}
			}
		case <-ctx.Done():
			go func() { // those still opening fail with ctx; one that opened all the same is ended (later contains a panic in it)
				for ; left > 0; left-- {
					if o := <-got; o.s != nil {
						o.u.st.closeLater([]*legacySession{o.s})
					}
				}
			}()
			return out
		}
	}
	return out
}

// initializeResult is the gateway's answer to a 2025-11-25 initialize, for r's caller: tools, prompts
// and resources with list changes, and its instructions. 2025-11-25 has no extensions, so no
// add-on's: its client is always served the flat list.
func (g *Gateway) initializeResult(r *http.Request) json.RawMessage {
	changes := map[string]any{"listChanged": true}
	return answer.Encode(map[string]any{"protocolVersion": LegacyVersion, "capabilities": map[string]any{"tools": changes, "prompts": changes, "resources": changes},
		"serverInfo": map[string]string{"name": "byward", "version": "gateway"}, "instructions": g.instructions(r)})
}

// openSession opens id for r: sealed by this resource's box, not expired, for this resource and r's
// caller. reason says why it is refused, "" when it is not. Direct mode's own binding is
// mcpsession's Config.open: another sealed shape, bound to a user and an upstream.
func (g *Gateway) openSession(r *http.Request, id string) (sessionState, string) {
	var st sessionState
	body, ok := strings.CutPrefix(id, mcpsession.Prefix)
	if !ok {
		return st, RejectedInvalid
	}
	if g.c.Sessions.Box.OpenJSON(body, &st) != nil || st.ID == "" || st.Version != LegacyVersion {
		return sessionState{}, RejectedInvalid
	}
	switch {
	case st.Resource != g.c.Resource:
		return sessionState{}, RejectedOtherResource
	case st.Caller != callerOf(r):
		return sessionState{}, RejectedOtherCaller
	}
	return st, ""
}

// coreRequest is r as the core reads it: without the 2026-07-28 headers the core takes from a modern
// client (Mcp-Method, Mcp-Name, Mcp-Param-*), which a 2025-11-25 client does not send and the core
// would pass on unchecked, since this client's body is not checked against them.
func coreRequest(r *http.Request) *http.Request {
	r = r.Clone(r.Context())
	for k := range r.Header {
		if k == mcpheader.Method || k == mcpheader.Name || strings.HasPrefix(k, mcpheader.MCPParamPrefix) {
			r.Header.Del(k)
		}
	}
	return r
}

// metaPrefix starts the keys of the protocol's own _meta, in any case.
const metaPrefix = "io.modelcontextprotocol/"

// modernParams are a 2025-11-25 request's params in 2026-07-28 terms: its _meta keeps the client's own
// keys (a progress token) and gains the protocol version and client info its session holds. Any key
// the client put under the protocol's own prefix is dropped, in any case, so it never stands beside
// the gateway's. A 2026-07-28 upstream is told of no client capabilities: nothing carries its
// requests back to a 2025-11-25 client yet.
func modernParams(params map[string]json.RawMessage, st sessionState) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(params)+1)
	for k, v := range params {
		out[k] = v
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(params["_meta"], &meta) != nil || meta == nil { // not an object, null included: none of the client's keys
		meta = map[string]json.RawMessage{}
	}
	for k := range meta {
		if strings.HasPrefix(strings.ToLower(k), metaPrefix) {
			delete(meta, k)
		}
	}
	meta[metaPrefix+"protocolVersion"] = json.RawMessage(`"` + Version + `"`)
	meta[metaPrefix+"clientCapabilities"] = json.RawMessage(`{}`)
	if len(st.Info) > 0 {
		meta[metaPrefix+"clientInfo"] = st.Info
	}
	out["_meta"], _ = json.Marshal(meta)
	return out
}

// modernOnly are a 2026-07-28 result's keys a 2025-11-25 client has no use for.
var modernOnly = []string{"resultType", "ttlMs", "cacheScope"}

// legacyAnswer writes the core's answer to method, held in w, in 2025-11-25 terms: a result loses
// modernOnly's keys, and a result that asks the client for input, which a 2025-11-25 client cannot
// give through the gateway yet, becomes an error result. A 2026-07-28 upstream's error with an
// HTTP status (response.status) goes out with 200, since 404 would end this client's session; one the client
// can do nothing about becomes an error result too (#1366).
func legacyAnswer(out http.ResponseWriter, w *capture, method string, id json.RawMessage) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(w.body.Bytes(), &m) == nil && m["error"] != nil && w.status != http.StatusOK {
		w.status = http.StatusOK
		switch code := errorCode(m["error"]); {
		case code == codeMissingCapability:
			legacyCannot(out, w, method, id, asksForInput)
			return
		case code == mcpmessage.CodeHeaderMismatch && method == Tools.call: // coreRequest drops this client's Mcp-Param-*
			legacyCannot(out, w, method, id, "needs request headers this client cannot send through the gateway")
			return
		}
	}
	if m["result"] == nil {
		writeJSON(out, w.status, w.body.Bytes()) // an error: as it is
		return
	}
	var res map[string]json.RawMessage
	if json.Unmarshal(m["result"], &res) != nil {
		writeJSON(out, w.status, w.body.Bytes())
		return
	}
	var kind string
	_ = json.Unmarshal(res["resultType"], &kind)
	if kind != "" && kind != "complete" {
		legacyCannot(out, w, method, id, asksForInput)
		return
	}
	for _, k := range modernOnly {
		delete(res, k)
	}
	m["result"], _ = json.Marshal(res)
	writeJSON(out, w.status, answer.Encode(m))
}

// asksForInput is why a client cannot make a call that needs its input: a 2025-11-25 client any such call,
// and every client one whose 2025-11-25 upstream asks in its result (refuseResult).
const asksForInput = "asked for input this client cannot give through the gateway"

// legacyCannot answers method, in place of what w holds, that a 2025-11-25 client cannot make this
// call, and why: what the tool, prompt or resource did. byward's own answer is in 2026-07-28 terms
// too, so it goes through legacyAnswer.
func legacyCannot(out http.ResponseWriter, w *capture, method string, id json.RawMessage, why string) {
	w.status = http.StatusOK
	w.body.Reset()
	w.body.Write(answer.JSONRPC(method, id, cannot(method, why)+"; use a client that speaks MCP "+Version+".", nil))
	legacyAnswer(out, w, method, id)
}

// cannot says why a call by method fails: what the tool, prompt or resource did.
func cannot(method, why string) string {
	noun := "server"
	for _, k := range kinds {
		if k.call == method {
			noun = k.Noun
		}
	}
	return "The " + noun + " " + why
}

// randomID is 16 random bytes, base64url.
func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
