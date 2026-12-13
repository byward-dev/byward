// Package gateway is gateway mode (ADR-0036): one protected resource in front of several
// upstreams. It reads the MCP messages: it serves the client itself, fans lists out to every
// upstream, merges them under prefixed names (§6), and routes each call to its one upstream. Every
// list and call reads the caller's visible catalogue, and a name missing from it is the only path to
// "unknown" (§20).
//
// SPIKE (#907): a throwaway prototype of the §17 acceptance condition, phase 1. It is not reviewed
// for production.
//
// The core works in 2026-07-28 terms (§3): a request is its method, its params and the caller's
// metadata. The client side has two adapters: a 2025-11-25 client opens a session with initialize,
// and the gateway keeps its metadata; a 2026-07-28 client sends it with every request. Each upstream
// has two as well (upstream.go).
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/token"
)

// Protocol versions the gateway serves (§3).
const (
	legacyVersion = "2025-11-25"
	modernVersion = "2026-07-28"
)

// JSON-RPC error codes the gateway answers with.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeHeaderMismatch = -32020
)

// Upstream is one upstream of the gateway resource: its name, the prefix of its tools, and its
// adapter, which carries its own credential, assertion and header strips (ADR-0036 §15).
type Upstream struct {
	Name    string
	Handler http.Handler
}

// Config is a gateway resource's.
type Config struct {
	Upstreams []Upstream
	// Visible reports whether the caller of r may use upstream's tool, by its own name: tool
	// permissions (§4). Nil shows every tool.
	Visible func(r *http.Request, upstream, tool string) bool
	// ListTimeout bounds one upstream's list (§5: lists have their own short timeout).
	ListTimeout time.Duration
	// MaxListBytes and MaxListItems bound what is read of one upstream's list (#917 G7).
	MaxListBytes int64
	MaxListItems int
	// CacheFor is how long an upstream's list is kept for calls, per caller (§20).
	CacheFor time.Duration
	// Omitted is told each upstream left out of a list, and why (§5: audited and counted).
	Omitted func(r *http.Request, upstream, reason string)
	// Hidden is told each tool hidden for its name (§6: a warning and an audit record).
	Hidden func(r *http.Request, upstream, tool, reason string)
	// Routed is told the upstream and the tool's own name a call went to (§15's audit fields).
	Routed func(r *http.Request, upstream, tool string)
	// RetryAfter is the first wait before a left-out upstream's list is asked again in the
	// background; each failure doubles it, to 30 s (§5). ParkFor is how long a parked call waits for
	// the client's answer (§3).
	RetryAfter, ParkFor time.Duration
	Log                 *slog.Logger
	// AddOns present the caller's visible catalogue in other forms, in order (§22); each answers
	// its own methods.
	AddOns []AddOn
	// LongName is told once per upstream and tool whose prefixed name is longer than a tool group's
	// name may be, 64 characters (§23); the tool stays listed.
	LongName func(r *http.Request, upstream, tool string)
	// Box seals a parked call's requestState and the relay's rows (§3); nil parks nothing.
	Box *token.Box
	// Relay carries parked calls' answers and changed lists between replicas (§3, §10); nil is one
	// replica. Replica names this one in it; PollEvery is how often it is read, and PickupWait how
	// long a relayed answer waits for the replica holding the call before the client is told to call
	// again.
	Relay                 Relay
	Replica               string
	PollEvery, PickupWait time.Duration
}

// AddOn is a merged-view add-on (ADR-0036 §22): it reads only the caller's visible catalogue, the
// definitions tools/list gives, and may add methods, _meta or another serialization. It never adds
// items and never routes calls: it is handed no upstream.
type AddOn interface {
	// Methods are the JSON-RPC methods it answers.
	Methods() []string
	// Serve answers method with params, from tools, the caller's tools/list definitions.
	Serve(method string, params json.RawMessage, tools []json.RawMessage) (json.RawMessage, error)
}

// ReplicaLocal declares the gateway's state that lives on one replica only, by the field that holds
// it (ADR-0036 §10): a registry walk checks every such field of Gateway and conn is here, so the
// multi-replica store's refusal cannot miss one.
var ReplicaLocal = map[string]Local{
	"Gateway.lists":    {"each caller's last list of each upstream (§20)", "a cache: a changed list is dropped on every replica through the relay's events"},
	"Gateway.streams":  {"the GET streams of 2025-11-25 client sessions (§10)", "a session's state is sealed in its ID; a changed list reaches every replica's streams through the relay's events"},
	"Gateway.parked":   {"parked calls (§3)", "the replica holding the call is named in the sealed requestState; an answer elsewhere goes to it through the relay"},
	"Gateway.retrying": {"background retries of left-out upstreams (§5)", "each replica retries its own; a recovery is an event every replica hears"},
	"Gateway.warned":   {"the names already warned about (§23)", "once per replica"},
	"conn.sessions":    {"2025-11-25 upstream sessions and their GET listeners (§3)", "a 2025-11-25 client's are sealed in its session ID and adopted; a 2026-07-28 client's are each replica's own"},
}

// Local is a replica-local field's declaration: what it holds, and how gateway mode stays right on
// several replicas regardless.
type Local struct{ Holds, Across string }

// Gateway is the handler of a gateway resource.
type Gateway struct {
	c     Config
	conns []*conn
	lists *listCache

	replica string
	stop    context.CancelFunc

	mu       sync.Mutex
	streams  map[*clientStream]bool // the GET streams of 2025-11-25 sessions open here
	parked   map[string]*parkedCall // by its round's park ID
	retrying map[listKey]bool
	warned   sync.Map // of upstream + "\x00" + tool, for LongName
}

// sessionState is a 2025-11-25 client session's resumable part: the gateway's session ID, which the
// session binding seals for the user, so any replica serves the session (§10): who opened it, the
// metadata its initialize gave, and its sessions with 2025-11-25 upstreams (ADR-0004 §2).
type sessionState struct {
	ID     string          `json:"r"`
	Caller string          `json:"k"`
	Info   json.RawMessage `json:"i,omitempty"`
	Caps   json.RawMessage `json:"c,omitempty"`
	Ups    []upSession     `json:"u,omitempty"`
}

// upSession is a 2025-11-25 upstream's session within a client session.
type upSession struct {
	Name    string `json:"n"`
	ID      string `json:"s"`
	Version string `json:"v"`
}

// clientStream is a 2025-11-25 session's GET stream open here. changed signals it (§10).
type clientStream struct {
	caller  string
	changed chan struct{}
}

// parkedCall is a 2025-11-25 upstream's call held for a 2026-07-28 client, which was answered
// input_required and is to retry with the answer (§3). answered stays set until the park ends, so a
// second answer is refused.
type parkedCall struct {
	req      request
	name     string
	key      string          // the input request's key in inputRequests
	asked    json.RawMessage // the upstream's request id
	p        *parkedStream
	answered bool
}

// clientMeta is what a request carries of its client in 2026-07-28 terms.
type clientMeta struct {
	Version string          `json:"io.modelcontextprotocol/protocolVersion"`
	Info    json.RawMessage `json:"io.modelcontextprotocol/clientInfo,omitempty"`
	Caps    json.RawMessage `json:"io.modelcontextprotocol/clientCapabilities,omitempty"`
}

// New builds the gateway handler.
func New(c Config) *Gateway {
	if c.ListTimeout == 0 {
		c.ListTimeout = 10 * time.Second
	}
	if c.MaxListBytes == 0 {
		c.MaxListBytes = 4 << 20
	}
	if c.MaxListItems == 0 {
		c.MaxListItems = 1000
	}
	if c.CacheFor == 0 {
		c.CacheFor = 5 * time.Minute
	}
	if c.RetryAfter == 0 {
		c.RetryAfter = time.Second
	}
	if c.ParkFor == 0 {
		c.ParkFor = 5 * time.Minute
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.PollEvery == 0 {
		c.PollEvery = 250 * time.Millisecond
	}
	if c.PickupWait == 0 {
		c.PickupWait = 5 * time.Second
	}
	g := &Gateway{c: c, lists: newListCache(), streams: map[*clientStream]bool{}, parked: map[string]*parkedCall{}, retrying: map[listKey]bool{}}
	g.replica = c.Replica
	if g.replica == "" {
		g.replica = randomID()
	}
	for _, u := range c.Upstreams {
		g.conns = append(g.conns, newConn(u, c.Log, g.listChanged))
	}
	if c.Relay != nil {
		ctx, stop := context.WithCancel(context.Background())
		g.stop = stop
		go g.serveRelay(ctx)
	}
	return g
}

// Close stops the replica's relay loop, ends the calls parked here, and stops its GET listeners to
// 2025-11-25 upstreams.
func (g *Gateway) Close() {
	if g.stop != nil {
		g.stop()
	}
	g.mu.Lock()
	parked := g.parked
	g.parked = map[string]*parkedCall{}
	g.mu.Unlock()
	for _, pc := range parked {
		if !pc.answered {
			pc.p.end()
		}
	}
	for _, c := range g.conns {
		c.closeSessions()
	}
}

// listChanged drops caller's list of upstream and tells every session of caller, on this replica
// and, through the relay, on every other (§10). The next list or call asks the upstream again.
func (g *Gateway) listChanged(upstream, caller string) {
	k := callerHash(caller)
	g.changedHere(upstream, k)
	if g.c.Relay != nil {
		b, _ := json.Marshal(listEvent{Upstream: upstream, Caller: k, Origin: g.replica})
		if err := g.c.Relay.Publish(context.Background(), b); err != nil {
			g.c.Log.Warn("gateway relay unavailable: a changed list stays on this replica", "upstream", upstream, "error", err)
		}
	}
}

// changedHere is listChanged on this replica, for the caller whose hash is k.
func (g *Gateway) changedHere(upstream, k string) {
	g.lists.dropWhere(func(l listKey) bool { return l.upstream == upstream && callerHash(l.caller) == k })
	g.mu.Lock()
	defer g.mu.Unlock()
	for s := range g.streams {
		if callerHash(s.caller) == k {
			select {
			case s.changed <- struct{}{}:
			default: // one signal pending is enough
			}
		}
	}
}

// retry asks a left-out upstream's list again in the background, with backoff, until it answers or
// the caller's token expires; then the caller's sessions hear list_changed (§5).
func (g *Gateway) retry(req request, c *conn) {
	key := listKey{caller: req.caller, upstream: c.name}
	g.mu.Lock()
	if g.retrying[key] {
		g.mu.Unlock()
		return
	}
	g.retrying[key] = true
	g.mu.Unlock()
	// Detached from the client's request, with its identity, as the token allows (§12).
	detached := req
	detached.r = req.r.WithContext(context.WithoutCancel(req.r.Context()))
	expires := expiry(req.r)
	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.retrying, key)
			g.mu.Unlock()
		}()
		wait := g.c.RetryAfter
		for {
			time.Sleep(wait)
			if !expires.IsZero() && time.Now().After(expires) {
				return
			}
			tools, err := g.listTools(detached, c)
			if err == nil {
				g.lists.put(key, &upstreamList{at: time.Now(), tools: tools, ok: true})
				g.listChanged(c.name, req.caller)
				return
			}
			wait = min(2*wait, 30*time.Second)
		}
	}()
}

// expiry is when r's token expires; zero without one.
func expiry(r *http.Request) time.Time {
	id, _ := resource.IdentityFrom(r.Context())
	return id.ExpiresAt
}

// message is one JSON-RPC message as the gateway reads it.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (m message) notification() bool { return m.ID == nil && m.Method != "" }

// callerOf is the key of r's caller: the principal type and the user (§3, §20), never shared across
// users. Without authentication every request is the one anonymous caller.
func callerOf(r *http.Request) string {
	id, ok := resource.IdentityFrom(r.Context())
	if !ok {
		return "anonymous"
	}
	return id.PrincipalType + "\x00" + id.Subject
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		g.post(w, r)
	case http.MethodGet:
		g.stream(w, r)
	case http.MethodDelete:
		g.delete(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// stream is a 2025-11-25 session's GET stream: notifications/tools/list_changed each time one of
// the caller's lists changes (§10). SPIKE (#907): a 2026-07-28 client's subscriptions/listen is not
// served yet.
func (g *Gateway) stream(w http.ResponseWriter, r *http.Request) {
	st, ok := openSession(r)
	if !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	s := &clientStream{caller: st.Caller, changed: make(chan struct{}, 1)}
	g.mu.Lock()
	g.streams[s] = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.streams, s)
		g.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.changed:
			if _, err := w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (g *Gateway) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "cannot read the request body", http.StatusBadRequest)
		return
	}
	if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && t[0] == '[' { // batches were removed in 2025-06-18 (§4)
		writeError(w, http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: batches are not supported")
		return
	}
	var msg message
	if err := json.Unmarshal(body, &msg); err != nil || msg.JSONRPC != "2.0" {
		writeError(w, http.StatusBadRequest, nil, codeParse, "Parse error")
		return
	}
	if msg.Method == "" { // a response from the client: SPIKE (#907) phase 2 (parked elicitation)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	caller := callerOf(r)
	var meta clientMeta
	var ups []upSession
	if r.Header.Get("Mcp-Session-Id") != "" {
		st, ok := openSession(r)
		if !ok {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		meta, ups = clientMeta{Version: legacyVersion, Info: st.Info, Caps: st.Caps}, st.Ups
	} else if msg.Method == "initialize" {
		g.initialize(w, r, caller, msg)
		return
	} else if m, ok := requestMeta(msg.Params); ok && m.Version >= modernVersion {
		meta = m
		if !headersMatch(r, msg) {
			writeError(w, http.StatusBadRequest, msg.ID, codeHeaderMismatch, "Header mismatch: Mcp-Method or Mcp-Name does not match the body")
			return
		}
	} else {
		http.Error(w, "send initialize first, or a 2026-07-28 request", http.StatusBadRequest)
		return
	}
	if msg.notification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	req := request{r: r, caller: caller, meta: meta, ups: ups, method: msg.Method, params: withoutMeta(msg.Params)}
	switch msg.Method {
	case "ping":
		writeResult(w, msg.ID, json.RawMessage(`{}`))
	case "server/discover":
		writeResult(w, msg.ID, discoverResult)
	case "tools/list":
		g.toolsList(w, req, msg.ID)
	case "tools/call":
		g.toolsCall(w, req, msg.ID)
	default:
		if a := g.addOn(msg.Method); a != nil {
			g.serveAddOn(w, req, msg.ID, a)
			return
		}
		writeError(w, http.StatusOK, msg.ID, codeMethodNotFound, "Method not found")
	}
}

// addOn is the first add-on that answers method, or nil.
func (g *Gateway) addOn(method string) AddOn {
	for _, a := range g.c.AddOns {
		if slices.Contains(a.Methods(), method) {
			return a
		}
	}
	return nil
}

// serveAddOn answers req by a, from the caller's visible catalogue only (§22).
func (g *Gateway) serveAddOn(w http.ResponseWriter, req request, id json.RawMessage, a AddOn) {
	cat := g.catalogue(req, false)
	tools := make([]json.RawMessage, 0, len(cat.listed))
	for _, e := range cat.listed {
		tools = append(tools, slices.Clone(e.def))
	}
	res, err := a.Serve(req.method, req.params, tools)
	if err != nil {
		writeError(w, http.StatusOK, id, codeInvalidParams, "Invalid params")
		return
	}
	writeResult(w, id, res)
}

// discoverResult is the gateway's DiscoverResult (2026-07-28).
var discoverResult = json.RawMessage(`{"supportedVersions":["` + modernVersion + `"],"capabilities":{"tools":{"listChanged":true}},` +
	`"serverInfo":{"name":"byward","version":"gateway-spike"}}`)

// openSession is r's 2025-11-25 session state, from its session ID, which the session binding has
// opened and checked for the user; the caller is the second check.
func openSession(r *http.Request) (sessionState, bool) {
	var st sessionState
	if json.Unmarshal([]byte(r.Header.Get("Mcp-Session-Id")), &st) != nil || st.ID == "" || st.Caller != callerOf(r) {
		return sessionState{}, false
	}
	return st, true
}

// initialize opens a 2025-11-25 client session: with each 2025-11-25 upstream, a session of its own,
// opened now so its ID is sealed with the rest of the session's state (ADR-0004 §2). An upstream
// that does not answer gets its session at the first call, on that replica (§10).
func (g *Gateway) initialize(w http.ResponseWriter, r *http.Request, caller string, msg message) {
	var p struct {
		Version string          `json:"protocolVersion"`
		Caps    json.RawMessage `json:"capabilities"`
		Info    json.RawMessage `json:"clientInfo"`
	}
	if json.Unmarshal(msg.Params, &p) != nil || msg.ID == nil {
		writeError(w, http.StatusBadRequest, msg.ID, codeInvalidParams, "Invalid params")
		return
	}
	st := sessionState{ID: randomID()[:16], Caller: caller, Info: p.Info, Caps: p.Caps}
	req := request{r: r, caller: caller, meta: clientMeta{Version: legacyVersion, Info: p.Info, Caps: p.Caps}}
	ups := make([]*upSession, len(g.conns))
	var wg sync.WaitGroup
	for i, c := range g.conns {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), fanOutKey{}, true), g.c.ListTimeout)
			defer cancel()
			if modern, err := c.era(ctx, req); err != nil || modern {
				return
			}
			if s, err := c.legacySession(ctx, req); err == nil && s.id != "" {
				ups[i] = &upSession{Name: c.name, ID: s.id, Version: s.version}
			}
		})
	}
	wg.Wait()
	for _, u := range ups {
		if u != nil {
			st.Ups = append(st.Ups, *u)
		}
	}
	sid, _ := json.Marshal(st)
	w.Header().Set("Mcp-Session-Id", string(sid))
	writeResult(w, msg.ID, json.RawMessage(`{"protocolVersion":"`+legacyVersion+`","capabilities":{"tools":{"listChanged":true}},`+
		`"serverInfo":{"name":"byward","version":"gateway-spike"}}`))
}

// delete ends a 2025-11-25 session. SPIKE (#907): its upstream sessions are left to the upstreams'
// own expiry, and a sealed session ID stays valid until it expires: nothing is held to revoke it.
func (g *Gateway) delete(w http.ResponseWriter, r *http.Request) {
	if _, ok := openSession(r); !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// request is one client request in the core's terms.
type request struct {
	r      *http.Request
	caller string
	meta   clientMeta
	ups    []upSession // a 2025-11-25 client session's upstream sessions
	method string
	params json.RawMessage // without the era's _meta keys
}

func (g *Gateway) toolsList(w http.ResponseWriter, req request, id json.RawMessage) {
	cat := g.catalogue(req, true)
	tools := make([]json.RawMessage, 0, len(cat.listed))
	for _, e := range cat.listed {
		tools = append(tools, e.def)
	}
	res := map[string]any{"tools": tools}
	if req.meta.Version >= modernVersion { // §12: private, never cached past a partial list nor the token's life
		res["cacheScope"] = "private"
		if exp := expiry(req.r); cat.partial {
			res["ttlMs"] = 0
		} else if !exp.IsZero() {
			res["ttlMs"] = max(0, time.Until(exp).Milliseconds())
		}
	}
	b, _ := json.Marshal(res)
	writeResult(w, id, b)
}

func (g *Gateway) toolsCall(w http.ResponseWriter, req request, id json.RawMessage) {
	var p map[string]json.RawMessage
	var name string
	if json.Unmarshal(req.params, &p) != nil || json.Unmarshal(p["name"], &name) != nil {
		writeError(w, http.StatusOK, id, codeInvalidParams, "Invalid params")
		return
	}
	var state string
	if json.Unmarshal(p["requestState"], &state) == nil && strings.HasPrefix(state, statePrefix) { // the client's answer to a parked call (§3)
		g.resumeState(w, req, id, name, state, p["inputResponses"])
		return
	}
	e, ok := g.catalogue(req, false).lookup(name)
	if !ok { // the only "unknown" path: hidden and missing answer alike (§11, §20)
		writeError(w, http.StatusOK, id, codeInvalidParams, "Unknown tool: "+name)
		return
	}
	if g.c.Routed != nil {
		g.c.Routed(req.r, e.upstream, e.original)
	}
	p["name"], _ = json.Marshal(e.original)
	params, _ := json.Marshal(p)
	// Only a 2026-07-28 client can be asked through a parked call; a 2025-11-25 upstream's request
	// to a 2025-11-25 client is refused. SPIKE (#907): that pair's pass-through is not built.
	canAsk := req.meta.Version >= modernVersion
	out, err := g.conn(e.upstream).call(req.r.Context(), req, "tools/call", params, e.original, false, canAsk && g.c.Box != nil)
	writeJSON(w, http.StatusOK, g.outcome(req, name, e.upstream, out, err).with(id))
}

// outcome is a call's: its result, its error, the upstream's unavailability, or, for a parked call,
// input_required with a sealed requestState of the gateway's own naming this replica (§3).
func (g *Gateway) outcome(req request, name, upstream string, out outcome, err error) relayOutcome {
	switch {
	case err != nil: // availability is checked after the hit (§5 as amended)
		g.c.Log.WarnContext(req.r.Context(), "gateway upstream unavailable", "upstream", upstream, "error", err)
		b, _ := json.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text",
			"text": "The upstream " + upstream + " is temporarily unavailable."}}})
		return relayOutcome{Result: b}
	case out.park != nil:
		park := randomID()
		pc := &parkedCall{req: req, name: name, key: "input", asked: out.asked.ID, p: out.park}
		state, err := g.sealState(parkState{Caller: req.caller, Tool: name, Park: park, Owner: g.replica})
		if err != nil {
			out.park.end()
			return g.outcome(req, name, upstream, outcome{}, err)
		}
		g.mu.Lock()
		g.parked[park] = pc
		g.mu.Unlock()
		time.AfterFunc(g.c.ParkFor, func() { // the park ends: unanswered, the call ends at the upstream
			g.mu.Lock()
			answered := pc.answered
			delete(g.parked, park)
			pc.answered = true
			g.mu.Unlock()
			if !answered {
				pc.p.end()
			}
		})
		b, _ := json.Marshal(map[string]any{"resultType": "input_required", "requestState": state,
			"inputRequests": map[string]any{pc.key: map[string]json.RawMessage{"method": json.RawMessage(`"` + out.asked.Method + `"`), "params": out.asked.Params}}})
		return relayOutcome{Result: b}
	case out.msg.Error != nil:
		return relayOutcome{Error: out.msg.Error}
	default:
		res := out.msg.Result
		if req.meta.Version >= modernVersion { // a 2025-11-25 upstream's result, in 2026-07-28 terms
			var m map[string]json.RawMessage
			if json.Unmarshal(res, &m) == nil && m["resultType"] == nil {
				m["resultType"] = json.RawMessage(`"complete"`)
				res, _ = json.Marshal(m)
			}
		}
		return relayOutcome{Result: res}
	}
}

// randomID is 24 random bytes, base64url: the gateway's session IDs and parked calls' requestState.
func randomID() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (g *Gateway) conn(name string) *conn {
	for _, c := range g.conns {
		if c.name == name {
			return c
		}
	}
	return nil
}

// requestMeta reads a 2026-07-28 request's _meta.
func requestMeta(params json.RawMessage) (clientMeta, bool) {
	var p struct {
		Meta clientMeta `json:"_meta"`
	}
	if json.Unmarshal(params, &p) != nil {
		return clientMeta{}, false
	}
	return p.Meta, p.Meta.Version != ""
}

// eraMetaKeys are the _meta keys the client side reads, which the upstream adapters write anew.
var eraMetaKeys = []string{"io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientInfo", "io.modelcontextprotocol/clientCapabilities"}

// withoutMeta is params without the era's _meta keys; the rest of _meta (a progress token) stays.
func withoutMeta(params json.RawMessage) json.RawMessage {
	var p map[string]json.RawMessage
	if json.Unmarshal(params, &p) != nil || p == nil {
		return params
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(p["_meta"], &meta) == nil && meta != nil {
		for _, k := range eraMetaKeys {
			delete(meta, k)
		}
		if len(meta) == 0 {
			delete(p, "_meta")
		} else {
			p["_meta"], _ = json.Marshal(meta)
		}
	}
	b, _ := json.Marshal(p)
	return b
}

// headersMatch checks a 2026-07-28 request's Mcp-Method and Mcp-Name against its body (§4: mirrored
// headers are not trusted input).
func headersMatch(r *http.Request, msg message) bool {
	if m := r.Header.Get("Mcp-Method"); m != "" && m != msg.Method {
		return false
	}
	if n := r.Header.Get("Mcp-Name"); n != "" && msg.Method == "tools/call" {
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		return n == p.Name
	}
	return true
}

func writeResult(w http.ResponseWriter, id, result json.RawMessage) {
	writeJSON(w, http.StatusOK, message{JSONRPC: "2.0", ID: id, Result: result})
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	e, _ := json.Marshal(map[string]any{"code": code, "message": msg})
	if id == nil {
		id = json.RawMessage("null")
	}
	writeJSON(w, status, message{JSONRPC: "2.0", ID: id, Error: e})
}

func writeJSON(w http.ResponseWriter, status int, m message) {
	b, _ := json.Marshal(m)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// subContext is the context of a sub-request: the client request's, for its identity and
// cancellation, without the server's own value, so the relay does not take the gateway's writer
// for the server's (#917 G1a), and without the client response's cut-off record, which sub-requests
// ending at once would otherwise all write (phase 5: a data race when the listeners stop together).
func subContext(ctx context.Context) context.Context {
	return logging.Detached(context.WithValue(ctx, http.ServerContextKey, nil))
}
