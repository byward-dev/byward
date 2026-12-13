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
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/resource"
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
	Log    *slog.Logger
}

// Gateway is the handler of a gateway resource.
type Gateway struct {
	c     Config
	conns []*conn
	lists *listCache

	mu       sync.Mutex
	sessions map[string]*clientSession // a 2025-11-25 client's, by the gateway's own session ID
}

// clientSession is a 2025-11-25 client's session: who opened it and the metadata its initialize
// gave, which the core needs with every request.
type clientSession struct {
	caller string
	meta   clientMeta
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
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	g := &Gateway{c: c, lists: newListCache(), sessions: map[string]*clientSession{}}
	for _, u := range c.Upstreams {
		g.conns = append(g.conns, newConn(u, c.Log))
	}
	return g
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
	case http.MethodDelete:
		g.delete(w, r)
	default: // SPIKE (#907): no GET stream yet (phase 2: list_changed)
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		g.mu.Lock()
		s := g.sessions[sid]
		g.mu.Unlock()
		if s == nil || s.caller != caller { // the session binding has checked the user already; this is the second check
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		meta = s.meta
	} else if msg.Method == "initialize" {
		g.initialize(w, caller, msg)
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
	req := request{r: r, caller: caller, meta: meta, method: msg.Method, params: withoutMeta(msg.Params)}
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
		writeError(w, http.StatusOK, msg.ID, codeMethodNotFound, "Method not found")
	}
}

// discoverResult is the gateway's DiscoverResult (2026-07-28).
var discoverResult = json.RawMessage(`{"supportedVersions":["` + modernVersion + `"],"capabilities":{"tools":{"listChanged":true}},` +
	`"serverInfo":{"name":"byward","version":"gateway-spike"}}`)

// initialize opens a 2025-11-25 client session, which the session binding seals for the user.
func (g *Gateway) initialize(w http.ResponseWriter, caller string, msg message) {
	var p struct {
		Version string          `json:"protocolVersion"`
		Caps    json.RawMessage `json:"capabilities"`
		Info    json.RawMessage `json:"clientInfo"`
	}
	if json.Unmarshal(msg.Params, &p) != nil || msg.ID == nil {
		writeError(w, http.StatusBadRequest, msg.ID, codeInvalidParams, "Invalid params")
		return
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	sid := base64.RawURLEncoding.EncodeToString(b)
	g.mu.Lock()
	g.sessions[sid] = &clientSession{caller: caller, meta: clientMeta{Version: legacyVersion, Info: p.Info, Caps: p.Caps}}
	g.mu.Unlock()
	w.Header().Set("Mcp-Session-Id", sid)
	writeResult(w, msg.ID, json.RawMessage(`{"protocolVersion":"`+legacyVersion+`","capabilities":{"tools":{"listChanged":true}},`+
		`"serverInfo":{"name":"byward","version":"gateway-spike"}}`))
}

func (g *Gateway) delete(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("Mcp-Session-Id")
	g.mu.Lock()
	s := g.sessions[sid]
	if s != nil && s.caller == callerOf(r) {
		delete(g.sessions, sid)
	}
	g.mu.Unlock()
	if s == nil {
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
	if req.meta.Version >= modernVersion { // §12: private, and never cached past a partial list
		res["cacheScope"] = "private"
		if cat.partial {
			res["ttlMs"] = 0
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
	res, rpcErr, err := g.conn(e.upstream).send(req.r.Context(), req, "tools/call", params, e.original, false)
	switch {
	case err != nil: // availability is checked after the hit (§5 as amended)
		g.c.Log.WarnContext(req.r.Context(), "gateway upstream unavailable", "upstream", e.upstream, "error", err)
		b, _ := json.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text",
			"text": "The upstream " + e.upstream + " is temporarily unavailable."}}})
		writeResult(w, id, b)
	case rpcErr != nil:
		writeJSON(w, http.StatusOK, message{JSONRPC: "2.0", ID: id, Error: rpcErr})
	default:
		writeResult(w, id, res)
	}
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
// for the server's (#917 G1a).
func subContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, http.ServerContextKey, nil)
}
