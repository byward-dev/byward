// Package gateway is gateway mode (ADR-0036): one protected resource in front of several upstreams.
// It reads the MCP messages: it serves the client itself, fans tools/list out to every upstream and
// merges the lists under prefixed names (§6), and routes each tools/call to its one upstream. Every
// list and call reads the caller's visible catalogue, and a name missing from it is the only path to
// "unknown" (§20).
//
// This slice serves the stateless pair only (§10): a 2026-07-28 client and 2026-07-28 upstreams.
// Each sub-request goes through its upstream's own handler, the relay a direct resource has, which
// sets the upstream's URL, credential, header strips and identity assertion (invariants 1, 16, 22);
// the core sets the MCP headers itself and never copies the client's (#917 G1).
package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"time"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// Version is the one protocol version this slice serves, to clients and upstreams alike (§10).
const Version = "2026-07-28"

// codeUnsupportedVersion is the JSON-RPC error for a protocol version the server does not speak
// (2026-07-28); its data names the versions it does, which a client retries its discovery with.
const codeUnsupportedVersion = -32022

// Upstream is one upstream of a gateway resource: its name, the prefix of its tools (§6), and its
// handler, which carries its own credential, assertion and header strips (§15).
type Upstream struct {
	Name    string
	Handler http.Handler
}

// Config is a gateway resource's.
type Config struct {
	Upstreams []Upstream
	// ListTimeout bounds one upstream's tools/list, all its pages (§5: lists have their own short
	// timeout). CacheFor is how long an upstream's list is kept to resolve calls (§20).
	ListTimeout, CacheFor time.Duration
	// MaxListBytes and MaxListItems bound what is read of one upstream's list, MaxCallBytes of one
	// call's answer (#917 G7).
	MaxListBytes, MaxCallBytes int64
	MaxListItems               int
	// Omitted is told each upstream left out of a list, and why (§5: audited and counted).
	Omitted func(r *http.Request, upstream, reason string)
	// Hidden is told, once per upstream and tool, of a tool hidden for its prefixed name (§6).
	Hidden func(upstream, tool string)
	// Read is told a request's method and name as its body gives them, before any check, for the
	// audit, which takes these two from the body and nothing else of it (§15 as amended). Routed is
	// told the upstream and the tool's own name a call goes to, Unknown of a call to a name the
	// caller's catalogue lacks (§15: a call to a hidden tool is audited as refused), and FannedOut of
	// a request sent to every upstream (§15's audit fields).
	Read      func(r *http.Request, method, name string)
	Routed    func(r *http.Request, upstream, tool string)
	Unknown   func(r *http.Request)
	FannedOut func(r *http.Request)
	Log       *slog.Logger
	Now       func() time.Time
}

// Local declares a replica-local field: what it holds, and how gateway mode stays right on several
// replicas regardless (ADR-0036 §10).
type Local struct{ Holds, Across string }

// ReplicaLocal declares the gateway's state that lives on one replica only, by the field that holds
// it: a walk checks that every field of Gateway is declared or holds configuration only.
var ReplicaLocal = map[string]Local{
	"Gateway.lists": {"each caller's last list of each upstream, to resolve calls (§20)",
		"a cache: another replica fetches its own, and a call to a name an upstream no longer has is refused by that upstream"},
	"Gateway.hidden": {"the tools already warned about for their names (§6)", "a warning once per replica"},
}

// Gateway is the handler of a gateway resource.
type Gateway struct {
	c      Config
	lists  *listCache
	hidden *onceSet
}

// New is the handler of a gateway resource configured by c.
func New(c Config) *Gateway {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	return &Gateway{c: c, lists: newListCache(c.Now), hidden: &onceSet{}}
}

// request is one client request as the core reads it.
type request struct {
	r       *http.Request
	caller  string
	id      json.RawMessage
	method  string
	params  map[string]json.RawMessage
	version string
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { // no 2025-11-25 GET stream, no sessions to DELETE (§10's stateless pair)
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if shutdown.AnswerIfEnded(w, r) { // the read failed as its client went away, or at shutdown (as the stdio bridge's)
			return
		}
		http.Error(w, "cannot read the request body", http.StatusBadRequest)
		return
	}
	msg, env, fault := mcpmessage.Parse(body) // a batch is refused here (§4)
	if fault != nil {
		writeJSON(w, http.StatusBadRequest, answer.Error(nil, fault.Code, fault.Message))
		return
	}
	switch env.Kind() {
	case mcpmessage.KindNotification: // a cancellation or the like: no upstream holds a call open here
		w.WriteHeader(http.StatusAccepted)
		return
	case mcpmessage.KindResponse:
		writeJSON(w, http.StatusBadRequest, answer.Error(nil, mcpmessage.CodeInvalidRequest, "Invalid Request: this server sent no request to answer"))
		return
	}
	var p struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(msg, &p) // Parse has read it
	if g.c.Read != nil {
		g.c.Read(r, env.Method, bodyName(env.Method, p.Params))
	}
	version, ok := located(msg, mcpmessage.PathVersion)
	if !ok { // a value the gateway decides on is never guessed at (§4): no key in two cases on its path
		writeJSON(w, http.StatusBadRequest, answer.Error(env.ID, mcpmessage.CodeInvalidRequest, "Invalid Request: ambiguous message"))
		return
	}
	if version != Version {
		data := map[string]any{"supported": []string{Version}, "requested": version}
		writeJSON(w, http.StatusBadRequest, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": env.ID, "error": map[string]any{"code": codeUnsupportedVersion,
			"message": "Unsupported protocol version: this gateway resource serves " + Version + " only", "data": data}}))
		return
	}
	if err := mcpheader.CheckMirrored(r.Header, env.Method, version, msg); err != nil { // mirrored headers are not trusted input (§4)
		writeJSON(w, http.StatusBadRequest, answer.Error(env.ID, mcpmessage.CodeHeaderMismatch, "Header mismatch: "+err.Error()))
		return
	}
	req := request{r: r, caller: callerOf(r), id: env.ID, method: env.Method, params: p.Params, version: version}
	switch env.Method {
	case "server/discover":
		writeResult(w, req.id, discoverResult)
	case "ping":
		writeResult(w, req.id, json.RawMessage(`{"resultType":"complete"}`))
	case "tools/list":
		g.toolsList(w, req)
	case "tools/call":
		g.toolsCall(w, req)
	default:
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeMethodNotFound, "Method not found"))
	}
}

// discoverResult is the gateway's own (2026-07-28 server/discover). It advertises no listChanged:
// subscriptions/listen is not served in this slice.
var discoverResult = json.RawMessage(`{"resultType":"complete","ttlMs":0,"cacheScope":"private","supportedVersions":["` + Version + `"],"capabilities":{"tools":{}}}`)

// bodyName is the name or URI the body of a method gives (mcpheader.MirroredName); "" for any other
// method, or when it is not a string.
func bodyName(method string, params map[string]json.RawMessage) string {
	field, ok := mcpheader.MirroredName(method)
	if !ok {
		return ""
	}
	var name string
	_ = json.Unmarshal(params[field], &name)
	return name
}

// located is the string at path in msg, "" when there is none or it is not a string; ok is false
// for a message where another reader could find another value there (mcpmessage.Locate). The stdio
// bridge's readMeta reads the version the same way, among other paths in one Locate.
func located(msg []byte, path mcpmessage.Path) (string, bool) {
	at, err := mcpmessage.Locate(msg, path)
	if err != nil {
		return "", false
	}
	var v string
	if at[0] != nil {
		_ = json.Unmarshal(at[0].Value(msg), &v)
	}
	return v, true
}

// callerOf keys r's caller: the principal type and the subject (§20; the proxy has one IdP), so one
// caller's lists never serve another, and a user's never an app's. Without authentication every
// request is the one anonymous caller.
func callerOf(r *http.Request) string {
	id, ok := resource.IdentityFrom(r.Context())
	if !ok {
		return "anonymous"
	}
	return id.PrincipalType + "\x00" + id.Subject
}

func (g *Gateway) toolsList(w http.ResponseWriter, req request) {
	if c, ok := req.params["cursor"]; ok && string(c) != "null" { // the merged list is one page
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: unknown cursor"))
		return
	}
	cat := g.catalogue(req, true)
	tools := make([]json.RawMessage, 0, len(cat.listed))
	for _, e := range cat.listed {
		tools = append(tools, e.def)
	}
	// §12: private, and never cached past a partial list nor the caller's token.
	ttl := int64(0)
	if id, ok := resource.IdentityFrom(req.r.Context()); ok && !cat.partial && !id.ExpiresAt.IsZero() {
		ttl = max(0, id.ExpiresAt.Sub(g.c.Now()).Milliseconds())
	}
	writeResult(w, req.id, answer.Encode(map[string]any{"resultType": "complete", "tools": tools, "cacheScope": "private", "ttlMs": ttl}))
}

func (g *Gateway) toolsCall(w http.ResponseWriter, req request) {
	var name string
	if json.Unmarshal(req.params["name"], &name) != nil || name == "" {
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: a tool name is required"))
		return
	}
	e, ok := g.catalogue(req, false).lookup(name)
	if !ok { // the only "unknown" path: a hidden name answers as a missing one (§11, §20)
		if g.c.Unknown != nil {
			g.c.Unknown(req.r)
		}
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Unknown tool: "+name))
		return
	}
	if g.c.Routed != nil {
		g.c.Routed(req.r, e.upstream, e.original)
	}
	if !e.live { // availability after the hit (§5 as amended)
		writeJSON(w, http.StatusOK, unavailable(req.id, e.upstream))
		return
	}
	params := maps.Clone(req.params)
	params["name"], _ = json.Marshal(e.original)
	res, err := g.upstream(e.upstream).send(req, "tools/call", params, e.original, g.c.MaxCallBytes)
	if err != nil {
		g.c.Log.WarnContext(req.r.Context(), "gateway upstream unavailable", "upstream", e.upstream, "error", err)
		writeJSON(w, http.StatusOK, unavailable(req.id, e.upstream))
		return
	}
	writeJSON(w, http.StatusOK, res.withID(req.id))
}

// unavailable is the proxy answer to a call whose upstream is left out or fails (§5, ADR-0025): a
// tool result with isError, which reaches the model in every client.
func unavailable(id json.RawMessage, upstream string) []byte {
	return answer.JSONRPC("tools/call", id, "The upstream "+upstream+" is temporarily unavailable; try again later.", nil)
}

// upstream is the named upstream's side of the core; the catalogue never names another.
func (g *Gateway) upstream(name string) conn {
	for _, u := range g.c.Upstreams {
		if u.Name == name {
			return conn{u: u, log: g.c.Log}
		}
	}
	panic("gateway: the catalogue names an upstream that is not configured: " + name)
}

func writeResult(w http.ResponseWriter, id, result json.RawMessage) {
	writeJSON(w, http.StatusOK, answer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}))
}

func writeJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // G705: a JSON-RPC body served as application/json, never HTML
}
