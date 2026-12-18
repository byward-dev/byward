package gateway

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// AddOn is a merged-view add-on (ADR-0036 §22): it reads only the caller's listed tools, as tools/list
// gives them, and may add methods, an extension the client opts into, or another placement of the
// same tools. It never adds a tool and never routes a call: it is handed no upstream, no call path,
// and never a left-out upstream's last good list (§22 as amended, Q2).
type AddOn interface {
	// Methods are the JSON-RPC methods it answers.
	Methods() []string
	// Extension is the key it adds to the server's capabilities.extensions, which a request's client
	// capabilities name to opt in; "" for none.
	Extension() string
	// Serve answers method, with params, from listed: the caller's flat tools/list, in its order.
	Serve(method string, params map[string]json.RawMessage, listed []Listed) (json.RawMessage, *mcpmessage.Fault)
	// Scoped reports whether t leaves tools/list for a request that opts into Extension: it is served
	// in the add-on's own methods instead, never both (the groups draft's placement rule).
	Scoped(t Listed) bool
}

// Listed is one tool of the caller's flat tools/list, for an add-on: its upstream's name, so an
// add-on never splits a prefixed name (§6), and a copy of its definition, byte for byte as listed.
type Listed struct {
	Upstream string
	Def      json.RawMessage
}

// listedTools are copies of cat's listed tools: the upstreams that answered, never byName, which
// also holds a left-out upstream's last good list for calls only (§22 as amended).
func listedTools(cat *catalogue) []Listed {
	out := make([]Listed, 0, len(cat.listed))
	for _, e := range cat.listed {
		out = append(out, Listed{Upstream: e.upstream, Def: slices.Clone(e.def)})
	}
	return out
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

// serveAddOn answers req by a, from the caller's listed tools only (§22).
func (g *Gateway) serveAddOn(w http.ResponseWriter, req request, a AddOn) {
	res, fault := a.Serve(req.method, req.params, listedTools(g.catalogue(req, Tools, true)))
	if fault != nil {
		writeJSON(w, http.StatusOK, answer.Error(req.id, fault.Code, fault.Message))
		return
	}
	writeResult(w, req.id, res)
}

// topLevel is the tools of cat a list for req shows: every listed one, less those an add-on req opts
// into scopes (§22 as amended: scoped and top-level together are the flat list, each tool in one).
func (g *Gateway) topLevel(req request, cat *catalogue) []*entry {
	var scoping []AddOn
	for _, a := range g.c.AddOns {
		if ext := a.Extension(); ext != "" && req.optIn[ext] {
			scoping = append(scoping, a)
		}
	}
	if len(scoping) == 0 {
		return cat.listed
	}
	out := make([]*entry, 0, len(cat.listed))
	for _, e := range cat.listed {
		t := Listed{Upstream: e.upstream, Def: e.def}
		if !slices.ContainsFunc(scoping, func(a AddOn) bool { return a.Scoped(t) }) {
			out = append(out, e)
		}
	}
	return out
}

// pathExtensions is where a 2026-07-28 request names the extensions its client supports, an object by
// extension key (ClientCapabilities' extensions).
var pathExtensions = mcpmessage.Path{"params", "_meta", "io.modelcontextprotocol/clientCapabilities", "extensions"}

// optIns are the add-on extensions msg, a 2026-07-28 request, opts into: each a key of its client's
// declared extensions, with an object as its settings. ok is false for a message where another reader
// could find other extensions, as for its version: Locate, through a key no message has, checks every
// object on the way for a repeated key or one in another case; the keys are then read exactly.
func (g *Gateway) optIns(msg []byte) (map[string]bool, bool) {
	if g.extensions() == nil {
		return nil, true
	}
	if _, err := mcpmessage.Locate(msg, append(slices.Clone(pathExtensions), "\x00")); err != nil {
		return nil, false
	}
	exts := exactly(msg, pathExtensions)
	out := map[string]bool{}
	for _, a := range g.c.AddOns {
		if ext := a.Extension(); ext != "" && len(exts[ext]) > 0 && exts[ext][0] == '{' { // null or any other value opts in to nothing
			out[ext] = true
		}
	}
	return out, true
}

// exactly is the object at path in msg, by its keys exactly as given; nil when there is none.
func exactly(msg []byte, path mcpmessage.Path) map[string]json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(msg, &obj) != nil {
		return nil
	}
	for _, k := range path {
		var next map[string]json.RawMessage
		if json.Unmarshal(obj[k], &next) != nil {
			return nil
		}
		obj = next
	}
	return obj
}

// extensions is the server's capabilities.extensions: one key per add-on that declares one, nil for
// none.
func (g *Gateway) extensions() map[string]any {
	var out map[string]any
	for _, a := range g.c.AddOns {
		if ext := a.Extension(); ext != "" {
			if out == nil {
				out = map[string]any{}
			}
			out[ext] = map[string]any{}
		}
	}
	return out
}
