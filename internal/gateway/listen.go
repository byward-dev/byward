package gateway

import (
	"encoding/json"
	"net/http"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// listenKeys are the keys of a listen's notifications filter that the gateway honours, by the kind of
// list each asks to hear of. resourceSubscriptions is not honoured: resources/updated would need the
// upstreams' own subscriptions, so the acknowledgement leaves it out, as the spec says of a type the
// server does not support.
var listenKeys = []struct {
	kind *Kind
	key  string
}{{Tools, "toolsListChanged"}, {Prompts, "promptsListChanged"}, {Resources, "resourcesListChanged"}}

// serveListen holds a 2026-07-28 client's subscriptions/listen open (ADR-0036 §10): it acknowledges the
// kinds of list change it honours, then tells the stream of each change to one of those lists of its
// caller, or to a public list, until the client closes the stream. Byward ends it with its completion
// result when the caller's token expires or is revoked, or at shutdown. A gateway without a hub hears
// no change, so it serves no listen. While it is open, its caller holds a listen to each 2026-07-28
// upstream (holdListens), whose list changes it hears.
func (g *Gateway) serveListen(w http.ResponseWriter, req request) {
	kinds, honoured, ok := listenFilter(req.params["notifications"])
	if !ok {
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeInvalidParams, "Invalid params: notifications"))
		return
	}
	if g.c.Changes == nil {
		writeJSON(w, http.StatusOK, answer.Error(req.id, mcpmessage.CodeMethodNotFound, "Method not found"))
		return
	}
	changes, cancel := g.c.Changes.Subscribe(g.c.Resource, req.caller) // before the acknowledgement: no change is missed after it
	defer cancel()
	defer g.holdListens(req)() // its caller's listens to 2026-07-28 upstreams, which hear their changes
	meta := map[string]any{"io.modelcontextprotocol/subscriptionId": req.id}
	s := mcpstream.Start(req.r.Context(), w)
	ack := answer.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
		"params": map[string]any{"_meta": meta, "notifications": honoured}})
	if s.Write(ack) != nil {
		return
	}
	if g.streamChanges(req.r, s, changes, func(c ListChange) [][]byte { return notices(c, kinds, meta) }) {
		_ = s.Write(answer.ListenComplete(req.id))
	}
}

// listenFilter reads a listen's notifications filter: the kinds of list it asks to hear of, and the
// filter the gateway honours, to acknowledge. No filter asks for nothing. ok is false for a filter that
// is not an object, or one of whose list keys is not a boolean; null is neither (json.Unmarshal would
// read it as the zero value).
func listenFilter(raw json.RawMessage) (kinds []*Kind, honoured map[string]bool, ok bool) {
	honoured = map[string]bool{}
	if raw == nil {
		return nil, honoured, true
	}
	var filter map[string]json.RawMessage
	if string(raw) == "null" || json.Unmarshal(raw, &filter) != nil {
		return nil, nil, false
	}
	for _, l := range listenKeys {
		v, present := filter[l.key]
		if !present {
			continue
		}
		var on bool
		if string(v) == "null" || json.Unmarshal(v, &on) != nil {
			return nil, nil, false
		}
		if on {
			kinds = append(kinds, l.kind)
			honoured[l.key] = true
		}
	}
	return kinds, honoured, true
}
