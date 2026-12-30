package gateway

import (
	"net/http"

	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// A value the gateway decides on is never guessed at (ADR-0036 §4): JSON readers differ on a key given
// twice, and on one given in another case, so a message with either, where such a value is, is refused
// before byward decides on it. The rule is mcpmessage.Unambiguous for both protocol versions and both
// directions; this file names the values.

// pathClientCaps is where a 2026-07-28 request names its client's capabilities.
var pathClientCaps = mcpmessage.Path{"params", "_meta", metaPrefix + "clientCapabilities"}

// askPaths are what the gateway decides on in a request of an upstream's: whether it is an elicitation,
// in a mode the client declared (exchange.read, declares), and the ID its answer goes back under.
var askPaths = []mcpmessage.Path{mcpmessage.PathMethod, mcpmessage.PathID, {"params", "mode"}}

// modernPaths are what the gateway decides on in the _meta of a 2026-07-28 request. A 2025-11-25 one has
// no such keys: modernParams drops them, in any case.
func (g *Gateway) modernPaths() []mcpmessage.Path {
	paths := []mcpmessage.Path{mcpmessage.PathVersion, pathClientCaps.To("elicitation", "form")}
	for _, a := range g.c.AddOns {
		if ext := a.Extension(); ext != "" {
			paths = append(paths, pathExtensions.To(ext))
		}
	}
	return paths
}

// decidedPaths are what the gateway decides on in env, a client's message of either version, beyond its
// method and ID, which mcpmessage.Parse has checked.
func decidedPaths(env mcpmessage.Envelope) []mcpmessage.Path {
	if env.Kind() == mcpmessage.KindResponse { // an answer to an upstream's request
		return []mcpmessage.Path{{"result"}, {"error"}}
	}
	if env.Method == "initialize" { // what its upstream sessions declare (upstreamCaps)
		return []mcpmessage.Path{{"params", "capabilities", "elicitation", "form"}, {"params", "capabilities", "elicitation", "url"}}
	}
	paths := []mcpmessage.Path{{"params", "_meta"}, {"params", "cursor"}, {"params", "requestState"}, {"params", "inputResponses"}}
	if field, ok := mcpheader.MirroredName(env.Method); ok {
		paths = append(paths, mcpmessage.Path{"params", field})
	}
	return paths
}

// refusedAmbiguous answers env, a client's message msg, with HTTP 400 when another reader could find
// another value at one of its decidedPaths, or of more, and reports whether it did.
func refusedAmbiguous(w http.ResponseWriter, env mcpmessage.Envelope, msg []byte, more ...mcpmessage.Path) bool {
	if mcpmessage.Unambiguous(msg, append(decidedPaths(env), more...)...) {
		return false
	}
	id := env.ID
	if env.Kind() == mcpmessage.KindResponse { // its ID is the upstream's request's: no request of the client's to answer
		id = nil
	}
	writeJSON(w, http.StatusBadRequest, answer.Error(id, mcpmessage.CodeInvalidRequest, "Invalid Request: ambiguous message"))
	return true
}
