package gateway

import (
	"encoding/json"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// prefixLinks is res, the answer to a call of k routed to upstream, with each resource URI in its
// result's typed fields named as the caller's resources catalogue names it, <upstream>+<uri>, so the
// client can read it back (ADR-0036 §6 as amended, #1011): a resources/read's contents[].uri, and a
// resource_link's uri and an embedded resource's resource.uri in a tools/call's content[] or a
// prompts/get's messages[].content. A URI that is another upstream's resource as the catalogue
// names it gets upstream's name before it too, so reading it back reads nothing at the other (#1321).
// One the catalogue does not hold yet is left as it is: by its form alone, "git+https://..." is an
// ordinary URI as well as a resource of an upstream named git (Known gaps in
// docs/how-to/gateway.md). Any other URI the
// catalogue does not hold for upstream, which a link to an unlisted resource is, and every other
// field are left as the upstream gave them, as are an error and a result that is not an object. The
// catalogue is read, and fetched as route fetches it, only when the result holds such a URI: a call
// with none asks no upstream for a list.
func (g *Gateway) prefixLinks(req request, k *Kind, upstream string, res response) response {
	if res.Error != nil || !hasLinks(res.Result, k) {
		return res
	}
	if g.c.Detach != nil { // the lists asked for now are not the call: its audit record keeps its own assertion
		req.r = req.r.WithContext(g.c.Detach(req.r.Context()))
	}
	prefixed := map[string]string{} // upstream's own URI -> the caller's prefixed one
	others := map[string]bool{}     // the prefixed URIs of the caller's resources at other upstreams
	for _, e := range g.catalogue(req, Resources, false).byName {
		if e.upstream == upstream {
			prefixed[e.original] = e.name
		} else {
			others[e.name] = true
		}
	}
	res.Result = rewriteLinks(res.Result, k, func(uri string) (string, bool) {
		if p, ok := prefixed[uri]; ok {
			return p, true
		}
		return upstream + Resources.sep + uri, others[uri] // named as the catalogue names its own (catalogue.go)
	})
	return res
}

// hasLinks reports whether result, of a call of k, holds a URI in a field prefixLinks rewrites.
func hasLinks(result json.RawMessage, k *Kind) bool {
	found := false
	rewriteLinks(result, k, func(string) (string, bool) {
		found = true
		return "", false
	})
	return found
}

// rewriteLinks is result, of a call of k, with each URI f gives a new value for replaced by it in
// the typed fields prefixLinks names. f sees every such URI that is a non-empty string; a field of
// another shape is passed over. Only the objects on the path to a replaced URI are encoded anew; a
// result with none replaced stays byte for byte.
func rewriteLinks(result json.RawMessage, k *Kind, f func(uri string) (string, bool)) json.RawMessage {
	var top map[string]json.RawMessage
	if json.Unmarshal(result, &top) != nil {
		return result
	}
	block := func(o map[string]json.RawMessage) bool { // a content block (§6 as amended)
		switch typeOf(o) {
		case "resource_link":
			return rewriteString(o, "uri", f)
		case "resource":
			return rewriteObject(o, "resource", func(r map[string]json.RawMessage) bool { return rewriteString(r, "uri", f) })
		}
		return false
	}
	var changed bool
	switch k {
	case Resources:
		changed = rewriteEach(top, "contents", func(c map[string]json.RawMessage) bool { return rewriteString(c, "uri", f) })
	case Tools:
		changed = rewriteEach(top, "content", block)
	case Prompts:
		changed = rewriteEach(top, "messages", func(m map[string]json.RawMessage) bool { return rewriteObject(m, "content", block) })
	}
	if !changed {
		return result
	}
	return answer.Encode(top)
}

// typeOf is a content block's type, "" when it has none that is a string.
func typeOf(o map[string]json.RawMessage) string {
	var t string
	_ = json.Unmarshal(o["type"], &t)
	return t
}

// rewriteEach applies fn to each object of the array o[key], and reports whether fn changed any.
func rewriteEach(o map[string]json.RawMessage, key string, fn func(map[string]json.RawMessage) bool) bool {
	var items []json.RawMessage
	if json.Unmarshal(o[key], &items) != nil {
		return false
	}
	changed := false
	for i, item := range items {
		var obj map[string]json.RawMessage
		if json.Unmarshal(item, &obj) == nil && fn(obj) {
			items[i], changed = answer.Encode(obj), true
		}
	}
	if changed {
		o[key] = answer.Encode(items)
	}
	return changed
}

// rewriteObject applies fn to the object o[key], and reports whether fn changed it.
func rewriteObject(o map[string]json.RawMessage, key string, fn func(map[string]json.RawMessage) bool) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(o[key], &obj) != nil || !fn(obj) {
		return false
	}
	o[key] = answer.Encode(obj)
	return true
}

// rewriteString replaces the string o[key] with f's value for it, and reports whether it did.
func rewriteString(o map[string]json.RawMessage, key string, f func(string) (string, bool)) bool {
	var s string
	if json.Unmarshal(o[key], &s) != nil || s == "" { // null or empty names nothing
		return false
	}
	v, ok := f(s)
	if !ok {
		return false
	}
	o[key] = answer.Encode(v)
	return true
}
