package gateway

import (
	"encoding/json"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// GroupsExtension is the draft "Progressive Disclosure via Groups" extension's key
// (modelcontextprotocol/progressive-disclosure-wg PR #19, last changed 2026-11-07): a preview, which
// may change when the draft does (ADR-0036 §23 as amended).
const GroupsExtension = "io.modelcontextprotocol/groups"

// codeGroupNotFound is the draft's answer to groups/get of a name it does not know: -32002, as
// 2025-11-25's resources/read for an unknown URI.
const codeGroupNotFound = -32002

// Groups is the tool groups add-on (ADR-0036 §23): one group per upstream, named after it, holding
// the upstream's listed tools. For a request that opts into GroupsExtension every tool is in its
// upstream's group, never also in tools/list; every other request sees the flat list. A group is
// discovery only, never a permission unit: it holds only the caller's listed tools, and an upstream
// with none of them has no group, answered as one that never existed.
type Groups struct{}

func (Groups) Methods() []string  { return []string{"groups/list", "groups/get"} }
func (Groups) Extension() string  { return GroupsExtension }
func (Groups) Scoped(Listed) bool { return true }
func (Groups) description(up string) string {
	return "The tools of the upstream " + up + ", each named " + up + "_<tool>."
}

// Serve answers groups/list with the upstreams that have a listed tool, in the upstreams' order, and
// groups/get with one upstream's listed tools, byte for byte as tools/list gives them. Both are one
// page, private and never cached, as a merged list is.
func (gr Groups) Serve(method string, params map[string]json.RawMessage, listed []Listed) (json.RawMessage, *mcpmessage.Fault) {
	if method == "groups/list" {
		if c, ok := params["cursor"]; ok && string(c) != "null" { // one page, as a merged list
			return nil, &mcpmessage.Fault{Code: mcpmessage.CodeInvalidParams, Message: "Invalid params: unknown cursor"}
		}
		groups, seen := []map[string]string{}, map[string]bool{}
		for _, t := range listed {
			if !seen[t.Upstream] {
				seen[t.Upstream] = true
				groups = append(groups, map[string]string{"name": t.Upstream, "description": gr.description(t.Upstream)})
			}
		}
		return answer.Encode(map[string]any{"resultType": "complete", "groups": groups, "cacheScope": "private", "ttlMs": 0}), nil
	}
	var name string
	if json.Unmarshal(params["name"], &name) != nil || name == "" {
		return nil, &mcpmessage.Fault{Code: mcpmessage.CodeInvalidParams, Message: "Invalid params: a group name is required"}
	}
	var tools []json.RawMessage
	for _, t := range listed {
		if t.Upstream == name {
			tools = append(tools, t.Def)
		}
	}
	if len(tools) == 0 { // no such upstream, or none of its tools listed for this caller: the same answer
		return nil, &mcpmessage.Fault{Code: codeGroupNotFound, Message: "Group not found"}
	}
	return answer.Encode(map[string]any{"resultType": "complete", "tools": tools, "cacheScope": "private", "ttlMs": 0}), nil
}
