package server

import "net/http"

// mcpHeader is the header an MCP client sends with a POST to the MCP endpoint: a JSON-RPC body, an
// answer in JSON or as an event stream, and the bearer token unless it is empty. Tests that build
// an MCP POST start from it, so a header rule changes in one place (#759). A request that tests
// something before the MCP exchange, such as the body limit, Origin or the route, sets only what it
// tests.
func mcpHeader(bearer string) http.Header {
	h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}}
	if bearer != "" {
		h.Set("Authorization", "Bearer "+bearer)
	}
	return h
}
