// Package mcpheader reads the MCP transport's request headers that mirror the body (2026-07-28
// streamable-http, ADR-0004 §3): their Base64 sentinel form, which a client uses for a value that is
// not plain ASCII. The stdio bridge checks them against the body with it, and the audit stream shows
// Mcp-Name decoded with it. It also names the transport's request headers, which the header rules
// check against.
package mcpheader

import (
	"encoding/base64"
	"errors"
	"strings"
)

// MCPRequestHeaders are the request headers MCP's Streamable HTTP transport defines (2025-11-25 and
// 2026-07-28), spelled as the spec spells them: the one list the header rules check against. No
// upstream header setting may name one (config's reservedHeaders), the operator may not strip one
// (config's mcpHeaders), and a browser's preflight may send them (origin's CORS list).
var MCPRequestHeaders = []string{"Mcp-Session-Id", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Last-Event-ID"}

// MCPParamPrefix starts the Mcp-Param-{name} headers a 2026-07-28 client mirrors tool parameters
// into, in canonical form.
const MCPParamPrefix = "Mcp-Param-"

// ErrMalformed is a value that starts the Base64 sentinel form but is not one.
var ErrMalformed = errors.New("malformed Base64 sentinel")

// Decode decodes the Base64 sentinel form =?base64?…?= that clients use for values that are not
// plain ASCII; any other value is taken as it is.
func Decode(v string) (string, error) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, nil
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	if !ok {
		return "", ErrMalformed
	}
	b, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return "", ErrMalformed
	}
	return string(b), nil
}

// Encode is v in the Base64 sentinel form, as a client sends a value that is not plain ASCII. The
// proxy never encodes; tests build such headers with it.
func Encode(v string) string {
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}
