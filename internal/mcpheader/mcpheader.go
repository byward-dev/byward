// Package mcpheader reads and writes the MCP transport's request headers that mirror the body
// (2026-07-28 streamable-http, ADR-0004 §3) in their Base64 sentinel form, which carries a value that
// is not plain ASCII. The stdio bridge checks them against the body with it, the audit stream shows
// Mcp-Name decoded with it, and HeaderValue writes it when byward sends such a header. It also names
// the transport's request headers, which the header rules check against.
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

// Encode is v in the Base64 sentinel form, whatever v is. A header byward sends uses HeaderValue,
// which encodes only a value that is not plain; tests build encoded headers with Encode.
func Encode(v string) string {
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

// HeaderValue is v as a mirrored header (Mcp-Name, Mcp-Param-{name}) carries it: as it is when it is
// a plain header value, else in the Base64 sentinel form (2026-07-28 streamable-http, "Value
// Encoding"). Plain is visible ASCII, space and tab, with no space or tab at either end. A value that
// starts the sentinel form is encoded too, so Decode gives it back: the spec asks that only of a value
// that also ends with "?=", and Decode refuses one that does not.
func HeaderValue(v string) string {
	blankEnd := v != "" && (isBlank(v[0]) || isBlank(v[len(v)-1]))
	if blankEnd || !PlainCharacters(v) || strings.HasPrefix(v, "=?base64?") {
		return Encode(v)
	}
	return v
}

// PlainCharacters reports whether v holds only what a header value may: visible ASCII, space and tab
// (2026-07-28 streamable-http, "Value Encoding"). Anything else comes Base64-encoded. The stdio bridge
// refuses a received mirrored header that fails it; HeaderValue also encodes a value with a space or
// tab at either end, which a receiver's HTTP reader may trim.
func PlainCharacters(v string) bool {
	for i := range len(v) {
		if c := v[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }
