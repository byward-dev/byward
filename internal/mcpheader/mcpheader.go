// Package mcpheader reads and writes the MCP transport's request headers that mirror the body
// (2026-07-28 streamable-http, ADR-0004 §3) in their Base64 sentinel form, which carries a value that
// is not plain ASCII. The stdio bridge and a gateway resource check them against the body with it
// (CheckMirrored), the audit stream shows Mcp-Name decoded with it, and HeaderValue writes it when
// byward sends such a header. It also names the transport's request headers, which the header rules
// check against, and the body field Mcp-Name mirrors for each method.
package mcpheader

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/byward-dev/byward/internal/mcpmessage"
)

// MCPRequestHeaders are the request headers MCP's Streamable HTTP transport defines (2025-11-25 and
// 2026-07-28), spelled as the spec spells them: the one list the header rules check against. No
// upstream header setting may name one (config's reservedHeaders), the operator may not strip one
// (config's mcpHeaders), and a browser's preflight may send them (origin's CORS list).
var MCPRequestHeaders = []string{"Mcp-Session-Id", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Last-Event-ID"}

// MCPParamPrefix starts the Mcp-Param-{name} headers a 2026-07-28 client mirrors tool parameters
// into, in canonical form.
const MCPParamPrefix = "Mcp-Param-"

// MirroredName is the field of a request's params that Mcp-Name mirrors for method (2026-07-28
// streamable-http): "name" for tools/call and prompts/get, "uri" for resources/read. ok is false
// for any other method, which sends no Mcp-Name. The stdio bridge checks the header against that
// field, and the audit stream shows the header only for these methods.
func MirroredName(method string) (field string, ok bool) {
	switch method {
	case "tools/call", "prompts/get":
		return "name", true
	case "resources/read":
		return "uri", true
	}
	return "", false
}

// BodyName is the name or URI the params of a request of method give, which Mcp-Name mirrors
// (MirroredName); "" for any other method, or when it is not a string.
func BodyName(method string, params map[string]json.RawMessage) string {
	field, ok := MirroredName(method)
	if !ok {
		return ""
	}
	var name string
	_ = json.Unmarshal(params[field], &name)
	return name
}

// The request headers that mirror the body (2026-07-28 streamable-http).
const (
	ProtocolVersion = "MCP-Protocol-Version"
	Method          = "Mcp-Method"
	Name            = "Mcp-Name"
)

// CheckMirrored applies the transport's header rules to a request (2026-07-28 streamable-http): MCP-Protocol-Version and
// Mcp-Method, and Mcp-Name where the method mirrors one, must be present and equal the body's
// values (case-sensitive, after decoding a Base64 sentinel). Notification POSTs have no header
// requirements in this revision. A server that reads the body never trusts the headers instead
// (SEP-2243): the stdio bridge, and a gateway resource (ADR-0036 §4), refuse a mismatch with -32020.
func CheckMirrored(h http.Header, method, version string, msg []byte) error {
	type mirrored struct {
		name, value string
		base64      bool // may arrive in the Base64 sentinel form
	}
	want := []mirrored{{ProtocolVersion, version, false}, {Method, method, false}}
	if field, ok := MirroredName(method); ok {
		at, err := mcpmessage.Locate(msg, mcpmessage.Path{"params", field})
		if err != nil {
			return err
		}
		if at[0] != nil { // absent: the body is the upstream's to refuse
			var v string
			if json.Unmarshal(at[0].Value(msg), &v) != nil {
				return fmt.Errorf("%s mirrors a value that is not a string", Name)
			}
			want = append(want, mirrored{Name, v, true})
		}
	}
	for _, w := range want {
		vals := h.Values(w.name)
		if len(vals) != 1 {
			return fmt.Errorf("header %s missing or repeated", w.name)
		}
		got := vals[0]
		if !PlainCharacters(got) {
			return fmt.Errorf("header %s has characters a header value may not", w.name)
		}
		if w.base64 { // Mcp-Name, and Mcp-Param-* should they come, only
			var err error
			if got, err = Decode(got); err != nil {
				return fmt.Errorf("header %s: %w", w.name, err)
			}
		}
		if got != w.value {
			return fmt.Errorf("header %s does not match the body", w.name)
		}
	}
	return nil
}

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
// (2026-07-28 streamable-http, "Value Encoding"). Anything else comes Base64-encoded. CheckMirrored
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
