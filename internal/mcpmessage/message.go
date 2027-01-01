// Package mcpmessage reads the JSON-RPC messages of MCP: what a message is (a request, a
// notification or a response), whether a POST body is exactly one of them, and where a value the
// proxy decides on sits in it, found with certainty or not at all (Locate). The stdio upstream and
// the gateway read messages through it, so both refuse the same batches and the same ambiguous
// messages (ADR-0003 §4, ADR-0036 §4).
package mcpmessage

import (
	"bytes"
	"encoding/json"
)

// JSON-RPC error codes: JSON-RPC 2.0 §5.1's, and MCP's own.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	// CodeHeaderMismatch is MCP 2026-07-28's answer to a request whose Mcp-Method or Mcp-Name header
	// differs from its body.
	CodeHeaderMismatch = -32020
	// CodeUnsupportedVersion is MCP 2026-07-28's answer to a protocol version the server does not speak;
	// its data.supported names the versions it does, which a client chooses another from.
	CodeUnsupportedVersion = -32022
)

// MethodListen is MCP 2026-07-28's subscriptions/listen: a request whose answer is a long-lived stream
// of the notifications it asks for (2026-07-28 subscriptions).
const MethodListen = "subscriptions/listen"

// Kind is what a JSON-RPC message is.
type Kind int

// The kinds of message.
const (
	KindInvalid Kind = iota
	KindRequest
	KindNotification
	KindResponse
)

// Envelope is what the proxy reads of a JSON-RPC message to route it, and nothing more.
type Envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// Kind is what e is: a request has a method and a valid id, a notification a method and no id at
// all, and a response a valid id and a result or an error.
func (e Envelope) Kind() Kind {
	// A request id is a string or an integer (MCP 2025-11-25 basic, Requests); a notification has
	// none at all.
	present := len(e.ID) > 0
	hasID := present && ValidID(e.ID)
	switch {
	case e.Method != "" && hasID:
		return KindRequest
	case e.Method != "" && !present:
		return KindNotification
	case hasID && (e.Result != nil || e.Error != nil):
		return KindResponse
	}
	return KindInvalid
}

// ValidID reports whether id, a JSON value, is an id MCP allows: a string or an integer literal (no
// fraction or exponent), never null.
func ValidID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	switch c := id[0]; {
	case c == '"':
		return true
	case c == '-' || (c >= '0' && c <= '9'):
		return !bytes.ContainsAny(id, ".eE")
	}
	return false
}

// ParseEnvelope reads msg's envelope as encoding/json does: keys in any case, the last one winning.
// Parse refuses a message where that reading could differ from another reader's.
func ParseEnvelope(msg []byte) (Envelope, error) {
	var e Envelope
	err := json.Unmarshal(msg, &e)
	return e, err
}

// ParseHead is ParseEnvelope without the bytes of the result or the error, which a large message would
// otherwise be copied for: either is empty, and not nil, where msg has one, so Kind tells the same.
func ParseHead(msg []byte) (Envelope, error) {
	var h struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Result present         `json:"result"`
		Error  present         `json:"error"`
	}
	err := json.Unmarshal(msg, &h)
	e := Envelope{ID: h.ID, Method: h.Method}
	if h.Result {
		e.Result = json.RawMessage{}
	}
	if h.Error {
		e.Error = json.RawMessage{}
	}
	return e, err
}

// present is whether a key is there, null included.
type present bool

func (p *present) UnmarshalJSON([]byte) error { *p = true; return nil }

// Fault is why a POST body is refused before anything reads it further: a JSON-RPC error code and
// its message.
type Fault struct {
	Code    int
	Message string
}

// Where a message's method and id are. Parse refuses either repeated or in another case.
var (
	PathMethod = Path{"method"}
	PathID     = Path{"id"}
	// PathVersion is where a 2026-07-28 request names its protocol version.
	PathVersion = Path{"params", "_meta", "io.modelcontextprotocol/protocolVersion"}
)

// Parse checks that body, trimmed of surrounding whitespace, is one JSON-RPC message: never a batch
// (MCP has none since 2025-06-18), a request, notification or response, and with its method and id
// each given once, in their own case. encoding/json reads keys in any case and lets the last one
// win, while another reader may take the exact key or the first, so a message that two readers
// could read differently is refused before anything decides on it. It returns the trimmed body.
func Parse(body []byte) ([]byte, Envelope, *Fault) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		return nil, Envelope{}, &Fault{CodeInvalidRequest, "Bad Request: send one JSON-RPC message per request (batches are not part of MCP 2025-11-25)"}
	}
	env, err := ParseEnvelope(body)
	if err != nil || len(body) == 0 || body[0] != '{' {
		return nil, Envelope{}, &Fault{CodeParseError, "Parse error: the body is not a JSON-RPC message"}
	}
	if env.Kind() == KindInvalid {
		return nil, Envelope{}, &Fault{CodeInvalidRequest, "Invalid Request: not a JSON-RPC request, notification or response"}
	}
	if _, err := Locate(body, PathMethod, PathID); err != nil {
		return nil, Envelope{}, &Fault{CodeInvalidRequest, "Invalid Request: the message is ambiguous: a top-level key is repeated, or the method or id is given in another case"}
	}
	return body, env, nil
}
