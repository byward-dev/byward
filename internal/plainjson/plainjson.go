// Package plainjson encodes a value as one line of JSON without json.Marshal's HTML escaping, which
// writes each <, > and & as six bytes.
package plainjson

import (
	"bytes"
	"encoding/json"
)

// Encode returns v as JSON, with no newline after it.
func Encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
