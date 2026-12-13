package answer

import (
	"encoding/json"
	"testing"
)

func TestARefusalAnswersTheRequestsOwnIDWithTheCodeAndMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   json.RawMessage
		want string
	}{
		{"an unreadable id answers null", nil, `{"error":{"code":-32602,"message":"m <&>"},"id":null,"jsonrpc":"2.0"}`},
		{"an integer id", json.RawMessage(`7`), `{"error":{"code":-32602,"message":"m <&>"},"id":7,"jsonrpc":"2.0"}`},
		{"a string id comes back byte for byte", json.RawMessage(`"a<b>&é"`), `{"error":{"code":-32602,"message":"m <&>"},"id":"a<b>&é","jsonrpc":"2.0"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(Error(tc.id, -32602, "m <&>")); got != tc.want {
				t.Errorf("Error = %s, want %s", got, tc.want)
			}
		})
	}
}
