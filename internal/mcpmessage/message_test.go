package mcpmessage

import "testing"

func TestParseAcceptsOneUnambiguousMessageAndRefusesEverythingElse(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		kind       Kind
		code       int // 0: accepted
	}{
		{"a request", ` {"jsonrpc":"2.0","id":1,"method":"tools/list"} `, KindRequest, 0},
		{"a notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, KindNotification, 0},
		{"a response", `{"jsonrpc":"2.0","id":"a","result":{}}`, KindResponse, 0},
		{"a batch", `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`, 0, CodeInvalidRequest},
		{"not JSON", `{"jsonrpc":`, 0, CodeParseError},
		{"not an object", `"tools/list"`, 0, CodeParseError},
		{"an empty body", ``, 0, CodeParseError},
		{"no method, result or error", `{"jsonrpc":"2.0","id":1}`, 0, CodeInvalidRequest},
		{"a fractional id", `{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`, 0, CodeInvalidRequest},
		{"a repeated method", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`, 0, CodeInvalidRequest},
		{"a method in another case", `{"jsonrpc":"2.0","id":1,"Method":"tools/call","method":"tools/list"}`, 0, CodeInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, env, fault := Parse([]byte(tc.body))
			switch {
			case tc.code == 0 && fault != nil:
				t.Fatalf("Parse refused it: %+v", fault)
			case tc.code == 0 && (env.Kind() != tc.kind || got[0] != '{' || got[len(got)-1] != '}'):
				t.Fatalf("Parse = %s, kind %v; want the trimmed body, kind %v", got, env.Kind(), tc.kind)
			case tc.code != 0 && (fault == nil || fault.Code != tc.code):
				t.Fatalf("Parse fault = %+v, want code %d", fault, tc.code)
			}
		})
	}
}

func TestValidIDIsAStringOrAnIntegerLiteral(t *testing.T) {
	for id, ok := range map[string]bool{`"a"`: true, `7`: true, `-3`: true, `1.5`: false, `1e3`: false, `null`: false, `true`: false, ``: false} {
		if ValidID([]byte(id)) != ok {
			t.Errorf("ValidID(%q) = %v, want %v", id, !ok, ok)
		}
	}
}
