package mcpheader

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/net/http/httpguts"
)

func TestABase64SentinelIsDecodedABrokenOneRefusedAndAnyOtherValueTakenAsItIs(t *testing.T) {
	for name, tc := range map[string]struct {
		in, want string
		err      error
	}{
		"plain value":                   {in: "weather", want: "weather"},
		"empty value":                   {in: "", want: ""},
		"sentinel":                      {in: "=?base64?d2VhdGhlcg==?=", want: "weather"},
		"sentinel of non-ASCII":         {in: "=?base64?bcOpdMOpbw==?=", want: "météo"},
		"sentinel of nothing":           {in: "=?base64??=", want: ""},
		"sentinel prefix in upper case": {in: "=?BASE64?d2VhdGhlcg==?=", want: "=?BASE64?d2VhdGhlcg==?="},
		"sentinel without its ?=":       {in: "=?base64?d2VhdGhlcg==", err: ErrMalformed},
		"sentinel that is not Base64":   {in: "=?base64?!!?=", err: ErrMalformed},
		"sentinel in base64url":         {in: "=?base64?-_8=?=", err: ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Decode(tc.in)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("Decode(%q) = %q, %v; want %q, %v", tc.in, got, err, tc.want, tc.err)
			}
		})
	}
}

func TestEncodeIsWhatDecodeReads(t *testing.T) {
	for _, v := range []string{"", "weather", "météo", "line\nbreak", "=?base64?x?="} {
		if got, err := Decode(Encode(v)); got != v || err != nil {
			t.Errorf("Decode(Encode(%q)) = %q, %v", v, got, err)
		}
	}
	if got := Encode("weather"); got != "=?base64?d2VhdGhlcg==?=" { // the form the stdio tests send
		t.Errorf("Encode(weather) = %q", got)
	}
}

// A mirrored header byward sends is plain when the spec lets it be, and in the sentinel form
// otherwise. The spec's own examples (2026-07-28 streamable-http, "Value Encoding") are pinned.
func TestAHeaderValueIsEncodedOnlyWhenItIsNotPlain(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"a tool name":                {"get_weather", "get_weather"},
		"empty":                      {"", ""},
		"an inner space":             {"Hello World", "Hello World"},
		"an inner tab":               {"a\tb", "a\tb"},
		"visible ASCII":              {"!~#$%&'()*+,-./:;<=>?@[]^_`{|}", "!~#$%&'()*+,-./:;<=>?@[]^_`{|}"},
		"non-ASCII (spec example)":   {"Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="},
		"spaces at both ends (spec)": {" padded ", "=?base64?IHBhZGRlZCA=?="},
		"a leading space":            {" x", "=?base64?IHg=?="},
		"a trailing tab":             {"x\t", "=?base64?eAk=?="},
		"a lone space":               {" ", "=?base64?IA==?="},
		"a lone tab":                 {"\t", "=?base64?CQ==?="},
		"US, the byte below space":   {"a\x1fb", "=?base64?YR9i?="},
		"almost the sentinel prefix": {"=?base64x", "=?base64x"},
		"a line break (spec)":        {"line1\nline2", "=?base64?bGluZTEKbGluZTI=?="},
		"a carriage return":          {"a\rb", "=?base64?YQ1i?="},
		"DEL":                        {"a\x7fb", "=?base64?YX9i?="},
		"NUL":                        {"a\x00b", "=?base64?YQBi?="},
		"the sentinel form (spec)":   {"=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="},
		"the sentinel prefix alone":  {"=?base64?x", "=?base64?PT9iYXNlNjQ/eA==?="},
		"the prefix in upper case":   {"=?BASE64?x?=", "=?BASE64?x?="},
		"invalid UTF-8":              {"a\xffb", "=?base64?Yf9i?="},
	} {
		t.Run(name, func(t *testing.T) {
			if got := HeaderValue(tc.in); got != tc.want {
				t.Errorf("HeaderValue(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Any value, sent through HeaderValue, is a valid HTTP field value that Decode gives back, and is
// left as it is exactly when it needs no encoding.
func FuzzHeaderValueIsAValidFieldValueDecodeGivesBack(f *testing.F) {
	for _, v := range []string{"", "get_weather", "Hello, 世界", " padded ", "line1\nline2", "=?base64?literal?=", "=?base64?x", "a\tb", " ", "\t", "\x00", "\x1f", "\xff"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		h := HeaderValue(v)
		if !httpguts.ValidHeaderFieldValue(h) || strings.TrimSpace(h) != h {
			t.Fatalf("HeaderValue(%q) = %q, not a valid field value", v, h)
		}
		if got, err := Decode(h); got != v || err != nil {
			t.Fatalf("Decode(HeaderValue(%q)) = %q, %v", v, got, err)
		}
		if encoded := strings.HasPrefix(h, "=?base64?"); encoded == (h == v) {
			t.Fatalf("HeaderValue(%q) = %q: encoded %v", v, h, encoded)
		}
	})
}

func TestMcpNameMirrorsTheToolOrPromptNameOrTheResourceURIOnly(t *testing.T) {
	for method, want := range map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri", "tools/list": "", "resources/subscribe": "", "": ""} {
		if field, ok := MirroredName(method); field != want || ok != (want != "") {
			t.Errorf("MirroredName(%q) = %q, %v; want %q", method, field, ok, want)
		}
	}
}
