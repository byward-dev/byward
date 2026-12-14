//go:build linux || darwin

package stdio

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// idKey gives one key per JSON value (L156): equal values however written share it, and different
// values, or a string and an integer, never do, even where encoding/json would decode both to U+FFFD.
func TestIDKeyIsOneKeyPerValue(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{`-0`, `0`, true},
		{` 1 `, `1`, true},
		{`"\u00e9"`, `"é"`, true},
		{`"\/x"`, `"/x"`, true},
		{`"a\u003cb"`, `"a<b"`, true},
		{`-1`, `1`, false},
		{`10`, `1`, false},
		{`"0"`, `0`, false},
		{`"-0"`, `-0`, false},
		{`"-0"`, `"0"`, false},
		{`9007199254740993`, `9007199254740992`, false},
		// What names no character keeps a key of its own instead of U+FFFD (L173).
		{`"\ud800"`, `"\udc00"`, false},
		{`"\ud800"`, `"\ufffd"`, false},
		{`"\ud800"`, `"\uD800"`, true},
		{`"\ud800A"`, `"\ud800\u0041"`, true},
		{`"\udc00\ud800"`, `"\ud800\udc00"`, false},
		{"\"\xff\"", "\"\xfe\"", false},
		{"\"\xff\"", `"\ufffd"`, false},
		{"\"\xff\"", `"\\xff"`, false},
		{`"\ud800"`, `"\\ud800"`, false},
		{`"\udc00\udc00"`, `"\ufffd"`, false},
		{`"\ud800\ue000"`, `"\ufffd"`, false},
		{"\"\xef\"", "\"\xef\xbf\xbd\"", false},
		{"\"\xed\xa0\x80\"", `"\ud800"`, false},
		// A surrogate pair is the character it encodes, in either case.
		{`"\ud83d\ude00"`, `"😀"`, true},
		{`"\uD83D\uDE00"`, `"😀"`, true},
		{`"\ud800\udc00"`, "\"\U00010000\"", true},
		{`"\udbff\udfff"`, "\"\U0010FFFF\"", true},
		{`"\ud800Xudc00"`, `"\ud800\udc00"`, false},
		// An escaped quote, backslash or control character is the key of its short escape.
		{`"\"\u00e9"`, `"\u0022é"`, true},
		{`"\u0001"`, `"\\u0001"`, false},
		{"\"\xff\"", `"\u00ff"`, false},
		{`"\b\f\r\t"`, `"\u0008\u000C\u000d\u0009"`, true},
		{`"\b"`, `"\f"`, false},
		{`"\r"`, `"\n"`, false},
		{`"\u0022\n"`, `"\"\u000a"`, true},
		{`"\u005c"`, `"\\"`, true},
	} {
		ka, kb := idKey(json.RawMessage(tc.a)), idKey(json.RawMessage(tc.b))
		if got := ka == kb; got != tc.same {
			t.Errorf("idKey(%s) = %s, idKey(%s) = %s: equal %v, want %v", tc.a, ka, tc.b, kb, got, tc.same)
		}
	}
}

// FuzzIDKeyIsOneKeyPerValue: two string ids share a key exactly when they are one JSON value, for
// any input and however the key is spelled (L173). au and bu are any sequences of UTF-16 code units,
// lone surrogates included, each written as an escape; raw and raw2 are any bytes written as they
// are, UTF-8 or not. A code-unit sequence is its own value. Raw bytes are the value of their
// characters when they are UTF-8, and of themselves otherwise. encoding/json's spellings of a valid
// sequence, with and without HTML escaping, share its key.
func FuzzIDKeyIsOneKeyPerValue(f *testing.F) {
	f.Add(unitBytes(0xd800), unitBytes(0xdc00), []byte{0xff}, []byte{0xfe})
	f.Add(unitBytes(0xd800), unitBytes(utf16.Encode([]rune(`\ud800`))...), []byte{0xed, 0xa0, 0x80}, []byte("\xef\xbf\xbd"))
	f.Add(unitBytes(utf16.Encode([]rune(`\xff`))...), unitBytes(0xfffd), []byte{0xff}, []byte("xff"))
	f.Add(unitBytes(0xd83d, 0xde00), unitBytes(0xdc00, 0xdc00), []byte("😀"), []byte("a<b&c"))
	f.Fuzz(func(t *testing.T, au, bu, raw, raw2 []byte) {
		a, b := codeUnits(au), codeUnits(bu)
		ka, kb := idKey(json.RawMessage(escapedUnits(a))), idKey(json.RawMessage(escapedUnits(b)))
		if (ka == kb) != slices.Equal(a, b) {
			t.Fatalf("code units %x and %x: keys %q and %q", a, b, ka, kb)
		}
		if r := utf16.Decode(a); slices.Equal(utf16.Encode(r), a) { // no lone surrogate: a string Go can hold
			for _, html := range []bool{true, false} {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(html)
				if err := enc.Encode(string(r)); err != nil {
					t.Fatal(err)
				}
				if k := idKey(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))); k != ka {
					t.Fatalf("code units %x: key %q written by encoding/json (HTML escaping %v), %q escaped", a, k, html, ka)
				}
			}
		}
		if !plainBytes(raw) || !plainBytes(raw2) {
			return
		}
		kr, kr2 := idKey(json.RawMessage(`"`+string(raw)+`"`)), idKey(json.RawMessage(`"`+string(raw2)+`"`))
		if (kr == kr2) != bytes.Equal(raw, raw2) {
			t.Fatalf("raw %x and %x: keys %q and %q", raw, raw2, kr, kr2)
		}
		if same := utf8.Valid(raw) && slices.Equal(utf16.Encode([]rune(string(raw))), a); (kr == ka) != same {
			t.Fatalf("raw %x and code units %x: keys %q and %q, one value %v", raw, a, kr, ka, same)
		}
	})
}

// codeUnits reads b as big-endian UTF-16 code units; an odd last byte is dropped.
func codeUnits(b []byte) []uint16 {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return u
}

// unitBytes is the big-endian bytes of code units u, as codeUnits reads them.
func unitBytes(u ...uint16) []byte {
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = binary.BigEndian.AppendUint16(b, c)
	}
	return b
}

// escapedUnits is a JSON string of code units u, each an escape in upper-case hex.
func escapedUnits(u []uint16) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, c := range u {
		fmt.Fprintf(&out, `\u%04X`, c)
	}
	out.WriteByte('"')
	return out.String()
}

// plainBytes reports whether b can stand unescaped inside a JSON string: no quote, backslash or
// control character. Bytes that are not UTF-8 may stand as they are.
func plainBytes(b []byte) bool {
	return !bytes.ContainsFunc(b, func(r rune) bool { return r == '"' || r == '\\' || r < 0x20 })
}
