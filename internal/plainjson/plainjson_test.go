package plainjson

import (
	"encoding/json"
	"testing"
)

func TestEncodeKeepsHTMLCharactersAndEndsWithoutANewline(t *testing.T) {
	got, err := Encode(map[string]any{"url": "https://a.example/?a&b", "raw": json.RawMessage(`"<x>"`)})
	if want := `{"raw":"<x>","url":"https://a.example/?a&b"}`; err != nil || string(got) != want {
		t.Fatalf("Encode = %q, %v; want %q", got, err, want)
	}
	if got, err := Encode(make(chan int)); err == nil || got != nil {
		t.Fatalf("Encode of a channel = %q, %v; want an error", got, err)
	}
}
