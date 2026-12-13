package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// ADR-0036 §9 and §17: a line comment, a block comment, a trailing comma and a non-ASCII comment
// each leave every line and byte offset where it was, and the result is strict JSON. SPIKE (#907).
func TestCommentsAndTrailingCommasLeaveLinesAndOffsetsUnchanged(t *testing.T) {
	for name, in := range map[string]string{
		"a line comment":      "{\n  \"a\": 1, // why\n  \"b\": 2\n}\n",
		"a block comment":     "{\n  /* why,\n     over two lines */ \"a\": 1\n}\n",
		"a trailing comma":    "{\n  \"a\": [1, 2,],\n  \"b\": 2,\n}\n",
		"a non-ASCII comment": "{\n  // Zürich, 東京 — 🙂\n  \"a\": \"ü\"\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			std, err := standardize([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			if len(std) != len(in) {
				t.Fatalf("%d bytes became %d", len(in), len(std))
			}
			for i := range len(in) {
				if (in[i] == '\n') != (std[i] == '\n') {
					t.Fatalf("byte %d: a line break moved", i)
				}
				if std[i] != in[i] && std[i] != ' ' {
					t.Fatalf("byte %d: %q became %q, want it kept or blanked", i, in[i], std[i])
				}
			}
			if !json.Valid(std) {
				t.Fatalf("not strict JSON: %s", std)
			}
			if !bytes.Contains(std, []byte(`"a"`)) {
				t.Fatal("the key a was blanked")
			}
		})
	}
}

// A file that does not parse is refused by line and character column, never with its text: hujson's
// own message quotes what it found.
func TestAResourcesFileThatDoesNotParseIsRefusedByPlaceWithoutItsText(t *testing.T) {
	_, err := standardize([]byte("{\n  // ü\n  \"ü\": sekrit\n}\n"))
	if err == nil {
		t.Fatal("want a refusal")
	}
	if want := "does not parse at line 3, column 8"; err.Error() != want {
		t.Errorf("%q, want %q (column 8 in characters: the key holds a two-byte ü)", err, want)
	}
	if strings.Contains(err.Error(), "sekrit") {
		t.Error("the refusal quotes the file")
	}
}
