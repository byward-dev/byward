package registration

import (
	"encoding/json"
	"strings"
	"testing"
)

// A line comment, a block comment, a trailing comma and a non-ASCII comment each leave every line and
// byte offset where it was, and what is left is strict JSON with its values intact (ADR-0036 §9): the
// strict reader after it reports the places the operator's file has.
func TestCommentsAndTrailingCommasLeaveLinesAndOffsetsUnchanged(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"a line comment":      {"{\n  \"a\": 1, // why\n  \"b\": 2\n}\n", "{\n  \"a\": 1,       \n  \"b\": 2\n}\n"},
		"a block comment":     {"{\n  /* why,\n     two lines */ \"a\": 1\n}\n", "{\n" + strings.Repeat(" ", len("  /* why,")) + "\n" + strings.Repeat(" ", len("     two lines */ ")) + "\"a\": 1\n}\n"},
		"a trailing comma":    {"{\n  \"a\": [1, 2,],\n  \"b\": 2,\n}\n", "{\n  \"a\": [1, 2 ],\n  \"b\": 2 \n}\n"},
		"a non-ASCII comment": {"{\n  // Zürich, 東京 — 🙂\n  \"a\": \"ü\"\n}\n", "{\n" + strings.Repeat(" ", len("  // Zürich, 東京 — 🙂")) + "\n  \"a\": \"ü\"\n}\n"},
		"no comment at all":   {"{\"a\": \"// not a comment\"}", "{\"a\": \"// not a comment\"}"},
	} {
		t.Run(name, func(t *testing.T) {
			in := []byte(tc.in)
			got, err := StandardizeJSON(in)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("got\n%q\nwant\n%q", got, tc.want)
			}
			if string(in) != tc.in {
				t.Fatal("the input was changed")
			}
			if !json.Valid(got) {
				t.Fatalf("not strict JSON: %q", got)
			}
		})
	}
}

// A file that does not parse is refused by line and character column, never with its text: hujson's
// own message quotes what it found there ("invalid literal: …"). The place is read from that
// message's prefix, so this also pins the prefix of the pinned hujson version.
func TestARefusedJSONFileSaysWhereButNotWhat(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"a bare word after a non-ASCII key": {"{\n  // ü\n  \"ü\": sekrit\n}\n", "does not parse at line 3, column 8"},
		"an unclosed comment":               {"{\n  /* sekrit", "does not parse at line 2, column 3"},
		"a value after the object":          {"{}\n{\"sekrit\": 1}", "does not parse at line 2, column 1"},
		"an empty file":                     {"", "does not parse at line 1, column 1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := StandardizeJSON([]byte(tc.in))
			if err == nil {
				t.Fatal("want a refusal")
			}
			if err.Error() != tc.want {
				t.Errorf("%q, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "sekrit") {
				t.Error("the refusal quotes the file")
			}
		})
	}
}

// The character column counts the line's characters before the byte column, so a multi-byte
// character counts once; a place past the data stops at its end.
func TestCharColumnCountsCharactersNotBytes(t *testing.T) {
	data := []byte("ab\nüx\n東y")
	for _, tc := range []struct{ line, byteCol, want int }{
		{1, 1, 1}, {1, 3, 3}, {2, 3, 2}, {3, 4, 2}, {3, 99, 3}, {9, 5, 5},
	} {
		if got := charColumn(data, tc.line, tc.byteCol); got != tc.want {
			t.Errorf("line %d, byte column %d: column %d, want %d", tc.line, tc.byteCol, got, tc.want)
		}
	}
}
