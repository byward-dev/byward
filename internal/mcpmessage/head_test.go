package mcpmessage

import (
	"strings"
	"testing"
)

// ParseHead must route every message as ParseEnvelope does, and differ only in what it copies.
func TestParseHeadReadsTheSameKindAsParseEnvelope(t *testing.T) {
	for _, msg := range []string{
		`{"id":1,"method":"m"}`, `{"method":"m"}`, `{"id":1,"result":{"a":1}}`, `{"id":"x","error":{"code":1}}`,
		`{"id":1,"result":null}`, `{"id":1,"error":null}`, `{"id":1}`, `{"id":null,"result":1}`, `{"id":1.5,"result":1}`,
		`{"ID":1,"RESULT":1}`, `{"id":1,"result":1,"result":2}`, `{}`, `[]`, `null`, `{"id":1,"result":`, ``, `{"method":1}`,
	} {
		e, err := ParseEnvelope([]byte(msg))
		h, herr := ParseHead([]byte(msg))
		if (err == nil) != (herr == nil) || e.Kind() != h.Kind() || string(e.ID) != string(h.ID) || e.Method != h.Method || (e.Error == nil) != (h.Error == nil) || (e.Result == nil) != (h.Result == nil) {
			t.Errorf("%s: ParseHead %+v (%v), ParseEnvelope %+v (%v)", msg, h, herr, e, err)
		}
	}
}

func TestParseHeadDoesNotCopyTheResult(t *testing.T) {
	msg := []byte(`{"id":1,"result":"` + strings.Repeat("y", 10<<20) + `"}`)
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_, _ = ParseHead(msg)
		}
	})
	if got := res.AllocedBytesPerOp(); got > 1<<20 {
		t.Errorf("ParseHead allocated %d bytes for a 10 MiB result", got)
	}
}

func TestReplaceOwnedGivesWhatReplaceDoes(t *testing.T) {
	for _, msg := range []string{`{"id":"byw-12","result":{"_meta":{"s":"byw-12"},"a":"é"}}`, `{"result":{"_meta":{"s":"byw-12"}},"id":"byw-12"}`} {
		for _, id := range []string{`1`, `"byw-99"`, `"a much longer id than the one it replaces"`} {
			at, err := Locate([]byte(msg), PathID, Path{"result", "_meta", "s"})
			if err != nil {
				t.Fatal(err)
			}
			edits := []Edit{{At: at[1], Val: []byte(id)}, {At: nil, Val: []byte("absent")}, {At: at[0], Val: []byte(id)}}
			want := strings.ReplaceAll(msg, `"byw-12"`, id)
			if got := string(Replace([]byte(msg), edits...)); got != want {
				t.Errorf("Replace: %s, want %s", got, want)
			}
			in := []byte(msg)
			got := ReplaceOwned(in, edits...)
			if string(got) != want {
				t.Errorf("ReplaceOwned: %s, want %s", got, want)
			}
			if fits := len(id) <= len(`"byw-12"`); (&got[0] == &in[0]) != fits {
				t.Errorf("ReplaceOwned with the id %s: in place is %v, want %v", id, !fits, fits)
			}
		}
	}
}
