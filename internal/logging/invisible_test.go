package logging

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// ignorableShownByIsPrint are the code points of Default_Ignorable_Code_Point in Unicode 17.0.0
// (DerivedCoreProperties.txt) that strconv.IsPrint accepts, under Go 1.27.4, whose tables are Unicode
// 17.0.0. They are copied from the Unicode data, not from Go's tables, so a change to the rule or to
// Go's Unicode version fails here (#739).
var ignorableShownByIsPrint = []struct{ lo, hi rune }{
	{0x034f, 0x034f},   // COMBINING GRAPHEME JOINER
	{0x115f, 0x1160},   // HANGUL CHOSEONG FILLER, HANGUL JUNGSEONG FILLER
	{0x17b4, 0x17b5},   // KHMER VOWEL INHERENT AQ, AA
	{0x180b, 0x180d},   // MONGOLIAN FREE VARIATION SELECTOR ONE to THREE
	{0x180f, 0x180f},   // MONGOLIAN FREE VARIATION SELECTOR FOUR
	{0x3164, 0x3164},   // HANGUL FILLER
	{0xfe00, 0xfe0f},   // VARIATION SELECTOR-1 to -16
	{0xffa0, 0xffa0},   // HALFWIDTH HANGUL FILLER
	{0xe0100, 0xe01ef}, // VARIATION SELECTOR-17 to -256
}

func inIgnorableShownByIsPrint(r rune) bool {
	for _, rg := range ignorableShownByIsPrint {
		if rg.lo <= r && r <= rg.hi {
			return true
		}
	}
	return false
}

// The test's own copy of the Unicode data is what it says it is: 267 code points, each one Go's
// tables agree is default-ignorable and printable to strconv.IsPrint, so a typo in a range fails here
// and not as a gap in the rule.
func TestTheIgnorableRangesAreUnicodeSeventeensWhereIsPrintAccepts(t *testing.T) {
	if unicode.Version != "17.0.0" {
		t.Fatalf("Go's Unicode is %s; check ignorableShownByIsPrint against that version's DerivedCoreProperties.txt", unicode.Version)
	}
	n := 0
	for _, rg := range ignorableShownByIsPrint {
		for r := rg.lo; r <= rg.hi; r++ {
			n++
			if !strconv.IsPrint(r) {
				t.Errorf("U+%04X: strconv.IsPrint rejects it, so it is quoted anyway; drop it from the list", r)
			}
		}
	}
	if n != 267 {
		t.Errorf("%d code points, want 267", n)
	}
}

// Every code point is shown as given or escaped, decided one by one over the whole of Unicode (#739):
// a default-ignorable one that strconv.IsPrint accepts is escaped by AsGiven, the JSON log and the
// text log, and so is one IsPrint rejects; any other is shown as itself. An escaped value reads back
// to the value given.
func TestEveryDefaultIgnorableRuneIsEscaped(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue // a surrogate: no string holds one
		}
		v := "a" + string(r) + "b"
		hidden := inIgnorableShownByIsPrint(r)
		shown := strconv.IsPrint(r) && !hidden
		got := AsGiven(v)
		switch {
		case shown && got != v:
			t.Errorf("U+%04X: AsGiven = %q, want it as given", r, got)
		case !shown && strings.ContainsRune(got, r):
			t.Errorf("U+%04X: AsGiven = %q holds it raw", r, got)
		case !shown:
			if back, err := strconv.Unquote(got); err != nil || back != v {
				t.Errorf("U+%04X: AsGiven = %q reads back as %q, %v", r, got, back, err)
			}
		}
		if !hidden {
			continue // the log escapers' other runes: TestAFormatCharacterIsLoggedEscapedAndTheValueIsKept
		}
		var json, text bytes.Buffer
		_, _ = jsonEscaper{&json}.Write([]byte(`{"k":"` + v + `"}`))
		_, _ = textEscaper{&text}.Write([]byte("k=" + v + "\n"))
		if strings.ContainsRune(json.String(), r) || strings.ContainsRune(text.String(), r) {
			t.Errorf("U+%04X: logged raw: JSON %q, text %q", r, json.String(), text.String())
		}
	}
}

// textEscaper escapes only the default-ignorable runes, each where slog wrote it: inside a quoted
// value as its strconv escape, and an unquoted value it is in quoted whole, so a backslash already in
// that value stays a backslash. A line without one is written through, and either way the whole line
// is reported written.
func TestTheTextEscaperQuotesAnUnquotedValueAndEscapesAQuotedOne(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"msg=x k=plain\n", "msg=x k=plain\n"},
		{"msg=x k=a\u034fb\n", "msg=x k=\"a\\u034fb\"\n"},
		{"msg=x k=\"a b\u034f\"\n", "msg=x k=\"a b\\u034f\"\n"},
		{"msg=x\u034f k=v\n", "msg=\"x\\u034f\" k=v\n"},
		{"k=a\\\u034f", "k=\"a\\\\\\u034f\""},
		{"k=a\u034fb", "k=\"a\\u034fb\""}, // no newline after the value: it runs to the end
		{"k=\"q\\\"\u034f\" j=v\n", "k=\"q\\\"\\u034f\" j=v\n"},
		{"k=\"a\\\\\" j=b\ufe0f\n", "k=\"a\\\\\" j=\"b\\ufe0f\"\n"},
		{"k=\"a=b c\" j=d\u3164e\n", "k=\"a=b c\" j=\"d\\u3164e\"\n"},
		{"k=\u3164\u034f x=\"\u034f\"\n", "k=\"\\u3164\\u034f\" x=\"\\u034f\"\n"},
		{"k=x\U000e0100\n", "k=\"x\\U000e0100\"\n"},
		{"\u034f\n", "\"\\u034f\"\n"},
		{"k=a\u202eb\n", "k=a\u202eb\n"}, // slog has quoted a rune IsPrint rejects before it gets here
	} {
		var buf bytes.Buffer
		if n, err := (textEscaper{&buf}).Write([]byte(tc.in)); n != len(tc.in) || err != nil || buf.String() != tc.want {
			t.Errorf("Write(%q) = %d, %v, wrote %q; want %d, nil, %q", tc.in, n, err, buf.String(), len(tc.in), tc.want)
		}
	}
	broken := errors.New("disk full")
	for _, v := range []string{"k=plain\n", "k=a\u034fb\n"} {
		if n, err := (textEscaper{failingWriter{broken}}).Write([]byte(v)); n != 0 || !errors.Is(err, broken) {
			t.Errorf("%q: Write = %d, %v; want 0, %v", v, n, err, broken)
		}
	}
}
