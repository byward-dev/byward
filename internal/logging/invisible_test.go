package logging

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"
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

// The test's own copy of the Unicode data is what it says it is: 267 code points of Go's Unicode
// version, each printable to strconv.IsPrint, so a typo in a range fails here and not as a gap in
// the rule. That Go's tables give the same set is TestEveryDefaultIgnorableRuneIsEscaped's to show.
func TestTheIgnorableListIsUnicode17sWhereIsPrintAccepts(t *testing.T) {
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
// a default-ignorable one that strconv.IsPrint accepts is escaped by AsGiven, the JSON log, the
// text log and Printable, and so is one IsPrint rejects; any other is shown as itself. An escaped value reads back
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
		// Doctor's text report (#1176): shown as given exactly when the rune is, and never raw otherwise.
		if p := Printable(v); shown != (p == v) || !shown && strings.ContainsRune(p, r) {
			t.Errorf("U+%04X: Printable = %q", r, p)
		}
		if !hidden {
			continue // the log escapers' other runes: TestAFormatCharacterIsLoggedEscapedAndTheValueIsKept
		}
		var json, text bytes.Buffer
		_, _ = jsonEscaper{&json}.Write([]byte(`{"k":"` + v + `"}`))
		_, _ = textEscaper{&text}.Write([]byte("k=" + v + "\n"))
		jsonEscape, textEscape := fmt.Sprintf(`\u%04x`, r), fmt.Sprintf(`\u%04x`, r)
		if r > 0xffff {
			hi, lo := utf16.EncodeRune(r)
			jsonEscape, textEscape = fmt.Sprintf(`\u%04x\u%04x`, hi, lo), fmt.Sprintf(`\U%08x`, r)
		}
		if got, want := json.String(), `{"k":"a`+jsonEscape+`b"}`; got != want {
			t.Errorf("U+%04X: JSON log %q, want %q", r, got, want)
		}
		if got, want := text.String(), `k="a`+textEscape+`b"`+"\n"; got != want {
			t.Errorf("U+%04X: text log %q, want %q", r, got, want)
		}
	}
}
