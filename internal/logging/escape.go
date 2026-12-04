package logging

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// shownAsItself reports whether r is printed as itself: strconv.IsPrint accepts it, and Unicode does
// not make it a default-ignorable code point, which renders as nothing (#739).
func shownAsItself(r rune) bool { return strconv.IsPrint(r) && !DefaultIgnorable(r) }

// DefaultIgnorable reports whether r is one of the default-ignorable code points that
// strconv.IsPrint accepts (the one rule, #743: the URL rule and the consent page's client name take it
// too, each with unicode.Cf, which it leaves out), such as U+034F COMBINING GRAPHEME JOINER, U+FE0F VARIATION SELECTOR-16
// and U+3164 HANGUL FILLER: a terminal shows them as nothing, so "a\u034fb" would read as "ab"
// (#739). Unicode derives Default_Ignorable_Code_Point (DerivedCoreProperties.txt) as
// Other_Default_Ignorable_Code_Point + Cf + Variation_Selector, less White_Space and a few format
// characters. IsPrint accepts no Cf rune, so among the runes it accepts the property is these two
// tables: 267 runes in 9 ranges in Unicode 17.0.0, Go 1.27.4's (TestEveryDefaultIgnorableRuneIsEscaped).
// Every rune escaped beyond what IsPrint rejects goes here, not into shownAsItself alone: quote and
// textEscaper escape only what this reports, so a rune only shownAsItself refused would stay raw
// between the quotes.
func DefaultIgnorable(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// quote is strconv.Quote with every default-ignorable rune escaped too: strconv.Quote escapes only
// what IsPrint rejects, so it writes U+034F as itself, invisible between the quotes. The escape is
// strconv.Quote's own form (\u and four hex digits, or \U and eight), so strconv.Unquote still reads
// the value back.
func quote(s string) string {
	q := strconv.Quote(s)
	if !strings.ContainsFunc(q, DefaultIgnorable) {
		return q
	}
	return string(appendEscapingIgnorable(nil, []byte(q)))
}

// appendEscapingIgnorable appends p, a quoted string's bytes, with each default-ignorable rune as
// its strconv escape.
func appendEscapingIgnorable(b, p []byte) []byte {
	const hex = "0123456789abcdef"
	for len(p) > 0 {
		r, size := utf8.DecodeRune(p)
		switch {
		case !DefaultIgnorable(r):
			b = append(b, p[:size]...)
		case r <= 0xffff: // below U+10000, JSON's escape is strconv's
			b = appendJSONEscape(b, r)
		default:
			b = append(b, '\\', 'U', '0', '0', hex[r>>20&0xf], hex[r>>16&0xf], hex[r>>12&0xf], hex[r>>8&0xf], hex[r>>4&0xf], hex[r&0xf])
		}
		p = p[size:]
	}
	return b
}

// jsonEscaper writes each JSON log line with every rune strconv.IsPrint rejects, such as a Unicode
// format character (U+202E, U+200B, U+FEFF), or that is default-ignorable (U+034F, #739), as a JSON
// \uXXXX escape (#690). slog's JSON handler writes those raw, so a terminal would show the line
// reordered or with hidden characters; textEscaper does the same for the text handler. The escape is
// JSON's own, so the line still decodes to the same value, and the same value always logs the same
// way.
//
// It rewrites encoded bytes, which is safe because every JSON structural byte is ASCII: a rune at or
// above U+0080 can only be inside a string. It relies on slog writing each record in one Write, as
// JSONHandler.Handle documents (Go 1.27.4, log/slog/handler.go:321), and as valid UTF-8 (slog writes
// an invalid byte as U+FFFD). A byte that does not decode, as half of a rune split across two
// Writes would be, is written through unchanged.
type jsonEscaper struct{ w io.Writer }

func (e jsonEscaper) Write(p []byte) (int, error) {
	var out []byte // nil until a rune needs escaping
	start := 0
	for i := 0; i < len(p); {
		if p[i] < utf8.RuneSelf && p[i] != 0x7f { // ASCII below DEL: slog has escaped what needs it
			i++
			continue
		}
		r, size := utf8.DecodeRune(p[i:])
		if r == utf8.RuneError && size == 1 || shownAsItself(r) {
			i += size
			continue
		}
		out = append(out, p[start:i]...)
		out = appendJSONEscape(out, r)
		i += size
		start = i
	}
	if out == nil {
		return e.w.Write(p)
	}
	if _, err := e.w.Write(append(out, p[start:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// appendJSONEscape appends r as JSON writes it escaped: \u and four lowercase hex digits, as slog
// writes U+2028, or a UTF-16 surrogate pair above U+FFFF.
func appendJSONEscape(b []byte, r rune) []byte {
	const hex = "0123456789abcdef"
	if r1, r2 := utf16.EncodeRune(r); r1 != utf8.RuneError {
		b = appendJSONEscape(b, r1)
		r = r2
	}
	return append(b, '\\', 'u', hex[r>>12&0xf], hex[r>>8&0xf], hex[r>>4&0xf], hex[r&0xf])
}

// textEscaper writes each text log line with every default-ignorable rune escaped (#739). slog's text
// handler quotes a value (strconv.Quote) only when it holds a rune strconv.IsPrint rejects, a space,
// a quote or an =, and strconv.Quote writes a default-ignorable rune as itself, so U+034F would reach
// the terminal raw, quoted or not. Inside a quoted value the rune becomes its strconv escape. A value
// slog left unquoted holds no space, quote or =, nor any backslash escape, so it is the value as
// given: it is quoted whole (quote), as slog quotes a value it must, and a backslash already in it
// stays unambiguous. Like jsonEscaper, it relies on slog writing each record in one Write.
type textEscaper struct{ w io.Writer }

func (e textEscaper) Write(p []byte) (int, error) {
	if !bytes.ContainsFunc(p, DefaultIgnorable) {
		return e.w.Write(p)
	}
	var out []byte
	done, token, quoted := 0, 0, false // done: p[:done] is in out; token: where an unquoted key=value starts
	for i := 0; i < len(p); {
		switch c := p[i]; {
		case quoted && c == '\\':
			i += 2 // an escape: the byte after it is the escape's, never the closing quote
			continue
		case c == '"':
			quoted = !quoted
		case !quoted && c == ' ': // a newline only ends the record, one per Write
			token = i + 1
		}
		r, size := utf8.DecodeRune(p[i:])
		switch {
		case !DefaultIgnorable(r):
			i += size
		case quoted:
			out = appendEscapingIgnorable(append(out, p[done:i]...), p[i:i+size])
			i += size
			done = i
		default:
			end := i + bytes.IndexAny(p[i:], " \n")
			if end < i {
				end = len(p)
			}
			value := token + bytes.IndexByte(p[token:end], '=') + 1 // the whole token when it has no =
			out = append(append(out, p[done:value]...), quote(string(p[value:end]))...)
			i, done = end, end
		}
	}
	if _, err := e.w.Write(append(out, p[done:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
