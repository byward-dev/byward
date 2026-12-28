package logging

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/invisible"
)

// shownAsItself reports whether r is printed as itself: strconv.IsPrint accepts it, and Unicode does
// not make it a default-ignorable code point, which renders as nothing (#739). Every rune escaped beyond
// what IsPrint rejects is invisible.DefaultIgnorable's, not shownAsItself's alone: quote and textEscaper
// escape only what it reports, so a rune only shownAsItself refused would stay raw between the quotes.
func shownAsItself(r rune) bool { return strconv.IsPrint(r) && !invisible.DefaultIgnorable(r) }

// lowerHex is the digits of a \x, \u or \U escape, lower case as strconv and slog write them.
const lowerHex = "0123456789abcdef"

// Printable is s as a terminal line may show it: each rune not shown as itself (shownAsItself), a
// control character, C1 included, a format character such as a bidi override, or another
// default-ignorable rune such as U+3164, is written as its Go escape (\u202e, \x1b), and the rest as
// given. Doctor's text report prints its checks' text through it, which can quote what a remote
// answered (the IdP, or what answered at the public URL), so that text cannot reorder or hide part of
// the line (#1176). It decides with AsGiven's test and escapes as AsGiven does (quote), but adds no
// quotes and leaves a backslash or a double quote as it is: the line is for reading, never read back.
// A byte that is not UTF-8 is written as \xNN: raw, 0x9b is a terminal's 8-bit CSI.
func Printable(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !shownAsItself(r) }) {
		return s
	}
	b := make([]byte, 0, len(s)+16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b = append(b, '\\', 'x', lowerHex[s[i]>>4], lowerHex[s[i]&0xf])
		case shownAsItself(r):
			b = append(b, s[i:i+size]...)
		case !strconv.IsPrint(r): // strconv's own escape, without its quotes
			q := strconv.QuoteRune(r)
			b = append(b, q[1:len(q)-1]...)
		default: // default-ignorable, which strconv writes as itself
			b = appendEscapingIgnorable(b, []byte(s[i:i+size]))
		}
		i += size
	}
	return string(b)
}

// quote is strconv.Quote with every default-ignorable rune escaped too: strconv.Quote escapes only
// what IsPrint rejects, so it writes U+034F as itself, invisible between the quotes. The escape is
// strconv.Quote's own form (\u and four hex digits, or \U and eight), so strconv.Unquote still reads
// the value back.
func quote(s string) string {
	q := strconv.Quote(s)
	if !strings.ContainsFunc(q, invisible.DefaultIgnorable) {
		return q
	}
	return string(appendEscapingIgnorable(nil, []byte(q)))
}

// appendEscapingIgnorable appends p, a quoted string's bytes, with each default-ignorable rune as
// its strconv escape.
func appendEscapingIgnorable(b, p []byte) []byte {
	for len(p) > 0 {
		r, size := utf8.DecodeRune(p)
		switch {
		case !invisible.DefaultIgnorable(r):
			b = append(b, p[:size]...)
		case r <= 0xffff: // below U+10000, JSON's escape is strconv's
			b = appendJSONEscape(b, r)
		default:
			b = append(b, '\\', 'U', '0', '0', lowerHex[r>>20&0xf], lowerHex[r>>16&0xf], lowerHex[r>>12&0xf], lowerHex[r>>8&0xf], lowerHex[r>>4&0xf], lowerHex[r&0xf])
		}
		p = p[size:]
	}
	return b
}

// JSONWriter is w for one JSON document or record per Write, escaped as the JSON log is (jsonEscaper):
// doctor --json, which can quote what a remote answered, writes its report through it (#1255).
func JSONWriter(w io.Writer) io.Writer { return jsonEscaper{w} }

// jsonEscaper writes each JSON log line with every rune strconv.IsPrint rejects, such as a Unicode
// format character (U+202E, U+200B, U+FEFF), or that is default-ignorable (U+034F, #739), as a JSON
// \uXXXX escape (#690). slog's JSON handler, as encoding/json, writes those raw, so a terminal would show the line
// reordered or with hidden characters; textEscaper does the same for the text handler. The escape is
// JSON's own, so the line still decodes to the same value, and the same value always logs the same
// way.
//
// It rewrites encoded bytes, which is safe because every JSON structural byte is ASCII: a rune at or
// above U+0080 can only be inside a string. It relies on slog writing each record in one Write, as
// JSONHandler.Handle documents (Go 1.27.4, log/slog/handler.go:321), and as valid UTF-8 (slog writes
// an invalid byte as U+FFFD); json.Encoder.Encode does both too. A byte that does not decode, as half of a rune split across two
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
	if r1, r2 := utf16.EncodeRune(r); r1 != utf8.RuneError {
		b = appendJSONEscape(b, r1)
		r = r2
	}
	return append(b, '\\', 'u', lowerHex[r>>12&0xf], lowerHex[r>>8&0xf], lowerHex[r>>4&0xf], lowerHex[r&0xf])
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
	if !bytes.ContainsFunc(p, invisible.DefaultIgnorable) {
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
		case !invisible.DefaultIgnorable(r):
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
