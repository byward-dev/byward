package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A format or other non-printable character a user or client puts in a logged string never reaches
// the terminal raw, in either format, wherever the string is logged (#690). It is shown as a visible
// \u escape, which in JSON is JSON's own, so the line still decodes to the value logged. A string
// with no such character logs unchanged.
func TestAFormatCharacterIsLoggedEscapedAndTheValueIsKept(t *testing.T) {
	for _, row := range []struct {
		value  string
		escape string // how each format shows the character; "" if the value logs unchanged
	}{
		{"al\u202eice@example.com", `\u202e`}, // RIGHT-TO-LEFT OVERRIDE
		{"a\u200bb", `\u200b`},                // ZERO WIDTH SPACE
		{"\ufeffbob", `\ufeff`},               // BYTE ORDER MARK
		{"jo\u00adhn", `\u00ad`},              // SOFT HYPHEN
		{"a\u009bb", `\u009b`},                // CONTROL SEQUENCE INTRODUCER: a C1 control, not Cf
		{"a\u034fb", `\u034f`},                // COMBINING GRAPHEME JOINER: default-ignorable, printable to IsPrint (#739)
		{"ok\ufe0f", `\ufe0f`},                // VARIATION SELECTOR-16
		{"\u3164bob", `\u3164`},               // HANGUL FILLER
		{"a b\u034f", `\u034f`},               // one slog's text handler quotes for its space
		{"j\u00f6hn@ex\u00e4mple.com", ""},
		{"Jos\u00e9", ""},
	} {
		for _, at := range []struct {
			name string
			log  func(*slog.Logger, string)
			key  string // the key the value is under in the JSON line; "" if the allowlist drops it
		}{
			{"message", func(l *slog.Logger, v string) { l.Info(v) }, slog.MessageKey},
			{"attribute", func(l *slog.Logger, v string) { l.Info("x", "user_key", v) }, "user_key"},
			{"grouped attribute", func(l *slog.Logger, v string) { l.Info("x", slog.Group("g", "user_key", v)) }, ""},
		} {
			for _, format := range []string{"json", "text"} {
				t.Run(strconv.Quote(row.value)+"/"+at.name+"/"+format, func(t *testing.T) {
					var buf bytes.Buffer
					at.log(New(&buf, format), row.value)
					line := buf.String()
					if i := strings.IndexFunc(line, func(r rune) bool { return r != '\n' && (!strconv.IsPrint(r) || inIgnorableShownByIsPrint(r)) }); i >= 0 {
						t.Fatalf("raw %q in %q", []rune(line[i:])[0], line)
					}
					shown := at.key != ""
					if !shown && strings.Contains(line, "user_key") {
						t.Fatalf("a grouped attribute is logged: %q", line)
					}
					if row.escape == "" && shown && !strings.Contains(line, row.value) {
						t.Errorf("%q is not logged unchanged: %q", row.value, line)
					}
					if row.escape != "" && shown && !strings.Contains(line, row.escape) {
						t.Errorf("no visible %s in %q", row.escape, line)
					}
					raw, _ := strconv.Unquote(`"` + row.escape + `"`)
					if quoted := `"` + strings.ReplaceAll(row.value, raw, row.escape) + `"`; row.escape != "" && shown && format == "text" && !strings.Contains(line, quoted) {
						t.Errorf("text line %q does not hold %s", line, quoted)
					}
					if format != "json" || !shown {
						return
					}
					var decoded map[string]any
					if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
						t.Fatalf("not JSON: %v: %q", err, line)
					}
					if decoded[at.key] != row.value {
						t.Errorf("%s decodes to %q, want %q", at.key, decoded[at.key], row.value)
					}
				})
			}
		}
	}
}

// A line break in a logged value never starts a new record: whoever sends the value cannot forge a
// log line, in either format, whether it is logged as the message, an attribute or an error. This is
// the evidence that CodeQL's go/log-injection alerts on calls through this package are false positives.
func TestALineBreakInALoggedValueNeverStartsANewRecord(t *testing.T) {
	const breaks = "\n\r\v\f\u0085\u2028\u2029" // every line break Unicode names (UAX #14)
	for _, brk := range append(strings.Split(breaks, ""), "\r\n") {
		value := "x" + brk + `{"level":"INFO","msg":"forged"}`
		for at, log := range map[string]func(*slog.Logger){
			"message":   func(l *slog.Logger) { l.Warn(value) },
			"attribute": func(l *slog.Logger) { l.Warn("x", "client_id", value) },
			"error":     func(l *slog.Logger) { l.Warn("x", "error", errors.New(value)) },
		} {
			for _, format := range []string{"json", "text"} {
				t.Run(strconv.Quote(brk)+"/"+at+"/"+format, func(t *testing.T) {
					var buf bytes.Buffer
					log(New(&buf, format))
					record, ended := strings.CutSuffix(buf.String(), "\n")
					if !ended || !strings.Contains(record, "forged") {
						t.Fatalf("the value is not logged: %q", buf.String())
					}
					if strings.ContainsAny(record, breaks) {
						t.Errorf("a raw line break in the record: %q", record)
					}
				})
			}
		}
	}
}

// Above U+FFFF, the JSON escape is a UTF-16 surrogate pair, as JSON requires.
func TestAFormatCharacterAboveTheBMPIsASurrogatePair(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "json").Info("x", "user_key", "a\U000e0001b") // LANGUAGE TAG, a format character
	if !strings.Contains(buf.String(), `"user_key":"a\udb40\udc01b"`) {
		t.Fatalf("not a surrogate pair: %q", buf.String())
	}
}

// escapers are the two log formats' writers, by format.
var escapers = map[string]func(io.Writer) io.Writer{
	"json": func(w io.Writer) io.Writer { return jsonEscaper{w} },
	"text": func(w io.Writer) io.Writer { return textEscaper{w} },
}

// Write rewrites only the runes it escapes, and reports the whole line written, as io.Writer
// requires. The JSON writer escapes DEL, which slog writes raw, and writes a byte that does not
// decode as UTF-8, such as half of a rune split across two writes, through as it is. The text writer
// escapes only default-ignorable runes (#739), each where slog wrote it: inside a quoted value as its
// strconv escape, and an unquoted value it is in quoted whole, so a backslash already in that value
// stays a backslash.
func TestWriteRewritesOnlyWhatItEscapesAndReportsTheWholeLine(t *testing.T) {
	for _, tc := range []struct{ format, in, want string }{
		{"json", "plain", "plain"},
		{"json", "a\u202eb", `a\u202eb`},
		{"json", "a\u202eb\u200bc", `a\u202eb\u200bc`},
		{"json", "a\x7fb", `a\u007fb`},
		{"json", "\xe2\x80", "\xe2\x80"},
		{"json", "a\xffb", "a\xffb"},
		{"json", "\u00e9\xe2", "\u00e9\xe2"},
		{"text", "msg=x k=plain\n", "msg=x k=plain\n"},
		{"text", "msg=x k=a\u034fb\n", "msg=x k=\"a\\u034fb\"\n"},
		{"text", "msg=x k=\"a b\u034f\"\n", "msg=x k=\"a b\\u034f\"\n"},
		{"text", "msg=x\u034f k=v\n", "msg=\"x\\u034f\" k=v\n"},
		{"text", "k=a\\\u034f", "k=\"a\\\\\\u034f\""},
		{"text", "k=a\u034fb", "k=\"a\\u034fb\""}, // no newline after the value: it runs to the end
		{"text", "k=\"q\\\"\u034f\" j=v\n", "k=\"q\\\"\\u034f\" j=v\n"},
		{"text", "k=\"a\\\\\" j=b\ufe0f\n", "k=\"a\\\\\" j=\"b\\ufe0f\"\n"},
		{"text", "k=\"a=b c\" j=d\u3164e\n", "k=\"a=b c\" j=\"d\\u3164e\"\n"},
		{"text", "k=\u3164\u034f x=\"\u034f\"\n", "k=\"\\u3164\\u034f\" x=\"\\u034f\"\n"},
		{"text", "k=x\U000e0100\n", "k=\"x\\U000e0100\"\n"},
		{"text", "\u034f\n", "\"\\u034f\"\n"},
		{"text", "k=a\u202eb\n", "k=a\u202eb\n"}, // slog has quoted a rune IsPrint rejects before it gets here
	} {
		var buf bytes.Buffer
		if n, err := escapers[tc.format](&buf).Write([]byte(tc.in)); n != len(tc.in) || err != nil || buf.String() != tc.want {
			t.Errorf("%s: Write(%q) = %d, %v, wrote %q; want %d, nil, %q", tc.format, tc.in, n, err, buf.String(), len(tc.in), tc.want)
		}
	}
}

// failingWriter is the shape of cmd/byward's failingWriter (downstream_test.go), with the error
// given; extract it into internal/testutil at the third caller.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// A line the writer fails to take reports the writer's error, in either format, and Write reports
// that none of it was written, whether or not the line needed escaping.
func TestAFailedWriteReportsItsError(t *testing.T) {
	broken := errors.New("disk full")
	for format, escaper := range escapers {
		for _, v := range []string{"plain", "al\u202eice", "ad\u034fmin"} {
			r := slog.NewRecord(time.Now(), slog.LevelInfo, "x", 0)
			r.AddAttrs(slog.String("user_key", v))
			if err := New(failingWriter{broken}, format).Handler().Handle(context.Background(), r); !errors.Is(err, broken) {
				t.Errorf("%s, %q: Handle = %v, want %v", format, v, err, broken)
			}
			if n, err := escaper(failingWriter{broken}).Write([]byte("k=" + v)); n != 0 || !errors.Is(err, broken) {
				t.Errorf("%s, %q: Write = %d, %v; want 0, %v", format, v, n, err, broken)
			}
		}
	}
}

// Printable writes each rune a terminal would not show as itself as its Go escape, and the rest as
// given (#1176): a bidi override, a C1 control, an escape sequence and an invisible letter cannot
// reorder, recolour or hide part of doctor's line.
func TestPrintableEscapesWhatATerminalWouldNotShowAsItself(t *testing.T) {
	for in, want := range map[string]string{
		"plain, é ✓ \\ \"quoted\"": "plain, é ✓ \\ \"quoted\"",
		"a\u202eb":                 `a\u202eb`,
		"\x1b[2Jcleared":           `\x1b[2Jcleared`,
		"a\u0085b":                 `a\u0085b`,
		"a\tb":                     `a\tb`,
		"a\u3164b":                 `a\u3164b`,
		"a\u034fb":                 `a\u034fb`,
		"a\U000e0001b":             `a\U000e0001b`,
		"a\xffb\x9b":               `a\xffb\x9b`, // not UTF-8: each byte escaped, never raw (0x9b is an 8-bit CSI)
		"\ufffd":                   "\ufffd",     // the replacement character itself is shown
	} {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}
