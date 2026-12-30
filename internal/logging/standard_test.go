package logging

import (
	"bytes"
	stdlog "log"
	"strings"
	"testing"
)

// What Go's packages write to the standard logger is a warning of the proxy's log, up to the first
// thing it quotes, until restored; the redaction covers the rest as any line's (#1304).
func TestTheStandardLoggerWritesToTheLogWithoutWhatItQuotes(t *testing.T) {
	var before, logs bytes.Buffer
	w, flags, prefix := stdlog.Writer(), stdlog.Flags(), stdlog.Prefix()
	stdlog.SetOutput(&before)
	stdlog.SetFlags(stdlog.Lshortfile | stdlog.Lmsgprefix)
	stdlog.SetPrefix("p: ")
	t.Cleanup(func() { stdlog.SetOutput(w); stdlog.SetFlags(flags); stdlog.SetPrefix(prefix) })
	restore := TakeStandardLog(New(&logs, "json"))
	stdlog.Printf("starting with %q; err=%v", "SECRET", "x")
	stdlog.Print("quotes nothing")
	stdlog.Print("Bearer SECRET")
	restore()
	stdlog.Print("after")
	var said []string
	for line := range strings.Lines(logs.String()) {
		_, reason, _ := strings.Cut(line, `"level":"WARN","msg":"Go's standard library logged a warning","reason":`)
		said = append(said, strings.TrimSpace(reason))
	}
	want := `"starting with … (not shown: it quotes what was received)"}|"quotes nothing"}|"[REDACTED]"}`
	if got := strings.Join(said, "|"); got != want || !strings.HasSuffix(before.String(), "p: after\n") || !strings.HasPrefix(before.String(), "standard_test.go:") || strings.Count(before.String(), "\n") != 1 {
		t.Errorf("logged %s, and to the logger before it %q; want %s and only the line after the restore, written as before", got, before.String(), want)
	}
}
