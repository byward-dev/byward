package logging

import (
	stdlog "log"
	"log/slog"
	"strings"
)

// TakeStandardLog makes log receive what Go's own packages write to the standard logger, each line a
// warning, until restore. net/http writes there what no error log of byward's sees: a server that
// sends bytes on an idle connection gets them quoted, whether an upstream or an IdP (#1304).
func TakeStandardLog(log *slog.Logger) (restore func()) {
	w, flags, prefix := stdlog.Writer(), stdlog.Flags(), stdlog.Prefix()
	stdlog.SetFlags(0)
	stdlog.SetPrefix("")
	stdlog.SetOutput(standardLog{log})
	return func() { stdlog.SetOutput(w); stdlog.SetFlags(flags); stdlog.SetPrefix(prefix) }
}

// standardLog logs each line without what it quotes: from the first quotation mark on, it is cut.
type standardLog struct{ log *slog.Logger }

func (l standardLog) Write(p []byte) (int, error) {
	said, _, quotes := strings.Cut(strings.TrimSpace(string(p)), `"`)
	if quotes {
		said += "… (not shown: it quotes what was received)"
	}
	l.log.Warn("Go's standard library logged a warning", "reason", said)
	return len(p), nil
}
