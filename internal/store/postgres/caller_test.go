package postgres

import "testing"

// An event's caller is held with each NUL as \0 and each \ as \\, so PostgreSQL's text takes the
// gateway's caller key and gives it back whole; a caller with neither is held as it is, as rows
// written without the escape are read.
func TestAnEventsCallerIsEscapedForPostgreSQLAndReadBackWhole(t *testing.T) {
	for _, c := range []struct{ caller, held string }{
		{"", ""},
		{"tid:alice", "tid:alice"},
		{"user\x00tid:alice", `user\0tid:alice`},
		{`a\b`, `a\\b`},
		{`a\0b`, `a\\0b`},
		{"\x00\\\x00", `\0\\\0`},
		{`trailing\`, `trailing\\`},
	} {
		held := storedCaller(c.caller)
		if held != c.held {
			t.Errorf("storedCaller(%q) = %q, want %q", c.caller, held, c.held)
		}
		if got, err := callerStored(held); err != nil || got != c.caller {
			t.Errorf("callerStored(%q) = %q, %v; want %q", held, got, err, c.caller)
		}
	}
	for _, held := range []string{`a\b`, `trailing\`, `\x`} {
		if got, err := callerStored(held); err == nil {
			t.Errorf("callerStored(%q) = %q, want an error: storedCaller never writes it", held, got)
		}
	}
}
