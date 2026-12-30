package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

// loggedAs is value as a line shows it under key.
func loggedAs(t *testing.T, key, value string) string {
	t.Helper()
	var buf bytes.Buffer
	New(&buf, "json").Info("x", slog.String(key, value))
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	s, _ := rec[key].(string)
	return s
}

// A value a client or an upstream chooses is read up to its key's limit, a secret at its very end
// found, and is redacted when it is one byte longer (#1306).
func TestAValueAClientChoosesIsReadUpToItsKeysLimit(t *testing.T) {
	for key, most := range map[string]int{
		"method": 128, "mcp_method": 128, "host": 512, "origin": 512, "path": 1024,
		"mcp_name": 2048, "mcp_tool": 2048, "mcp_prompt": 2048, "mcp_resource": 2048,
	} {
		t.Run(key, func(t *testing.T) {
			if v := strings.Repeat("x", most); loggedAs(t, key, v) != v {
				t.Errorf("a harmless value of %d bytes is not shown", most)
			}
			if got := loggedAs(t, key, strings.Repeat("x", most+1)); got != "[REDACTED]" {
				t.Errorf("a value of %d bytes is shown, want it redacted", most+1)
			}
			tok := " " + fakeToken("ghp_")
			if got := loggedAs(t, key, strings.Repeat("x", most-len(tok))+tok); got != "[REDACTED]" {
				t.Error("a token at the end of a value at the limit is shown")
			}
		})
	}
}

// What makes a value cost more than its length says is limited too: its parts, each read on its own,
// and what quoting adds to one that is not printable.
func TestAPathIsLimitedByItsPartsAndByItsQuotedForm(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		shown      bool
	}{
		{"64 commas", "/" + strings.Repeat("a,", 64), true},
		{"65 commas", "/" + strings.Repeat("a,", 65), false},
		{"1,024 bytes quoted", "/" + strings.Repeat("\x01", 255) + "a", true}, // two quotes, and four bytes for each \x01
		{"1,025 bytes quoted", "/" + strings.Repeat("\x01", 255) + "aa", false},
	} {
		if got := loggedAs(t, "path", tc.path); (got != "[REDACTED]") != tc.shown {
			t.Errorf("%s: shown as %q, want shown %v", tc.name, got, tc.shown)
		}
	}
}

// An upstream's stderr line and an error keep the general limit: an operator needs them whole.
func TestALongStderrLineOrErrorIsStillShown(t *testing.T) {
	v := strings.Repeat("x,", 4<<10)
	for _, key := range []string{"line", "error"} {
		if loggedAs(t, key, v) != v {
			t.Errorf("%s: a harmless value of 8 KiB is not shown", key)
		}
	}
}

// The work for one value has a fixed most, counted in allocations and not in time: none over a
// limit, whatever the length, and few within them for the shapes that cost the most.
func TestTheWorkForOnePathHasAFixedMost(t *testing.T) {
	for name, path := range map[string]string{
		"commas": strings.Repeat(",", 8<<10), "JSON": "[" + strings.Repeat(`"",`, 2700) + `""]`, "not printable": strings.Repeat("\x01", 8<<10),
	} {
		if n := testing.AllocsPerRun(10, func() { HiddenAs("path", path) }); n != 0 {
			t.Errorf("%s: %.0f allocations for a path over the limit, want it unread", name, n)
		}
	}
	for name, path := range map[string]string{
		"64 escaped entries": strings.Repeat(`\n,`, 64) + strings.Repeat(`\n`, 416),
		"64 JSON strings":    "[" + strings.Repeat(`"a\nb\\nccccccc",`, 60) + `""]`,
		"nested JSON":        strings.Repeat(`{"":`, 200) + "0" + strings.Repeat("}", 200),
	} {
		if HiddenAs("path", path) {
			t.Errorf("%s: redacted, want it read", name)
		}
		if n := testing.AllocsPerRun(10, func() { HiddenAs("path", path) }); n > 5000 { // 3,173 at most measured; 8 KiB of such entries took up to 73,803
			t.Errorf("%s: %.0f allocations, want at most 5000", name, n)
		}
	}
}
