package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/mcpheader"
)

// sentinel is v in the Base64 form a client sends.
var sentinel = mcpheader.Encode

func TestMCPNameIsTheDecodedNameOrAURIWithoutWhatCanHoldASecret(t *testing.T) {
	for name, tc := range map[string]struct{ method, header, want string }{
		"a tool":                             {"tools/call", "search", "search"},
		"a tool in the Base64 form":          {"tools/call", sentinel("météo"), "météo"},
		"a prompt":                           {"prompts/get", "summarise", "summarise"},
		"no header":                          {"tools/call", "", ""},
		"no resource":                        {"resources/read", "", ""},
		"a sentinel that does not decode":    {"tools/call", "=?base64?!!?=", ""},
		"a sentinel without its end":         {"prompts/get", "=?base64?c2VhcmNo", ""},
		"a resource URL":                     {"resources/read", "https://files.example/r/a.csv", "https://files.example/r/a.csv"},
		"a resource's user, query, fragment": {"resources/read", "https://ann:pw@files.example/r/a.csv?sig=x#p", "https://files.example/r/a.csv"},
		"a resource's path parameters":       {"resources/read", "https://files.example/r;jsessionid=x/a", "https://files.example/r"},
		"a file resource":                    {"resources/read", "file:///srv/data/report.csv", "file:///srv/data/report.csv"},
		"a resource in the Base64 form":      {"resources/read", sentinel("file:///srv/données.csv"), "file:///srv/donn%C3%A9es.csv"},
		"a resource with no scheme":          {"resources/read", "report.csv", ""},
		"an opaque resource":                 {"resources/read", "urn:isbn:0451450523", ""},
		"a resource URI that does not parse": {"resources/read", "https://files.example/%zz", ""},
		"a method that names nothing":        {"tools/list", "search", ""},
		"no method":                          {"", "search", ""},
		"a method in another case":           {"Tools/Call", "search", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := MCPName(tc.method, tc.header); got != tc.want {
				t.Fatalf("MCPName(%q, %q) = %q, want %q", tc.method, tc.header, got, tc.want)
			}
		})
	}
}

// mcp_name is client-supplied text, shown through the proxy's logger: a secret-shaped one redacted,
// one with a character that is not printable escaped (#690, #657). A resource URI is judged decoded,
// as the request line's path is: escaping, which its shown path has, would hide a Bearer credential's
// space from the redaction (#773). A harmless one over the logger's limits is redacted too (#1306).
func TestARecordShowsASecretShapedNameRedactedAndAnInvisibleOneEscaped(t *testing.T) {
	for name, tc := range map[string]struct{ method, header, want, notIn string }{
		"a Bearer credential":                     {"tools/call", sentinel("Bearer abc.def"), "[REDACTED]", "abc.def"},
		"a JWT":                                   {"tools/call", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "[REDACTED]", "eyJ"},
		"a GitHub token":                          {"tools/call", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB", "[REDACTED]", "ghp_"},
		"a right-to-left mark":                    {"tools/call", sentinel("search\u202etxt.exe"), "search\u202etxt.exe", "search\u202e"},
		"a line break":                            {"tools/call", sentinel("search\nlevel=ERROR"), "search\nlevel=ERROR", "search\n"},
		"a plain name, as given":                  {"tools/call", "search", "search", ""},
		"a Bearer credential in a resource path":  {"resources/read", sentinel("https://files.example/Bearer abcdef"), "[REDACTED]", "abcdef"},
		"a Bearer credential, escaped, in a path": {"resources/read", "https://files.example/Bearer%20abcdef", "[REDACTED]", "abcdef"},
		"a resource's password, dropped":          {"resources/read", "https://ann:pw@files.example/r", "https://files.example/r", ":pw"},
		"a resource path of 65 escaped commas":    {"resources/read", "https://files.example/" + strings.Repeat("%2C", 65), "[REDACTED]", "%2C"},
		"a long resource path within the limit":   {"resources/read", "https://files.example/" + strings.Repeat("a", 1500) + "%20b", "https://files.example/" + strings.Repeat("a", 1500) + "%20b", ""},
		"a resource path over the limit as shown": {"resources/read", "https://files.example/" + strings.Repeat("%20", 700), "[REDACTED]", "%20"},
		"a plain resource path, shown escaped":    {"resources/read", sentinel("https://files.example/r a"), "https://files.example/r%20a", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l, buf, _ := stoppedClockLog(nil)
			l.Record(from("192.0.2.7:1"), Event{Name: MCPRequestHandled, Outcome: Success, MCPMethod: tc.method, MCPName: MCPName(tc.method, tc.header), Status: 200})
			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatal(err)
			}
			if rec["mcp_name"] != tc.want || tc.notIn != "" && strings.Contains(buf.String(), tc.notIn) {
				t.Fatalf("mcp_name %q, want %q, with no %q in the line: %s", rec["mcp_name"], tc.want, tc.notIn, buf)
			}
		})
	}
}

// mcp_tool, a gateway's unprefixed tool name, is client-supplied text as mcp_name is: the logger
// redacts a secret-shaped one and escapes one that is not printable (ADR-0036 §15, invariant 2).
func TestAGatewayRecordsUnprefixedToolNameIsRedactedAndEscapedAsMcpNameIs(t *testing.T) {
	for name, tc := range map[string]struct{ tool, want, notIn string }{
		"a Bearer credential": {"Bearer abc.def", "[REDACTED]", "abc.def"},
		"a GitHub token":      {"ghp_0123456789abcdefghijklmnopqrstuvwxyzAB", "[REDACTED]", "ghp_"},
		"a line break":        {"search\nlevel=ERROR", "search\nlevel=ERROR", "search\n"},
		"a plain name, as is": {"forecast", "forecast", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l, buf, _ := stoppedClockLog(nil)
			l.Record(from("192.0.2.7:1"), Event{Name: MCPRequestHandled, Outcome: Success, MCPMethod: "tools/call", Upstream: "weather", MCPTool: tc.tool, Status: 200})
			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatal(err)
			}
			if rec["mcp_tool"] != tc.want || rec["upstream"] != "weather" || tc.notIn != "" && strings.Contains(buf.String(), tc.notIn) {
				t.Fatalf("mcp_tool %q, upstream %q; want %q, with no %q in the line: %s", rec["mcp_tool"], rec["upstream"], tc.want, tc.notIn, buf)
			}
		})
	}
}
