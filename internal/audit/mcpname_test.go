package audit

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func sentinel(s string) string {
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

func TestMCPNameIsTheDecodedNameOrAURIWithoutWhatCanHoldASecret(t *testing.T) {
	for name, tc := range map[string]struct{ method, header, want string }{
		"a tool":                             {"tools/call", "search", "search"},
		"a tool in the Base64 form":          {"tools/call", sentinel("météo"), "météo"},
		"a prompt":                           {"prompts/get", "summarise", "summarise"},
		"no header":                          {"tools/call", "", ""},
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

// mcp_name is client-supplied text: the record shows a secret-shaped one redacted and one with a
// character that is not printable escaped, through the proxy's logger (#690, #657).
func TestARecordShowsASecretShapedNameRedactedAndAnInvisibleOneEscaped(t *testing.T) {
	for name, tc := range map[string]struct{ header, want, notIn string }{
		"a Bearer credential":    {sentinel("Bearer abc.def"), "[REDACTED]", "abc.def"},
		"a JWT":                  {"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "[REDACTED]", "eyJ"},
		"a GitHub token":         {"ghp_0123456789abcdefghijklmnopqrstuvwxyzAB", "[REDACTED]", "ghp_"},
		"a right-to-left mark":   {sentinel("search\u202etxt.exe"), "search\u202etxt.exe", "search\u202e"},
		"a line break":           {sentinel("search\nlevel=ERROR"), "search\nlevel=ERROR", "search\n"},
		"a plain name, as given": {"search", "search", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l, buf, _ := stoppedClockLog(nil)
			l.Record(from("192.0.2.7:1"), Event{Name: MCPRequestHandled, Outcome: Success, MCPMethod: "tools/call", MCPName: MCPName("tools/call", tc.header), Status: 200})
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

// A resource URI is judged decoded, as the request line's path is: escaping, which the shown path
// has, would hide a Bearer credential's space from the redaction (#773).
func TestARecordRedactsAResourceURIWhosePathIsASecretOnceDecoded(t *testing.T) {
	for name, tc := range map[string]struct{ header, want, notIn string }{
		"a Bearer credential in the path":    {sentinel("https://files.example/Bearer abcdef"), "[REDACTED]", "abcdef"},
		"a Bearer credential, escaped":       {"https://files.example/Bearer%20abcdef", "[REDACTED]", "abcdef"},
		"a password in the user information": {"https://ann:pw@files.example/r", "https://files.example/r", ":pw"},
		"a plain path, shown escaped":        {sentinel("https://files.example/r a"), "https://files.example/r%20a", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l, buf, _ := stoppedClockLog(nil)
			l.Record(from("192.0.2.7:1"), Event{Name: MCPRequestHandled, Outcome: Success, MCPMethod: "resources/read", MCPName: MCPName("resources/read", tc.header), Status: 200})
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
