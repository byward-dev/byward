package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/logging"
)

// The wired server's request line shows a request's path and methods up to a fixed length, and a
// longer one redacted, unread, so a request refused before any authentication or rate limit costs
// little whatever it holds (#1306).
func TestTheRequestLineReadsOnlyShortPathsAndMethods(t *testing.T) {
	var log bytes.Buffer
	srv, err := New(context.Background(), loadConfig(t, "https://m.example/mcp"), logging.New(&log, "json"))
	if err != nil {
		t.Fatal(err)
	}
	const redacted = "[REDACTED]"
	short, long := "/"+strings.Repeat("a", 1023), "/"+strings.Repeat("a", 1024)
	for _, tc := range []struct{ name, method, path, mcpMethod, wantMethod, wantPath, wantMCP string }{
		{"ordinary", "POST", "/mcp", "tools/call", "POST", "/mcp", "tools/call"},
		{"at the limits", strings.Repeat("M", 128), short, strings.Repeat("m", 128), strings.Repeat("M", 128), short, strings.Repeat("m", 128)},
		{"over the limits", strings.Repeat("M", 129), long, strings.Repeat("m", 129), redacted, redacted, redacted},
		{"many parts", "GET", "/" + strings.Repeat(",", 65), strings.Repeat(",", 65), "GET", redacted, redacted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log.Reset()
			r := httptest.NewRequest(http.MethodGet, "https://unknown.example"+tc.path, nil)
			r.Method = tc.method
			r.Header.Set("Mcp-Method", tc.mcpMethod)
			w := httptest.NewRecorder()
			srv.Public.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusMisdirectedRequest {
				t.Fatalf("status %d, want 421: the request must be refused by its Host", w.Code)
			}
			lines := requestLines(t, log.String())
			if len(lines) != 1 {
				t.Fatalf("%d request lines, want 1: %s", len(lines), &log)
			}
			if l := lines[0]; l["method"] != tc.wantMethod || l["path"] != tc.wantPath || l["mcp_method"] != tc.wantMCP {
				t.Errorf("method %q, path %q, mcp_method %q; want %q, %q, %q", l["method"], l["path"], l["mcp_method"], tc.wantMethod, tc.wantPath, tc.wantMCP)
			}
		})
	}
}
