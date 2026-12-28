package gateway

import (
	"fmt"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpstream"
)

// untyped are the bodies the gateway wrote without one of its types, for TestMain.
var untyped struct {
	mu     sync.Mutex
	faults []string
}

// TestMain fails the run for a body written without one of the gateway's types whose panic net/http
// recovered, in a test that did not look at the answer (typed).
func TestMain(m *testing.M) {
	code := m.Run()
	untyped.mu.Lock()
	defer untyped.mu.Unlock()
	for _, f := range untyped.faults {
		code = max(code, 1)
		fmt.Println("FAIL:", f)
	}
	os.Exit(code)
}

// typed is g, each answer it writes held to the rule that dismissed CodeQL's reflected-xss alerts on
// clientWriter (#1236): a body is JSON, an event stream, or plain text no browser may sniff, so none is
// ever read as HTML (#1260). This package's request helpers send through it (postMeta, legacyPostID,
// guarded, sdkServer), so an answer any test or fuzz seed gets through them is checked. A body that breaks the
// rule panics where it is written: the helpers have no testing.T, and the stack names the writer. It
// fails the run too (TestMain), since a server recovers the panic.
func typed(g http.Handler) http.Handler {
	return typedOr(g, func(fault string) {
		untyped.mu.Lock()
		untyped.faults = append(untyped.faults, fault)
		untyped.mu.Unlock()
		panic(fault)
	})
}

// typedOr is typed, with what is done about a fault.
func typedOr(g http.Handler, report func(fault string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ServeHTTP(&typedWriter{ResponseWriter: w, report: report}, r)
	})
}

// typedWriter is one answer's writer. sent needs no lock: one goroutine writes an answer, or, on a
// 2025-11-25 client's stream, one at a time (clientStream.mu).
type typedWriter struct {
	http.ResponseWriter
	report func(fault string)
	sent   http.Header // as WriteHeader or the first Write sent it: a type set later reaches no client
}

func (w *typedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *typedWriter) WriteHeader(status int) {
	w.send()
	w.ResponseWriter.WriteHeader(status)
}

func (w *typedWriter) Write(b []byte) (int, error) {
	w.send()
	if fault := typeFault(w.sent); fault != "" && len(b) > 0 {
		w.report(fmt.Sprintf("the gateway wrote %.80q with %s", b, fault))
	}
	return w.ResponseWriter.Write(b)
}

func (w *typedWriter) send() {
	if w.sent == nil {
		w.sent = w.Header().Clone()
	}
}

// typeFault is why a body under the header h could be read as another type than the gateway's own, or "".
func typeFault(h http.Header) string {
	ctype := h.Get("Content-Type")
	switch mt, _, _ := mime.ParseMediaType(ctype); mt {
	case "application/json", "text/event-stream":
		return ""
	case "text/plain": // http.Error's
		if h.Get("X-Content-Type-Options") == "nosniff" {
			return ""
		}
		return "the type text/plain without nosniff"
	case "":
		return "no Content-Type"
	}
	return fmt.Sprintf("the type %q, not JSON, an event stream or plain text", ctype)
}

// The check every request helper sends through refuses a body without one of the gateway's types as
// it was sent, and passes each way the gateway answers.
func TestAGatewayAnswerIsRefusedWithoutOneOfItsTypes(t *testing.T) {
	body := []byte("<p>x")
	for _, c := range []struct {
		name    string
		answer  func(w http.ResponseWriter, r *http.Request)
		refused bool
	}{
		{"JSON", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, body) }, false},
		{"an event stream", func(w http.ResponseWriter, r *http.Request) { _ = mcpstream.Start(r.Context(), w).Write(body) }, false},
		{"an HTTP error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusNotFound) }, false},
		{"no body", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write(nil)
		}, false},
		{"a type and no status", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}, false},
		{"no type", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }, true},
		{"no type, after its status", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(body)
		}, true},
		{"a type set after its status", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}, true},
		{"HTML", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(body)
		}, true},
		{"plain text a browser may sniff", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(body)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var faults []string
			h := typedOr(http.HandlerFunc(c.answer), func(fault string) { faults = append(faults, fault) })
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
			if (len(faults) > 0) != c.refused {
				t.Errorf("faults %q, want one: %v", faults, c.refused)
			}
		})
	}
}

// Refusals a client can cause that no other test here sends through the check, but for a fuzz seed.
func TestTheGatewaysRarerRefusalsAreTyped(t *testing.T) {
	for _, c := range []struct {
		name string
		send func(g http.Handler) *httptest.ResponseRecorder
		code int
		want string
	}{
		{"a body too large", func(g http.Handler) *httptest.ResponseRecorder {
			return postID(g, caller("s"), "ping", "", func(r *http.Request) { r.Body = http.MaxBytesReader(nil, r.Body, 1) })
		}, http.StatusRequestEntityTooLarge, "request body too large"},
		{"a call without a name", func(g http.Handler) *httptest.ResponseRecorder {
			return postID(g, caller("s"), "tools/call", `"arguments":{}`, func(r *http.Request) { r.Header.Del("Mcp-Name") })
		}, http.StatusOK, "a tool name is required"},
		{"an initialize whose params are no object", func(g http.Handler) *httptest.ResponseRecorder {
			return legacyPost(g, "s", "", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":[]}`)
		}, http.StatusOK, "Invalid params"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, _ := legacyGateway(t, legacyRing(t), time.Now)
			if w := c.send(g); w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
				t.Errorf("%d %q, want %d with %q", w.Code, w.Body, c.code, c.want)
			}
		})
	}
}
