package gateway

import (
	"fmt"
	"mime"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/byward-dev/byward/internal/mcpstream"
)

// typed is g, each answer it writes held to the rule that dismissed CodeQL's reflected-xss alerts on
// clientWriter (#1236): a body is JSON, an event stream, or plain text no browser may sniff, so none is
// ever read as HTML (#1260). This package's request helpers send through it (postMeta, legacyPostID,
// guarded, sdkServer), so whatever path a test or a fuzz seed takes is checked. A body that breaks the
// rule panics where it is written: the helpers have no testing.T, and the stack names the writer.
func typed(g http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ServeHTTP(&typedWriter{ResponseWriter: w}, r)
	})
}

type typedWriter struct {
	http.ResponseWriter
	sent http.Header // as WriteHeader or the first Write sent it: a type set later reaches no client
}

func (w *typedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *typedWriter) WriteHeader(status int) {
	w.send()
	w.ResponseWriter.WriteHeader(status)
}

func (w *typedWriter) Write(b []byte) (int, error) {
	w.send()
	if fault := typeFault(w.sent); fault != "" && len(b) > 0 {
		panic(fmt.Sprintf("the gateway wrote %.80q with %s", b, fault))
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
		{"no body", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }, false},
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
			defer func() {
				if p := recover(); (p != nil) != c.refused {
					t.Errorf("panic %v, want one: %v", p, c.refused)
				}
			}()
			typed(http.HandlerFunc(c.answer)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil))
		})
	}
}
