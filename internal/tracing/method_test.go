package tracing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// A server span names a method of RFC 9110, PATCH or QUERY as it is, in its name and http.request.method.
// Any other method, which a client can make hold a secret (#828), is _OTHER and the span is named
// HTTP, as OpenTelemetry's HTTP semantic conventions require; the method is in no attribute.
func TestASpanNamesOnlyAKnownMethodAndAnyOtherIsOther(t *testing.T) {
	restoreGlobals(t)
	clearOTELEnv(t)
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	otel.SetTracerProvider(tp)
	for _, tc := range []struct{ method, name, attr string }{
		{"GET", "GET /mcp", "GET"}, {"HEAD", "HEAD /mcp", "HEAD"}, {"POST", "POST /mcp", "POST"},
		{"PUT", "PUT /mcp", "PUT"}, {"DELETE", "DELETE /mcp", "DELETE"}, {"CONNECT", "CONNECT /mcp", "CONNECT"},
		{"OPTIONS", "OPTIONS /mcp", "OPTIONS"}, {"TRACE", "TRACE /mcp", "TRACE"}, {"PATCH", "PATCH /mcp", "PATCH"},
		{"get", "HTTP /mcp", "_OTHER"},      // methods are case-sensitive
		{"QUERY", "QUERY /mcp", "QUERY"},    // the conventions' too, from an IETF draft
		{"PROPFIND", "HTTP /mcp", "_OTHER"}, // WebDAV's
		{"byw_at_Q7Q7Q7Q7", "HTTP /mcp", "_OTHER"},
	} {
		exp.Reset()
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		r.Method = tc.method
		Middleware(func(*http.Request) string { return "/mcp" }, writes(http.StatusOK)).ServeHTTP(httptest.NewRecorder(), r)
		spans := exp.GetSpans()
		if len(spans) != 1 {
			t.Fatalf("%s: %d spans, want 1", tc.method, len(spans))
		}
		attrs := map[string]string{}
		for _, kv := range spans[0].Attributes {
			attrs[string(kv.Key)] = kv.Value.String()
		}
		if spans[0].Name != tc.name || attrs["http.request.method"] != tc.attr {
			t.Errorf("%s: span %q with http.request.method %q, want %q and %q", tc.method, spans[0].Name, attrs["http.request.method"], tc.name, tc.attr)
		}
		if tc.attr == "_OTHER" {
			for k, v := range attrs {
				if strings.Contains(v, tc.method) {
					t.Errorf("%s: attribute %s holds the method", tc.method, k)
				}
			}
		}
	}
}
