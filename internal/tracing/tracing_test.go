package tracing

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"
)

const inbound = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func route(*http.Request) string { return "mcp" }

// forwarded runs one request through Middleware and returns the traceparent Inject would send on.
func forwarded(t *testing.T) string {
	t.Helper()
	var out http.Header
	h := Middleware(route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out = r.Header.Clone() // the relay's Rewrite starts from a copy of the inbound headers
		Inject(r.Context(), out)
	}))
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Header.Set("traceparent", inbound)
	h.ServeHTTP(httptest.NewRecorder(), r)
	return out.Get("traceparent")
}

func restoreGlobals(t *testing.T) {
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator())
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {})) // Setup's handler logs to its test's logger
		otel.SetLogger(logr.Discard())                              // and so does its logger
	})
}

func clearOTELEnv(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "OTEL_") {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
}

// ADR-0024 §6: with OTEL_* unset, no telemetry connection can happen (autoexport alone would send
// OTLP to localhost:4318): Setup builds no exporter and leaves the global provider and propagator as
// they were, so nothing exists that could connect.
func TestNoTelemetryConnectionWhenOTELIsUnset(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	tp, prop := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	enabled, shutdown, err := Setup(context.Background(), os.Getenv, "test", slog.New(slog.DiscardHandler))
	if err != nil || enabled {
		t.Fatalf("Setup with OTEL_* unset: enabled=%v err=%v, want off and no error", enabled, err)
	}
	// Propagators may be uncomparable (composites are slices), so compare the headers they write.
	if otel.GetTracerProvider() != tp || !slices.Equal(otel.GetTextMapPropagator().Fields(), prop.Fields()) {
		t.Fatal("Setup with OTEL_* unset replaced the global tracer provider or propagator")
	}
	if got := forwarded(t); got != inbound {
		t.Fatalf("with tracing off the inbound traceparent must pass unchanged, got %q", got)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("the no-op shutdown failed: %v", err)
	}
}

func TestNoneExporterIsOff(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	t.Setenv("OTEL_TRACES_EXPORTER", "none")
	if enabled, _, err := Setup(context.Background(), os.Getenv, "test", slog.New(slog.DiscardHandler)); err != nil || enabled {
		t.Fatalf("OTEL_TRACES_EXPORTER=none: enabled=%v err=%v, want off and no error", enabled, err)
	}
}

func TestTracesContinueTheInboundTraceAndReachTheExporterWithSetupsVersion(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	const version = "9.9.9-setup" // Setup's version, which must reach the exported resource
	var exports atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, err := io.ReadAll(r.Body); err == nil && r.Method == "POST" && r.URL.Path == "/v1/traces" && bytes.Contains(b, []byte(version)) {
			exports.Add(1)
		}
		w.WriteHeader(200)
	}))
	defer collector.Close()
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	enabled, shutdown, err := Setup(context.Background(), os.Getenv, version, slog.New(slog.DiscardHandler))
	if err != nil || !enabled {
		t.Fatalf("Setup: enabled=%v err=%v", enabled, err)
	}
	got := forwarded(t)
	parts := strings.Split(got, "-")
	if len(parts) != 4 || parts[1] != "4bf92f3577b34da6a3ce929d0e0e4736" || parts[2] == "00f067aa0ba902b7" {
		t.Fatalf("injected traceparent %q must continue trace 4bf9… with our own span ID", got)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exports.Load() == 0 {
		t.Fatal("no span with Setup's version reached the configured OTLP endpoint")
	}
}

// Exported spans name byward and its version, on top of the SDK's own attributes.
func TestExportedSpansCarryBywardsNameAndVersion(t *testing.T) {
	clearOTELEnv(t)
	exp := tracetest.NewInMemoryExporter()
	tp, err := provider(exp, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	_, span := tp.Tracer("t").Start(context.Background(), "span")
	span.End()
	if err := tp.ForceFlush(context.Background()); err != nil { // Shutdown would clear the exporter
		t.Fatal(err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	attrs := map[string]string{}
	for _, kv := range spans[0].Resource.Attributes() {
		attrs[string(kv.Key)] = kv.Value.AsString()
	}
	for key, want := range map[string]string{"service.name": "byward", "service.version": "test", "telemetry.sdk.language": "go"} {
		if attrs[key] != want {
			t.Errorf("exported resource %v: %s = %q, want %q", attrs, key, attrs[key], want)
		}
	}
}

// The file variables are the six otlptracehttp and otlptracegrpc read (internal/otlpconfig/envconfig.go,
// v1.47.0): a dependency bump re-reads that file and updates this list. Each client key ClientKeyFiles
// returns is one of them, so the walks over FileVariables reach it (#846).
func TestTheExportersFileVariablesAreTheSixOTLPReadsAndHoldEveryClientKey(t *testing.T) {
	want := []string{
		"OTEL_EXPORTER_OTLP_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
	}
	if got := FileVariables(); !slices.Equal(got, want) {
		t.Fatalf("FileVariables() = %v, want %v", got, want)
	}
	keys := ClientKeyFiles(func(k string) (string, bool) {
		if k == "OTEL_TRACES_EXPORTER" {
			return "otlp", true
		}
		return "/run/secrets/" + k, true
	})
	if len(keys) != 2 {
		t.Fatalf("ClientKeyFiles = %v, want both client key variables", keys)
	}
	for _, k := range keys {
		if !slices.Contains(want, k.Variable) || k.Path != "/run/secrets/"+k.Variable {
			t.Errorf("client key %+v is not one of the file variables, at the path its variable gives", k)
		}
	}
}

// ClientKeyFiles gives a key as the OTLP exporter reads it: trimmed, a blank one unset, and none for an
// exporter that reads no key (#846).
func TestAClientKeyIsTheFileTheOTLPExporterReads(t *testing.T) {
	for _, tc := range []struct {
		name, exporter, key string
		want                []KeyFile
	}{
		{"the OTLP exporter", "otlp", "/run/secrets/k", []KeyFile{{"OTEL_EXPORTER_OTLP_CLIENT_KEY", "/run/secrets/k"}}},
		{"spaces around the path", "otlp", " /run/secrets/k\t", []KeyFile{{"OTEL_EXPORTER_OTLP_CLIENT_KEY", "/run/secrets/k"}}},
		{"a blank path", "otlp", "  ", nil},
		{"tracing off", "", "/run/secrets/k", nil},
		{"the none exporter", "none", "/run/secrets/k", nil},
		{"the console exporter", "console", "/run/secrets/k", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"OTEL_TRACES_EXPORTER": tc.exporter, "OTEL_EXPORTER_OTLP_CLIENT_KEY": tc.key}
			got := ClientKeyFiles(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ClientKeyFiles = %v, want %v", got, tc.want)
			}
		})
	}
}

// FileVariables and ClientKeyFiles were read off otlptracehttp's and otlptracegrpc's v1.47.0 and
// autoexport's v0.72.0: a bump fails here until someone re-reads their envconfig.go and spans.go,
// updates both and this pin (#846).
func TestTheOTLPVariablesWereReadOffTheModuleVersionsInGoMod(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0",
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp v1.47.0",
		"go.opentelemetry.io/contrib/exporters/autoexport v0.72.0",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("go.mod does not require %s: re-read the variables FileVariables and ClientKeyFiles list, then update this pin", want)
		}
	}
}
