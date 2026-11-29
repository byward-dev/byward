package tracing

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/silentport"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// exporting reports whether a goroutine is inside the OTLP exporter's upload.
func exporting() bool {
	buf := make([]byte, 1<<20)
	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "otlptracehttp.(*client).UploadTraces")
}

// A shutdown whose flush runs out ends the export still under way, so no exporter goroutine
// outlives it (#710): against a collector that never answers, the SDK's export would otherwise
// go on for a minute or more under the exporter's own timeout and retries, past the proxy's exit.
func TestAShutdownThatRunsOutLeavesNoExportRunning(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+silentport.Addr(t))
	enabled, shutdown, err := Setup(context.Background(), os.Getenv, "test", slog.New(slog.DiscardHandler))
	if err != nil || !enabled {
		t.Fatalf("Setup: enabled=%v err=%v", enabled, err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "span")
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = shutdown(ctx) // the flush runs out: the collector never answers
	if exporting() {  // shutdown waited for the export it ended: none is left the moment it returns
		t.Fatal("an OTLP export still runs after the shutdown returned")
	}
}

// stuckExporter is an exporter whose export ignores its context: it returns only when released.
type stuckExporter struct {
	sdktrace.SpanExporter
	in      chan struct{}
	release chan struct{}
}

func (s *stuckExporter) ExportSpans(context.Context, []sdktrace.ReadOnlySpan) error {
	select {
	case s.in <- struct{}{}:
	default:
	}
	<-s.release
	return nil
}

func (s *stuckExporter) Shutdown(context.Context) error { return nil }

// The whole shutdown fits inside its deadline, the wait for exports it ends included (#710: the
// flush has FlushReserve, inside ShutdownTimeout): even an export that ignores its context holds the
// shutdown only until the deadline, never a wait added after it.
func TestTheShutdownFitsInsideItsDeadlineWithAStuckExport(t *testing.T) {
	stuck := &stuckExporter{in: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(stuck.release) })
	ending := newEndingExporter(stuck)
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(ending))
	_, span := tp.Tracer("test").Start(context.Background(), "span")
	span.End()
	const budget = 400 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	_ = flushThenEnd(tp, ending)(ctx)
	select {
	case <-stuck.in:
	default:
		t.Fatal("the export never started, so this test proves nothing")
	}
	if took := time.Since(start); took > budget+100*time.Millisecond {
		t.Errorf("shutdown took %s with a stuck export, want within its deadline %s", took, budget)
	}
}
