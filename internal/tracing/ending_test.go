package tracing

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/silentport"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// exporting reports whether a goroutine is inside the OTLP exporter's upload, or in a dial it
// started (the frame CI saw race). The names are otlptracehttp v1.47.0's and net/http's: a rename
// would make the leak test pass without looking, so its positive check runs first.
func exporting() bool {
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	return strings.Contains(stacks, "otlptracehttp.(*client).UploadTraces") || strings.Contains(stacks, "net/http.(*Transport).dialConnFor")
}

// A shutdown whose flush runs out ends the export still under way, so no exporter goroutine
// outlives it (#710): against a collector that never answers, the SDK's export would otherwise
// go on for a minute or more under the exporter's own timeout and retries, past the proxy's exit.
func TestAShutdownThatRunsOutLeavesNoExportRunning(t *testing.T) {
	clearOTELEnv(t)
	restoreGlobals(t)
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+silentport.Addr(t))
	t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "50") // ms: the batch exports soon after the span ends
	enabled, shutdown, err := Setup(context.Background(), os.Getenv, "test", slog.New(slog.DiscardHandler))
	if err != nil || !enabled {
		t.Fatalf("Setup: enabled=%v err=%v", enabled, err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "span")
	span.End()
	// The batch timer's export, under the SDK's own context (the one CI saw outlive its test), starts
	// within the 50 ms schedule delay; the collector never answers it.
	for deadline := time.Now().Add(2 * time.Second); !exporting(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no OTLP export is under way before the shutdown, so this test proves nothing")
		}
	}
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

// slowEndExporter's export honours its context, but takes 50 ms to unwind once it ends.
type slowEndExporter struct {
	sdktrace.SpanExporter
	returned atomic.Bool
}

func (s *slowEndExporter) ExportSpans(ctx context.Context, _ []sdktrace.ReadOnlySpan) error {
	<-ctx.Done()
	time.Sleep(50 * time.Millisecond)
	s.returned.Store(true)
	return ctx.Err()
}

func (s *slowEndExporter) Shutdown(context.Context) error { return nil }

// The shutdown waits for the exports it ends: an export that takes a moment to unwind has returned
// by the time the shutdown does, so it cannot dial on into whatever runs next (the CI race, #710).
func TestTheShutdownWaitsForTheExportsItEnds(t *testing.T) {
	slow := &slowEndExporter{}
	ending := newEndingExporter(slow)
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(ending))
	_, span := tp.Tracer("test").Start(context.Background(), "span")
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_ = flushThenEnd(tp, ending)(ctx)
	if !slow.returned.Load() {
		t.Fatal("the shutdown returned before the export it ended had")
	}
}
