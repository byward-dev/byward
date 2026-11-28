package tracing

import (
	"context"
	"sync"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// endWait bounds how long shutdown waits for exports it has ended: an exporter that honours its
// context returns at once.
const endWait = time.Second

// endingExporter is the exporter with exports that shutdown can end (#710). The SDK's
// TracerProvider.Shutdown returns when its context ends, but the batch processor's export goes on
// under the exporter's own timeout and retries, a minute or more against a collector that does not
// answer, so it would outlive the flush the exit budget gives it.
type endingExporter struct {
	sdktrace.SpanExporter
	ctx    context.Context // ended by end
	cancel context.CancelFunc

	mu      sync.Mutex
	ended   bool
	running sync.WaitGroup
}

func newEndingExporter(exp sdktrace.SpanExporter) *endingExporter {
	ctx, cancel := context.WithCancel(context.Background())
	return &endingExporter{SpanExporter: exp, ctx: ctx, cancel: cancel}
}

// ExportSpans exports under ctx until end is called; after end it exports nothing.
func (e *endingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	e.mu.Lock()
	if e.ended {
		e.mu.Unlock()
		return context.Canceled
	}
	e.running.Add(1)
	e.mu.Unlock()
	defer e.running.Done()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(e.ctx, stop)()
	return e.SpanExporter.ExportSpans(ctx, spans)
}

// end ends every export under way and waits for them, up to endWait.
func (e *endingExporter) end() {
	e.mu.Lock()
	e.ended = true
	e.mu.Unlock()
	e.cancel()
	done := make(chan struct{})
	go func() { e.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(endWait):
	}
}

// flushThenEnd flushes through tp within ctx, then ends the exports still under way, so none outlives it.
func flushThenEnd(tp *sdktrace.TracerProvider, exp *endingExporter) func(context.Context) error {
	return func(ctx context.Context) error {
		err := tp.Shutdown(ctx)
		exp.end()
		return err
	}
}
