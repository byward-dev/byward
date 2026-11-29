package tracing

import (
	"context"
	"sync"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// endReserve is the end of the shutdown's deadline kept for ending the exports still under way, so
// the wait for them fits inside it (#710: the flush has FlushReserve, inside ShutdownTimeout).
// endWait bounds that wait when the shutdown has no deadline. An exporter that honours its context
// returns at once.
const (
	endReserve = 250 * time.Millisecond
	endWait    = time.Second
)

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

// end ends every export under way and waits for them, until ctx ends, or up to endWait if it has
// no deadline.
func (e *endingExporter) end(ctx context.Context) {
	e.mu.Lock()
	e.ended = true
	e.mu.Unlock()
	e.cancel()
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, endWait)
		defer cancel()
	}
	done := make(chan struct{})
	go func() { e.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// flushThenEnd flushes through tp until endReserve before ctx's deadline, then ends the exports
// still under way and waits for them within what is left, so none outlives ctx and the whole
// shutdown fits inside it.
func flushThenEnd(tp *sdktrace.TracerProvider, exp *endingExporter) func(context.Context) error {
	return func(ctx context.Context) error {
		flushCtx := ctx
		if d, ok := ctx.Deadline(); ok {
			var cancel context.CancelFunc
			flushCtx, cancel = context.WithDeadline(ctx, d.Add(-endReserve))
			defer cancel()
		}
		err := tp.Shutdown(flushCtx)
		exp.end(ctx)
		return err
	}
}
