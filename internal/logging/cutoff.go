package logging

import (
	"cmp"
	"context"
	"net/http"
	"sync"

	"github.com/byward-dev/byward/internal/shutdown"
)

// CutOff is why a response was cut off after its headers were sent (#533). Its request records the
// status it sent, with the cause as error_type: on the request line, on
// byward_http_request_duration_seconds and on the server span. It is empty for a response that was
// not cut off.
type CutOff string

const (
	// ClientClosed is a response whose MCP client went away.
	ClientClosed CutOff = "client_closed"
	// ShutDown is a response the proxy's shutdown ended.
	ShutDown CutOff = "shutdown"
	// UpstreamAborted is a response whose upstream broke off its body (#387).
	UpstreamAborted CutOff = "upstream_aborted"
)

// ending holds a request's CutOff, set once, so every wrapper that records the request records the
// same cause, even when the request ends between their records. Its lock lets requests that share it
// end at once, as handlers that serve one request with several goroutines can (ADR-0036 §17, P5-3).
type ending struct {
	mu  sync.Mutex
	cut CutOff
}

// settle sets the CutOff, once: to what ended ctx, else to otherwise. It returns the CutOff set.
func (e *ending) settle(ctx context.Context, otherwise CutOff) CutOff {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cut == "" {
		e.cut = cmp.Or(endedBy(ctx), otherwise)
	}
	return e.cut
}

// get is the CutOff set so far, "" for none.
func (e *ending) get() CutOff {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cut
}

type endingKey struct{}

// endedBy names what ended ctx, a request's context, as the shutdown package tells them apart: the
// proxy's shutdown, or its MCP client going away; "" while it is live, or for any other end.
func endedBy(ctx context.Context) CutOff {
	switch {
	case shutdown.ShuttingDown(ctx):
		return ShutDown
	case shutdown.ClientWentAway(ctx):
		return ClientClosed
	}
	return ""
}

// StreamEnded records that the response to the request of ctx, its headers already sent, is cut off
// without its answer: by the proxy's shutdown (ShutDown), else by its MCP client going away or no
// longer reading, so that a write to it failed (ClientClosed). A handler that ends such a stream by
// returning calls it. A stream that ends with its answer, a subscription's completion result
// included, is not cut off. A request no wrapper records is left as it is.
func StreamEnded(ctx context.Context) {
	if e, _ := ctx.Value(endingKey{}).(*ending); e != nil {
		e.settle(ctx, ClientClosed) // ended by nothing else: a write to the client failed while its request is live
	}
}

// Detached is ctx for a request of its own that a handler makes on the way, such as a gateway's
// sub-request to one of its upstreams (ADR-0036 §17, P5-3): a wrapper that records it records its own
// CutOff, and StreamEnded on it never sets the CutOff of ctx's request.
func Detached(ctx context.Context) context.Context {
	return context.WithValue(ctx, endingKey{}, (*ending)(nil))
}

// Observe serves r with next through a statusRecorder over w, then calls record with the status
// sent and the CutOff (empty unless the response was cut off). A handler that aborts the response
// with http.ErrAbortHandler, as ReverseProxy does when the upstream's body fails mid-copy, is
// recorded too: as cut off by the proxy's shutdown, by its MCP client going away, or else by its
// upstream. Any other panic, a bug's, is recorded with the status the server's recoverer
// (server.recoverer) answers it with: 500, or the status already sent. Either panic then goes on:
// the abort to net/http, which tears the connection down, and a bug's panic to the recoverer. A
// wrapper above the recoverer sees a bug's panic only from its own chain, which nothing answers. The
// request line, the request metric, the server span and the audit stream's
// mcp_request_handled all record through it.
func Observe(w http.ResponseWriter, r *http.Request, next http.Handler, record func(status int, cut CutOff)) {
	e, _ := r.Context().Value(endingKey{}).(*ending)
	if e == nil {
		e = &ending{}
		r = r.WithContext(context.WithValue(r.Context(), endingKey{}, e))
	}
	rec := newStatusRecorder(w)
	returned := false
	defer func() {
		if returned {
			return
		}
		p := recover()
		switch {
		case p == nil: // runtime.Goexit: not a panic, and nothing was answered
			return
		case p != http.ErrAbortHandler: //nolint:errorlint // sentinel compared as net/http does
			// A bug's panic, which the server's recoverer answers 500 unless the headers were sent.
			status := http.StatusInternalServerError
			if rec.wroteHeader {
				status = rec.Status()
			}
			record(status, "")
			panic(p)
		}
		// Neither the proxy nor its client ended the request: its upstream broke off.
		record(rec.Status(), e.settle(r.Context(), UpstreamAborted))
		panic(p)
	}()
	next.ServeHTTP(rec, r)
	returned = true
	record(rec.Status(), e.get())
}
