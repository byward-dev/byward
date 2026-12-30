package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/resource"
)

// WithTokenEnd ends a GET stream and a subscriptions/listen, or what may be one (longLived), once end says
// its token has ended; a call's answer finishes. Without it none ends: a gateway resource ends its clients' streams itself, and without
// authentication there is no token.
func WithTokenEnd(end *resource.TokenEnd) Option {
	return func(o *options) { o.tokenEnd = end }
}

// errTokenEnded is the cause a stream's upstream request is cancelled with when its token has ended.
var errTokenEnded = errors.New("relay: the stream's token ended")

type cancelKey struct{}

// cancellable gives ctx's upstream request a cancel endWithToken can reach.
func cancellable(ctx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	return context.WithValue(ctx, cancelKey{}, cancel), cancel
}

// endWithToken makes res, the answer to a long-lived request, end as if the upstream had ended it once
// its token has: the client then sees a stream that is over, not one that broke, and opens another. A
// stream it can prime starts with byward's event ID, before anything the upstream sends.
func endWithToken(res *http.Response, end *resource.TokenEnd) {
	ctx := res.Request.Context()
	cancel, ok := ctx.Value(cancelKey{}).(context.CancelCauseFunc)
	if end == nil || !ok || !longLived(res.Request) {
		return
	}
	primed := primable(res)
	tok := end.Stream(ctx, primed)
	if tok == nil {
		return
	}
	body := res.Body
	res.Body = tokenBody{body, ctx}
	if primed { // in front of tokenBody: the client gets the event even if its token ended before the upstream's headers came
		first := mcpstream.PrimingEvent(res.Request.Header.Get(mcpstream.LastEventID)) // the outbound request's: the upstream's own ID, if any
		res.Body = readCloser{io.MultiReader(bytes.NewReader(first), res.Body), body}
		res.Header.Del("Content-Length")
		res.ContentLength = -1
	}
	go func() {
		defer tok.Stop()
		for !tok.Ended() { // the first time at once: the upstream may have sent its headers long after the request
			select {
			case <-ctx.Done(): // the relay is done with the answer
				return
			case <-tok.Due():
			}
		}
		cancel(errTokenEnded)
	}()
}

// primable reports whether byward can put its priming event in front of res: an event stream in plain
// bytes, which answers a GET that may be primed.
func primable(res *http.Response) bool {
	ct, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return res.StatusCode == http.StatusOK && ct == "text/event-stream" && res.Header.Get("Content-Encoding") == "" && mcpstream.Primable(res.Request)
}

// longLived reports whether r's answer may be a stream held open for as long as the client listens: a
// GET's, or a subscriptions/listen's, by the header that mirrors its method or by its body. It fails closed:
// only a body within the capture that mcpmessage.Parse accepts and that names another method is a call. Any
// other may be a listen to an upstream that reads it more leniently than byward, so a revocation ends its
// answer too. The body is what was sent on when the answer began, not waited for to its end: an upstream can
// answer a call on its last byte. The server's admit, the first copy, needs only the header.
func longLived(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Header.Get("Mcp-Method") == mcpmessage.MethodListen {
		return true
	}
	c, _ := r.Context().Value(captureKey{}).(*capture)
	if c == nil {
		return true
	}
	body, truncated := c.snapshot()
	if truncated {
		return true
	}
	_, env, fault := mcpmessage.Parse(body)
	return fault != nil || env.Method == mcpmessage.MethodListen
}

// tokenBody is a stream's body, which ends once ctx is cancelled because its token ended.
type tokenBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b tokenBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(context.Cause(b.ctx), errTokenEnded) {
		return 0, io.EOF
	}
	return n, err
}
