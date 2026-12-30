package relay

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
)

// WithTokenEnd ends a GET stream and a subscriptions/listen once end says its token has ended; any other
// answer finishes. Without it none ends: a gateway resource ends its clients' streams itself, and without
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
// its token has: the client then sees a stream that is over, not one that broke, and opens another.
func endWithToken(res *http.Response, end *resource.TokenEnd) {
	ctx := res.Request.Context()
	cancel, ok := ctx.Value(cancelKey{}).(context.CancelCauseFunc)
	if !ok || !longLived(res.Request) {
		return
	}
	tok := end.Stream(ctx)
	if tok == nil {
		return
	}
	res.Body = tokenBody{res.Body, ctx}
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

// longLived reports whether r's answer is a stream held open for as long as the client listens: a GET's,
// or a subscriptions/listen's, by its body or by the header that mirrors it: a client that leaves out
// the header does not keep its stream. The server's admit, the first copy, needs only the header.
func longLived(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Header.Get("Mcp-Method") == mcpmessage.MethodListen {
		return true
	}
	c, _ := r.Context().Value(captureKey{}).(*capture)
	if c == nil {
		return false
	}
	body, _ := c.snapshot()
	req, ok := parseRequest(body)
	return ok && req.method == mcpmessage.MethodListen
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
