package relay

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/byward-dev/byward/internal/upstream/answer"
)

// An upstream that never sends its response headers would hold its in-flight slot until the
// client gives up, and some clients never do. After the response-header timeout (ADR-0018 §7) the
// request is answered the way a refusal is (ADR-0025): every non-2xx status breaks some client.
// A streamed response is not limited once its headers have arrived.

type sentKey struct{}

// sent is how far a request got towards the upstream.
type sent struct {
	conn  atomic.Bool // its last attempt had a connection, so part of it may have arrived
	wrote atomic.Bool // it was fully written
}

// traceSent records in ctx how far the request gets towards the upstream. Dial and TLS
// handshake timeouts happen before it has a connection and stay a 502 like any unreachable upstream;
// once it is fully written the response-header timeout is the only transport timeout that can fire.
func traceSent(ctx context.Context) context.Context {
	s := &sent{}
	return httptrace.WithClientTrace(context.WithValue(ctx, sentKey{}, s), &httptrace.ClientTrace{
		// Each attempt asks for a connection. The transport makes another one only for a request it knows
		// the upstream did not take, or one it may repeat, which a POST is only with the client's own
		// Idempotency-Key or X-Idempotency-Key, which a gateway resource never passes on.
		GetConn: func(string) { s.conn.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { s.conn.Store(true) },
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err == nil {
				s.wrote.Store(true)
			}
		},
	})
}

// neverSent reports whether the request traced in ctx never had a connection to the upstream.
func neverSent(ctx context.Context) bool {
	s, _ := ctx.Value(sentKey{}).(*sent)
	return s != nil && !s.conn.Load()
}

// isHeaderTimeout reports whether err is the response-header timeout: a timeout (HTTP/1 and HTTP/2
// both report it as a net.Error with Timeout) after the request was written, while the client
// still waits.
func isHeaderTimeout(ctx context.Context, err error) bool {
	s, _ := ctx.Value(sentKey{}).(*sent)
	var ne net.Error
	return s != nil && s.wrote.Load() && errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil
}

// answerTimeout answers a request whose upstream did not answer in time. The transport starts
// the timer only after the request body is fully written, so the capture is complete unless it
// was truncated.
func answerTimeout(ctx context.Context, w http.ResponseWriter, method string) outcome {
	answer.MarkProxyAnswer(ctx, answer.FailedTimeout)
	c, _ := ctx.Value(captureKey{}).(*capture)
	var body []byte
	truncated := c == nil // without a capture the id is unknown
	if c != nil {
		body, truncated = c.snapshot()
	}
	req, out := decide(method, body, truncated)
	switch out {
	case outcomeStreamRefused:
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
	case outcomeUnanswerable:
		// The fallback when the request id is unknown: RFC 9110 §15.6.5.
		http.Error(w, "upstream did not answer in time", http.StatusGatewayTimeout)
		return outcomeTimedOut
	case outcomeNotification:
		w.WriteHeader(http.StatusAccepted)
	case outcomeSynthesized:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(answer.Timeout(req.method, req.id))
	default:
		panic("relay: unhandled outcome " + string(out))
	}
	return out
}
