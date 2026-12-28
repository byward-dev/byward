package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

var (
	errPanicked = errors.New("it ended in a panic")
	errBrokeOff = errors.New("its answer broke off")
)

// contain runs f and ends a panic in it there, as errPanicked. A goroutine the gateway starts runs its
// work in it (TestEveryGoroutineContainsAPanic): the server's recoverer covers only a request's own
// goroutine, and a panic in any other ends the process, every user's sessions and calls with it (#1221).
// The caller frees what f held. It is logged as recoverer logs one, the panic's value and nothing of the
// request (invariant 15), which leaves http.ErrAbortHandler, an answer broken off on purpose, unlogged.
// upstream is "" when f is for none.
func contain(ctx context.Context, log *slog.Logger, upstream string, f func()) (err error) {
	defer func() {
		switch p := recover(); p {
		case nil:
		case http.ErrAbortHandler:
			err = errBrokeOff
		default:
			log.ErrorContext(ctx, "panic", "upstream", upstream, "panic", fmt.Sprint(p))
			err = errPanicked
		}
	}()
	f()
	return nil
}
