//go:build linux || darwin

package stdio

import (
	"context"
	"errors"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
)

// A request to a stdio upstream waits at most the request timeout (stdio-request-timeout,
// ADR-0018 §7) for the process to read it (sendWithin) and for the upstream's first answer, both
// together: its response, or the first message on its stream.
// Once that arrives, the answer is not limited, as the relay's header timeout does not limit a
// stream. A request that waits longer gets the relay's timeout answer, as the last message on its
// stream; its process keeps serving its other requests, unless it read only a part of the message (Send).
//
// A ping is such a first message, also one the bridge answers in the client's place (session.heard),
// for one request only: the oldest without an open question (requestStream). Any other stays timed.

// untimed lists the requests whose first answer is not timed. A subscriptions/listen may stay quiet
// for as long as nothing happens, and the keep-alives on its stream are byward's own, so a quiet
// subscription is no slow answer. The legacy GET stream is no request, so it is not timed either.
var untimed = map[string]bool{mcpmessage.MethodListen: true}

// firstAnswer times the wait for one request's first answer.
type firstAnswer struct {
	timer   Timer
	expired chan struct{}
}

// Why a request timed out, in the log.
const (
	notRead  = "the process did not read the request"
	noAnswer = "no answer"
)

// errNotRead is sendWithin's error for a message the process did not read in time.
var errNotRead = errors.New("stdio: the upstream process did not read the message in time")

// sendWithin is p.Send of a client's message, for at most d (0: while ctx lasts): a process that does
// not read its stdin holds up every message after the one that fills the pipe (#1325). It bounds a
// request that untimed lists too: only its answer may stay away. When ctx ends first, as its client
// leaves or a gateway's list gives up, sendWithin returns, and a message partly written is finished in
// what is left of d; written is called then (it may be nil).
func sendWithin(ctx context.Context, p *Process, d time.Duration, msg []byte, written func()) error {
	if d <= 0 {
		return p.Send(ctx, msg)
	}
	until := time.Now().Add(d)
	ctx, cancel := context.WithDeadlineCause(ctx, until, errNotRead)
	defer cancel()
	err := p.sendOr(ctx, msg, rest{until: until, done: written})
	if err == nil {
		p.touch()
	}
	if errors.Is(err, context.DeadlineExceeded) && context.Cause(ctx) == errNotRead {
		return errNotRead
	}
	return err
}

// awaitFirstAnswer times the request with method on clock, until d after began, when byward started
// to send it; d of 0, or an untimed method, times nothing.
func awaitFirstAnswer(clock Clock, began time.Time, d time.Duration, method string) *firstAnswer {
	if d <= 0 || untimed[method] {
		return &firstAnswer{}
	}
	// The callback closes the channel it was made with, never the field: a real timer fires on its own
	// goroutine, and arrived may have cleared the field by then (Stop returns false once it has fired).
	expired := make(chan struct{})
	f := &firstAnswer{expired: expired}
	f.timer = clock.AfterFunc(d-clock.Now().Sub(began), func() { close(expired) })
	return f
}

// elapsed is closed when the wait outlasted the timeout; it is nil, never ready, once the first
// answer arrived or when nothing is timed.
func (f *firstAnswer) elapsed() <-chan struct{} { return f.expired }

// arrived ends the timing: the first answer came.
func (f *firstAnswer) arrived() {
	if f.timer != nil {
		f.timer.Stop()
		f.timer, f.expired = nil, nil
	}
}
