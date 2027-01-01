//go:build linux || darwin

package stdio

import (
	"context"
	"sync"
	"time"
)

// Limits on the messages of byward's own that wait for one process to read its stdin (#1283). Clients'
// messages need none: each is held by the HTTP request that carries it.
const (
	maxAnswers       = 1024
	maxAnswerBytes   = 1 << 20 // an answer holds its request's id, as long as a stdout line may be
	maxCancellations = 1024    // each about 100 bytes
)

// outbox writes one kind of byward's own messages to a process, in order, on one goroutine that runs
// only while some wait. Code that reads the process's output uses it: the process may be blocked
// writing to us, so a write from there could deadlock.
type outbox struct {
	load     *load // the process's, which counts what waits; nil: not counted
	max      int
	maxBytes int    // 0: none
	full     func() // called for each message refused, which is not written

	mu      sync.Mutex
	waiting []outgoing // the first is being written
	bytes   int
	writing bool
}

// outgoing is a message to write with send, by a time.
type outgoing struct {
	send func(context.Context, []byte) error
	msg  []byte
	by   time.Time
	held *parcel
}

// add queues msg for send, or refuses it when max messages or maxBytes already wait. What waits is counted
// without msg, so a process that reads is never over the limit for the size of one message.
func (o *outbox) add(send func(context.Context, []byte) error, msg []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.waiting) >= o.max || o.maxBytes > 0 && o.bytes >= o.maxBytes {
		o.full()
		return
	}
	var held *parcel
	if o.load != nil {
		held = o.load.parcel()
		held.grow(len(msg))
	}
	o.waiting = append(o.waiting, outgoing{send, msg, time.Now().Add(writeTimeout), held})
	o.bytes += len(msg)
	if !o.writing {
		o.writing = true
		go o.write()
	}
}

// write writes what waits until nothing does. A message not written in time is dropped, and so is,
// at once, every one for a process that has ended or is stopping, as send refuses it.
func (o *outbox) write() {
	for {
		o.mu.Lock()
		if len(o.waiting) == 0 {
			o.waiting, o.writing = nil, false
			o.mu.Unlock()
			return
		}
		next := o.waiting[0]
		o.mu.Unlock()
		ctx, cancel := context.WithDeadline(context.Background(), next.by)
		_ = next.send(ctx, next.msg)
		cancel()
		next.held.free()
		o.mu.Lock()
		o.waiting[0] = outgoing{} // the array outlives it
		o.waiting = o.waiting[1:]
		o.bytes -= len(next.msg)
		o.mu.Unlock()
	}
}
