package gateway

import (
	"context"
	"time"
)

// backoff is the wait between attempts that fail in a row: first, then twice as long each time, up
// to most. The background retries of left-out lists (retry.go), the 2025-11-25 sessions' GET listeners
// (listener.go) and the upstream listens (upstreamlisten.go) back off by it.
type backoff struct{ first, most, next time.Duration }

func newBackoff(first, most time.Duration) *backoff { return &backoff{first, most, first} }

// failed is the wait before the next attempt, after one more failure in a row; the one after it is
// twice as long, up to most.
func (b *backoff) failed() time.Duration {
	w := b.next
	b.next = min(2*b.next, b.most)
	return w
}

// reset starts the waits from first again: the attempts no longer fail in a row.
func (b *backoff) reset() { b.next = b.first }

// pause waits d, and reports whether it did: false when ctx ended first.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
