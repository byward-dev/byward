package memory

import (
	"context"
	"fmt"
	"testing"
)

// Each request that waits asks for wakeups under an ID of its own: once it ends, nothing of it is kept.
func TestNothingIsKeptOfAWaitForWakeupsThatEnded(t *testing.T) {
	s := New()
	for i := range 100 {
		ctx, end := context.WithCancel(context.Background())
		ch := s.Wakeups(ctx, fmt.Sprint(i))
		end()
		<-ch
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.wakers); n != 0 {
		t.Errorf("%d addressees kept, want none", n)
	}
}
