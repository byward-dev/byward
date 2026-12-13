package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// fakeCounter answers Take from answer and records each call.
type fakeCounter struct {
	mu     sync.Mutex
	calls  []takeCall
	answer func(ctx context.Context) (bool, float64, error)
}

type takeCall struct {
	endpoint, key    string
	perMinute, burst float64
}

func (c *fakeCounter) Take(ctx context.Context, endpoint, key string, perMinute, burst float64) (bool, float64, error) {
	c.mu.Lock()
	c.calls = append(c.calls, takeCall{endpoint, key, perMinute, burst})
	c.mu.Unlock()
	if c.answer == nil {
		return true, 0, nil
	}
	return c.answer(ctx)
}

type degraded struct{ endpoints []string }

func (d *degraded) record(endpoint string, _ error) { d.endpoints = append(d.endpoints, endpoint) }

// A request the replica's own bucket lets through is taken from the shared counter too, with the
// endpoint's budget and burst and the address key; one it refuses never reaches the counter.
func TestOnlyWhatTheLocalBucketLetsThroughReachesTheSharedCounter(t *testing.T) {
	c := newClock()
	var limited []string
	l := New(map[string]int{Register: 30, Token: 2}, 100, c.Now, func(ep string) { limited = append(limited, ep) })
	counter := &fakeCounter{}
	l.Share(counter, time.Second, nil)
	for range 3 {
		_, _, _ = l.Allow(context.Background(), Token, "2001:db8:1:2::1")
	}
	_, _, _ = l.Allow(context.Background(), Register, "192.0.2.1")
	want := []takeCall{{Token, "2001:db8:1:2::/64", 2, 2}, {Token, "2001:db8:1:2::/64", 2, 2}, {Register, "192.0.2.1", 30, 10}}
	if len(counter.calls) != len(want) {
		t.Fatalf("counter calls %+v; want %+v (the third token request refused locally)", counter.calls, want)
	}
	for i := range want {
		if counter.calls[i] != want[i] {
			t.Errorf("counter call %d: %+v; want %+v", i+1, counter.calls[i], want[i])
		}
	}
	if len(limited) != 1 || limited[0] != Token {
		t.Errorf("onLimit %v; want one token refusal", limited)
	}
}

// The shared counter refusing a request refuses it, with the wait its tokens left call for, and
// counts as a refusal.
func TestTheSharedCounterRefusesWithItsOwnWait(t *testing.T) {
	c := newClock()
	var limited []string
	l := New(map[string]int{Authorize: 30}, 100, c.Now, func(ep string) { limited = append(limited, ep) })
	l.Share(&fakeCounter{answer: func(context.Context) (bool, float64, error) { return false, 0.5, nil }}, time.Second, nil)
	ok, retry, err := l.Allow(context.Background(), Authorize, "192.0.2.1")
	if ok || retry != time.Second || err != nil {
		t.Fatalf("ok %v, retry %v, err %v; want refused, 1s (half a token at 30/min), no error", ok, retry, err)
	}
	if len(limited) != 1 {
		t.Errorf("onLimit %v; want the refusal counted", limited)
	}
}

// When the counter fails, the replica's own decision stands (here: let through), the error says
// why, and the degraded hook is told; nothing counts as a refusal.
func TestAFailingSharedCounterLeavesTheLocalDecision(t *testing.T) {
	c := newClock()
	var limited []string
	l := New(map[string]int{Token: 1}, 100, c.Now, func(ep string) { limited = append(limited, ep) })
	down := errors.New("store down")
	d := &degraded{}
	l.Share(&fakeCounter{answer: func(context.Context) (bool, float64, error) { return false, 0, down }}, time.Second, d.record)
	ok, retry, err := l.Allow(context.Background(), Token, "192.0.2.1")
	if !ok || retry != 0 || !errors.Is(err, down) {
		t.Fatalf("ok %v, retry %v, err %v; want the local decision (allowed) and the counter's error", ok, retry, err)
	}
	// The local bucket still counts: the next request is refused without the counter.
	if ok, _, err := l.Allow(context.Background(), Token, "192.0.2.1"); ok || err != nil {
		t.Fatalf("second request: ok %v, err %v; want refused by the local budget, never let through", ok, err)
	}
	if len(d.endpoints) != 1 || d.endpoints[0] != Token || len(limited) != 1 {
		t.Errorf("degraded %v, limited %v; want one degraded token request and one local refusal", d.endpoints, limited)
	}
}

// A counter call gets the timeout given to Share from the moment it starts; past it, the local
// decision stands.
func TestASlowSharedCounterIsCutOffAtTheTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	c := newClock()
	l := New(map[string]int{Token: 5}, 100, c.Now, nil)
	var left time.Duration
	d := &degraded{}
	l.Share(&fakeCounter{answer: func(ctx context.Context) (bool, float64, error) {
		dl, ok := ctx.Deadline()
		if !ok {
			return false, 0, errors.New("no deadline")
		}
		left = time.Until(dl)
		<-ctx.Done()
		return false, 0, ctx.Err()
	}}, timeout, d.record)
	ok, _, err := l.Allow(context.Background(), Token, "192.0.2.1")
	if !ok || !errors.Is(err, context.DeadlineExceeded) || len(d.endpoints) != 1 {
		t.Fatalf("ok %v, err %v, degraded %v; want the local decision, DeadlineExceeded, one degraded", ok, err, d.endpoints)
	}
	if left > timeout || left < timeout-100*time.Millisecond {
		t.Fatalf("the counter had %v; want the timeout (%v)", left, timeout)
	}
}

// A request whose client went away is not a degraded counter: the hook is not told.
func TestARequestThatEndedIsNotReportedAsDegraded(t *testing.T) {
	c := newClock()
	l := New(map[string]int{Token: 5}, 100, c.Now, nil)
	d := &degraded{}
	l.Share(&fakeCounter{answer: func(ctx context.Context) (bool, float64, error) { return false, 0, ctx.Err() }}, time.Second, d.record)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, _, err := l.Allow(ctx, Token, "192.0.2.1"); !ok || !errors.Is(err, context.Canceled) || len(d.endpoints) != 0 {
		t.Fatalf("ok %v, err %v, degraded %v; want the local decision, Canceled, no degraded report", ok, err, d.endpoints)
	}
}

// A flood of new addresses past the local table's size never reaches the shared counter with
// addresses beyond the table: the overflow bucket stays local, so the counter's rows are bounded by
// the tracked keys (#902).
func TestTheOverflowBucketNeverReachesTheSharedCounter(t *testing.T) {
	c := newClock()
	const maxKeys = 50
	l := New(map[string]int{Token: 60}, maxKeys, c.Now, nil)
	counter := &fakeCounter{}
	l.Share(counter, time.Second, nil)
	for i := range 1000 {
		_, _, _ = l.Allow(context.Background(), Token, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	keys := map[string]bool{}
	for _, call := range counter.calls {
		keys[call.key] = true
	}
	if len(keys) != maxKeys || len(counter.calls) != maxKeys {
		t.Fatalf("the counter saw %d calls for %d addresses; want one for each of the %d tracked, none from the overflow", len(counter.calls), len(keys), maxKeys)
	}
}
