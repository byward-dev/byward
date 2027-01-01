package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// noNotifications is the warning's reason (notify.go).
const noNotifications = `"reason":"listen_no_notifications"`

// The how-to and the CHANGELOG promise the warning after 5 seconds: the wait a listener uses.
func TestDeliveryWaitIsFiveSeconds(t *testing.T) {
	if w := newListener(nil, nil, nil).wait; w != 5*time.Second {
		t.Fatalf("a listener waits %v, want 5s", w)
	}
}

// #1121: the check a LISTEN runs warns when its notification is not heard within the wait, once per
// store however many LISTENs miss theirs, and not when it is heard, when the send fails or when the
// connection is lost first. Behind a real pooler: onlyBehindATransactionPoolerAReplicaWarnsThatNoNotificationArrives.
func TestCheckDeliveryWarnsOnceWhenTheNotificationIsNotHeard(t *testing.T) {
	for _, c := range []struct {
		name   string
		checks int           // LISTENs, one after another
		heard  bool          // a notification arrived on the connection
		send   error         // the notification's send
		wait   time.Duration // before the check gives up
		lost   bool          // the connection is lost before the wait ends
		warns  int
	}{
		{name: "not heard", checks: 1, wait: time.Millisecond, warns: 1},
		{name: "not heard by three LISTENs", checks: 3, wait: time.Millisecond, warns: 1},
		{name: "heard", checks: 1, heard: true, wait: time.Millisecond},
		{name: "the send fails", checks: 1, send: errors.New("pool closed"), wait: time.Millisecond},
		{name: "the connection is lost first", checks: 1, wait: time.Hour, lost: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs logsink.Buffer
			l := newListener(nil, func(context.Context) error { return c.send }, logging.New(&logs, "json"))
			l.wait = c.wait
			for range c.checks {
				var heard atomic.Bool
				heard.Store(c.heard)
				stop := l.checkDelivery(context.Background(), &heard)
				if c.lost {
					stop()
				}
				l.done.Wait()
				stop()
			}
			if got := strings.Count(logs.String(), noNotifications); got != c.warns {
				t.Fatalf("%d warnings, want %d; log:\n%s", got, c.warns, logs.String())
			}
			for _, want := range []string{`"level":"WARN"`, "a transaction-mode pooler?", "250 ms poll", "see docs/how-to/postgres.md#parked-gateway-calls"} {
				if c.warns > 0 && !strings.Contains(logs.String(), want) {
					t.Errorf("the warning lacks %s: %s", want, logs.String())
				}
			}
		})
	}
}

// Each request that waits asks for wakeups under an ID of its own: once it ends, nothing of it is
// kept (memory's test, a second copy: the listener's map is its own).
func TestNothingIsKeptOfAWaitForWakeupsThatEnded(t *testing.T) {
	s := newListener(func(context.Context) (*pgx.Conn, error) { return nil, errors.New("down") }, nil, nil)
	defer func() { s.stop(); s.done.Wait() }()
	for i := range 100 {
		ctx, end := context.WithCancel(context.Background())
		ch := s.wakeups(ctx, fmt.Sprint(i))
		end()
		<-ch
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.wakers); n != 0 {
		t.Errorf("%d addressees kept, want none", n)
	}
}
