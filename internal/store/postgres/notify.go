package postgres

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// LISTEN for the relay's notifications (store.Relay.Wakeups). Polling the relay is how a replica
// finds what is addressed to it; a notification only tells it sooner. One connection per store,
// outside the pool, LISTENs from the first Wakeups until Close. A lost connection is opened again,
// first after a second, doubling to 30 s; each time it LISTENs, every channel is signalled once, for
// what was put while nothing listened. A connection through a pooler in transaction mode, such as
// PgBouncer's, receives nothing: polling still finds every row, later. So each time it LISTENs, the
// store sends a notification without payload through the pool, and warns, once per store, when none
// arrives within deliveryWait (#1121). A notification sent on the listening connection itself would
// prove nothing: through PgBouncer in transaction mode it arrives, while one sent from the pool
// never does (measured on PgBouncer 1.26.1 and 1.26.2).

// Bounds of the listening connection's reconnects.
const (
	listenRetryFirst = time.Second
	listenRetryMax   = 30 * time.Second
)

// deliveryWait is how long a LISTEN waits for a notification before the store warns that none
// arrive. The wait runs beside the listening, so it delays nothing.
const deliveryWait = 5 * time.Second

// listener is a store's LISTEN connection and the channels Wakeups gave.
type listener struct {
	connect func(ctx context.Context) (*pgx.Conn, error)
	notify  func(ctx context.Context) error // sends a notification without payload, not on the listening connection
	log     *slog.Logger
	wait    time.Duration // deliveryWait; shorter in tests
	warned  atomic.Bool   // the warning that no notification arrives is given once per store

	mu      sync.Mutex
	wakers  map[string]map[chan struct{}]struct{} // by addressee, a replica or a waiting request; as the memory store's (memory/relay.go)
	started bool
	closed  bool
	stop    context.CancelFunc
	done    sync.WaitGroup
	pid     atomic.Uint32 // the listening backend, while it listens; for tests
}

func newListener(connect func(ctx context.Context) (*pgx.Conn, error), notify func(ctx context.Context) error, log *slog.Logger) *listener {
	return &listener{connect: connect, notify: notify, log: log, wait: deliveryWait, wakers: map[string]map[chan struct{}]struct{}{}}
}

// Wakeups implements store.Relay.
func (s *Store) Wakeups(ctx context.Context, replica string) <-chan struct{} {
	return s.listen.wakeups(ctx, replica)
}

// wakeups gives a channel for replica's signals, and starts listening on the first call.
func (l *listener) wakeups(ctx context.Context, replica string) <-chan struct{} {
	ch := make(chan struct{}, 1)
	l.mu.Lock()
	defer l.mu.Unlock()
	if ctx.Err() != nil || l.closed {
		close(ch)
		return ch
	}
	if !l.started {
		l.started = true
		var lctx context.Context
		lctx, l.stop = context.WithCancel(context.Background())
		l.done.Go(func() { l.run(lctx) })
	}
	if l.wakers[replica] == nil {
		l.wakers[replica] = map[chan struct{}]struct{}{}
	}
	l.wakers[replica][ch] = struct{}{}
	context.AfterFunc(ctx, func() { l.drop(replica, ch) })
	return ch
}

// drop closes ch and forgets it, under l.mu, so no signal is sent on it once closed; once only.
func (l *listener) drop(replica string, ch chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.wakers[replica][ch]; !ok {
		return
	}
	delete(l.wakers[replica], ch)
	if len(l.wakers[replica]) == 0 {
		delete(l.wakers, replica)
	}
	close(ch)
}

// wake signals replica's channels, each at most once pending; every replica's when replica is "".
func (l *listener) wake(replica string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for r, chs := range l.wakers {
		if replica != "" && r != replica {
			continue
		}
		for ch := range chs {
			select {
			case ch <- struct{}{}:
			default: // one is pending already
			}
		}
	}
}

// run LISTENs until ctx ends, connecting again after a loss. It backs off as the gateway's loops do
// (gateway/backoff.go, which they share; this copy is in another package, one min and a select, so
// not shared).
func (l *listener) run(ctx context.Context) {
	wait := listenRetryFirst
	for {
		if l.listen(ctx) {
			wait = listenRetryFirst
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, listenRetryMax)
	}
}

// listen connects, LISTENs and passes each notification on until the connection fails or ctx ends,
// and reports whether it listened.
func (l *listener) listen(ctx context.Context) bool {
	conn, err := l.connect(ctx)
	if err != nil {
		return false
	}
	defer func() {
		l.pid.Store(0)
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(cctx)
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+relayChannel); err != nil {
		return false
	}
	l.pid.Store(conn.PgConn().PID())
	l.wake("") // what was put while nothing listened
	var heard atomic.Bool
	stop := l.checkDelivery(ctx, &heard)
	defer stop()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return true
		}
		heard.Store(true)
		if n.Payload != "" {
			l.wake(n.Payload)
		}
	}
}

// checkDelivery sends a notification and, unless heard is set within l.wait, warns that the
// listening connection receives none; at most once per store, and not once stop is called (the
// connection was lost: the next one checks again). A failed send proves nothing, so it warns of
// nothing.
func (l *listener) checkDelivery(ctx context.Context, heard *atomic.Bool) (stop func()) {
	ctx, stop = context.WithCancel(ctx)
	l.done.Go(func() {
		if err := l.notify(ctx); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.wait):
		}
		if ctx.Err() == nil && !heard.Load() && l.warned.CompareAndSwap(false, true) {
			l.log.Warn("the store relay's LISTEN connection receives no notifications (a transaction-mode pooler?); "+
				"hand-overs fall back to the 250 ms poll; see docs/how-to/postgres.md#parked-gateway-calls", "reason", "listen_no_notifications")
		}
	})
	return stop
}

// close stops listening and waits for the connection to close; channels still open stay open,
// closed by their own context, and Wakeups after it gives closed ones.
func (l *listener) close() {
	l.mu.Lock()
	l.closed = true
	stop := l.stop
	l.mu.Unlock()
	if stop != nil {
		stop()
	}
	l.done.Wait()
}
