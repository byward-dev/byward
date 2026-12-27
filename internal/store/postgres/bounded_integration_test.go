//go:build integration

package postgres

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/store"
)

// A server that stops answering without closing its connections (paused, partitioned, a stalled
// failover) holds an unbounded call for as long as its caller waits; through store.Bounded a read and
// a write end with context.DeadlineExceeded at the bound, and once the server answers again the
// store does too, on new connections (#1109). The stall is a proxy that stops forwarding: the
// kernel still takes the bytes, as with `docker pause`, and no answer comes back.
func aBoundedCallToAStalledServerEndsAtItsBound(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	p := stallingProxy(t, net.JoinHostPort(srv.Host, srv.Port))
	u, err := url.Parse(srv.dsn(db))
	must(t, err)
	u.Host = p.addr
	st, err := Open(bounded(t), Options{DSN: u.String()})
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	g := store.Grant{ID: "g1", ClientID: "c", Subject: "tid:oid", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	_, _, err = st.CreateGrant(ctx, g, 0)
	must(t, err)

	const bound = 200 * time.Millisecond
	b := store.Bounded(st, bound)
	p.stall()
	for name, call := range map[string]func() error{
		"a read":  func() error { _, err := b.Grant(ctx, "g1"); return err },
		"a write": func() error { _, err := b.RedeemGrant(ctx, "g1", t0, t0.Add(2*time.Hour), 0); return err },
	} {
		start := time.Now()
		if err := call(); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*bound {
			t.Errorf("%s on the stalled server: %v after %v, want context.DeadlineExceeded within %v", name, err, time.Since(start), 10*bound)
		}
	}
	p.resume()
	if _, err := b.Grant(ctx, "g1"); err != nil {
		t.Errorf("a read once the server answers again: %v", err)
	}
}

// proxy forwards TCP connections to a server until stall, then holds every byte it reads, in both
// directions, until resume. cut silences the connections open at that moment for good instead.
type proxy struct {
	addr  string
	mu    sync.Mutex
	gate  chan struct{}  // closed while forwarding
	done  chan struct{}  // closed when the test ends
	conns []*atomic.Bool // each connection's silenced flag
}

func stallingProxy(t *testing.T, target string) *proxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	p := &proxy{addr: l.Addr().String(), gate: make(chan struct{}), done: make(chan struct{})}
	close(p.gate)
	var conns sync.WaitGroup
	t.Cleanup(func() { close(p.done); _ = l.Close(); conns.Wait() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Go(func() { p.serve(c, target) })
		}
	}()
	return p
}

func (p *proxy) stall() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gate = make(chan struct{})
}

func (p *proxy) resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	close(p.gate)
}

// cut silences every connection open now, for good: what either side sends is read and dropped,
// and nothing is closed, as with a peer gone after a failover. Connections opened later forward.
func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, silenced := range p.conns {
		silenced.Store(true)
	}
}

// serve forwards c to target and back, each direction waiting at the gate before it writes.
func (p *proxy) serve(c net.Conn, target string) {
	s, err := net.Dial("tcp", target)
	if err != nil {
		_ = c.Close()
		return
	}
	silenced := new(atomic.Bool)
	p.mu.Lock()
	p.conns = append(p.conns, silenced)
	p.mu.Unlock()
	var both sync.WaitGroup
	for _, d := range [][2]net.Conn{{c, s}, {s, c}} {
		both.Go(func() {
			defer func() { _ = c.Close(); _ = s.Close() }()
			buf := make([]byte, 32<<10)
			for {
				n, err := d[0].Read(buf)
				if n > 0 && !silenced.Load() {
					p.mu.Lock()
					gate := p.gate
					p.mu.Unlock()
					select {
					case <-gate:
					case <-p.done:
						return
					}
					if _, werr := d[1].Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		})
	}
	go func() { <-p.done; _ = c.Close(); _ = s.Close() }()
	both.Wait()
}

// countingRevocations counts the successful Revocations calls of a store that started after cutAt.
type countingRevocations struct {
	src    store.Revocations
	cutAt  atomic.Int64 // Unix nanoseconds; 0 until the cut
	synced atomic.Int32
}

func (c *countingRevocations) Revocations(ctx context.Context) ([]store.Revocation, error) {
	start := time.Now().UnixNano()
	revs, err := c.src.Revocations(ctx)
	if at := c.cutAt.Load(); err == nil && at != 0 && start > at {
		c.synced.Add(1)
	}
	return revs, err
}

// When the store's connections go silent (their peer gone, as after a failover), the deny list's
// sync on one ends at Run's bound and a later one, on a new connection, succeeds before the list is
// MaxStaleness old: it keeps accepting tokens throughout, instead of refusing every token from then
// on (#1180). The pool holds poolConns idle connections at the cut, as after a burst on a replica
// with many cores: each must be given up quickly, not one per sync.
func aPoolOfSilentConnectionsDoesNotKeepTheDenyListStale(t *testing.T, srv *server) {
	db := srv.newDatabase(t)
	p := stallingProxy(t, net.JoinHostPort(srv.Host, srv.Port))
	u, err := url.Parse(srv.dsn(db))
	must(t, err)
	u.Host = p.addr
	const poolConns = 10
	q := u.Query()
	q.Set("pool_max_conns", strconv.Itoa(poolConns))
	u.RawQuery = q.Encode()
	st, err := Open(bounded(t), Options{DSN: u.String()})
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	var burst sync.WaitGroup
	for range poolConns {
		burst.Go(func() { _, _ = st.pool.Exec(ctx, "SELECT pg_sleep(0.3)") })
	}
	burst.Wait()
	if n := st.pool.Stat().IdleConns(); n != poolConns {
		t.Fatalf("%d idle connections after the burst, want %d", n, poolConns)
	}
	src := &countingRevocations{src: st}
	l := denylist.New(src, nil)
	must(t, l.Sync(ctx))
	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	// At the server's bound (broker.StoreCallTimeout): with 2 s pings, each sync gives up two or
	// three silent connections.
	go func() { l.Run(runCtx, slog.New(slog.NewTextHandler(io.Discard, nil)), 5*time.Second); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	p.cut() // before cutAt, so no sync made on a connection not yet silenced is counted
	cutAt := time.Now()
	src.cutAt.Store(cutAt.UnixNano())
	for src.synced.Load() == 0 {
		if _, err := l.Denied("g1", "tid:oid", time.Now()); err != nil {
			t.Fatalf("Denied %v after the cut, before a sync succeeded: %v, want the list fresh", time.Since(cutAt).Round(time.Second), err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("a sync succeeded %v after the cut", time.Since(cutAt).Round(time.Second))
	if _, err := l.Denied("g1", "tid:oid", time.Now()); err != nil {
		t.Errorf("Denied %v after the cut: %v, want the list fresh", time.Since(cutAt).Round(time.Second), err)
	}
}
