//go:build integration

package postgres

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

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
		"a write": func() error { return b.UpdateGrant(ctx, "g1", t0.Add(2*time.Hour)) },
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
// directions, until resume.
type proxy struct {
	addr string
	mu   sync.Mutex
	gate chan struct{} // closed while forwarding
	done chan struct{} // closed when the test ends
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

// serve forwards c to target and back, each direction waiting at the gate before it writes.
func (p *proxy) serve(c net.Conn, target string) {
	s, err := net.Dial("tcp", target)
	if err != nil {
		_ = c.Close()
		return
	}
	var both sync.WaitGroup
	for _, d := range [][2]net.Conn{{c, s}, {s, c}} {
		both.Go(func() {
			defer func() { _ = c.Close(); _ = s.Close() }()
			buf := make([]byte, 32<<10)
			for {
				n, err := d[0].Read(buf)
				if n > 0 {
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
