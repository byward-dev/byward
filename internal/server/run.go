package server

import (
	"context"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/shutdown"
)

// Servers are the public listener and, unless turned off, the internal one for /metrics, /livez
// and /readyz (ADR-0018 §10).
type Servers struct {
	Public   *http.Server
	Internal *http.Server // nil when BYWARD_INTERNAL_LISTEN is empty
	Health   *health.Health

	background func(ctx context.Context) // nil without authentication; runs while the public listener serves
	// lastRevocations tries the revocations the store failed to save once more, in the time the
	// shutdown has left; nil without authentication. The background work that retries them ends at the
	// stop signal, and a request finishing detached may add one after it (#1319).
	lastRevocations func(context.Context)
	closeStore      func() error // nil without authentication; releases the store once Run is done
	// drainUpstream ends the upstream's open subscriptions with a completion result before the
	// public listener cancels its requests; nil without a stdio upstream or a gateway resource.
	drainUpstream func()
	// closeUpstream stops the upstream's processes, and ends a gateway's legacy upstream sessions,
	// once the requests are ended; nil without a stdio upstream or a gateway resource.
	closeUpstream func(context.Context) error
	killUpstream  func() // ends the upstream's processes at once; nil as closeUpstream is
}

// Kill ends the upstream's processes at once (SIGKILL), for an exit that cannot wait for Run's
// shutdown: a second stop signal (#710). Without it a stdio process that ignores both its stdin
// closing and SIGTERM, in its own process group, would outlive the proxy on a host.
func (s *Servers) Kill() {
	if s.killUpstream != nil {
		s.killUpstream()
	}
}

// hardened is a listener's server with the limits of ADR-0018 §4. A write deadline ends an HTTP/2
// stream by a frame on the connection, which a client that does not read its socket holds back too,
// so WriteByteTimeout closes a connection that does not take a write in as long (#1239): over TLS, as
// byward serves HTTP/2, each frame whole, since a TLS connection cannot go on after a write that
// timed out. A frame is 16 KiB at most unless the client allows more, as Go's does (1 MiB). It runs
// only while there is something to write: a quiet stream is not cut.
func hardened(addr string, h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           shutdown.CutsBodyReads(h), // a shutdown ends a stalled body read too (#697)
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		HTTP2:             &http.HTTP2Config{WriteByteTimeout: writeDeadline},
		ErrorLog:          stdlog.New(serverErrors{log}, "", 0),
	}
}

// serverErrors is an http.Server's error log, each line a warning, except a TLS handshake the
// client closed or reset before it began: every TCP health probe of a TLS port is one.
type serverErrors struct{ log *slog.Logger }

func (e serverErrors) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	if strings.HasPrefix(msg, "http: TLS handshake error from ") && (strings.HasSuffix(msg, ": EOF") || strings.HasSuffix(msg, ": connection reset by peer")) {
		return len(p), nil
	}
	e.log.Warn(msg)
	return len(p), nil
}

// stopBudget bounds Run's shutdown, from ctx's end to Run's return: ShutdownTimeout less what the
// process keeps for after Run (FlushReserve). A variable, so a test can shorten it.
var stopBudget = ShutdownTimeout - FlushReserve

// exitClock is a shutdown's one deadline, stopBudget from when it starts; every step after shares it.
type exitClock struct {
	parent context.Context
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

// context starts the clock on its first call and returns the deadline's context.
func (c *exitClock) context() context.Context {
	c.once.Do(func() { c.ctx, c.cancel = context.WithTimeout(context.WithoutCancel(c.parent), stopBudget) })
	return c.ctx
}

func (c *exitClock) stop() {
	if c.cancel != nil {
		c.cancel()
	}
}

// Run serves until ctx is done, then shuts down within stopBudget, every step under one deadline:
// readiness fails first and the upstream's subscriptions end with a completion result, the requests
// are ended, the upstream's processes stop while the public listener closes (no request needs them
// any more), the internal listener goes last so probes and scrapes see the drain, and the store is
// closed once both listeners are and every public handler has returned, or the deadline has passed, so
// a callback, refresh or revocation finishing detached still has it. A store that has not closed by the
// deadline is left to the process's exit, which is no failure of Run's.
func Run(ctx context.Context, s *Servers, log *slog.Logger) error {
	exit := &exitClock{parent: ctx}
	defer exit.stop()
	if s.closeStore != nil { // deferred first, so it runs after the background work has stopped
		defer func() {
			closed := make(chan error, 1)
			go func() { closed <- s.closeStore() }()
			select {
			case err := <-closed:
				if err != nil {
					log.Warn("closing the store failed", "error", err)
				}
			case <-exit.context().Done(): // as with a PostgreSQL that stopped answering (Store.Close there, #1374)
				log.Warn("closing the store timed out", "error", exit.context().Err())
			}
		}()
	}
	stopUpstream := func() {}
	if s.closeUpstream != nil {
		var once sync.Once
		stopped := make(chan struct{})
		stopUpstream = func() { // starts the stop once; waiting for it is the deferred call's
			once.Do(func() {
				go func() {
					defer close(stopped)
					if err := s.closeUpstream(exit.context()); err != nil {
						log.Warn("stopping the upstream processes timed out", "error", err)
					}
				}()
			})
		}
		defer func() { stopUpstream(); <-stopped }() // runs before closeStore
	}
	if s.lastRevocations != nil {
		// Runs once the handlers have returned and the background work has stopped, before the wait for the
		// upstream, which can take all the time that is left.
		defer func() { s.lastRevocations(exit.context()) }()
	}
	listening := func() {}
	if s.background != nil {
		bgCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		started := false
		listening = func() { started = true; go func() { defer close(done); s.background(bgCtx) }() }
		defer func() { // stops with Run, whatever ends it
			stop()
			if started {
				<-done
			}
		}()
	}
	drain := s.Health.Drain
	if s.drainUpstream != nil {
		drain = func() { s.Health.Drain(); s.drainUpstream() }
	}
	if s.Internal == nil {
		return serve(ctx, s.Public, log, exit, drain, listening, stopUpstream)
	}
	ln, err := net.Listen("tcp", s.Internal.Addr)
	if err != nil {
		return fmt.Errorf("internal listen: %w", err)
	}
	log.Info("internal listener", "listen", ln.Addr().String())
	internalErr := make(chan error, 1)
	go func() { internalErr <- s.Internal.Serve(ln) }()
	err = serve(ctx, s.Public, log, exit, drain, listening, stopUpstream)
	if serr := s.Internal.Shutdown(exit.context()); serr != nil && err == nil {
		err = fmt.Errorf("internal shutdown: %w", serr)
	}
	if ierr := <-internalErr; !errors.Is(ierr, http.ErrServerClosed) && err == nil {
		err = ierr
	}
	return err
}

// serve runs srv until ctx is done; listening is called once it listens, drain before shutdown
// starts, and stopping once the requests are ended, as srv closes under exit's deadline.
func serve(ctx context.Context, srv *http.Server, log *slog.Logger, exit *exitClock, drain, listening, stopping func()) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	listening()
	// Requests are ended as the proxy shutting down, so a handler can tell that from its MCP client
	// going away (shutdown.AnswerIfEnded, #527).
	baseCtx, shutDown := shutdown.WithCancel(context.WithoutCancel(ctx))
	defer shutDown()
	srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
	var wait func(context.Context) error
	srv.Handler, wait = waitsForHandlers(srv.Handler)
	log.Info("listening", "listen", ln.Addr().String(), "tls", srv.TLSConfig != nil)

	errc := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil { // the certificate comes from TLSConfig.GetCertificate, not from files
			errc <- srv.ServeTLS(ln, "", "")
			return
		}
		errc <- srv.Serve(ln)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx := exit.context()
	drain()
	shutDown() // ends long-lived streams so Shutdown does not wait for them
	stopping()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := wait(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: waiting for the handlers: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// waitsForHandlers returns next, and a wait that returns once every request next was serving has
// returned, or ctx is done. http.Server.Shutdown does not wait for them all: over HTTP/2 a stream its
// client reset is no longer open (internal/http2/server.go, closeStream), while its handler may still
// be finishing detached work that needs the store (#1242). Call wait once Shutdown has returned.
func waitsForHandlers(next http.Handler) (h http.Handler, wait func(ctx context.Context) error) {
	var serving sync.RWMutex // held for reading by each handler; not a WaitGroup, whose Add may not race its Wait
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serving.RLock()
		defer serving.RUnlock()
		next.ServeHTTP(w, r)
	})
	return h, func(ctx context.Context) error {
		idle := make(chan struct{})
		go func() { defer close(idle); serving.Lock(); defer serving.Unlock() }()
		select {
		case <-idle:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
