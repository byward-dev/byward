package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/denylist"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

// The deny list refuses every token once it is older than denylist.MaxStaleness, so the wiring
// must sync it before serving and keep it fresh in the background (ADR-0006 §3).
func TestRevocationListStaysFreshWhileTheServerRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := loadConfig(t, "https://mcp.example.com/mcp")
		a, err := buildAuth(context.Background(), cfg, discard, Observability{})
		if err != nil {
			t.Fatal(err)
		}
		access := sealAccess(t, cfg, "g")
		if _, err := flatUnit(t, a).validator.Validate(context.Background(), access); err != nil {
			t.Fatalf("right after startup: %v (the list must be synced before serving)", err)
		}

		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); a.background(ctx) }()
		time.Sleep(3 * denylist.MaxStaleness) // fake time inside the bubble
		synctest.Wait()
		if _, err := flatUnit(t, a).validator.Validate(context.Background(), access); err != nil {
			t.Fatalf("after %v of serving: %v (the background sync is not running)", 3*denylist.MaxStaleness, err)
		}
		stop()
		<-done                                 // the background work ends with its context
		if err := a.closeStore(); err != nil { // the store's goroutines must end inside the bubble
			t.Fatal(err)
		}
	})
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// sealAccess seals an access token for grantID with the keys the server under test loads.
func sealAccess(t *testing.T, cfg *config.Config, grantID string) string {
	t.Helper()
	return sealAccessFor(t, cfg, grantID, "tid:oid", time.Now())
}

// sealAccessFor seals an access token for grantID and subject, issued at iat and valid for an
// hour from now, with the keys the server under test loads.
func sealAccessFor(t *testing.T, cfg *config.Config, grantID, subject string, iat time.Time) string {
	t.Helper()
	s := proxySealer(t, cfg)
	now := time.Now()
	tok, err := s.Seal(token.Access, token.Claims{GrantID: grantID, Subject: subject, IssuedAt: iat, ExpiresAt: now.Add(time.Hour), ClientID: "test-app"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// Run is what starts the background work in production: it must start it once the listener is up
// and stop it when Run returns, with or without the internal listener (on by default).
func TestRunStartsTheBackgroundWorkAndStopsItWithRun(t *testing.T) {
	for _, tc := range []struct {
		name     string
		internal *http.Server
	}{
		{"public listener only", nil},
		{"with the internal listener", &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started, stopped := make(chan struct{}), make(chan struct{})
			s := &Servers{Public: &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second},
				Internal: tc.internal, Health: health.New(discard),
				background: func(ctx context.Context) {
					close(started)
					<-ctx.Done()
					close(stopped)
				}}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, s, discard) }()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("Run did not start the background work")
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("Run: %v", err)
			}
			select {
			case <-stopped:
			default:
				t.Fatal("Run returned while the background work was still running")
			}
		})
	}
}

// Shutting down ends each request still in flight as the proxy shutting down (shutdown.ShuttingDown),
// so a handler can tell the proxy stopping, while its client is still there, from the client going
// away (#527: the relay answers the first 503 and records the second as 499).
func TestShutdownEndsEachRequestInFlightAsTheProxyShuttingDown(t *testing.T) {
	logs := newListenWatcher()
	inFlight, shuttingDown := make(chan struct{}), make(chan bool, 1)
	s := &Servers{Public: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(inFlight)
			<-r.Context().Done()
			shuttingDown <- shutdown.ShuttingDown(r.Context())
		})}, Health: health.New(discard)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, s, slog.New(slog.NewJSONHandler(logs, nil))) }()
	select {
	case <-logs.listening:
	case err := <-done:
		t.Fatalf("Run returned before it listened: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Run never listened")
	}
	addr := listenLine.FindStringSubmatch(logs.String())[1]
	go func() {
		if res, err := http.Get("http://" + addr + "/"); err == nil {
			_ = res.Body.Close()
		}
	}()
	select {
	case <-inFlight:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached the handler")
	}
	cancel() // the proxy shuts down while the client still waits
	select {
	case got := <-shuttingDown:
		if !got {
			t.Fatal("the request in flight was not ended as the proxy shutting down")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutting down never ended the request in flight")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run never returned after shutting down")
	}
}

func TestRunWithAFailedListenStartsNoBackgroundWork(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	ran := false
	s := &Servers{Public: &http.Server{Addr: busy.Addr().String(), ReadHeaderTimeout: time.Second}, Health: health.New(discard),
		background: func(context.Context) { ran = true }}
	if err := Run(context.Background(), s, discard); err == nil {
		t.Fatal("Run succeeded on a busy address")
	}
	if ran {
		t.Fatal("background work started although the server never listened")
	}
}

// When serving ends by itself (here: the server is closed) while Run's context is still live, the
// background work must stop with Run too.
func TestBackgroundWorkStopsWhenServingEndsOnItsOwn(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	s := &Servers{Public: &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}, Health: health.New(discard),
		background: func(ctx context.Context) {
			close(started)
			<-ctx.Done()
			close(stopped)
		}}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), s, discard) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not start the background work")
	}
	_ = s.Public.Close()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Run = %v, want http.ErrServerClosed", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the server closed")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("Run returned while the background work was still running")
	}
}

// Run releases the store when it returns, after the background work has stopped and the last try of the
// failed revocations (#1319), which does not wait for the upstream's stop, and also when the server never listened, so a failed start does not leak it.
func TestRunClosesTheStoreLastAndAfterAFailedListen(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	for _, tc := range []struct {
		name, addr string
		wantErr    bool
		want       string
	}{
		{"after serving", "127.0.0.1:0", false, "background stopped, last revocations, store closed"},
		{"after a failed listen", busy.Addr().String(), true, "last revocations, store closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string // Run's goroutine appends after the background work has ended
			started, tried := make(chan struct{}), make(chan struct{})
			s := &Servers{Public: &http.Server{Addr: tc.addr, Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}, Health: health.New(discard),
				background: func(ctx context.Context) {
					close(started)
					<-ctx.Done()
					time.Sleep(50 * time.Millisecond) // still stopping: a last try that didn't wait would come first
					events = append(events, "background stopped")
				},
				lastRevocations: func(ctx context.Context) {
					if end, ok := ctx.Deadline(); !ok || time.Until(end) > stopBudget || ctx.Err() != nil {
						t.Errorf("the last revocations' deadline %v (%v), want the shutdown's own, still ahead", end, ctx.Err())
					}
					events = append(events, "last revocations")
					close(tried)
				},
				closeUpstream: func(ctx context.Context) error { // one that takes all the time it is given
					select {
					case <-tried:
					case <-ctx.Done():
						t.Error("the last revocations waited for the upstream's stop")
					}
					return nil
				},
				closeStore: func() error { events = append(events, "store closed"); return nil }}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, s, discard) }()
			var runErr error
			select {
			case <-started: // it serves: stop it
				cancel()
				runErr = <-done
			case runErr = <-done: // the listen failed
			case <-time.After(10 * time.Second):
				t.Fatal("Run neither started the background work nor returned")
			}
			cancel()
			if (runErr != nil) != tc.wantErr {
				t.Fatalf("Run = %v, want an error: %v", runErr, tc.wantErr)
			}
			if got := strings.Join(events, ", "); got != tc.want {
				t.Fatalf("events = %q, want %q", got, tc.want)
			}
		})
	}
}

// A background job's pass that the stop itself cuts off is not logged as a failure.
func TestAPassCutOffByTheStopIsNotLoggedAsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logsink.Buffer
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			repeat(ctx, time.Second, slog.New(slog.NewTextHandler(&logs, nil)), "the pass failed", func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		synctest.Wait() // in its first pass
		stop()
		<-done
		if got := logs.String(); got != "" {
			t.Fatalf("logged %s", got)
		}
	})
}
