package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/health"
	"github.com/byward-dev/byward/internal/testutil/silentport"
	"github.com/byward-dev/byward/internal/testutil/testcert"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// The exit has one budget, ShutdownTimeout, from the stop signal to the process's exit (#710): Run's
// shutdown, then FlushReserve for the tracing flush. Every step Run waits for has its own bound,
// and each fits inside Run's part, while the store is still open.
func TestEveryShutdownStepFitsInsideTheExitBudget(t *testing.T) {
	// The documented values, as literals (ADR-0018 §9, docs/how-to/deploy.md): 25 s fits a
	// Kubernetes pod's 30 s grace, and the relation below alone would let both stretch (#1176).
	if ShutdownTimeout != 25*time.Second || FlushReserve != 2*time.Second {
		t.Fatalf("ShutdownTimeout %s, FlushReserve %s; want 25s and 2s", ShutdownTimeout, FlushReserve)
	}
	if stopBudget+FlushReserve != ShutdownTimeout || FlushReserve <= 0 {
		t.Fatalf("Run's budget %s + FlushReserve %s, want ShutdownTimeout %s with a reserve above 0", stopBudget, FlushReserve, ShutdownTimeout)
	}
	for _, step := range []struct {
		name  string
		bound time.Duration
	}{
		// A callback that has spent its login finishes on its own, detached from its request, and the
		// shutdown waits for it (ADR-0018 §9, #672).
		{"a callback past its login (broker.CallbackTimeout)", broker.CallbackTimeout},
		// A refresh that has asked the IdP finishes on its own too, the write or revocation after it
		// included (#1242).
		{"a refresh at the IdP (broker.RefreshTimeout)", broker.RefreshTimeout},
		// A revocation finishes detached, each call with its own bound: a /revoke by a client refused at
		// lookup makes three in a row, the client's lookup, the token's, then its revocation (#693).
		{"three detached store calls (3 × broker.DetachedTimeout)", 3 * broker.DetachedTimeout},
		// stdin closed, then SIGTERM, then SIGKILL, a grace apart: the stop's 10 s in ADR-0018 (amended
		// 2026-11-28). Then the pipes a process outside its group holds are closed a grace later
		// (Process.wait), so the bound here is 15 s.
		{"a stdio process's stop (3 × stdio.DefaultKillGrace)", 3 * stdio.DefaultKillGrace},
	} {
		if step.bound >= stopBudget {
			t.Errorf("%s takes up to %s, not inside Run's shutdown budget %s", step.name, step.bound, stopBudget)
		}
	}
}

var internalListenLine = regexp.MustCompile(`"msg":"internal listener","listen":"([^"]+)"`)

// shortenStopBudget makes Run's shutdown budget d for the test.
func shortenStopBudget(t *testing.T, d time.Duration) {
	t.Helper()
	old := stopBudget
	stopBudget = d
	t.Cleanup(func() { stopBudget = old })
}

// Every step of a shutdown shares one deadline (#710): a request that finishes late, an internal
// connection that never sends its headers and an upstream that never stops all end by it, and Run
// returns within it, where each step once had a fresh ShutdownTimeout of its own. The upstream's
// stop starts while the request is still finishing, once requests are ended, and the store closes
// only after the listeners and the upstream are done, as a request finishing detached still uses it.
func TestOneDeadlineEndsEveryStepOfAShutdown(t *testing.T) {
	const budget, late = 1500 * time.Millisecond, 1000 * time.Millisecond
	shortenStopBudget(t, budget)

	var mu sync.Mutex
	var steps []string
	step := func(s string) { mu.Lock(); steps = append(steps, s); mu.Unlock() }
	inRequest := make(chan struct{})
	upstreamCtx, revocationsCtx := make(chan context.Context, 1), make(chan context.Context, 1)
	storeClosed := make(chan struct{})
	s := &Servers{
		Public: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			close(inRequest)
			<-r.Context().Done() // ended at the shutdown's start
			time.Sleep(late)     // then finishes detached, as a callback past its login does
			step("request finished")
		})},
		Internal: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Minute, Handler: http.NotFoundHandler()}, // longer than the test
		Health:   health.New(discard),
		closeUpstream: func(ctx context.Context) error { // an upstream that ignores the stop
			step("upstream stopping")
			upstreamCtx <- ctx
			<-ctx.Done()
			time.Sleep(20 * time.Millisecond) // killing what is left takes a moment
			step("upstream given up")
			return ctx.Err()
		},
		lastRevocations: func(ctx context.Context) { revocationsCtx <- ctx },
		closeStore:      func() error { step("store closed"); close(storeClosed); return nil },
	}
	logs := newTLSLog()
	p := startRun(t, s, logs)
	go func() { _, _ = http.Post("http://"+p.addr+"/", "text/plain", nil) }() // ended by the shutdown
	<-inRequest
	internal := internalListenLine.FindStringSubmatch(logs.String())
	if internal == nil {
		t.Fatalf("no internal listener line:\n%s", logs.String())
	}
	stalled, err := net.Dial("tcp", internal[1])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stalled.Close() })
	if _, err := stalled.Write([]byte("GET /metrics HTTP/1.1\r\nHost: x\r\n")); err != nil { // headers never finished
		t.Fatal(err)
	}

	start := time.Now()
	p.cancel()
	select {
	case err := <-p.done: // the internal listener's shutdown ran out of time: Run reports it
		if err == nil || !strings.Contains(err.Error(), "internal shutdown") {
			t.Errorf("Run = %v, want the internal listener's shutdown cut by the deadline", err)
		}
	case <-time.After(budget + 2*time.Second):
		t.Fatal("Run did not return")
	}
	if took := time.Since(start); took > budget+700*time.Millisecond {
		t.Errorf("Run returned %s after the stop, want within its budget %s", took, budget)
	}
	ctx := <-upstreamCtx
	if d, ok := ctx.Deadline(); !ok || d.After(start.Add(budget+100*time.Millisecond)) {
		t.Errorf("the upstream's stop has deadline %v (set %v), want the shutdown's, by %v", d, ok, start.Add(budget))
	}
	want, _ := ctx.Deadline()
	if d, ok := (<-revocationsCtx).Deadline(); !ok || !d.Equal(want) {
		t.Errorf("the last revocations have deadline %v (set %v), want the upstream's stop's, %v", d, ok, want)
	}
	<-storeClosed // past the deadline Run starts the close and does not wait for it
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"upstream stopping", "request finished", "upstream given up", "store closed"}; !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
}

// Closing the store shares the exit's deadline (#1374): Run waits for a close that fits, and leaves one
// that never ends, as with a PostgreSQL that stopped answering, to the process's exit. Neither is a
// failure of Run's, so the exit code stays 0.
func TestTheStoresCloseHoldsTheExitOnlyUntilTheDeadline(t *testing.T) {
	const budget = 1000 * time.Millisecond
	shortenStopBudget(t, budget)
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	for name, tc := range map[string]struct {
		before     time.Duration // what the step before it takes
		close      func() error
		atLeast    time.Duration
		wantLog    string
		wantClosed bool
	}{
		"a slow close is waited for":                      {0, func() error { time.Sleep(budget / 4); return nil }, budget / 4, "", true},
		"a failed close is logged":                        {0, func() error { return errors.New("disk gone") }, 0, "closing the store failed", true},
		"a close that never ends is left at the deadline": {0, func() error { <-never; return nil }, budget, "closing the store timed out", false},
		"after a slow step it gets only what is left":     {budget * 9 / 10, func() error { <-never; return nil }, budget, "closing the store timed out", false},
		"past the deadline it is started, not waited for": {budget * 11 / 10, func() error { <-never; return nil }, budget, "closing the store timed out", false},
	} {
		t.Run(name, func(t *testing.T) {
			var closed atomic.Bool
			logs := newTLSLog()
			p := startRun(t, &Servers{
				Public:        &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Minute, Handler: http.NotFoundHandler()},
				Health:        health.New(discard),
				closeUpstream: func(context.Context) error { time.Sleep(tc.before); return nil },
				closeStore:    func() error { err := tc.close(); closed.Store(true); return err },
			}, logs)
			start := time.Now()
			p.cancel()
			select {
			case err := <-p.done:
				if err != nil {
					t.Errorf("Run = %v, want nil", err)
				}
			case <-time.After(budget + 5*time.Second):
				t.Fatal("Run did not return")
			}
			if took := time.Since(start); took < tc.atLeast || took > budget+700*time.Millisecond {
				t.Errorf("Run returned %s after the stop, want between %s and its budget %s", took, tc.atLeast, budget)
			}
			if got := closed.Load(); got != tc.wantClosed {
				t.Errorf("the store had closed when Run returned: %t, want %t", got, tc.wantClosed)
			}
			if out := logs.String(); tc.wantLog == "" && strings.Contains(out, "closing the store") || !strings.Contains(out, tc.wantLog) {
				t.Errorf("log %q, want %q and no other line on the store's close", out, tc.wantLog)
			}
		})
	}
}

// A server that cannot listen exits by the same deadline, which starts then, when its store's close never ends.
func TestAFailedListenWaitsForTheStoresCloseOnlyUntilTheDeadline(t *testing.T) {
	const budget = 300 * time.Millisecond
	shortenStopBudget(t, budget)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- Run(context.Background(), &Servers{
			Public:     &http.Server{Addr: taken.Addr().String(), ReadHeaderTimeout: time.Minute, Handler: http.NotFoundHandler()},
			Health:     health.New(discard),
			closeStore: func() error { <-never; return nil },
		}, discard)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.HasPrefix(err.Error(), "listen: ") {
			t.Errorf("Run = %v, want the failed listen", err)
		}
	case <-time.After(budget + 5*time.Second):
		t.Fatal("Run did not return")
	}
	if took := time.Since(start); took < budget {
		t.Errorf("Run returned after %s, want the store's close given its budget %s", took, budget)
	}
}

// A stop while the store opens ends the startup at once (#710): a PostgreSQL server that accepts
// and never answers held it for the store's 30 s, signal or not.
func TestAStopWhileTheStoreOpensEndsTheStartup(t *testing.T) {
	_, port, _ := net.SplitHostPort(silentport.Addr(t)) // a PostgreSQL server that never answers
	env := postgresEnv(t, "host=127.0.0.1 port="+port+" user=byward sslmode=disable", "http://u/mcp")
	cfg, _, err := config.Load([]string{"--dev"}, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	s, err := New(ctx, cfg, discard)
	if err == nil {
		_ = s.closeStore()
		t.Fatal("New succeeded against a server that never answers")
	}
	if !errors.Is(err, context.Canceled) { // what main tells apart from a configuration error
		t.Errorf("New = %v, want an error that is context.Canceled", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("New returned %s after the start, want soon after the stop at 200ms", took)
	}
}

// A stop while the startup looks up the upstream's address cuts the lookup short (#710): it only
// decides a warning, so the startup goes on at once, where it once waited out the lookup's 2 s.
func TestAStopCutsTheStartupsUpstreamLookupShort(t *testing.T) {
	old := lookupNetIP
	t.Cleanup(func() { lookupNetIP = old })
	looked := make(chan struct{})
	lookupNetIP = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		close(looked)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	cfg := noAuthHopConfig(t, "http://upstream.example/mcp") // a credential in clear: the lookup runs
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := New(ctx, cfg, discard); err != nil {
		t.Fatal(err)
	}
	select {
	case <-looked:
	default:
		t.Fatal("the startup never looked the upstream up, so this test proves nothing")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("New returned %s after the start, want soon after the stop at 100ms", took)
	}
}

// Kill with an HTTP upstream, which runs no process, does nothing: a second stop signal then ends the
// proxy by its default action, never by a panic.
func TestKillWithAnHTTPUpstreamDoesNothing(t *testing.T) {
	(&Servers{}).Kill()
}

// A request that ignores its end holds the public listener's shutdown only until the deadline
// (#710): Run returns by then, reporting the cut, and the exit stays inside its budget. So does one
// whose client left over HTTP/2, which only Run's own wait for its handlers sees (#1242).
func TestARequestThatIgnoresTheShutdownHoldsItOnlyUntilTheDeadline(t *testing.T) {
	t.Run("HTTP/1.1", func(t *testing.T) { heldUntilTheDeadline(t, false) })
	t.Run("HTTP/2, its client gone", func(t *testing.T) { heldUntilTheDeadline(t, true) })
}

// heldUntilTheDeadline shuts Run down under a handler that never returns: over HTTP/1.1 with its
// client waiting, or over HTTP/2 after its client left.
func heldUntilTheDeadline(t *testing.T, http2 bool) {
	t.Helper()
	const budget = 800 * time.Millisecond
	shortenStopBudget(t, budget)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // after Run has returned: cleanups run last first
	inRequest := make(chan context.Context, 1)
	s := &Servers{
		Public: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			inRequest <- r.Context()
			<-release // ignores its request's end
		})},
		Health: health.New(discard),
	}
	client, scheme := http.DefaultClient, "http://"
	if http2 {
		cert := testcert.Issue(t, testcert.Options{Hosts: []string{"localhost"}, Leaf: testcert.Valid(time.Now(), 90)})
		certFile, keyFile := cert.Write(t, t.TempDir())
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		s.Public.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
		client = &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: cert.Roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}}}
		t.Cleanup(client.CloseIdleConnections)
		scheme = "https://"
	}
	p := startRun(t, s, newTLSLog())
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+p.addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = client.Do(req) }() // ended by the shutdown, or by leaving
	request := <-inRequest
	if http2 {
		leave()
		<-request.Done() // the proxy has seen its client leave
	}
	start := time.Now()
	p.cancel()
	select {
	case err := <-p.done:
		if err == nil || !strings.Contains(err.Error(), "shutdown") {
			t.Errorf("Run = %v, want the public listener's shutdown cut by the deadline", err)
		}
	case <-time.After(budget + 3*time.Second):
		t.Fatal("Run did not return by the deadline")
	}
	if took := time.Since(start); took > budget+500*time.Millisecond {
		t.Errorf("Run returned %s after the stop, want within its budget %s", took, budget)
	}
}
