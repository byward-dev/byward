package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/testcert"
)

// heldRefreshIdP refreshes as the user seedSignedInUser signed in (as refreshingIdP): it reports the
// token each refresh presents on asked, waits for answer, and returns renewed as the IdP's new
// refresh token.
type heldRefreshIdP struct {
	broker.IdP
	asked   chan string
	answer  chan struct{}
	renewed string
}

func (p heldRefreshIdP) Refresh(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
	p.asked <- rt
	select {
	case <-p.answer:
	case <-ctx.Done(): // as an HTTP call: its answer is lost
		return nil, idp.Tokens{}, &idp.Error{Class: idp.Unavailable, Err: ctx.Err()}
	}
	return &idp.Identity{Subject: signedInSubject, Issuer: signedInIssuer, Claims: map[string]any{"tid": fixtureTenant}}, idp.Tokens{RefreshToken: p.renewed}, nil
}

// A shutdown waits for a refresh the IdP is still answering, and the store closes only after it has
// kept the IdP's new refresh token (#1242), whether or not the client is still there: over HTTP/2,
// http.Server.Shutdown alone does not wait for a stream its client reset. A client still there is
// told the proxy is shutting down, and a retry at the next start presents that new token.
func TestAShutdownWaitsForARefreshAtTheIdPAndKeepsItsToken(t *testing.T) {
	for _, tr := range shutdownTransports {
		for _, leaves := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, client leaves %v", tr.name, leaves), func(t *testing.T) {
				settings, scheme := []string{"BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN="}, "http://"
				tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
				if tr.tls { // as runShutdownProxy, with authentication
					cert := testcert.Issue(t, testcert.Options{Hosts: []string{"mcp.example.com"}, Leaf: testcert.Valid(time.Now(), 90)})
					settings, scheme = append(settings, tlsSettings(t, cert)...), "https://"
					tlsConfig.RootCAs, tlsConfig.ServerName = cert.Roots, "mcp.example.com"
				}
				cfg := loadConfig(t, "https://mcp.example.com/mcp", settings...)
				client := &http.Client{Transport: tr.client(tlsConfig)}
				t.Cleanup(client.CloseIdleConnections)
				var current heldRefreshIdP
				wired := captureBroker(t, func(c broker.Config) broker.Config { current.IdP = c.IdP; c.IdP = current; return c })
				requests := make(chan context.Context, 2) // each request's context, as the server ends it
				run := func(p heldRefreshIdP) runningProxy {
					current = p
					logs := newTLSLog()
					s := started(t, cfg, logging.New(logs, "json"))
					next := s.Public.Handler
					s.Public.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests <- r.Context(); next.ServeHTTP(w, r) })
					return startRun(t, s, logs)
				}
				refresh := func(ctx context.Context, p runningProxy, rt string) <-chan sentAnswer {
					form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"test-app"}}
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+p.addr+"/token", strings.NewReader(form.Encode()))
					if err != nil {
						t.Fatal(err)
					}
					req.Host = "mcp.example.com"
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					got := make(chan sentAnswer, 1)
					go func() { res, err := client.Do(req); got <- sentAnswer{res, err} }()
					return got
				}
				presented := func(p heldRefreshIdP, got <-chan sentAnswer) string {
					select {
					case rt := <-p.asked:
						return rt
					case a := <-got:
						t.Fatalf("the refresh was answered (%s) without asking the IdP", a.got(t).Status)
					case <-time.After(10 * time.Second):
						t.Fatal("the refresh never reached the IdP")
					}
					return ""
				}

				first := heldRefreshIdP{asked: make(chan string, 1), answer: make(chan struct{}), renewed: "idp-refresh-2"}
				p := run(first)
				rt := seedSignedInUser(t, wired, "g", time.Now())
				ctx, leave := context.WithCancel(context.Background())
				defer leave()
				got := refresh(ctx, p, rt)
				presented(first, got)
				if leaves {
					leave()
					select {
					case <-(<-requests).Done():
					case <-time.After(10 * time.Second):
						t.Fatal("the proxy never saw its client leave")
					}
				}
				ended := make(chan struct{})
				p.s.Public.RegisterOnShutdown(func() { close(ended) }) // runs once serve has ended the requests
				p.cancel()
				select {
				case <-ended:
				case <-time.After(10 * time.Second):
					t.Fatal("the shutdown never started")
				}
				select {
				case err := <-p.done:
					t.Fatalf("Run returned (%v) with a refresh still at the IdP", err)
				case <-time.After(300 * time.Millisecond): // long enough for a shutdown that does not wait
				}
				close(first.answer)
				if !leaves {
					res := (<-got).got(t)
					if body, _ := io.ReadAll(res.Body); res.ProtoMajor != tr.proto || res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "shutting down") {
						t.Errorf("the refresh at shutdown: %s %d, want HTTP/%d, 503 the proxy is shutting down", res.Proto, res.StatusCode, tr.proto) // no body: a 200's holds tokens
					}
				}
				p.finished(t)

				second := heldRefreshIdP{asked: make(chan string, 1), answer: make(chan struct{}), renewed: "idp-refresh-3"}
				close(second.answer)
				p = run(second)
				got = refresh(context.Background(), p, rt)
				if token := presented(second, got); token != first.renewed {
					t.Errorf("after the restart the IdP was asked with %q, want its new token %q", token, first.renewed)
				}
				if res := (<-got).got(t); res.StatusCode != http.StatusOK {
					t.Errorf("the client's retry after the restart: %d, want 200", res.StatusCode)
				}
			})
		}
	}
}

// The wait for the running handlers ends with them, or with its deadline when one hangs.
func TestTheWaitForHandlersEndsWithThemOrItsDeadline(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	h, wait := waitsForHandlers(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(entered); <-release }))
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	<-entered
	ended, end := context.WithCancel(context.Background())
	end()
	if err := wait(ended); !errors.Is(err, context.Canceled) {
		t.Errorf("the wait for a handler that hangs returned %v at its deadline, want its context's error", err)
	}
	close(release)
	if err := wait(context.Background()); err != nil {
		t.Errorf("the wait after the handler returned: %v", err)
	}
}
