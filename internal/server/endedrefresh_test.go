package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
)

// heldRefreshIdP refreshes as the user seedSignedInUser signed in: it reports the token each refresh
// presents on asked, waits for answer, and returns renewed as the IdP's new refresh token.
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
// kept the IdP's new refresh token (#1242): the client is told the proxy is shutting down, and its
// retry at the next start presents that new token.
func TestAShutdownWaitsForARefreshAtTheIdPAndKeepsItsToken(t *testing.T) {
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN=")
	var current heldRefreshIdP
	wired := captureBroker(t, func(c broker.Config) broker.Config { current.IdP = c.IdP; c.IdP = current; return c })
	run := func(p heldRefreshIdP) runningProxy {
		current = p
		cfg, _, err := config.Load(nil, env, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		logs := newTLSLog()
		return startRun(t, started(t, cfg, logging.New(logs, "json")), logs)
	}
	refresh := func(p runningProxy, rt string) <-chan answer {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"test-app"}}
		req, err := http.NewRequest(http.MethodPost, "http://"+p.addr+"/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "mcp.example.com"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		got := make(chan answer, 1)
		go func() { res, err := http.DefaultClient.Do(req); got <- answer{res, err} }()
		return got
	}
	presented := func(p heldRefreshIdP, got <-chan answer) string {
		select {
		case rt := <-p.asked:
			return rt
		case a := <-got:
			t.Fatalf("the refresh was answered (%s) without asking the IdP", a.got(t).Status)
			return ""
		case <-time.After(10 * time.Second):
			t.Fatal("the refresh never reached the IdP")
			return ""
		}
	}

	first := heldRefreshIdP{asked: make(chan string, 1), answer: make(chan struct{}), renewed: "idp-refresh-2"}
	p := run(first)
	rt := seedSignedInUser(t, wired, "g", time.Now())
	got := refresh(p, rt)
	presented(first, got)
	p.cancel()
	select {
	case err := <-p.done:
		t.Fatalf("Run returned (%v) with a refresh still at the IdP", err)
	case <-time.After(300 * time.Millisecond): // long enough for a shutdown that does not wait
	}
	close(first.answer)
	res := (<-got).got(t)
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "shutting down") {
		t.Errorf("the refresh at shutdown: %d %q, want 503 the proxy is shutting down", res.StatusCode, body)
	}
	p.finished(t)

	second := heldRefreshIdP{asked: make(chan string, 1), answer: make(chan struct{}), renewed: "idp-refresh-3"}
	close(second.answer)
	p = run(second)
	got = refresh(p, rt)
	if token := presented(second, got); token != first.renewed {
		t.Errorf("after the restart the IdP was asked with %q, want its new token %q", token, first.renewed)
	}
	if res := (<-got).got(t); res.StatusCode != http.StatusOK {
		t.Errorf("the client's retry after the restart: %d, want 200", res.StatusCode)
	}
}
