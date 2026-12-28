package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/clientdocs"
	"github.com/byward-dev/byward/internal/testutil/clientsim"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
)

// brokerCell is what one lifecycle cell of the broker pins.
type brokerCell struct {
	status int
	body   string   // in the answer
	warns  []string // every WARN or ERROR line, by message
	audit  []string // every audit event, as "event outcome"
}

// serveIn serves r to the broker in-process with ctx, as the server would: through the logging
// middleware, so error pages carry their reference.
func (e *env) serveIn(ctx context.Context, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(w, r.WithContext(ctx))
	return w
}

// serving starts serving r to the broker's handler in ctx and returns where its answer arrives.
func (e *env) serving(ctx context.Context, r *http.Request) <-chan *httptest.ResponseRecorder {
	got := make(chan *httptest.ResponseRecorder, 1)
	go func() { got <- e.serveIn(ctx, r) }()
	return got
}

// formRequest is a POST of a form to path, from a browser on our origin, as answer sends one.
func formRequest(path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, issuer+path, body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", issuer)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return r
}

// pinned fails t unless w and the broker's logs since mark are want.
func (e *env) pinned(t *testing.T, w *httptest.ResponseRecorder, logMark, auditMark int, want brokerCell) {
	t.Helper()
	if w.Code != want.status || !strings.Contains(w.Body.String(), want.body) {
		t.Errorf("answered %d %q; want %d with %q", w.Code, w.Body, want.status, want.body)
	}
	if got := e.answered(t, w, logMark, auditMark); !slices.Equal(got.warns, want.warns) || !slices.Equal(got.audit, want.audit) {
		t.Errorf("logged %q and audited %q; want %q and %q", got.warns, got.audit, want.warns, want.audit)
	}
}

// endedAnswer fails t unless w answers a request that ended as end does (499 recorded, or 503 and
// close at shutdown), with nothing logged as a failure or audited since the marks (#527).
func (e *env) endedAnswer(t *testing.T, end lifecycle.Ended, w *httptest.ResponseRecorder, logMark, auditMark int) {
	t.Helper()
	end.Answered(t, w)
	e.pinned(t, w, logMark, auditMark, brokerCell{status: end.Status, body: end.Body})
}

// marks are where the cell's own logs and audit events begin.
func (e *env) marks() (int, int) { return len(e.logs.String()), len(e.audit.String()) }

// cutIn serves r, its body a lifecycle.CutBody, until the broker has read the body's first byte,
// then ends the request as end does. A client that went away takes its connection, which fails the
// rest of the read; a shutdown is served through a real server instead (shutDownIn). It returns
// what the broker answered.
func (e *env) cutIn(t *testing.T, end lifecycle.Ended, r *http.Request, body *lifecycle.CutBody) *httptest.ResponseRecorder {
	t.Helper()
	if end.Ending == lifecycle.Shutdown {
		return e.shutDownIn(t, r, body)
	}
	ctx, stop := end.Start(context.Background())
	defer stop() // ends the request on a failure path too, so its serve goroutine returns
	got := e.serving(ctx, r)
	select {
	case <-body.Started():
	case <-time.After(5 * time.Second):
		body.Stop()
		t.Fatal("the broker never read the request body")
	}
	stop()
	body.Cut()
	select {
	case w := <-got:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("the broker never answered")
		return nil
	}
}

// shutDownIn sends r, its body a lifecycle.CutBody, to the broker through a real server wrapped as
// the proxy wraps its own (shutdown.CutsBodyReads), until the broker has read the body's first
// byte, then shuts the server's requests down. The client goes on holding its body: the server's
// read deadline ends the broker's read (#697). It returns what the client got.
func (e *env) shutDownIn(t *testing.T, r *http.Request, body *lifecycle.CutBody) *httptest.ResponseRecorder {
	t.Helper()
	srv, shutDown := lifecycle.NewShutdownServer(t, e.srv.Config.Handler)
	srv.StartTLS()
	defer srv.Close() // waits for the broker's handler, so after the body has stopped
	defer body.Stop()
	req, err := http.NewRequest(r.Method, srv.URL+r.URL.RequestURI(), body) //nolint:gosec // G704: the test's own server
	if err != nil {
		t.Fatal(err)
	}
	req.Header, req.Host = r.Header.Clone(), r.Host
	req.Header.Set("Expect", "100-continue") // the body's first byte is sent once the broker reads it
	client := srv.Client()
	client.Transport.(*http.Transport).ExpectContinueTimeout = time.Minute
	type answer struct {
		res *http.Response
		err error
	}
	got := make(chan answer, 1)
	go func() { res, err := client.Do(req); got <- answer{res, err} }() //nolint:gosec // G704: the test's own server
	select {
	case <-body.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("the broker never read the request body")
	}
	shutDown()
	var a answer
	select {
	case a = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the broker never answered")
	}
	if a.err != nil {
		t.Fatalf("no answer: %v", a.err)
	}
	defer func() { _ = a.res.Body.Close() }()
	w := httptest.NewRecorder()
	for k, v := range a.res.Header {
		w.Header()[k] = v
	}
	if a.res.Close { // the client reads Connection: close into Close
		w.Header().Set("Connection", "close")
	}
	w.WriteHeader(a.res.StatusCode)
	_, _ = io.Copy(w, a.res.Body)
	return w
}

// endingAfter is a request context that ends as end does once the store's named method returns:
// the request was live for every store call before it, as one that ends while it waits on the IdP
// after its lookups (#693: a store fails a call on an ended context). It fails t if the request
// never made that call, so a cell whose answer matches a live one cannot pass untested.
func (e *env) endingAfter(t *testing.T, end lifecycle.Ended, method string) context.Context {
	t.Helper()
	ctx, stop := end.Start(context.Background())
	t.Cleanup(func() {
		if ctx.Err() == nil {
			t.Errorf("the request never ended: no %s call", method)
		}
		stop()
	})
	e.st.AfterCall(method, func(context.Context) { stop() })
	return ctx
}

// endedCtx is a request context that ended as e does.
func endedCtx(e lifecycle.Ended) context.Context {
	ctx, stop := e.Start(context.Background())
	stop()
	return ctx
}

// The broker's lifecycle matrix (#672): its requests' endings, crossed with the states its work
// can be in: before its body read or client lookup, reading its body, and waiting on a client
// lookup (the CIMD fetch, or a client's keys) or the IdP. A request that ended is answered by how it
// ended, with nothing logged as a failure or audited; a callback past its spent login finishes, so
// a shutdown keeps its sign-in and a browser that went away gets nothing. The CIMD fetch's own cells
// are in TestTheCIMDFetchLifecycleMatrix (internal/registration), and a refresh's wait for its
// grant's lock is in TestARefreshWaitingForAnotherOfItsGrantEndsWithItsRequest.
//
// An IdP call that fails on an ended request keeps the signals of a real IdP failure, and only an
// Unavailable one, the ending's own, logs nothing (requestEnded's rule, #700).
//
// The same class, outside these cells (#672 known residuals): the throttled /authorize's lookup
// answers an ended request 429, harmlessly; the admin consent redirect has no wait (it logs one
// INFO line and shows a page).
func TestTheBrokerLifecycleMatrix(t *testing.T) {
	const (
		whole       = "the broker writes whole answers: no interim response, stream, trailer or upgrade"
		noOutbound  = "nothing goes outbound before the broker reads a body or looks a client up"
		noPreBound  = "the broker sets no bound on its work before a body read or lookup"
		readBound   = "the server's ReadTimeout bounds a stalled body, not the broker; a shutdown ends it (shutdown.CutsBodyReads)"
		inFlightOut = "nothing goes outbound while the broker reads a body"
	)
	at := func(e lifecycle.Ending, s lifecycle.State) lifecycle.Cell { return lifecycle.Cell{Ending: e, State: s} }
	m := map[lifecycle.Cell]lifecycle.Case{}
	for _, e := range lifecycle.Endings {
		for _, s := range []lifecycle.State{lifecycle.After1xx, lifecycle.Streaming, lifecycle.TrailerPending, lifecycle.UpgradeRequested} {
			m[at(e, s)] = lifecycle.Unreachable(whole)
		}
	}
	m[at(lifecycle.Completes, lifecycle.NotStarted)] = lifecycle.Unreachable("a request that completes got past its body read or lookup")
	m[at(lifecycle.UpstreamGone, lifecycle.NotStarted)] = lifecycle.Unreachable(noOutbound)
	m[at(lifecycle.Timeout, lifecycle.NotStarted)] = lifecycle.Unreachable(noPreBound)
	m[at(lifecycle.Completes, lifecycle.BodyInFlight)] = lifecycle.NotRun("TestTokenAndRevokeReadAFormOfUpTo64KiB and the registration tests pin a body read whole")
	m[at(lifecycle.UpstreamGone, lifecycle.BodyInFlight)] = lifecycle.Unreachable(inFlightOut)
	m[at(lifecycle.Timeout, lifecycle.BodyInFlight)] = lifecycle.Unreachable(readBound)
	m[at(lifecycle.Completes, lifecycle.AwaitingHeaders)] = lifecycle.NotRun("TestRealCIMDClientsSignInAndRedeem pins a lookup the fetch answers")
	m[at(lifecycle.UpstreamGone, lifecycle.AwaitingHeaders)] = lifecycle.NotRun("TestTransientMetadataFailuresAreServiceUnavailable and TestATransientFailureAtTheConsentAnswerIsServiceUnavailable pin a failed fetch's 503")
	m[at(lifecycle.Timeout, lifecycle.AwaitingHeaders)] = lifecycle.NotRun("a fetch that times out is a transient failure, answered as upstream gone; TestTheCIMDFetchLifecycleMatrix pins the timeout")

	for _, end := range lifecycle.ContextEndings {
		// A request that ended before its store calls: each fails with the ending's error, as on a SQL
		// store (memstore fails a call on an ended context), and the request is answered by how it
		// ended, with nothing logged as a failure or audited (endedStoreCall, #693).
		m[at(end.Ending, lifecycle.NotStarted)] = lifecycle.Pinned(func(t *testing.T) {
			// silentCallback is a prompt=none sign-in's callback, with its login cookie.
			silentCallback := func(t *testing.T) (*env, *http.Request) {
				e, res := silentLogin(t, nil) // the IdP signs the user in silently, so a live callback finishes
				login, cb := e.toCallback(t, res)
				r := httptest.NewRequest(http.MethodGet, issuer+"/callback/entra?"+cb.RawQuery, nil)
				r.AddCookie(login)
				return e, r
			}
			authorize := func(extra url.Values) *http.Request {
				return httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+authorizeQuery(extra).Encode(), nil)
			}
			readies := map[string]func(t *testing.T) (*env, *http.Request){
				"/token, a refresh": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t)
					return e, formRequest("/token", strings.NewReader(refreshForm(e.offline(t)["refresh_token"].(string), clientID).Encode()))
				},
				"/token, a code": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t)
					return e, formRequest("/token", strings.NewReader(redeemForm(e.signIn(t, nil).Query().Get("code"), nil).Encode()))
				},
				"/token, a reused code": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t)
					code := e.signIn(t, nil).Query().Get("code")
					if res, body := e.redeem(t, code, nil); res.StatusCode != http.StatusOK {
						t.Fatalf("redeem: %d %v", res.StatusCode, body)
					}
					return e, formRequest("/token", strings.NewReader(redeemForm(code, nil).Encode()))
				},
				"/token, a DCR client's lookup": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withDCR(nil))
					c := dcrSignInTo(t, e, "https://app.example/cb")
					return e, formRequest("/token", strings.NewReader(refreshForm(c.tokens["refresh_token"].(string), c.clientID).Encode()))
				},
				"/token, a DCR client's code with offline_access": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withDCR(nil))
					id, code := dcrCode(t, e, "https://app.example/cb")
					f := redeemForm(code, url.Values{"client_id": {id}, "redirect_uri": {"https://app.example/cb"}})
					return e, formRequest("/token", strings.NewReader(f.Encode()))
				},
				"/token, a refresh reused past the grace": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
					rt := e.offline(t)["refresh_token"].(string)
					if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
						t.Fatalf("refresh: %d %v", res.StatusCode, body)
					}
					e.now = e.now.Add(grace)
					return e, formRequest("/token", strings.NewReader(refreshForm(rt, clientID).Encode()))
				},
				"/revoke, a DCR client's refresh token": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withDCR(nil))
					c := dcrSignInTo(t, e, "https://app.example/cb")
					return e, formRequest("/revoke", strings.NewReader(url.Values{"token": {c.tokens["refresh_token"].(string)}, "client_id": {c.clientID}}.Encode()))
				},
				"/authorize, a DCR client's lookup": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withDCR(nil))
					id := registerDCR(t, e, "https://app.example/cb")
					return e, authorize(url.Values{"client_id": {id}, "redirect_uri": {"https://app.example/cb"}})
				},
				"/authorize, a remembered consent": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withRemember(t, nil))
					h := e.remember(t, nil)
					r := authorize(nil)
					r.AddCookie(h)
					return e, r
				},
				"/authorize prompt=none, a remembered consent": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withRemember(t, nil))
					h := e.remember(t, nil)
					r := authorize(silent(nil))
					r.AddCookie(h)
					return e, r
				},
				"/consent, its answer": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t)
					p := e.showConsent(t, nil)
					e.now = e.now.Add(ConsentDelay)
					r := e.answerRequest(p, "allow", nil)
					return e, r
				},
				"/callback, its login": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t)
					cookie, cb := e.startLogin(t, nil)
					r := httptest.NewRequest(http.MethodGet, issuer+"/callback/entra?"+cb.RawQuery, nil)
					r.AddCookie(cookie)
					return e, r
				},
				"/callback prompt=none, its login": silentCallback,
				"/register": func(t *testing.T) (*env, *http.Request) {
					e := newEnv(t, withDCR(nil))
					r := httptest.NewRequest(http.MethodPost, issuer+"/register", strings.NewReader(`{"client_name":"App","redirect_uris":["https://app.example/cb"]}`))
					r.Header.Set("Content-Type", "application/json")
					return e, r
				},
			}
			// Every store call on each path, in order (#714): the request ends right before it, and is
			// answered by how it ended, unless the call runs detached from it; a detached call's rule says
			// how its request answers then. A detached call with no rule fails the walk, and so does a
			// rule the walk never meets.
			walk := storeWalk{end: end, met: map[detachedCall]bool{}, rules: map[detachedCall]detachedRule{},
				live: map[string]int{ // each path's live answer, so a live run that fails early cannot drop rows
					"/token, a refresh": http.StatusOK, "/token, a code": http.StatusOK, "/token, a DCR client's lookup": http.StatusOK,
					"/token, a DCR client's code with offline_access": http.StatusOK, "/token, a reused code": http.StatusBadRequest,
					"/token, a refresh reused past the grace": http.StatusBadRequest, "/revoke, a DCR client's refresh token": http.StatusOK,
					"/authorize, a DCR client's lookup": http.StatusOK, "/authorize, a remembered consent": http.StatusSeeOther,
					"/authorize prompt=none, a remembered consent": http.StatusSeeOther, "/consent, its answer": http.StatusSeeOther,
					"/callback, its login":             http.StatusFound,
					"/callback prompt=none, its login": http.StatusFound, "/register": http.StatusCreated,
				},
				landed: map[string]func(*testing.T, *env){
					"/revoke, a DCR client's refresh token": func(t *testing.T, e *env) {
						if !e.grantGone(t, lastGrant(e.st)) {
							t.Error("the revocation did not reach the store")
						}
					},
				}}
			for _, ending := range []lifecycle.Ending{lifecycle.ClientGone, lifecycle.Shutdown} {
				for k, rule := range map[detachedCall]detachedRule{
					{path: "/token, a reused code", method: "RevokeGrant"}:                         answersAsLive,
					{path: "/token, a refresh reused past the grace", method: "RevokeGrant"}:       answersAsLive,
					{path: "/token, a DCR client's lookup", method: "UseClient"}:                   answersAsLive,
					{path: "/token, a DCR client's code with offline_access", method: "UseClient"}: answersAsLive,
					{path: "/revoke, a DCR client's refresh token", method: "Client"}:              landsThenEnded,
					{path: "/revoke, a DCR client's refresh token", method: "RefreshToken"}:        landsThenEnded,
					{path: "/revoke, a DCR client's refresh token", method: "RevokeGrant"}:         landsThenEnded,
				} {
					k.ending = ending
					walk.rules[k] = rule
				}
			}
			// The callback past its spent login finishes at a shutdown, so no sign-in is lost. A browser
			// that went away by the time the IdP exchange returned, or before the grant is created, is
			// answered then (gone checks both times), which the walk sees as ended; one that went away
			// after that gets its sign-in finished, and its code reaches no one. A silent sign-in reads
			// its remembered consent again between the two checks, once the IdP has signed the user in.
			for _, path := range []string{"/callback, its login", "/callback prompt=none, its login"} {
				for _, k := range []detachedCall{{method: "CreateGrant", ending: lifecycle.Shutdown}, {method: "PutCode", ending: lifecycle.Shutdown}, {method: "PutCode", ending: lifecycle.ClientGone}} {
					k.path = path
					walk.rules[k] = answersAsLive
				}
			}
			walk.rules[detachedCall{"/callback prompt=none, its login", "Consent", lifecycle.Shutdown}] = answersAsLive
			for name, ready := range readies {
				t.Run(name, func(t *testing.T) { walk.walk(t, name, ready) })
			}
			walk.stale(t)
			// A client assertion's replay check is no memstore call: it fails on the ended request, which
			// is answered by the ending before the refresh token is looked up.
			t.Run("/token, a client assertion's replay check", func(t *testing.T) {
				e := newEnv(t)
				rt := e.offline(t)["refresh_token"].(string)
				e.b.cfg.Clients = replayCheckedClients{e.b.cfg.Clients, nil} // its authentication is a store call
				e.st.AfterCall("RefreshToken", func(context.Context) { t.Error("the refresh token was looked up: the replay check did not answer") })
				lm, am := e.marks()
				e.endedAnswer(t, end, e.serveIn(endedCtx(end), formRequest("/token", strings.NewReader(refreshForm(rt, clientID).Encode()))), lm, am)
			})
			// A refresh whose request ends as the IdP refresh returns: the rotation after it fails with the
			// ending's error and is answered by the ending. The IdP's new tokens are kept, so the
			// client's retry with the same refresh token still refreshes, though the IdP's refresh
			// tokens are single use (#92).
			t.Run("/token, a refresh's rotation", func(t *testing.T) {
				e := newEnv(t)
				e.fake.Set(fakeidp.WithSingleUseRefreshTokens(true))
				rt := e.offline(t)["refresh_token"].(string)
				ctx, stop := end.Start(context.Background())
				t.Cleanup(stop)
				inner := e.b.cfg.IdP
				e.b.cfg.IdP = refresherFunc{IdP: inner, refresh: func(c context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
					defer stop() // the IdP answered; the request ends before the rotation
					return inner.Refresh(c, rt)
				}}
				rotated := false
				e.st.AfterCall("RotateRefreshToken", func(call context.Context) {
					rotated = true
					if call.Err() == nil {
						t.Error("the rotation ran on a live context: the request had not ended")
					}
				})
				lm, am := e.marks()
				e.endedAnswer(t, end, e.serveIn(ctx, formRequest("/token", strings.NewReader(refreshForm(rt, clientID).Encode()))), lm, am)
				if !rotated {
					t.Error("the rotation never ran on the ended request")
				}
				e.b.cfg.IdP = inner
				e.st.AfterCall("RotateRefreshToken", func(context.Context) {}) // the retry rotates on a live request
				if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
					t.Errorf("the client's retry: %d %v; want 200 without a new sign-in", res.StatusCode, body)
				}
			})
			// A rate-limited callback still spends a silent login (#150): the limit is audited, as it is
			// decided before any store call, and the spend that fails is answered by the ending.
			t.Run("/callback prompt=none, a rate-limited login", func(t *testing.T) {
				e, r := silentCallback(t)
				e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
				lm, am := e.marks()
				w := e.serveIn(endedCtx(end), r)
				end.Answered(t, w)
				e.pinned(t, w, lm, am, brokerCell{status: end.Status, body: end.Body, audit: []string{"rate_limited failure"}})
			})
			// At each site that checks endedStoreCall itself, a real outage on a request that also ended
			// keeps its own answer and its failure signal: only the ending's error is answered by the ending.
			for _, tc := range []struct {
				site, fail string
				limited    bool // the callback is rate limited
				want       brokerCell
			}{
				{site: "/register", fail: "CreateClient", want: brokerCell{status: http.StatusServiceUnavailable, body: "could not store the registration",
					warns: []string{"registering a client failed"}, audit: []string{"client_registered failure"}}},
				{site: "/authorize, a DCR client's lookup", fail: "Client", want: brokerCell{status: http.StatusServiceUnavailable, body: "could not load this app",
					warns: []string{"loading a client registration failed"}}},
				{site: "/authorize, a remembered consent", fail: "Consent", want: brokerCell{status: http.StatusOK, body: "wants to use", // asks instead
					warns: []string{"checking remembered consent failed; asking"}, audit: []string{"consent_shown success"}}},
				{site: "/authorize prompt=none, a remembered consent", fail: "Consent", want: brokerCell{status: http.StatusFound, body: "temporarily_unavailable",
					warns: []string{"checking remembered consent failed"}, audit: []string{"consent_silent failure"}}},
				{site: "/consent, its answer", fail: "PriorAnswer", want: brokerCell{status: http.StatusInternalServerError, body: "Something went wrong",
					warns: []string{"broker error"}}},
				{site: "/callback, its login", fail: "SpendLogin", want: brokerCell{status: http.StatusInternalServerError, body: "Something went wrong",
					warns: []string{"broker error"}}},
				{site: "/callback prompt=none, its login", fail: "SpendLogin", want: brokerCell{status: http.StatusFound, body: "could+not+record+the+sign-in",
					warns: []string{"recording a used login failed"}, audit: []string{"consent_silent failure"}}},
				{site: "/callback prompt=none, its login", fail: "SpendLogin", limited: true, want: brokerCell{status: http.StatusFound, body: "too+many+sign-in+attempts",
					warns: []string{"recording a used login failed"}, audit: []string{"rate_limited failure", "consent_silent failure"}}},
			} {
				name := tc.site + ", a store that is down"
				if tc.limited {
					name = "/callback prompt=none, a rate-limited login, a store that is down"
				}
				t.Run(name, func(t *testing.T) {
					e, r := readies[tc.site](t)
					if tc.limited {
						e.b.cfg.Limiter = stubLimiter{endpoints: map[string]bool{"callback": true}}
					}
					e.st.Fail(errStoreDown, tc.fail) // memstore returns it before it looks at the context
					lm, am := e.marks()
					e.pinned(t, e.serveIn(endedCtx(end), r), lm, am, tc.want)
				})
			}
			// Only the ending's own error is answered by the ending: a store that fails for real, or a
			// call that runs out its own time, on a request that also ended, is still logged and
			// answered as a store outage, so a lost write is never silenced (endedStoreCall).
			for name, err := range map[string]error{
				"/token, a refresh whose store is down":        errStoreDown,
				"/token, a refresh whose store call timed out": fmt.Errorf("querying: %w", context.DeadlineExceeded),
			} {
				t.Run(name, func(t *testing.T) {
					e := newEnv(t)
					r := formRequest("/token", strings.NewReader(refreshForm(e.offline(t)["refresh_token"].(string), clientID).Encode()))
					e.st.Fail(err, "RefreshToken") // memstore returns it before it looks at the context
					lm, am := e.marks()
					e.pinned(t, e.serveIn(endedCtx(end), r), lm, am, brokerCell{status: http.StatusServiceUnavailable, warns: []string{"looking up a refresh token failed"}, audit: []string{"token_rejected failure"}})
				})
			}
		})

		m[at(end.Ending, lifecycle.BodyInFlight)] = lifecycle.Pinned(func(t *testing.T) {
			t.Run("/register", func(t *testing.T) {
				e := newEnv(t, withDCR(nil))
				lm, am := e.marks()
				body := lifecycle.NewCutBody(`{"redirect_uris":["https://app.example/cb"]}`)
				r := httptest.NewRequest(http.MethodPost, issuer+"/register", body)
				r.Header.Set("Content-Type", "application/json")
				e.endedAnswer(t, end, e.cutIn(t, end, r, body), lm, am)
			})
			for _, path := range []string{"/token", "/revoke"} {
				t.Run(path, func(t *testing.T) {
					e := newEnv(t)
					lm, am := e.marks()
					body := lifecycle.NewCutBody(url.Values{"client_id": {clientID}, "token": {"x"}, "grant_type": {"refresh_token"}}.Encode())
					e.endedAnswer(t, end, e.cutIn(t, end, formRequest(path, body), body), lm, am)
				})
			}
			t.Run("/consent", func(t *testing.T) {
				e := newEnv(t)
				p := e.showConsent(t, nil)
				e.now = e.now.Add(ConsentDelay)
				lm, am := e.marks()
				body := lifecycle.NewCutBody(clientsim.ConsentForm(p.flow, "allow").Encode())
				r := formRequest("/consent", body)
				r.AddCookie(p.binding)
				e.endedAnswer(t, end, e.cutIn(t, end, r, body), lm, am)
			})
		})

		m[at(end.Ending, lifecycle.AwaitingHeaders)] = lifecycle.Pinned(func(t *testing.T) {
			t.Run("/authorize", func(t *testing.T) {
				e, d, mode := cimdEnv(t)
				mode.Store(modeWaits)
				lm, am := e.marks()
				q := authorizeQuery(url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}})
				r := httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+q.Encode(), nil)
				e.endedAnswer(t, end, e.serveIn(endedCtx(end), r), lm, am)
			})
			t.Run("/consent", func(t *testing.T) {
				e, d, mode := cimdEnv(t)
				p := e.showConsent(t, url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}})
				e.now = e.now.Add(ConsentDelay)
				mode.Store(modeWaits)
				lm, am := e.marks()
				r := e.answerRequest(p, "allow", nil)
				e.endedAnswer(t, end, e.serveIn(endedCtx(end), r), lm, am)
			})
			t.Run("/token, a code", func(t *testing.T) {
				e, d, mode := cimdEnv(t)
				mode.Store(modeWaits)
				lm, am := e.marks()
				f := url.Values{"grant_type": {"authorization_code"}, "code": {"any"}, "client_id": {d.ClientID}, "redirect_uri": {d.Redirect}, "code_verifier": {verifier}}
				e.endedAnswer(t, end, e.serveIn(endedCtx(end), formRequest("/token", strings.NewReader(f.Encode()))), lm, am)
			})
			for name, tc := range map[string]struct {
				mode int32
				path string
			}{
				"/token, a refresh":         {modeWaits, "/token"},
				"/token, the client's keys": {modeKeysWait, "/token"},
				"/token, the IdP's refresh": {modeOK, "/token"}, // the client resolves: the refresh waits on the IdP
				"/revoke":                   {modeWaits, "/revoke"},
			} {
				t.Run(name, func(t *testing.T) {
					e, d, mode, tokens := offlineCIMD(t)
					mode.Store(tc.mode)
					lm, am := e.marks()
					ops := len(e.idpOps)
					f := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}, "token": {tokens["refresh_token"].(string)}, "client_id": {d.ClientID}}
					ctx := endedCtx(end) // the lookup waits: it ends before any store call
					if tc.mode == modeOK {
						ctx = e.endingAfter(t, end, "Grant") // the client resolves; the request ends once the grant is read, as the refresh waits on the IdP
					}
					e.endedAnswer(t, end, e.serveIn(ctx, formRequest(tc.path, strings.NewReader(f.Encode()))), lm, am)
					if tc.mode == modeOK && !slices.Contains(e.idpOps[ops:], OpRefresh+" unavailable") {
						t.Errorf("IdP calls %q; want the refresh to have reached the IdP", e.idpOps[ops:])
					}
				})
			}
			// /consent's allow, once recorded, starts the sign-in at the IdP (AuthCodeURL). The request
			// ends after the answer is recorded (before that, the store walk's rows answer it). Its discovery, before a
			// replica has it, fails as the request's ending explains (Unavailable): nothing is logged
			// or audited for it. Or it fails for real (any other class), and keeps its ERROR and its
			// login failure. Either way the answer follows the ending (requestEnded's rule, #700).
			for name, tc := range map[string]struct {
				idpFor func(c *Config)
				warns  []string
				audit  []string
			}{
				"/consent, the IdP's discovery": {audit: []string{"consent_granted success"}}, // a fresh provider discovers under the ended request
				"/consent, an IdP that fails": {
					idpFor: func(c *Config) {
						c.IdP = &failOnceIdP{IdP: c.IdP, err: &idp.Error{Class: idp.Fatal, Err: errors.New("discovery: issuer mismatch")}}
					},
					warns: []string{"IdP sign-in failed"}, audit: []string{"consent_granted success", "login failure"},
				},
				"/consent, an error of no IdP class": { // idp.ClassOf calls it Fatal: a real failure
					idpFor: func(c *Config) { c.IdP = &failOnceIdP{IdP: c.IdP, err: errors.New("an error of no IdP class")} },
					warns:  []string{"IdP sign-in failed"}, audit: []string{"consent_granted success", "login failure"},
				},
			} {
				t.Run(name, func(t *testing.T) {
					var opts []func(*Config)
					if tc.idpFor != nil {
						opts = append(opts, tc.idpFor)
					}
					e := newEnv(t, opts...)
					p := e.showConsent(t, nil)
					e.now = e.now.Add(ConsentDelay)
					lm, am := e.marks()
					r := e.answerRequest(p, "allow", nil)
					w := e.serveIn(e.endingAfter(t, end, "AnswerFlow"), r)
					end.Answered(t, w)
					e.pinned(t, w, lm, am, brokerCell{status: end.Status, body: end.Body, warns: tc.warns, audit: tc.audit})
				})
			}
			// A prompt=none sign-in starts at the IdP from /authorize. An Unavailable failure on an
			// ended request writes nothing; a real one keeps its ERROR, its login failure and its
			// consent_silent refusal, and only the redirect follows the ending (requestEnded's rule).
			for name, tc := range map[string]struct {
				err     error
				warns   []string
				audit   []string
				counted []string // the consent outcomes observed
			}{
				"/authorize prompt=none, the IdP's discovery": {err: &idp.Error{Class: idp.Unavailable, Err: context.Canceled}},
				"/authorize prompt=none, an IdP that fails": {err: &idp.Error{Class: idp.Fatal, Err: errors.New("discovery: issuer mismatch")},
					warns: []string{"IdP sign-in failed"}, audit: []string{"login failure", "consent_silent failure"}, counted: []string{" " + ConsentOutcomeSilentRefused}},
				"/authorize prompt=none, an error of no IdP class": {err: errors.New("an error of no IdP class"),
					warns: []string{"IdP sign-in failed"}, audit: []string{"login failure", "consent_silent failure"}, counted: []string{" " + ConsentOutcomeSilentRefused}},
			} {
				t.Run(name, func(t *testing.T) {
					counted := &consentOutcomes{}
					e := newEnv(t, withRemember(t, counted))
					h := e.remember(t, nil) // its own sign-in discovers; the next AuthCodeURL fails
					cfg := e.cfg
					failing := &failOnceIdP{IdP: cfg.IdP, err: tc.err}
					cfg.IdP = failing
					e.start(t, cfg)
					lm, am := e.marks()
					before := len(counted.list())
					r := httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+authorizeQuery(silent(nil)).Encode(), nil)
					r.AddCookie(h)
					w := e.serveIn(e.endingAfter(t, end, "Consent"), r) // ends once the remembered consent is read, before the IdP
					end.Answered(t, w)
					e.pinned(t, w, lm, am, brokerCell{status: end.Status, body: end.Body, warns: tc.warns, audit: tc.audit})
					failing.mu.Lock()
					reached := failing.failed
					failing.mu.Unlock()
					if !reached {
						t.Error("the sign-in never reached the IdP: the request ended before it")
					}
					if got := counted.list()[before:]; !slices.Equal(got, tc.counted) {
						t.Errorf("consent outcomes %q; want %q", got, tc.counted)
					}
				})
			}
			// Once discovery is cached, AuthCodeURL makes no call that the ending could fail: the
			// sign-in goes on to the IdP as on a live request, with nothing logged as a failure.
			t.Run("/authorize prompt=none, a cached discovery", func(t *testing.T) {
				e := newEnv(t, withRemember(t, nil))
				h := e.remember(t, nil) // its own sign-in discovers
				lm, am := e.marks()
				r := httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+authorizeQuery(silent(nil)).Encode(), nil)
				r.AddCookie(h)
				w := e.serveIn(e.endingAfter(t, end, "Consent"), r)
				e.pinned(t, w, lm, am, brokerCell{status: http.StatusSeeOther})
				if loc := w.Header().Get("Location"); !strings.Contains(loc, "/oauth2/v2.0/authorize") {
					t.Errorf("redirected to %q; want the IdP's sign-in", loc)
				}
			})
			// A refresh the IdP fails for real (not Unavailable), on an ended request: its ERROR and
			// token_rejected stay; the answer follows the ending (requestEnded's rule, #700).
			for name, refreshErr := range map[string]error{
				"/token, an IdP refresh that fails":       &idp.Error{Class: idp.Fatal, Err: errors.New("the IdP answered garbage")},
				"/token, a refresh error of no IdP class": errors.New("an error of no IdP class"), // the default branch, as Fatal
			} {
				t.Run(name, func(t *testing.T) {
					e, d, _, tokens := offlineCIMD(t)
					e.b.cfg.IdP = refresherFunc{IdP: e.b.cfg.IdP, refresh: func(context.Context, string) (*idp.Identity, idp.Tokens, error) {
						return nil, idp.Tokens{}, refreshErr
					}}
					lm, am := e.marks()
					f := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}, "client_id": {d.ClientID}}
					w := e.serveIn(e.endingAfter(t, end, "Grant"), formRequest("/token", strings.NewReader(f.Encode())))
					end.Answered(t, w)
					e.pinned(t, w, lm, am, brokerCell{status: end.Status, body: end.Body, warns: []string{"IdP refresh failed"}, audit: []string{"token_rejected failure"}})
				})
			}
			// The callback has spent its login before it redeems the IdP's code, so it finishes, its
			// request ended or not: a shutdown's browser gets its sign-in; a browser that went away
			// gets nothing, and no grant is made.
			t.Run("/callback, the IdP's code exchange", func(t *testing.T) {
				e, d, _ := cimdEnv(t)
				cookie, cb := e.startLogin(t, url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}, "scope": {"mcp offline_access"}})
				lm, am := e.marks()
				ops := len(e.idpOps)
				r := httptest.NewRequest(http.MethodGet, issuer+"/callback/entra?"+cb.RawQuery, nil)
				r.AddCookie(cookie)
				e.callbackFinished(t, end, e.serveIn(e.endingAfter(t, end, "SpendLogin"), r), lm, am) // ends once the login is spent
				if !slices.ContainsFunc(e.idpOps[ops:], func(op string) bool { return strings.HasPrefix(op, OpCallback+" ") }) {
					t.Errorf("IdP calls %q; want the code exchange to have reached the IdP", e.idpOps[ops:])
				}
			})
			// The IdP refuses the code exchange: a browser that went away is still sent nothing, and
			// no failure is logged or audited for it; a shutdown's browser, still there, is told the
			// sign-in failed, as any live one is.
			t.Run("/callback, a failed code exchange", func(t *testing.T) {
				e, d, _ := cimdEnv(t)
				cookie, cb := e.startLogin(t, url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}, "scope": {"mcp offline_access"}})
				f := fakeidp.CodeExpired
				e.fake.Set(fakeidp.FailToken(fakeidp.GrantAuthorizationCode, &f))
				lm, am := e.marks()
				ops := len(e.idpOps)
				r := httptest.NewRequest(http.MethodGet, issuer+"/callback/entra?"+cb.RawQuery, nil)
				r.AddCookie(cookie)
				w := e.serveIn(e.endingAfter(t, end, "SpendLogin"), r)
				if !slices.ContainsFunc(e.idpOps[ops:], func(op string) bool { return strings.HasPrefix(op, OpCallback+" ") }) {
					t.Errorf("IdP calls %q; want the failed code exchange to have reached the IdP", e.idpOps[ops:])
				}
				if end.Ending == lifecycle.ClientGone {
					e.endedAnswer(t, end, w, lm, am)
					return
				}
				e.pinned(t, w, lm, am, brokerCell{status: http.StatusBadGateway, body: "Sign-in failed", warns: []string{"IdP sign-in failed"}, audit: []string{"login failure"}})
			})
			// After the IdP's code is spent, the callback looks the client up to grant offline_access,
			// on its own context: a request that ends meanwhile neither fails the lookup nor loses the
			// refresh.
			t.Run("/callback, the client lookup", func(t *testing.T) {
				d := clientdocs.Load(t, "claude-ai")
				lookups := &enteredLookups{entered: make(chan struct{}), release: make(chan struct{})}
				var released sync.Once
				release := func() { released.Do(func() { close(lookups.release) }) }
				defer release() // a failing run lets a lookup that enters late go on, too
				cimd := withCIMD(clientdocs.Serve(t, d))
				e := newEnv(t, func(c *Config) { cimd(c); lookups.inner = c.Clients; c.Clients = lookups })
				cookie, cb := e.startLogin(t, url.Values{"client_id": {d.ClientID}, "redirect_uri": {d.Redirect}, "scope": {"mcp offline_access"}})
				lookups.armed.Store(true)
				lm, am := e.marks()
				r := httptest.NewRequest(http.MethodGet, issuer+"/callback/entra?"+cb.RawQuery, nil)
				r.AddCookie(cookie)
				ctx, stop := end.Start(context.Background())
				defer stop()
				got := e.serving(ctx, r)
				select {
				case <-lookups.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("the callback never looked the client up")
				}
				stop()
				release()
				var w *httptest.ResponseRecorder
				select {
				case w = <-got:
				case <-time.After(5 * time.Second):
					t.Fatal("the callback never answered")
				}
				if err := lookups.ctxErr.Load(); err != nil {
					t.Errorf("the lookup's context ended (%v); want it to outlive the request", *err)
				}
				if CallbackTimeout != 20*time.Second {
					t.Fatalf("CallbackTimeout %s, want the 20 s ADR-0018 (amended 2026-11-27) and docs/quality-lenses.md give it", CallbackTimeout)
				}
				if dl := lookups.deadline.Load(); dl == nil || time.Until(*dl) > CallbackTimeout {
					t.Errorf("the lookup's deadline %v; want one within CallbackTimeout, so the detached callback is bounded", dl)
				}
				e.callbackFinished(t, end, w, lm, am)
			})
		})
	}
	lifecycle.Run(t, m)
}

// enteredLookups resolves clients through inner until armed; then a CIMD lookup says it has
// entered, waits for release, and resolves through inner, keeping its context's error.
type enteredLookups struct {
	inner    registration.Registry
	armed    atomic.Bool
	once     sync.Once
	entered  chan struct{}
	release  chan struct{}
	ctxErr   atomic.Pointer[error]
	deadline atomic.Pointer[time.Time]
}

func (l *enteredLookups) Client(ctx context.Context, id string) (registration.Client, error) {
	if !l.armed.Load() || !registration.IsCIMDURL(id) {
		return l.inner.Client(ctx, id)
	}
	l.once.Do(func() { close(l.entered) })
	<-l.release
	if err := ctx.Err(); err != nil {
		l.ctxErr.Store(&err)
	}
	if dl, ok := ctx.Deadline(); ok {
		l.deadline.Store(&dl)
	}
	return l.inner.Client(ctx, id)
}

// callbackFinished fails t unless a callback whose request ended as end does finished as it should:
// at shutdown, the browser's sign-in (a code, a grant that can refresh, the login audited); for a
// browser that went away, nothing sent and no grant; neither logged as a failure.
func (e *env) callbackFinished(t *testing.T, end lifecycle.Ended, w *httptest.ResponseRecorder, logMark, auditMark int) {
	t.Helper()
	if end.Ending == lifecycle.ClientGone {
		e.endedAnswer(t, end, w, logMark, auditMark)
		if g := firstGrant(e.st); g != "" {
			t.Errorf("grant %s made for a browser that went away", g)
		}
		return
	}
	e.pinned(t, w, logMark, auditMark, brokerCell{status: http.StatusFound, audit: []string{"login success"}})
	back, _ := url.Parse(w.Header().Get("Location"))
	if back.Query().Get("code") == "" {
		t.Fatalf("redirected to %q; want a code", back)
	}
	g, err := e.st.Grant(context.Background(), firstGrant(e.st))
	if err != nil || !slices.Contains(g.Scopes, "offline_access") {
		t.Errorf("grant %+v, %v; want one that can refresh", g, err)
	}
}

// A refused client is refused whether or not its request has ended: only a lookup that waited
// (ErrUnavailable) is answered by how its request ended, so each refusal that ends a grant
// (refusals: the denylist, a refused document) still revokes the grant behind what it presents: a
// code or a refresh token at /token, or a token at /revoke (draft -03 §6.1; #338; #672). The store
// fails a call under the ended context, as a SQL store does, so the revocation and the lookup it
// needs must run detached (#693).
func TestARefusedClientWhoseRequestEndedStillLosesItsGrant(t *testing.T) {
	// Each surface readies what the client presents and returns its path and form.
	surfaces := map[string]func(t *testing.T, c refusable) (string, url.Values){
		"a code": func(t *testing.T, c refusable) (string, url.Values) {
			return "/token", redeemForm(c.signIn(t), url.Values{"client_id": {c.d.ClientID}, "redirect_uri": {c.d.Redirect}})
		},
		"a refresh token": func(t *testing.T, c refusable) (string, url.Values) {
			return "/token", refreshForm(c.tokens(t, c.signIn(t))["refresh_token"].(string), c.d.ClientID)
		},
		"a token at /revoke": func(t *testing.T, c refusable) (string, url.Values) {
			return "/revoke", url.Values{"token": {c.tokens(t, c.signIn(t))["refresh_token"].(string)}, "client_id": {c.d.ClientID}}
		},
	}
	for name, refusal := range refusals {
		for surface, ready := range surfaces {
			for _, end := range lifecycle.ContextEndings {
				t.Run(name+"/"+surface+"/"+end.Ending.String(), func(t *testing.T) {
					c := refusal(t)
					path, f := ready(t, c)
					grantID := c.onlyGrant(t)
					c.refuse()
					for _, m := range []string{"Grant", "RefreshToken", "RevokeGrant"} { // the revocation and the lookup before it
						c.e.st.AfterCall(m, func(call context.Context) { wantBounded(t, call) })
					}
					c.e.serveIn(endedCtx(end), formRequest(path, strings.NewReader(f.Encode())))
					c.wantOneRevocation(t, grantID)
				})
			}
		}
	}
}
