package broker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
)

// heldRefresh is a refresh of one grant that waits on the IdP, holding the grant's lock.
type heldRefresh struct {
	held     string      // the IdP refresh token it presented
	calls    chan string // the IdP refresh token of each later refresh that asks the IdP
	release  func()
	answered chan *httptest.ResponseRecorder
}

// holdRefresh sends the refresh f and returns once it waits on the IdP. Only the env's first IdP
// refresh from here on is held; release lets it finish.
func (e *env) holdRefresh(t *testing.T, f url.Values) heldRefresh {
	t.Helper()
	h := heldRefresh{calls: make(chan string, 8)}
	gate, open := context.WithCancel(context.Background())
	h.release = open
	first := make(chan struct{}, 1)
	first <- struct{}{}
	real := e.b.cfg.IdP
	e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
		h.calls <- rt
		select {
		case <-first:
			<-gate.Done()
		default:
		}
		return real.Refresh(ctx, rt)
	}}
	h.answered = e.serve(context.Background(), f)
	t.Cleanup(open)
	select {
	case h.held = <-h.calls:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh to hold never reached the IdP")
	}
	return h
}

// serve starts serving the /token form f under ctx.
func (e *env) serve(ctx context.Context, f url.Values) chan *httptest.ResponseRecorder {
	got := make(chan *httptest.ResponseRecorder, 1)
	go func() { got <- e.serveIn(ctx, formRequest("/token", strings.NewReader(f.Encode()))) }()
	return got
}

// answeredWhileHeld is the answer got gives, and fails t if it waits for the held refresh.
func (h heldRefresh) answeredWhileHeld(t *testing.T, got chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-got:
		return w
	case <-time.After(5 * time.Second):
		h.release()
		<-got
		t.Fatal("the request waited for the refresh in flight")
		return nil
	}
}

// waitsForLock returns once a second refresh waits for the grant's lock.
func (e *env) waitsForLock(t *testing.T, grantID string) {
	t.Helper()
	users := func() int {
		l := &e.b.refreshing
		l.mu.Lock()
		defer l.mu.Unlock()
		if g := l.byGrant[grantID]; g != nil {
			return g.users
		}
		return 0
	}
	for deadline := time.Now().Add(5 * time.Second); users() != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d refreshes hold or wait for the grant's lock, want 2", users())
		}
	}
}

// Two refreshes of one grant at once ask the IdP one after the other, and the second presents the
// refresh token the first got: an IdP that spends a token at its use would refuse it twice.
func TestConcurrentRefreshesOfAGrantAskTheIdPInTurn(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	h := e.holdRefresh(t, f)
	second := e.serve(context.Background(), f)
	e.waitsForLock(t, lastGrant(e.st))
	if len(h.calls) != 0 {
		t.Error("the second refresh asked the IdP beside the first")
	}
	h.release()
	for name, got := range map[string]chan *httptest.ResponseRecorder{"first": h.answered, "second": second} {
		if w := <-got; w.Code != http.StatusOK {
			t.Fatalf("the %s refresh: %d %s, want 200", name, w.Code, w.Body)
		}
	}
	if len(h.calls) != 1 {
		t.Fatalf("%d later IdP refreshes, want the second's", len(h.calls))
	}
	if <-h.calls == h.held {
		t.Error("the second refresh presented the IdP refresh token the first had spent")
	}
}

// A refresh whose request ends while another refresh of its grant is in flight is answered by how
// it ended, without waiting for that one, and spends nothing: the IdP is not asked, and the token
// it presented still refreshes (#1176).
func TestARefreshWaitingForAnotherOfItsGrantEndsWithItsRequest(t *testing.T) {
	for _, end := range lifecycle.ContextEndings {
		t.Run(end.Ending.String(), func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
			f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
			h := e.holdRefresh(t, f)
			lm, am := e.marks()
			ctx, stop := end.Start(context.Background())
			defer stop()
			waiting := e.serve(ctx, f)
			e.waitsForLock(t, lastGrant(e.st))
			stop()
			e.endedAnswer(t, end, h.answeredWhileHeld(t, waiting), lm, am)
			if len(h.calls) != 0 {
				t.Error("the refresh that ended waiting asked the IdP")
			}
			h.release()
			if w := <-h.answered; w.Code != http.StatusOK {
				t.Fatalf("the refresh in flight: %d %s, want 200", w.Code, w.Body)
			}
			if w := <-e.serve(context.Background(), f); w.Code != http.StatusOK {
				t.Errorf("a retry of the refresh that ended waiting: %d %s, want 200", w.Code, w.Body)
			}
		})
	}
}

// One grant's refresh, slow at the IdP, does not delay another grant's, even of the same client and
// user (#1176).
func TestARefreshDoesNotWaitForAnotherGrants(t *testing.T) {
	e := newEnv(t)
	slow, other := e.offline(t)["refresh_token"].(string), e.offline(t)["refresh_token"].(string)
	h := e.holdRefresh(t, refreshForm(slow, clientID))
	if w := h.answeredWhileHeld(t, e.serve(context.Background(), refreshForm(other, clientID))); w.Code != http.StatusOK {
		t.Errorf("another grant's refresh: %d %s, want 200", w.Code, w.Body)
	}
}

// A revocation that a refresh request calls for does not wait for a refresh of the same grant in
// flight at the IdP: the grant ends at once, and the refresh in flight then gets no token (#1176).
func TestARevocationDoesNotWaitForARefreshInFlight(t *testing.T) {
	type misuse struct {
		e           *env
		held, asked url.Values // the refresh in flight, and the one that calls for the revocation
		ready       func()     // makes asked a misuse, once held is in flight
		reason      string
	}
	cases := map[string]func(t *testing.T) misuse{
		"a refresh token reused past the grace": func(t *testing.T) misuse {
			e := newEnv(t)
			old := e.offline(t)["refresh_token"].(string)
			res, body := e.refresh(t, old, "")
			if res.StatusCode != http.StatusOK {
				t.Fatalf("rotation: %d %v", res.StatusCode, body)
			}
			return misuse{e: e, held: refreshForm(body["refresh_token"].(string), clientID), asked: refreshForm(old, clientID),
				ready: func() {}, reason: reasonRefreshReused} // no grace: the rotated token is a reuse at once
		},
		"a client denied by its redirect host": func(t *testing.T) misuse {
			e := newEnv(t, withDCR(nil))
			c := dcrSignInTo(t, e, "https://bad.example/cb")
			f := refreshForm(c.tokens["refresh_token"].(string), c.clientID)
			return misuse{e: e, held: f, asked: f, ready: func() { c.deny(t, "bad.example") }, reason: reasonClientDenied}
		},
	}
	for name, refusal := range refusals {
		cases["a client refused at lookup, "+name] = func(t *testing.T) misuse {
			c := refusal(t)
			f := refreshForm(c.tokens(t, c.signIn(t))["refresh_token"].(string), c.d.ClientID)
			return misuse{e: c.e, held: f, asked: f, ready: c.refuse, reason: c.reason}
		}
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			m := prepare(t)
			grantID := lastGrant(m.e.st)
			h := m.e.holdRefresh(t, m.held)
			m.ready()
			h.answeredWhileHeld(t, m.e.serve(context.Background(), m.asked))
			if !m.e.grantGone(t, grantID) {
				t.Errorf("grant %s is still in the store while the refresh is in flight", grantID)
			}
			h.release()
			if w := <-h.answered; w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_grant"`) {
				t.Errorf("the refresh in flight: %d, want 400 invalid_grant", w.Code)
			}
			if revs := m.e.auditEvents(t, "grant_revoked"); len(revs) != 1 || revs[0]["reason"] != m.reason || revs[0]["grant_id"] != grantID {
				t.Errorf("grant_revoked events %v; want one for grant %s with the reason %q", revs, grantID, m.reason)
			}
		})
	}
}

// The lock is held by one refresh of a grant at a time: the others wait for it, or stop waiting when
// their context ends, which lets nobody in beside the holder. No lock outlives its last refresh.
func TestAGrantLockIsHeldByOneAndItsWaitEndsWithTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l grantLocks
		in := make(chan func(), 4) // the unlock of each refresh the lock let in
		enter := func() {
			unlock, err := l.lock(t.Context(), "g")
			if err != nil {
				t.Error(err)
			}
			in <- unlock
		}
		go enter()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		gaveUp := make(chan error, 1)
		go func() { _, err := l.lock(ctx, "g"); gaveUp <- err }()
		synctest.Wait()
		if len(gaveUp) != 0 {
			t.Fatal("a second refresh of the grant did not wait for the first")
		}
		cancel()
		synctest.Wait()
		if len(gaveUp) != 1 {
			t.Fatal("the wait outlived its context")
		}
		if err := <-gaveUp; !errors.Is(err, context.Canceled) {
			t.Errorf("the wait that ended returned %v, want context.Canceled", err)
		}
		go enter() // both come after the wait that ended, while the first still holds the lock
		go enter()
		for left := 3; left >= 0; left-- {
			synctest.Wait()
			if len(in) != 1 {
				t.Fatalf("%d refreshes of the grant hold its lock with %d more to come, want 1", len(in), left)
			}
			(<-in)()
			if left == 3 {
				go enter() // comes as the lock passes to one of the two, the other still waiting
			}
		}
		if len(l.byGrant) != 0 {
			t.Errorf("%d locks kept with no refresh in flight, want 0", len(l.byGrant))
		}
	})
}

// Every grant has a lock of its own, however many refresh at once.
func TestGrantLocksAreNotShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // a shared lock deadlocks the bubble, which fails the test
		var l grantLocks
		for i := range 1000 {
			unlock, err := l.lock(t.Context(), strconv.Itoa(i))
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
		}
	})
}
