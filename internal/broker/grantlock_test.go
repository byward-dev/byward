package broker

import (
	"context"
	"encoding/json"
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
	"github.com/byward-dev/byward/internal/testutil/poll"
)

// heldRefresh is a refresh of one grant that waits on the IdP, holding the grant's lock.
type heldRefresh struct {
	held     string      // the IdP refresh token it presented
	calls    chan string // the IdP refresh token of each later refresh that asks the IdP
	release  func()
	answered <-chan *httptest.ResponseRecorder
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
		hold := false
		select { // before the send, which lets the next refresh start
		case <-first:
			hold = true
		default:
		}
		h.calls <- rt
		if hold {
			<-gate.Done()
		}
		return real.Refresh(ctx, rt)
	}}
	h.answered = e.refreshing(context.Background(), f)
	t.Cleanup(open)
	select {
	case h.held = <-h.calls:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh to hold never reached the IdP")
	}
	return h
}

// refreshing starts serving the refresh f in ctx.
func (e *env) refreshing(ctx context.Context, f url.Values) <-chan *httptest.ResponseRecorder {
	return e.serving(ctx, formRequest("/token", strings.NewReader(f.Encode())))
}

// answeredWhileHeld is the answer got gives, and fails t if it waits for the held refresh.
func (h heldRefresh) answeredWhileHeld(t *testing.T, got <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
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

// lockUsers is how many refreshes hold the grant's lock or wait for it.
func (e *env) lockUsers(grantID string) int {
	l := &e.b.refreshing
	l.mu.Lock()
	defer l.mu.Unlock()
	if g := l.byGrant[grantID]; g != nil {
		return g.users
	}
	return 0
}

// awaitSecondRefresh returns once a second refresh waits for the grant's lock.
func (e *env) awaitSecondRefresh(t *testing.T, grantID string) {
	t.Helper()
	poll.Until(t, "a second refresh to wait for the grant's lock", 5*time.Second, time.Millisecond, func() bool { return e.lockUsers(grantID) == 2 })
}

// Two refreshes of one grant at once ask the IdP one after the other, and the second presents the
// refresh token the first got: an IdP that spends a token at its use would refuse it twice. So the
// first holds the lock until it has stored what it got.
func TestConcurrentRefreshesOfAGrantAskTheIdPInTurn(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	h := e.holdRefresh(t, f)
	second := e.refreshing(context.Background(), f)
	grantID := lastGrant(e.st)
	e.awaitSecondRefresh(t, grantID)
	if len(h.calls) != 0 {
		t.Error("the second refresh asked the IdP beside the first")
	}
	users := make(chan int, 2) // as each refresh has stored the IdP's new tokens, the first's first
	e.st.AfterCall("RotateRefreshToken", func(context.Context) { users <- e.lockUsers(grantID) })
	h.release()
	for name, got := range map[string]<-chan *httptest.ResponseRecorder{"first": h.answered, "second": second} {
		if w := <-got; w.Code != http.StatusOK {
			t.Fatalf("the %s refresh: %d %s, want 200", name, w.Code, w.Body)
		}
	}
	if n := <-users; n != 2 {
		t.Errorf("%d refreshes held or waited for the lock as the first stored the IdP's new tokens, want 2", n)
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
			waiting := e.refreshing(ctx, f)
			e.awaitSecondRefresh(t, lastGrant(e.st))
			stop()
			e.endedAnswer(t, end, h.answeredWhileHeld(t, waiting), lm, am)
			if len(h.calls) != 0 {
				t.Error("the refresh that ended waiting asked the IdP")
			}
			h.release()
			if w := <-h.answered; w.Code != http.StatusOK {
				t.Fatalf("the refresh in flight: %d %s, want 200", w.Code, w.Body)
			}
			if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
				t.Errorf("a retry of the refresh that ended waiting: %d %s, want 200", w.Code, w.Body)
			}
		})
	}
}

// The grace runs from the rotation, not from the start of the refresh that rotated: a slow IdP takes
// nothing off the time a client has to retry a lost answer.
func TestTheGraceRunsFromTheRotation(t *testing.T) {
	const slow = 10 * time.Second
	for name, tc := range map[string]struct {
		after  time.Duration // from the rotation to the retry
		status int
	}{
		"a retry within the grace":     {grace - time.Second, http.StatusOK},
		"a reuse as the grace is over": {grace, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
			f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
			h := e.holdRefresh(t, f)
			e.now = e.now.Add(slow)
			h.release()
			if w := <-h.answered; w.Code != http.StatusOK {
				t.Fatalf("the slow refresh: %d %s, want 200", w.Code, w.Body)
			}
			e.now = e.now.Add(tc.after)
			if w := <-e.refreshing(context.Background(), f); w.Code != tc.status {
				t.Errorf("the token presented again %v after its rotation: %d, want %d", tc.after, w.Code, tc.status)
			}
			if gone, want := e.grantGone(t, lastGrant(e.st)), tc.status != http.StatusOK; gone != want {
				t.Errorf("grant gone: %v, want %v", gone, want)
			}
		})
	}
}

// Two refreshes of one token at once, each slower at the IdP than the grace. With a grace, one that
// arrived before the rotation, or within the grace after it, is a retry however long it waited. With
// none, the second is a reuse, even where its clock read earlier than the first's.
func TestARefreshThatWaitedIsJudgedByWhenItArrived(t *testing.T) {
	for name, tc := range map[string]struct {
		grace  time.Duration
		retry  bool // both retry a token already rotated, arriving within the grace
		status int  // the second's answer
	}{
		"with a grace":               {grace, false, http.StatusOK},
		"with a grace, both a retry": {grace, true, http.StatusOK},
		"with none":                  {0, false, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.RefreshGrace = tc.grace })
			f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
			if tc.retry {
				if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
					t.Fatalf("the rotation: %d %s, want 200", w.Code, w.Body)
				}
				e.now = e.now.Add(tc.grace - time.Second)
			}
			real := e.b.cfg.IdP
			e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
				e.now = e.now.Add(grace + time.Second) // the refreshes ask in turn, so nothing else reads it now
				return real.Refresh(ctx, rt)
			}}
			grantID, start := lastGrant(e.st), e.now
			e.now = start.Add(50 * time.Millisecond)
			h := e.holdRefresh(t, f)
			e.now = start
			second := e.refreshing(context.Background(), f)
			e.awaitSecondRefresh(t, grantID)
			h.release()
			if w := <-h.answered; w.Code != http.StatusOK {
				t.Fatalf("the first refresh: %d %s, want 200", w.Code, w.Body)
			}
			if w := <-second; w.Code != tc.status {
				t.Errorf("the refresh that waited: %d, want %d", w.Code, tc.status)
			}
			if gone, want := e.grantGone(t, grantID), tc.status != http.StatusOK; gone != want {
				t.Errorf("grant gone: %v, want %v", gone, want)
			}
		})
	}
}

// A rotated token presented by a clock that reads before the rotation, as another replica's may: a
// retry with a grace, and with none a reuse, which ends the grant without asking the IdP (#1243).
func TestARotatedTokenAtAClockBehindTheRotationIsARetryOnlyWithAGrace(t *testing.T) {
	for name, tc := range map[string]struct {
		grace    time.Duration
		status   int
		idpCalls int
	}{
		"with a grace": {grace, http.StatusOK, 1},
		"with none":    {0, http.StatusBadRequest, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.RefreshGrace = tc.grace })
			f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
			if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
				t.Fatalf("the rotation: %d %s, want 200", w.Code, w.Body)
			}
			asked := len(e.idpOps)
			e.now = e.now.Add(-time.Second)
			if w := <-e.refreshing(context.Background(), f); w.Code != tc.status {
				t.Errorf("the rotated token: %d, want %d", w.Code, tc.status)
			}
			if calls := len(e.idpOps) - asked; calls != tc.idpCalls {
				t.Errorf("%d IdP refreshes, want %d", calls, tc.idpCalls)
			}
			if gone, want := e.grantGone(t, lastGrant(e.st)), tc.status != http.StatusOK; gone != want {
				t.Errorf("grant gone: %v, want %v", gone, want)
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
	if w := h.answeredWhileHeld(t, e.refreshing(context.Background(), refreshForm(other, clientID))); w.Code != http.StatusOK {
		t.Errorf("another grant's refresh: %d %s, want 200", w.Code, w.Body)
	}
	h.release()
	<-h.answered
}

// A revocation that a refresh request calls for does not wait for a refresh of the same grant in
// flight at the IdP: the grant ends at once, and the refresh in flight then gets no token, nor does
// one waiting behind it, which doesn't ask the IdP (#1176).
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
			issued := len(m.e.auditEvents(t, "token_issued"))
			h := m.e.holdRefresh(t, m.held)
			waiting := m.e.refreshing(context.Background(), m.held)
			m.e.awaitSecondRefresh(t, grantID)
			m.ready()
			h.answeredWhileHeld(t, m.e.refreshing(context.Background(), m.asked))
			if !m.e.grantGone(t, grantID) {
				t.Errorf("grant %s is still in the store while the refresh is in flight", grantID)
			}
			h.release()
			for name, got := range map[string]<-chan *httptest.ResponseRecorder{"in flight": h.answered, "waiting": waiting} {
				w := <-got
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil || body["refresh_token"] != nil {
					t.Errorf("the refresh %s: %d %v, want 400 invalid_grant and no token", name, w.Code, body["error"])
				}
			}
			if len(h.calls) != 0 {
				t.Error("the refresh that waited asked the IdP for a revoked grant")
			}
			if n := len(m.e.auditEvents(t, "token_issued")); n != issued {
				t.Errorf("%d tokens audited as issued for the revoked grant, want 0", n-issued)
			}
			m.e.oneAuditEvent(t, "grant_revoked", map[string]any{"reason": m.reason, "grant_id": grantID})
		})
	}
}

// A revocation that lands once the refresh in flight has rotated, before its answer, comes too late
// to refuse it, and what it answers is dead: the deny list refuses the access token, and the refresh
// token went with the grant.
func TestTokensOfAGrantRevokedAsTheyAreIssuedAreDead(t *testing.T) {
	e := newEnv(t)
	old := e.offline(t)["refresh_token"].(string)
	_, body := e.refresh(t, old, "") // old is now a reuse
	grantID := lastGrant(e.st)
	revoked := false
	e.st.AfterCall("RotateRefreshToken", func(context.Context) {
		if !revoked {
			revoked = true
			e.serveIn(context.Background(), formRequest("/token", strings.NewReader(refreshForm(old, clientID).Encode())))
		}
	})
	res, body := e.refresh(t, body["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK || !revoked {
		t.Fatalf("the refresh: %d, revoked as it rotated: %v; want 200 and true", res.StatusCode, revoked)
	}
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"reason": reasonRefreshReused, "grant_id": grantID})
	if e.validNow(t, body["access_token"].(string)) {
		t.Error("the access token of a revoked grant is accepted")
	}
	res, body = e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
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
