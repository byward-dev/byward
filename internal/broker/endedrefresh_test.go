package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
)

// spentRefresh is what an IdP whose refresh tokens are single use was asked: the token each refresh
// presented, and the one each success returned with its access token.
type spentRefresh struct{ presented, returned, access []string }

// endingAtTheIdP makes the IdP spend each refresh token as it arrives, and calls stop after
// it has: the request ends with the IdP's answer on its way. As over HTTP, a call whose context has
// ended loses that answer.
func (e *env) endingAtTheIdP(stop func()) *spentRefresh {
	e.fake.Set(fakeidp.WithSingleUseRefreshTokens(true))
	s := &spentRefresh{}
	real := e.b.cfg.IdP
	e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
		id, toks, err := real.Refresh(context.WithoutCancel(ctx), rt)
		s.presented, s.returned, s.access = append(s.presented, rt), append(s.returned, toks.RefreshToken), append(s.access, toks.AccessToken)
		stop() // the later calls find it ended already
		if ctx.Err() != nil {
			return nil, idp.Tokens{}, &idp.Error{Class: idp.Unavailable, Err: ctx.Err()}
		}
		return id, toks, err
	}}
	return s
}

// A request that ends while the IdP refreshes, by its client going away or a shutdown, loses nothing
// (#1242): byward keeps the IdP's new tokens, and the refresh token the client still holds is not
// rotated, so it works at any later time, past the grace too, and the IdP is asked with its new
// token. With an IdP whose refresh tokens are single use, the old one would end the grant. So does one
// that ends while the access gate decides, once the IdP has answered (#92).
func TestARequestThatEndsDuringTheIdPRefreshLosesNoToken(t *testing.T) {
	for _, atGate := range []bool{false, true} {
		for _, end := range lifecycle.ContextEndings {
			t.Run(fmt.Sprintf("%v, at the gate %v", end.Ending, atGate), func(t *testing.T) {
				gate := func(context.Context) error { return nil }
				e := newEnv(t, func(c *Config) {
					c.RefreshGrace = grace
					c.Gate = gateFunc(func(ctx context.Context, _ idp.Identity) error { return gate(ctx) })
				})
				f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
				ctx, stop := end.Start(context.Background())
				defer stop()
				atIdP := stop
				if atGate {
					atIdP = func() {}
					gate = func(ctx context.Context) error { stop(); return ctx.Err() }
				}
				idpCalls := e.endingAtTheIdP(atIdP)
				lm, am := e.marks()
				e.endedAnswer(t, end, <-e.refreshing(ctx, f), lm, am)
				if ctx.Err() == nil {
					t.Fatal("the request never ended")
				}
				if access, _, err := e.b.IdPAccessToken(context.Background(), lastGrant(e.st)); err != nil || access != idpCalls.access[0] {
					t.Errorf("the grant does not hold the IdP's new access token (%v)", err)
				}
				e.now = e.now.Add(grace + time.Minute)
				if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
					t.Fatalf("the client's retry past the grace: %d %s, want 200 without a new sign-in", w.Code, w.Body)
				}
				if len(idpCalls.presented) != 2 || idpCalls.presented[1] != idpCalls.returned[0] {
					t.Error("the retry did not present the IdP's new refresh token")
				}
			})
		}
	}
}

// A refresh that waits behind one whose client goes away at the IdP presents the IdP's new refresh
// token, never the one that refresh spent (#1242).
func TestARefreshBehindOneWhoseClientLeftPresentsTheIdPsNewToken(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	grantID := lastGrant(e.st)
	asked, queued := make(chan struct{}, 2), make(chan struct{})
	idpCalls := e.endingAtTheIdP(func() { asked <- struct{}{}; <-queued; stop() })
	first := e.refreshing(ctx, f)
	<-asked
	second := e.refreshing(context.Background(), f)
	e.awaitSecondRefresh(t, grantID)
	close(queued)
	<-first
	if w := <-second; w.Code != http.StatusOK {
		t.Fatalf("the refresh that waited: %d %s, want 200", w.Code, w.Body)
	}
	if len(idpCalls.presented) != 2 || idpCalls.presented[1] != idpCalls.returned[0] {
		t.Error("the refresh that waited did not present the IdP's new refresh token")
	}
}

// Whatever comes of a refresh whose request ended at the IdP, a user who no longer checks out loses
// the grant, a failure of the IdP's or the gate's keeps its log and audit event while the answer
// follows the ending, and the grant's lock is free again. A grant that stays is refreshed again with
// the token the IdP holds: its new one, if it gave one.
func TestARefreshWhoseRequestEndedAtTheIdPStillDecides(t *testing.T) {
	unavailable := &idp.Error{Class: idp.Unavailable, Err: context.DeadlineExceeded} // the bound ran out, or the IdP is down
	for name, tc := range map[string]struct {
		idpErr, gateErr error
		otherUser       bool
		revoked         bool
		warn            string
		audit           []string
	}{
		"the gate refuses the user":            {gateErr: denial{}, revoked: true, warn: "the access gate refused the user on refresh; grant revoked", audit: []string{"access_denied failure", "grant_revoked success", "token_rejected failure"}},
		"the IdP returns another user":         {otherUser: true, revoked: true, warn: "the IdP returned another user on refresh; grant revoked", audit: []string{"grant_revoked success", "token_rejected failure"}},
		"the IdP ended the session":            {idpErr: &idp.Error{Class: idp.SignInAgain, OAuth: "invalid_grant", Status: 400}, revoked: true, warn: "the IdP ended the session; grant revoked", audit: []string{"grant_revoked success", "token_rejected failure"}},
		"the IdP is unavailable":               {idpErr: unavailable, warn: "IdP refresh unavailable", audit: []string{"token_rejected failure"}},
		"the IdP fails":                        {idpErr: &idp.Error{Class: idp.Fatal, Err: errors.New("the IdP answered garbage")}, warn: "IdP refresh failed", audit: []string{"token_rejected failure"}},
		"the IdP call fails with no IdP class": {idpErr: errors.New("an error of no IdP class"), warn: "IdP refresh failed", audit: []string{"token_rejected failure"}}, // the default branch, as Fatal
		"the gate cannot decide for now":       {gateErr: errors.New("the directory is down"), warn: "the access gate could not decide on refresh", audit: []string{"token_rejected failure"}},
	} {
		for _, end := range lifecycle.ContextEndings {
			t.Run(name+", "+end.Ending.String(), func(t *testing.T) {
				var gateErr error // nil while signing in
				e := newEnv(t, func(c *Config) { c.Gate = gateFunc(func(context.Context, idp.Identity) error { return gateErr }) })
				f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
				grantID := lastGrant(e.st)
				gateErr = tc.gateErr
				e.fake.Set(fakeidp.WithSingleUseRefreshTokens(true))
				ctx, stop := end.Start(context.Background())
				defer stop()
				real := e.b.cfg.IdP
				e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(call context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
					stop()
					if tc.idpErr != nil {
						return nil, idp.Tokens{}, tc.idpErr
					}
					id, toks, err := real.Refresh(call, rt)
					if err == nil && tc.otherUser {
						id.Subject += "-other"
					}
					return id, toks, err
				}}
				lm, am := e.marks()
				w := <-e.refreshing(ctx, f)
				want := brokerCell{status: end.Status, body: end.Body, warns: []string{tc.warn}, audit: tc.audit}
				if !tc.revoked {
					end.Answered(t, w)
				} else {
					want.status, want.body = http.StatusBadRequest, "invalid_grant" // as live, like every misuse that revokes
				}
				e.pinned(t, w, lm, am, want)
				if gone := e.grantGone(t, grantID); gone != tc.revoked {
					t.Errorf("grant gone: %v, want %v", gone, tc.revoked)
				}
				if n := e.lockUsers(grantID); n != 0 {
					t.Fatalf("%d refreshes still hold the grant's lock, want 0", n)
				}
				if !tc.revoked {
					gateErr, e.b.cfg.IdP = nil, real
					if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
						t.Errorf("the next refresh: %d %s, want 200", w.Code, w.Body)
					}
				}
			})
		}
	}
}

// The detached part of a refresh, the IdP call, the access gate and then keeping the IdP's tokens,
// has one bound, RefreshTimeout, which a shutdown waits for (ADR-0018 §9): 15 s, which
// TestARefreshWhoseIdPNeverAnswersEndsAtItsBound measures, then 5 s.
func TestARefreshsIdPPartAndItsWriteAreBounded(t *testing.T) {
	if RefreshTimeout != 20*time.Second {
		t.Fatalf("RefreshTimeout %s, want the 20 s ADR-0018 and docs/quality-lenses.md give it", RefreshTimeout)
	}
	var bounds []time.Duration
	bound := func(ctx context.Context) {
		d, ok := ctx.Deadline()
		if !ok {
			t.Error("a step of the detached refresh has no deadline")
		}
		bounds = append(bounds, time.Until(d))
	}
	e := newEnv(t, func(c *Config) {
		c.Gate = gateFunc(func(ctx context.Context, _ idp.Identity) error {
			if len(bounds) > 0 { // not while signing in
				bound(ctx)
			}
			return nil
		})
	})
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	real := e.b.cfg.IdP
	e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(call context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
		bound(call)
		stop()
		return real.Refresh(call, rt)
	}}
	e.st.AfterCall("SetIdPTokens", bound)
	<-e.refreshing(ctx, f)
	if len(bounds) != 3 {
		t.Fatalf("%d steps ran after the client left, want the IdP call, the gate and the write", len(bounds))
	}
	if total := max(bounds[0], bounds[1]) + bounds[2]; total > RefreshTimeout {
		t.Errorf("the IdP's part and the write may take %s, over RefreshTimeout %s", total, RefreshTimeout)
	}
}

// An IdP that never answers ends with the detached part's bound: the refresh answers 503, the grant
// stays and its lock is free.
func TestARefreshWhoseIdPNeverAnswersEndsAtItsBound(t *testing.T) {
	e := newEnv(t, func(*Config) {})
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	real := e.b.cfg.IdP
	e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(call context.Context, _ string) (*idp.Identity, idp.Tokens, error) {
		<-call.Done()
		return nil, idp.Tokens{}, &idp.Error{Class: idp.Unavailable, Err: call.Err()}
	}}
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusServiceUnavailable {
			t.Errorf("a refresh whose bound ran out: %d %s, want 503", w.Code, w.Body)
		}
		if took := time.Since(start); took != RefreshTimeout-DetachedTimeout {
			t.Errorf("it took %s, want %s", took, RefreshTimeout-DetachedTimeout)
		}
	})
	if grantID := lastGrant(e.st); e.grantGone(t, grantID) || e.lockUsers(grantID) != 0 {
		t.Error("the bound running out took the grant, or left its lock held")
	}
}

// Whether the request ended is decided once, after the IdP's part and before the write. A client
// that leaves later has the ordinary lost answer: the token was rotated, and a retry within the
// grace works.
func TestAClientThatLeavesAfterTheRotationRetriesWithinTheGrace(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	f := refreshForm(e.offline(t)["refresh_token"].(string), clientID)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	e.st.AfterCall("RotateRefreshToken", func(context.Context) { stop() })
	<-e.refreshing(ctx, f)
	if ctx.Err() == nil {
		t.Fatal("byward's token was not rotated")
	}
	e.now = e.now.Add(grace - time.Second)
	if w := <-e.refreshing(context.Background(), f); w.Code != http.StatusOK {
		t.Errorf("the retry within the grace: %d %s, want 200", w.Code, w.Body)
	}
}
