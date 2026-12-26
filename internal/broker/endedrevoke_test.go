package broker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
)

// A misuse detected on a request that then ends still revokes its grant in the store (#693). The
// store fails a call under an ended context, as the SQL stores do (memstore, since #693), and the
// request ends, as its client going away or the proxy's shutdown, right after the store call that
// detects the misuse. The grant is gone from the store, so every replica refuses it and its refresh
// tokens stop, not only this replica's deny list, and the revocation is audited with its reason and
// never logged as a failed one.
func TestAMisuseDetectedOnARequestThatThenEndsRevokesItsGrantInTheStore(t *testing.T) {
	const badCB = "https://bad.example/cb"
	offlineCode := func(t *testing.T, e *env, extra url.Values) string {
		q := url.Values{"scope": {"mcp offline_access"}}
		for k, v := range extra {
			q[k] = v
		}
		return e.signIn(t, q).Query().Get("code")
	}
	// deniedDCR registers a DCR client returning to bad.example and signs it in, and returns its ID,
	// its code, and the call that puts bad.example on the operator's denylist.
	deniedDCR := func(t *testing.T, e *env) (id, code string, deny func()) {
		id, code = dcrCode(t, e, badCB)
		return id, code, func() { e.b.cfg.Clients = registration.Chain{e.reg, newDCRFor(e.st, e.cfg.Now, "bad.example")} }
	}
	for name, tc := range map[string]struct {
		opts   []func(*Config)
		reason string
		after  string // the store call that detects the misuse; the request ends once it returns
		// prepare readies the misuse and returns the request's path and form.
		prepare func(t *testing.T, e *env) (path string, form url.Values)
	}{
		"a reused code": {reason: "authorization code reused; grant revoked", after: "ConsumeCode",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				code := offlineCode(t, e, nil)
				if res, body := e.redeem(t, code, nil); res.StatusCode != 200 {
					t.Fatalf("first redemption: %d %v", res.StatusCode, body)
				}
				return "/token", redeemForm(code, nil)
			}},
		"a code with the wrong verifier": {reason: "authorization code redeemed with the wrong binding; grant revoked", after: "ConsumeCode",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				return "/token", redeemForm(offlineCode(t, e, nil), url.Values{"code_verifier": {strings.Repeat("x", len(verifier))}})
			}},
		"a code of a client denied since it signed in": {opts: []func(*Config){withDCR(nil)}, reason: reasonClientDenied, after: "ConsumeCode",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				id, code, deny := deniedDCR(t, e)
				deny()
				return "/token", redeemForm(code, url.Values{"client_id": {id}, "redirect_uri": {badCB}})
			}},
		"a refresh by a client denied since it signed in": {opts: []func(*Config){withDCR(nil)}, reason: reasonClientDenied, after: "RefreshToken",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				c := dcrSignInTo(t, e, badCB)
				c.deny(t, "bad.example")
				return "/token", refreshForm(c.tokens["refresh_token"].(string), c.clientID)
			}},
		"a refresh token reused past the grace": {reason: reasonRefreshReused, after: "RefreshToken",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				old := e.offline(t)["refresh_token"].(string)
				if res, body := e.refresh(t, old, ""); res.StatusCode != 200 {
					t.Fatalf("rotation: %d %v", res.StatusCode, body)
				}
				e.now = e.now.Add(MaxRefreshGrace + time.Second)
				return "/token", refreshForm(old, clientID)
			}},
		"a revocation the client asked for": {reason: "the client revoked a token (RFC 7009)", after: "RefreshToken",
			prepare: func(t *testing.T, e *env) (string, url.Values) {
				return "/revoke", url.Values{"token": {e.offline(t)["refresh_token"].(string)}, "client_id": {clientID}}
			}},
	} {
		for _, end := range lifecycle.ContextEndings {
			t.Run(name+"/"+end.Ending.String(), func(t *testing.T) {
				e := newEnv(t, tc.opts...)
				path, form := tc.prepare(t, e)
				grantID := lastGrant(e.st)
				ctx := e.endingAfter(t, end, tc.after)
				e.st.AfterCall("RevokeGrant", func(call context.Context) {
					if ctx.Err() == nil {
						t.Error("the grant was revoked before the request ended: the cell tests nothing")
					}
					wantBounded(t, call)
				})
				e.serveIn(ctx, formRequest(path, strings.NewReader(form.Encode())))
				if !e.grantGone(t, grantID) {
					t.Errorf("grant %s is still in the store", grantID)
				}
				if revs := e.auditEvents(t, "grant_revoked"); len(revs) != 1 || revs[0]["reason"] != tc.reason || revs[0]["grant_id"] != grantID {
					t.Errorf("grant_revoked events %v; want one for grant %s with the reason %q", revs, grantID, tc.reason)
				}
				if failed := e.logRecords(t, "revoking a grant failed"); len(failed) != 0 {
					t.Errorf("logged a failed revocation: %v", failed)
				}
			})
		}
	}
}

// A DCR client whose code redemption ends once its tokens are issued, as its client going away or
// the proxy's shutdown, still has its use recorded: recordUse runs detached, so the client is not
// collected as never used, and its registration slides when due (ADR-0008 §3, #693). An
// availability guarantee: a lost use makes the client register again.
func TestADCRClientWhoseRedemptionEndsIsStillMarkedUsed(t *testing.T) {
	const cb = "https://app.example/cb"
	for _, end := range lifecycle.ContextEndings {
		t.Run(end.Ending.String(), func(t *testing.T) {
			e := newEnv(t, withDCR(nil))
			id, code := dcrCode(t, e, cb)
			ctx := e.endingAfter(t, end, "Grant") // the grant's identity claims: the last store call before recordUse
			e.st.AfterCall("UseClient", func(call context.Context) { wantBounded(t, call) })
			f := redeemForm(code, url.Values{"client_id": {id}, "redirect_uri": {cb}})
			e.serveIn(ctx, formRequest("/token", strings.NewReader(f.Encode())))
			if c, err := e.st.Store.Client(context.Background(), id); err != nil || c.UsedAt.IsZero() {
				t.Errorf("the client after a redemption whose request ended: %+v, %v; want it marked used", c, err)
			}
		})
	}
}

// A detached call outlives its request's end, keeps the request's values (its log reference), and
// still ends within 5 s, so a stuck store cannot hold a revocation open past the shutdown grace.
func TestADetachedCallOutlivesItsRequestAndEndsWithinFiveSeconds(t *testing.T) {
	type key struct{}
	parent, end := context.WithCancel(context.WithValue(context.Background(), key{}, "ref"))
	before := time.Now()
	ctx, cancel := detached(parent)
	defer cancel()
	end()
	if ctx.Err() != nil {
		t.Fatalf("the detached context ended with its request: %v", ctx.Err())
	}
	if ctx.Value(key{}) != "ref" {
		t.Error("the detached context lost the request's values")
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.Before(before.Add(5*time.Second)) || deadline.After(time.Now().Add(5*time.Second)) {
		t.Errorf("deadline %v (set: %v), want 5 s after the call", deadline, ok)
	}
}

// A DCR client that revokes its token at /revoke as it closes, or as the proxy shuts down, still ends
// its grant: its own lookup is a store read, and it runs detached with the revocation (#693). The
// answer then follows the ending (shutdown.AnswerIfEnded), after the revocation.
func TestADCRClientsRevocationOnARequestThatEndedStillEndsItsGrant(t *testing.T) {
	for _, end := range lifecycle.ContextEndings {
		t.Run(end.Ending.String(), func(t *testing.T) {
			e := newEnv(t, withDCR(nil))
			c := dcrSignInTo(t, e, "https://app.example/cb")
			grantID := lastGrant(e.st)
			e.st.AfterCall("RevokeGrant", func(call context.Context) { wantBounded(t, call) })
			e.st.AfterCall("Client", func(call context.Context) { wantBounded(t, call) }) // the DCR client's own lookup
			f := url.Values{"token": {c.tokens["refresh_token"].(string)}, "client_id": {c.clientID}}
			w := e.serveIn(endedCtx(end), formRequest("/revoke", strings.NewReader(f.Encode())))
			end.Answered(t, w)
			if !e.grantGone(t, grantID) {
				t.Errorf("grant %s is still in the store", grantID)
			}
			if revs := e.auditEvents(t, "grant_revoked"); len(revs) != 1 || revs[0]["grant_id"] != grantID {
				t.Errorf("grant_revoked events %v; want one for grant %s", revs, grantID)
			}
		})
	}
}

// wantBounded fails t unless call, a store call's context, has a deadline at most 5 s away: a
// revocation detached from its request is still bounded, so a stuck store cannot hold it past the
// shutdown grace.
func wantBounded(t *testing.T, call context.Context) {
	t.Helper()
	if deadline, ok := call.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
		t.Errorf("a revocation's store call has deadline %v (set: %v), want one at most 5 s away", deadline, ok)
	}
}

// replayChecked is a client whose authentication spends its assertion in the store, as a
// private_key_jwt client's does (registration.StoreJTICache): it fails on an ended context, as
// that store call does on a SQL store.
type replayChecked struct{ registration.Client }

func (c replayChecked) Authenticate(ctx context.Context, f url.Values, h http.Header, aud registration.Audience, now time.Time) (registration.AudForm, error) {
	if ctx.Err() != nil {
		return "", fmt.Errorf("%w: %w", registration.ErrReplayCheckUnavailable, ctx.Err()) // as clientauth.go wraps it
	}
	return c.Client.Authenticate(ctx, f, h, aud, now)
}

// replayCheckedClients resolves every client as replayChecked, and records the deadline its lookup
// ran with in lookup, if set.
type replayCheckedClients struct {
	registration.Registry
	lookup *time.Time
}

func (r replayCheckedClients) Client(ctx context.Context, id string) (registration.Client, error) {
	if d, ok := ctx.Deadline(); ok && r.lookup != nil {
		*r.lookup = d
	}
	c, err := r.Registry.Client(ctx, id)
	if err != nil {
		return nil, err
	}
	return replayChecked{c}, nil
}

// A client whose authentication is a store call (a private_key_jwt assertion's replay check) still
// ends its grant at /revoke when its request has ended: the authentication runs detached, and the
// revocation then gets a bound of its own, so a slow lookup cannot spend its time (#693).
func TestARevocationWhoseClientAuthenticationIsAStoreCallStillEndsItsGrant(t *testing.T) {
	for _, end := range lifecycle.ContextEndings {
		t.Run(end.Ending.String(), func(t *testing.T) {
			e := newEnv(t)
			rt := e.offline(t)["refresh_token"].(string)
			grantID := lastGrant(e.st)
			var lookup time.Time
			e.b.cfg.Clients = replayCheckedClients{e.b.cfg.Clients, &lookup}
			e.st.AfterCall("RevokeGrant", func(call context.Context) {
				wantBounded(t, call)
				if d, _ := call.Deadline(); lookup.IsZero() || !d.After(lookup) {
					t.Errorf("the revocation's deadline %v is not after the lookup's %v: they share one bound", d, lookup)
				}
			})
			f := url.Values{"token": {rt}, "client_id": {clientID}}
			end.Answered(t, e.serveIn(endedCtx(end), formRequest("/revoke", strings.NewReader(f.Encode()))))
			if !e.grantGone(t, grantID) {
				t.Errorf("grant %s is still in the store", grantID)
			}
		})
	}
}

// An operator's revoke-all or revoke-user ends a sign-in in progress only inside one window of the
// callback (#1117, #1126): from the callback's now, the grant's creation time, to PutCode. Each
// revocation's cut-off is the instant it lands, as the commands record it (internal/server/revoke.go).
//   - Before the window, during the IdP exchange or the access gate, its cut-off is older than the
//     grant: a sign-in from the consent page still gets its code, and a prompt=none one finds its
//     remembered consent revoked and is refused with consent_required. One after a prompt=none
//     sign-in's consent read gets its code.
//   - Inside it, CreateGrant refuses the grant (store.ErrRevoked), or the grant is gone before its code
//     is stored (store.ErrNotFound). The client gets access_denied at its redirect URI with no code; no
//     grant is left, and the operator's own action is logged at WARN, never as an ERROR or a 500.
func TestARevocationDuringASignInEndsItOnlyInsideItsWindow(t *testing.T) {
	const (
		issued          = "" // the code is issued
		consentRequired = "consent_required"
		accessDenied    = "access_denied"
	)
	// Each point installs a hook that calls land, with the signing-in user's key, at the moment the
	// revocation lands.
	for _, point := range []struct {
		name string
		hook func(e *env, land func(subject string))
		want map[string]string // the answer, by flow
		warn string            // the WARN logged for an access_denied answer
	}{
		{name: "during the IdP exchange", want: map[string]string{"interactive": issued, "prompt=none": consentRequired},
			hook: func(e *env, land func(string)) {
				e.b.cfg.IdP = idpThen{e.b.cfg.IdP, func(id idp.Identity) { land(id.Subject) }}
			}},
		{name: "during the access gate", want: map[string]string{"interactive": issued, "prompt=none": consentRequired},
			hook: func(e *env, land func(string)) {
				e.b.cfg.Gate = gateFunc(func(_ context.Context, id idp.Identity) error { land(id.Subject); return nil })
			}},
		{name: "after the consent read, before the window", want: map[string]string{"prompt=none": issued},
			hook: func(e *env, land func(string)) {
				e.st.AfterCall("Consent", func(context.Context) { land(e.grantSubject(lastGrant(e.st))) })
			}},
		{name: "inside the window, before the grant", want: map[string]string{"interactive": accessDenied, "prompt=none": accessDenied},
			warn: "creating a grant failed: the sign-in was revoked meanwhile",
			hook: func(e *env, land func(string)) { e.st.OnCreateGrant(func(g *store.Grant) { land(g.Subject) }) }},
		{name: "inside the window, after the grant, before its code", want: map[string]string{"interactive": accessDenied, "prompt=none": accessDenied},
			warn: "storing a code failed: the sign-in was revoked meanwhile",
			hook: func(e *env, land func(string)) {
				e.st.AfterCall("CreateGrant", func(context.Context) { land(e.grantSubject(lastGrant(e.st))) })
			}},
	} {
		for _, kind := range []string{"revoke-all", "revoke-user"} {
			for _, flow := range []string{"interactive", "prompt=none"} {
				want, ok := point.want[flow]
				if !ok {
					continue
				}
				t.Run(kind+" "+point.name+", "+flow, func(t *testing.T) {
					var e *env
					var callback func() *http.Response
					if flow == "prompt=none" {
						var res *http.Response
						e, res = silentLogin(t, nil)
						callback = func() *http.Response { return e.finish(t, res) }
					} else {
						e = newEnv(t)
						c, cb := e.startLogin(t, nil)
						callback = func() *http.Response { return e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{c}) }
					}
					var once atomic.Bool
					revoked := errors.New("the revocation never ran")
					// land records the revocation at an instant of its own: every clock reading before it
					// is earlier than its cut-off, and every one after is later.
					point.hook(e, func(subject string) {
						if !once.CompareAndSwap(false, true) {
							return
						}
						e.now = e.now.Add(time.Millisecond)
						at := e.now
						if kind == "revoke-all" {
							revoked = e.st.RevokeAll(context.Background(), at, at)
						} else {
							revoked = e.st.RevokeSubject(context.Background(), subject, at, at)
						}
						e.now = e.now.Add(time.Millisecond)
					})
					logins, silents := len(e.auditEvents(t, "login")), len(e.auditEvents(t, "consent_silent"))
					got := answerOf(t, callback())
					if revoked != nil {
						t.Fatal(revoked)
					}
					if logs := e.logs.String(); strings.Contains(logs, `"level":"ERROR"`) {
						t.Errorf("an ERROR was logged:\n%s", logs)
					}
					if want == issued {
						if got.error != "" || got.code == "" || got.state != "client-state" || got.iss != e.b.cfg.Issuer {
							t.Fatalf("answer %+v, want a code with state and iss: a revocation before the window does not end the sign-in", got)
						}
						if id := lastGrant(e.st); e.grantGone(t, id) {
							t.Errorf("the sign-in's grant %s is gone", id)
						}
						return
					}
					if got != refused(e, want) {
						t.Fatalf("answer %+v, want %s with state and iss, and no code", got, want)
					}
					for _, id := range e.st.GrantIDs() {
						if !e.grantGone(t, id) {
							t.Errorf("grant %s outlived the revocation", id)
						}
					}
					if want != accessDenied {
						return
					}
					if recs := e.logRecords(t, point.warn); len(recs) != 1 || recs[0]["level"] != "WARN" {
						t.Errorf("want one WARN %q, got %v", point.warn, recs)
					}
					// audited as the sign-in's own end: an interactive one's failed login, a silent one's refusal
					name, reason := "login", "the sign-in was revoked meanwhile"
					recs := e.auditEvents(t, name)[logins:]
					if flow == "prompt=none" {
						name, reason, recs = "consent_silent", "access_denied", e.auditEvents(t, "consent_silent")[silents:]
					}
					if len(recs) != 1 || recs[0]["outcome"] != "failure" || recs[0]["reason"] != reason {
						t.Errorf("audited %s %v, want one failure with reason %q", name, recs, reason)
					}
				})
			}
		}
	}
}

// grantSubject is the user key of grant id, "" when there is none.
func (e *env) grantSubject(id string) string {
	g, _ := e.st.Grant(context.Background(), id)
	return g.Subject
}

// idpThen is an IdP that runs then with the identity once the IdP answered the callback, as the IdP
// exchange returns. A second wrapper of the IdP after noRefreshToken (refresh_test.go).
type idpThen struct {
	IdP
	then func(idp.Identity)
}

func (i idpThen) Callback(ctx context.Context, q url.Values, l idp.Login) (idp.Identity, idp.Tokens, error) {
	id, toks, err := i.IdP.Callback(ctx, q, l)
	if err == nil {
		i.then(id)
	}
	return id, toks, err
}
