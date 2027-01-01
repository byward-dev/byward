package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/sealingkey"
	"github.com/byward-dev/byward/internal/token"
)

// grace is the window the rotation tests use, the refresh-grace setting's default.
const grace = 30 * time.Second

// offline signs in with offline_access and returns the token response.
func (e *env) offline(t *testing.T) map[string]any {
	t.Helper()
	code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
	res, body := e.redeem(t, code, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("redeem: %d %v", res.StatusCode, body)
	}
	return body
}

// refreshForm is the /token form that refreshes rt as client.
func refreshForm(rt, client string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {client}}
}

// refresh posts grant_type=refresh_token for client (clientID if empty).
func (e *env) refresh(t *testing.T, rt, client string) (*http.Response, map[string]any) {
	t.Helper()
	if client == "" {
		client = clientID
	}
	res := e.do(t, "POST", "/token", refreshForm(rt, client), nil)
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res, body
}

func (e *env) revokeToken(t *testing.T, tok, client string) *http.Response {
	t.Helper()
	return e.do(t, "POST", "/revoke", url.Values{"token": {tok}, "client_id": {client}}, nil)
}

// valid reports whether the access token passes the validator with the broker's deny list, synced
// at the test's current time (it fails closed when stale).
func (e *env) valid(t *testing.T, access string) bool {
	t.Helper()
	if err := e.b.Deny().Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, err := token.NewValidator(e.sealer, e.b.Deny(), nil, func() time.Time { return e.now })
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Validate(context.Background(), access)
	return err == nil
}

// validNow validates without syncing the deny list first, so only revocations this replica
// made itself (the immediate local add) can refuse the token. The list must still be fresh at
// the test's current time, or every token would be refused for the wrong reason.
func (e *env) validNow(t *testing.T, access string) bool {
	t.Helper()
	if _, err := e.b.Deny().Denied("", "", time.Time{}); err != nil {
		t.Fatalf("deny list is stale (%v): sync it before checking a local revocation", err)
	}
	v, err := token.NewValidator(e.sealer, e.b.Deny(), nil, func() time.Time { return e.now })
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Validate(context.Background(), access)
	return err == nil
}

func (e *env) grantGone(t *testing.T, id string) bool {
	t.Helper()
	_, err := e.st.Store.Grant(context.Background(), id)
	return errors.Is(err, store.ErrNotFound)
}

func wantOAuthError(t *testing.T, res *http.Response, body map[string]any, status int, code string) {
	t.Helper()
	if res.StatusCode != status || body["error"] != code {
		t.Fatalf("got %d %v, want %d %s", res.StatusCode, body, status, code)
	}
}

// A client that registered the refresh_token grant gets a refresh token, with or without
// offline_access (the MCP SDKs that send only the challenge's scope never add it), and its grant lives
// DefaultGrantLifetime (#287, ADR-0006 as amended). The response's scope reports what was granted (RFC 6749
// §5.1). A client without the grant: TestRefreshNeedsTheRefreshTokenGrant, with a real document.
func TestARefreshTokenGoesToEveryClientThatRegisteredTheRefreshGrant(t *testing.T) {
	for _, scope := range []string{"mcp offline_access", "mcp"} {
		t.Run(scope, func(t *testing.T) {
			e := newEnv(t)
			res, body := e.redeem(t, e.signIn(t, url.Values{"scope": {scope}}).Query().Get("code"), nil)
			rt, _ := body["refresh_token"].(string)
			granted, _ := body["scope"].(string)
			if res.StatusCode != http.StatusOK || !strings.HasPrefix(rt, token.RefreshPrefix) || !sameScopes(granted, "mcp offline_access") {
				t.Fatalf("token: %d %v; want a refresh token and the scope mcp offline_access", res.StatusCode, body)
			}
			if g, err := e.st.Grant(context.Background(), firstGrant(e.st)); err != nil || !g.ExpiresAt.Equal(e.now.Add(DefaultGrantLifetime)) {
				t.Fatalf("grant %+v, %v: want it to live DefaultGrantLifetime after redemption", g, err)
			}
			// It refreshes, rather than signing in again when the access token expires.
			if res, r := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK || r["refresh_token"] == nil || r["refresh_token"] == rt {
				t.Fatalf("refresh: %d %v, want a new refresh token", res.StatusCode, r)
			}
		})
	}
}

// sameScopes reports whether two space-separated scope lists hold the same scopes, in any order (RFC
// 6749 §3.3).
func sameScopes(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// withoutRefreshGrant makes the static client one that did not register the refresh_token grant.
func withoutRefreshGrant(c *Config) { c.Clients = refreshGrantWhen{c.Clients, new(atomic.Bool)} }

func TestAbandonedLoginLeavesOnlyAShortLivedGrant(t *testing.T) {
	e := newEnv(t)
	e.signIn(t, url.Values{"scope": {"mcp offline_access"}}) // the code is never redeemed
	if g, _ := e.st.Grant(context.Background(), firstGrant(e.st)); !g.ExpiresAt.Equal(e.now.Add(10 * time.Minute)) {
		t.Fatalf("unredeemed grant expires %v, want the login lifetime after the callback: the 10 min ADR-0006 gives", g.ExpiresAt)
	}
}

func TestRefreshRotatesAndKeepsWorking(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	rt := e.offline(t)["refresh_token"].(string)
	for i := range 3 {
		e.now = e.now.Add(time.Hour)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("refresh %d: %d %v", i, res.StatusCode, body)
		}
		next := body["refresh_token"].(string)
		if next == rt || !e.valid(t, body["access_token"].(string)) {
			t.Fatalf("refresh %d: want a new refresh token and a valid access token", i)
		}
		rt = next
	}
}

func TestRetryWithinGraceSucceedsAndReuseAfterGraceRevokes(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RefreshGrace = grace })
	body := e.offline(t)
	grant := firstGrant(e.st)
	rt1 := body["refresh_token"].(string)
	res, first := e.refresh(t, rt1, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("refresh: %d %v", res.StatusCode, first)
	}
	// The response was lost; the client retries with the old token inside the window.
	e.now = e.now.Add(grace - time.Second)
	res, retried := e.refresh(t, rt1, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("retry within grace: %d %v", res.StatusCode, retried)
	}
	// Outside the window, the old token is a stolen copy: the grant goes.
	e.now = e.now.Add(2 * time.Second)
	if err := e.b.Deny().Sync(context.Background()); err != nil { // fresh before the reuse, so only it can deny
		t.Fatal(err)
	}
	res, reuse := e.refresh(t, rt1, "")
	wantOAuthError(t, res, reuse, http.StatusBadRequest, "invalid_grant")
	if !e.grantGone(t, grant) {
		t.Fatal("reuse after the grace window did not revoke the grant")
	}
	if e.validNow(t, retried["access_token"].(string)) {
		t.Fatal("access tokens of the revoked grant still validate on this replica")
	}
}

func TestRefreshIsBoundToItsClient(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	res, body := e.refresh(t, rt, otherClientID)
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	if e.grantGone(t, firstGrant(e.st)) {
		t.Fatal("another client presenting the token revoked the grant")
	}
	if res, _ := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
		t.Fatal("the owner's token stopped working after another client tried it")
	}
}

func TestRefreshChecksItsInput(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	cases := []struct {
		name, rt, scope, resource string
		status                    int
		code, wantScope           string
	}{
		{"not one of ours", "garbage", "", "", http.StatusBadRequest, "invalid_grant", ""},
		{"unknown", token.RefreshPrefix + strings.Repeat("A", 43), "", "", http.StatusBadRequest, "invalid_grant", ""},
		{"wider scope", rt, "mcp admin", "", http.StatusBadRequest, "invalid_scope", ""},
		{"foreign resource", rt, "", "https://other.example/mcp", http.StatusBadRequest, "invalid_target", ""},
		{"narrower scope is allowed", rt, "mcp", "", http.StatusOK, "", "mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tc.rt}, "client_id": {clientID}}
			if tc.scope != "" {
				f.Set("scope", tc.scope)
			}
			if tc.resource != "" {
				f.Set("resource", tc.resource)
			}
			res := e.do(t, "POST", "/token", f, nil)
			var body map[string]any
			_ = json.NewDecoder(res.Body).Decode(&body)
			if tc.status != http.StatusOK {
				wantOAuthError(t, res, body, tc.status, tc.code)
				return
			}
			if res.StatusCode != http.StatusOK || body["scope"] != tc.wantScope {
				t.Fatalf("got %d %v, want 200 with scope %q", res.StatusCode, body, tc.wantScope)
			}
		})
	}
}

func TestIdleExpiryOfRefreshTokens(t *testing.T) {
	t.Run("expires after DefaultRefreshIdleLifetime unused", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		e.now = e.now.Add(DefaultRefreshIdleLifetime)
		res, body := e.refresh(t, rt, "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
	t.Run("use just inside the window starts a fresh one", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		e.now = e.now.Add(DefaultRefreshIdleLifetime - time.Second)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh inside the window: %d %v", res.StatusCode, body)
		}
		next := body["refresh_token"].(string)
		e.now = e.now.Add(DefaultRefreshIdleLifetime - time.Second) // a whole new window, used just in time
		if res, body := e.refresh(t, next, ""); res.StatusCode != http.StatusOK {
			t.Fatalf("the rotated token did not get a fresh window: %d %v", res.StatusCode, body)
		}
	})
	t.Run("never beyond the grant", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		g, _ := e.st.Store.Grant(context.Background(), firstGrant(e.st))
		g.ExpiresAt = e.now.Add(90 * time.Minute) // shorter than one idle window and than one access token after the refresh
		if _, err := e.st.RedeemGrant(context.Background(), g.ID, e.now, g.ExpiresAt, 0); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(time.Hour)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh: %d %v", res.StatusCode, body)
		}
		next, _ := token.HashRefreshToken(body["refresh_token"].(string))
		got, err := e.st.Store.RefreshToken(context.Background(), next, e.now)
		if err != nil || !got.IdleExpiresAt.Equal(g.ExpiresAt) {
			t.Fatalf("rotated token %+v, %v: want its idle expiry capped at the grant's %v", got, err, g.ExpiresAt)
		}
		if exp := body["expires_in"].(float64); exp > (30 * time.Minute).Seconds() {
			t.Fatalf("expires_in %v: the access token outlives the grant, which ends in 30 min", exp)
		}
	})
	t.Run("an expired grant cannot refresh", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		g, _ := e.st.Store.Grant(context.Background(), firstGrant(e.st))
		if _, err := e.st.RedeemGrant(context.Background(), g.ID, e.now, e.now.Add(time.Minute), 0); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(time.Minute) // the refresh token itself is still within its idle window
		res, body := e.refresh(t, rt, "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
}

func TestIdPEndingTheSessionRevokesTheGrant(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	e.fake.RevokeRefreshTokens()
	res, failed := e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, failed, http.StatusBadRequest, "invalid_grant")
	if !e.grantGone(t, firstGrant(e.st)) || e.valid(t, body["access_token"].(string)) {
		t.Fatal("the IdP ended the session but the grant or its access token survived")
	}
}

// ADR-0012 §6: an IdP outage, and the IdP rejecting the proxy's own credential (invalid_client),
// answer 503 and keep the refresh token, so a bad credential never signs everyone out. #755 makes a
// rejected credential failed on On-Behalf-Of only; refresh keeps this answer.
func TestIdPOutageAnswers503AndKeepsTheRefreshToken(t *testing.T) {
	for name, f := range map[string]*fakeidp.Failure{
		"an outage":                {Status: http.StatusServiceUnavailable, Error: "temporarily_unavailable"},
		"a rejected client secret": &fakeidp.InvalidClientSecret,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			rt := e.offline(t)["refresh_token"].(string)
			e.fake.Set(fakeidp.FailToken("refresh_token", f))
			res, body := e.refresh(t, rt, "")
			wantOAuthError(t, res, body, http.StatusServiceUnavailable, "temporarily_unavailable")
			if want := "refresh unavailable"; e.idpOps[len(e.idpOps)-1] != want {
				t.Fatalf("IdP observations = %v, want the last to be %q", e.idpOps, want)
			}
			e.fake.Set(fakeidp.FailToken("refresh_token", nil))
			if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
				t.Fatalf("after the failure the refresh token was spent: %d %v", res.StatusCode, body)
			}
		})
	}
}

// A refresh that renewed the IdP tokens but could not rotate ours keeps the IdP's new tokens, so
// an IdP that revokes a redeemed refresh token does not force a new sign-in on the retry (#92).
func TestARotationFailureKeepsTheIdPsNewTokens(t *testing.T) {
	e := newEnv(t)
	e.fake.Set(fakeidp.WithSingleUseRefreshTokens(true))
	rt := e.offline(t)["refresh_token"].(string)
	e.st.Fail(errStoreDown, "RotateRefreshToken")
	res, body := e.refresh(t, rt, "")
	wantOAuthError(t, res, body, http.StatusServiceUnavailable, "temporarily_unavailable")
	e.st.Fail(nil, "RotateRefreshToken")
	if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
		t.Fatalf("the retry after the store recovered: %d %v, want 200 without a new sign-in", res.StatusCode, body)
	}
}

// A refresh racing a revocation of its grant (#1110): the revocation lands after the refresh read
// the grant, and the rotation finds the token gone with it. That is invalid_grant, not a store
// fault: no token leaves and nothing is logged, as the rotation's unknown token never is.
func TestARefreshRacingItsGrantsRevocationIsInvalidGrant(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	grant := firstGrant(e.st)
	var once atomic.Bool
	e.st.AfterCall("Grant", func(ctx context.Context) {
		if once.CompareAndSwap(false, true) {
			if err := e.st.Store.RevokeGrant(ctx, grant, e.now); err != nil {
				t.Errorf("revoke: %v", err)
			}
		}
	})
	res, body := e.refresh(t, rt, "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	if !once.Load() {
		t.Fatal("the refresh never read its grant, so the revocation did not race it")
	}
	if body["access_token"] != nil || body["refresh_token"] != nil {
		t.Fatalf("a token left: %v", body)
	}
	if logs := e.logs.String(); logs != "" {
		t.Fatalf("want no log line, got:\n%s", logs)
	}
}

func TestStoreOutageAnswers503WithRetryAfter(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	e.st.Down(errStoreDown)
	res, failed := e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, failed, http.StatusServiceUnavailable, "temporarily_unavailable")
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("503 without Retry-After")
	}
	for _, kind := range []string{"refresh_token", "access_token"} {
		if r := e.revokeToken(t, body[kind].(string), clientID); r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
			t.Fatalf("revoking the %s during a store outage: %d, want 503 with Retry-After (never a false 200)", kind, r.StatusCode)
		}
	}
}

// A store that stops answering without closing its connections (#1109) is a store outage once the
// bound the server wires around the broker's store (store.Bounded, StoreCallTimeout) runs out: a
// refresh and a revocation answer 503 with Retry-After then, and the operator log names the failed
// call and the deadline, as for any store failure. A short bound keeps the test fast.
func TestAHungStoreAnswers503WithRetryAfterAtTheBound(t *testing.T) {
	const bound = 50 * time.Millisecond
	e := newEnv(t, func(c *Config) { c.Store = store.Bounded(c.Store, bound) })
	body := e.offline(t)
	e.st.Hang("RefreshToken", "Grant")
	res, failed := e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, failed, http.StatusServiceUnavailable, "temporarily_unavailable")
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("503 without Retry-After")
	}
	for _, kind := range []string{"refresh_token", "access_token"} {
		if r := e.revokeToken(t, body[kind].(string), clientID); r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
			t.Fatalf("revoking the %s with the store hung: %d, want 503 with Retry-After", kind, r.StatusCode)
		}
	}
	for _, want := range []string{`"msg":"looking up a refresh token failed"`, `"msg":"looking up a token to revoke failed"`, "context deadline exceeded"} {
		if !strings.Contains(e.logs.String(), want) {
			t.Errorf("the operator log lacks %s:\n%s", want, e.logs.String())
		}
	}

	// A store that hangs only from the grant read on, after the refresh token was found, is the same
	// outage.
	g := newEnv(t, func(c *Config) { c.Store = store.Bounded(c.Store, bound) })
	gbody := g.offline(t)
	g.st.Hang("Grant")
	res, failed = g.refresh(t, gbody["refresh_token"].(string), "")
	wantOAuthError(t, res, failed, http.StatusServiceUnavailable, "temporarily_unavailable")
	if res.Header.Get("Retry-After") == "" || !strings.Contains(g.logs.String(), `"msg":"loading a grant failed"`) {
		t.Errorf("a refresh hung at the grant read: Retry-After %q, log:\n%s", res.Header.Get("Retry-After"), g.logs.String())
	}
}

// refresherFunc replaces the IdP adapter's Refresh, for identities the fake IdP cannot produce.
type refresherFunc struct {
	IdP
	refresh func(context.Context, string) (*idp.Identity, idp.Tokens, error)
}

func (r refresherFunc) Refresh(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
	return r.refresh(ctx, rt)
}

type gateFunc func(context.Context, idp.Identity) error

func (g gateFunc) Allow(ctx context.Context, id idp.Identity) error { return g(ctx, id) }

func TestRefreshRevokesWhenTheUserNoLongerChecksOut(t *testing.T) {
	const otherUserMsg = "the IdP returned another user on refresh; grant revoked"
	cases := []struct {
		name    string
		refresh func(g store.Grant) (*idp.Identity, idp.Tokens, error)
		gate    error
		// The message of the revocation's one log line, and its reason and idp fields (nil: absent);
		// a gate refusal has neither, its audit event names the rule.
		msg         string
		reason, idp any
	}{
		// The gate needs fresh claims at every refresh (ADR-0015 §1), so an IdP that refreshes without
		// an ID token ends the grant, naming what the IdP must do.
		{"no ID token on refresh", func(store.Grant) (*idp.Identity, idp.Tokens, error) { return nil, idp.Tokens{AccessToken: "a"}, nil }, nil,
			"the IdP returned no ID token on refresh; grant revoked", "the IdP must return an ID token on the refresh_token grant (openid scope); see the IdP's how-to", "entra"},
		{"another subject", func(g store.Grant) (*idp.Identity, idp.Tokens, error) {
			return &idp.Identity{Subject: g.Subject + "-other", Issuer: g.Issuer}, idp.Tokens{AccessToken: "a"}, nil
		}, nil, otherUserMsg, "OIDC Core §12.2: sub and iss must not change", "entra"},
		{"another issuer", func(g store.Grant) (*idp.Identity, idp.Tokens, error) {
			return &idp.Identity{Subject: g.Subject, Issuer: "https://elsewhere.example"}, idp.Tokens{AccessToken: "a"}, nil
		}, nil, otherUserMsg, "OIDC Core §12.2: sub and iss must not change", "entra"},
		{"the gate refuses now", func(g store.Grant) (*idp.Identity, idp.Tokens, error) {
			return &idp.Identity{Subject: g.Subject, Issuer: g.Issuer}, idp.Tokens{AccessToken: "a"}, nil
		}, denial{}, "the access gate refused the user on refresh; grant revoked", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var e *env
			var gateErr error // nil while signing in; tc.gate once the refresh runs
			called := false
			e = newEnv(t, func(c *Config) {
				c.IdP = refresherFunc{IdP: c.IdP, refresh: func(context.Context, string) (*idp.Identity, idp.Tokens, error) {
					called = true
					g, _ := e.st.Store.Grant(context.Background(), firstGrant(e.st))
					return tc.refresh(g)
				}}
				c.Gate = gateFunc(func(context.Context, idp.Identity) error { return gateErr })
			})
			body := e.offline(t)
			gateErr = tc.gate
			res, failed := e.refresh(t, body["refresh_token"].(string), "")
			wantOAuthError(t, res, failed, http.StatusBadRequest, "invalid_grant")
			if !called {
				t.Fatal("the IdP was never asked: the grant failed for another reason")
			}
			if !e.grantGone(t, firstGrant(e.st)) {
				t.Fatal("grant survived")
			}
			e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": firstGrant(e.st)})
			if denied := e.auditEvents(t, "access_denied"); (tc.gate != nil) != (len(denied) == 1) || len(denied) > 1 {
				t.Fatalf("access_denied records = %v, want one only when the gate refuses", denied)
			}
			if tc.gate != nil {
				e.oneAuditEvent(t, "access_denied", map[string]any{"outcome": "failure", "client_id": clientID,
					"grant_id": firstGrant(e.st), "user_key": "*", "idp": "entra", "reason": "role"})
			}
			lines := e.logRecords(t, tc.msg)
			if len(lines) != 1 {
				t.Fatalf("want one %q line, got %v", tc.msg, lines)
			}
			if !fieldIs(lines[0], "reason", tc.reason) || !fieldIs(lines[0], "idp", tc.idp) {
				t.Errorf("revocation line %v, want reason %v and idp %v (nil: absent)", lines[0], tc.reason, tc.idp)
			}
		})
	}
}

func TestIdPThatKeepsItsRefreshTokenStaysUsable(t *testing.T) {
	var e *env
	var seen []string
	e = newEnv(t, func(c *Config) {
		real := c.IdP
		c.IdP = refresherFunc{IdP: real, refresh: func(_ context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
			seen = append(seen, rt)
			g, _ := e.st.Store.Grant(context.Background(), firstGrant(e.st))
			// Many IdPs answer a refresh without a new refresh token: the old one stays valid.
			return &idp.Identity{Subject: g.Subject, Issuer: g.Issuer}, idp.Tokens{AccessToken: "a", Expiry: e.now.Add(time.Hour)}, nil
		}}
	})
	rt := e.offline(t)["refresh_token"].(string)
	for i := range 2 {
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh %d: %d %v", i, res.StatusCode, body)
		}
		rt = body["refresh_token"].(string)
	}
	if len(seen) != 2 || seen[0] == "" || seen[1] != seen[0] {
		t.Fatalf("IdP refresh tokens presented = %q, want the original one both times", seen)
	}
}

func TestUnusableStoredIdPTokensRevokeTheGrant(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	old, _ := token.HashRefreshToken(rt)
	next, nextHash := token.NewRefreshToken()
	g, _ := e.st.Store.Grant(context.Background(), firstGrant(e.st))
	if err := e.st.Store.RotateRefreshToken(context.Background(), store.RotateRequest{Old: old, Now: e.now, IdPTokens: []byte("not sealed"),
		Next: store.RefreshToken{Hash: nextHash, GrantID: g.ID, ClientID: clientID, CreatedAt: e.now, IdleExpiresAt: e.now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	res, body := e.refresh(t, next, "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	if !e.grantGone(t, g.ID) {
		t.Fatal("a grant whose IdP tokens cannot be opened survived")
	}
	// One revocation line, with no reason or IdP: there is no IdP error to name.
	const msg = "the grant holds no usable IdP refresh token; grant revoked"
	lines := e.logRecords(t, msg)
	if len(lines) != 1 || !fieldIs(lines[0], "reason", nil) || !fieldIs(lines[0], "idp", nil) {
		t.Fatalf("revocation lines %v, want one %q line without reason or idp", lines, msg)
	}
}

func TestReuseReportedByTheStoreDeniesAtOnce(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	e.valid(t, body["access_token"].(string))        // a fresh list, before the reuse
	e.st.Fail(store.ErrReused, "RotateRefreshToken") // another replica won the race; nothing recorded yet
	res, failed := e.refresh(t, body["refresh_token"].(string), "")
	wantOAuthError(t, res, failed, http.StatusBadRequest, "invalid_grant")
	if e.validNow(t, body["access_token"].(string)) {
		t.Fatal("the grant's access token still validates on this replica after the store reported reuse")
	}
}

// Revoking either token ends the grant; an expired access token still names its grant.
func TestRevokeEitherTokenEndsTheGrant(t *testing.T) {
	for _, tc := range []struct {
		name, which string
		after       time.Duration // how long after the redemption it is revoked
	}{
		{"refresh_token", "refresh_token", 0},
		{"access_token", "access_token", 0},
		{"expired access_token", "access_token", DefaultAccessLifetime + token.Leeway + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			body := e.offline(t)
			e.now = e.now.Add(tc.after)
			e.valid(t, body["access_token"].(string)) // syncs the deny list now, so a validNow below sees only this replica's own changes
			if res := e.revokeToken(t, body[tc.which].(string), clientID); res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("revoke: %d, Cache-Control %q, want 200 and no-store", res.StatusCode, res.Header.Get("Cache-Control"))
			}
			if !e.grantGone(t, firstGrant(e.st)) {
				t.Fatal("grant survived revocation")
			}
			if tc.after < DefaultAccessLifetime && e.validNow(t, body["access_token"].(string)) {
				t.Fatal("the access token still validates on this replica before any sync")
			}
			e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": firstGrant(e.st),
				"reason": "the client revoked a token (RFC 7009)"})
			res, failed := e.refresh(t, body["refresh_token"].(string), "")
			wantOAuthError(t, res, failed, http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestRevokeAnswers200ForWhatIsNotARevocableToken(t *testing.T) {
	e := newEnv(t)
	tokens := e.offline(t)
	revoked := tokens["refresh_token"].(string)
	if res := e.revokeToken(t, revoked, clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("first revoke: %d", res.StatusCode)
	}
	cases := []struct{ name, tok string }{
		{"garbage", "garbage"},
		{"unknown refresh token", token.RefreshPrefix + strings.Repeat("A", 43)},
		{"malformed access token", token.AccessPrefix + "AAAA"},
		{"already revoked", revoked},
		{"access token of a revoked grant", tokens["access_token"].(string)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if res := e.revokeToken(t, tc.tok, clientID); res.StatusCode != http.StatusOK {
				t.Fatalf("revoke: %d, want 200 (RFC 7009 §2.2)", res.StatusCode)
			}
		})
	}
}

// A malformed token names no grant, so /revoke answers 200 (RFC 7009 §2.2) even while the store is
// down: no store read could fail it.
func TestRevokeAnswers200ForAMalformedTokenEvenWithTheStoreDown(t *testing.T) {
	e := newEnv(t)
	e.st.Down(errStoreDown)
	for _, tok := range []string{token.RefreshPrefix + "AAAA", token.AccessPrefix + "AAAA"} {
		if res := e.revokeToken(t, tok, clientID); res.StatusCode != http.StatusOK {
			t.Fatalf("revoking %s with the store down: %d, want 200", tok, res.StatusCode)
		}
	}
}

// A refresh token unused for DefaultRefreshIdleLifetime names no grant: /revoke revokes nothing for it,
// whether the client is found (200) or refused at lookup (401).
func TestAnIdleExpiredRefreshTokenAtRevokeRevokesNothing(t *testing.T) {
	found := func(t *testing.T) (e *env, rt, client string, status int) {
		e = newEnv(t)
		return e, e.offline(t)["refresh_token"].(string), clientID, http.StatusOK
	}
	cases := map[string]func(t *testing.T) (e *env, rt, client string, status int){"a found client": found}
	for name, newRefusable := range refusals {
		cases["a client refused at lookup, "+name] = func(t *testing.T) (*env, string, string, int) {
			c := newRefusable(t)
			tokens := c.tokens(t, c.signIn(t))
			c.refuse()
			return c.e, tokens["refresh_token"].(string), c.d.ClientID, http.StatusUnauthorized
		}
	}
	for name, setUp := range cases {
		t.Run(name, func(t *testing.T) {
			e, rt, client, status := setUp(t)
			e.now = e.now.Add(DefaultRefreshIdleLifetime)
			if res := e.revokeToken(t, rt, client); res.StatusCode != status {
				t.Fatalf("revoking an idle-expired refresh token: %d, want %d", res.StatusCode, status)
			}
			if revocations := e.auditEvents(t, "grant_revoked"); len(revocations) != 0 {
				t.Fatalf("grant_revoked events %v, want none", revocations)
			}
		})
	}
}

func TestRevokeAnswers503WhenRevokingFails(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	rt := body["refresh_token"].(string)
	e.valid(t, body["access_token"].(string)) // syncs the deny list now, so validNow below sees only this replica's own changes
	e.st.Fail(errStoreDown, "RevokeGrant")    // the lookup works, the revocation does not
	res := e.revokeToken(t, rt, clientID)
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Fatalf("revoke with a failing store write: %d, want 503 with Retry-After (never a false 200)", res.StatusCode)
	}
	if e.grantGone(t, firstGrant(e.st)) {
		t.Fatal("grant gone although the revocation failed")
	}
	// The 503 returns before the deny list and the audit record: nothing claims a revocation.
	e.noAuditEvent(t, "grant_revoked")
	if !e.validNow(t, body["access_token"].(string)) {
		t.Fatal("the deny list ended the grant although the revocation failed")
	}
}

func TestRevokeRefusesAnotherClientsToken(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	res := e.revokeToken(t, body["refresh_token"].(string), otherClientID)
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	wantOAuthError(t, res, out, http.StatusBadRequest, "invalid_grant")
	if e.grantGone(t, firstGrant(e.st)) {
		t.Fatal("another client revoked the grant")
	}
}

func TestRevokeRefusesAMissingTokenAnUnknownClientAndGET(t *testing.T) {
	e := newEnv(t)
	res := e.do(t, "POST", "/revoke", url.Values{"client_id": {clientID}}, nil)
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_request")
	if res := e.revokeToken(t, "x", "nope"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown client: %d, want 401", res.StatusCode)
	}
	if res := e.do(t, "GET", "/revoke", nil, nil); res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /revoke: %d, want 405", res.StatusCode)
	}
}

func TestMetadataAdvertisesRefreshAndRevocation(t *testing.T) {
	e := newEnv(t)
	res := e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil)
	var md map[string]any
	_ = json.NewDecoder(res.Body).Decode(&md)
	asStrings := func(v any) []string {
		var out []string
		for _, s := range v.([]any) {
			out = append(out, s.(string))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Contains(asStrings(md["grant_types_supported"]), "refresh_token") || md["revocation_endpoint"] != issuer+"/revoke" ||
		!slices.Equal(asStrings(md["revocation_endpoint_auth_methods_supported"]), []string{"none", "private_key_jwt"}) {
		t.Fatalf("metadata %v", md)
	}
}

// Another replica learns of a grant revocation through the store, and keeps refusing the grant's
// access tokens for as long as they can be used: its deny list refuses a token after its next sync,
// and still does at the token's last valid instant (DefaultAccessLifetime plus the validator's leeway),
// after the store's expired rows are collected, while a token of an unrevoked grant issued at the
// same instant still passes. Collect keeps a revocation for store.GrantRevocationRetention after its
// stored time, so this holds only if the revocation is stored at about the time it is made, not
// when the code, token or rotation it reuses was made. Each row therefore revokes a while after
// those, at the instant the checked access token is issued.
func TestRevocationReachesAnotherReplicaThroughTheStore(t *testing.T) {
	// Each row revokes the grant on this replica; syncOther syncs the other replica just before the
	// revoking request (its deny list goes stale after denylist.MaxStaleness).
	for name, revoke := range map[string]func(t *testing.T, e *env, syncOther func()) (access string){
		// Broker.revoke, for the broker's own revocations; the code is redeemed late in its life.
		"a reused authorization code": func(t *testing.T, e *env, syncOther func()) string {
			code := e.signIn(t, nil).Query().Get("code")
			e.now = e.now.Add(CodeLifetime - time.Second)
			res, tokens := e.redeem(t, code, nil)
			if res.StatusCode != http.StatusOK || tokens["access_token"] == nil {
				t.Fatalf("redeeming the code: %d %v, want 200 with an access token", res.StatusCode, tokens)
			}
			syncOther()
			res, body := e.redeem(t, code, nil)
			wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
			return tokens["access_token"].(string)
		},
		// Broker.revoke from refresh: the first refresh token is reused a quarter hour after its
		// rotation; with no grace window the reuse revokes at once.
		"a reused refresh token": func(t *testing.T, e *env, syncOther func()) string {
			return afterTwoRefreshes(t, e, syncOther, func(first map[string]any) {
				res, body := e.refresh(t, first["refresh_token"].(string), "")
				wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
			})
		},
		// revokeEndpoint, for the client's own revocation (RFC 7009): the token of the first sign-in,
		// revoked half an hour later, after two refreshes.
		"the client revoking an earlier refresh token": func(t *testing.T, e *env, syncOther func()) string {
			return afterTwoRefreshes(t, e, syncOther, func(first map[string]any) { revokeOwn(t, e, first["refresh_token"]) })
		},
		// Broker.evicted: a redemption past MaxGrantsPerSubject ends the user's oldest redeemed grant
		// (#1179), whose access token is refreshed at the same instant.
		"a redemption past MaxGrantsPerSubject": func(t *testing.T, e *env, syncOther func()) string {
			first := e.offline(t)
			for range MaxGrantsPerSubject - 1 {
				e.now = e.now.Add(time.Millisecond) // each grant its own CreatedAt, so the oldest is the first
				e.offline(t)
			}
			e.now = e.now.Truncate(time.Second).Add(time.Second) // tokens carry whole seconds, as the other rows' instants are
			code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
			res, fresh := e.refresh(t, first["refresh_token"].(string), "")
			if res.StatusCode != http.StatusOK || fresh["access_token"] == nil {
				t.Fatalf("refreshing the oldest grant: %d %v", res.StatusCode, fresh)
			}
			syncOther()
			if res, body := e.redeem(t, code, nil); res.StatusCode != http.StatusOK {
				t.Fatalf("the redemption past the cap: %d %v", res.StatusCode, body)
			}
			return fresh["access_token"].(string)
		},
		// revokeEndpoint's access-token branch.
		"the client revoking an earlier access token": func(t *testing.T, e *env, syncOther func()) string {
			return afterTwoRefreshes(t, e, syncOther, func(first map[string]any) { revokeOwn(t, e, first["access_token"]) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.now = e.now.Add(45 * time.Second) // off the minute, so a time truncated to it is seen
			other, err := New(e.cfg)            // same store, its own deny list
			if err != nil {
				t.Fatal(err)
			}
			syncOther := func() {
				t.Helper()
				if err := other.Deny().Sync(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			access := revoke(t, e, syncOther)
			if revocations := e.auditEvents(t, "grant_revoked"); len(revocations) != 1 {
				t.Fatalf("grant_revoked events %v, want one", revocations)
			}
			// A token of a grant nobody revoked, issued at the same instant: it shows a refusal below
			// is the revoked grant's, not a stale or otherwise failing deny list.
			control, err := e.sealer.Seal(token.Access, token.Claims{GrantID: "unrevoked", Subject: "someone", ClientID: clientID,
				IssuedAt: e.now, ExpiresAt: e.now.Add(DefaultAccessLifetime)})
			if err != nil {
				t.Fatal(err)
			}
			v, err := token.NewValidator(e.sealer, other.Deny(), nil, func() time.Time { return e.now })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Validate(context.Background(), access); err != nil {
				t.Fatalf("before its sync the other replica already refuses: %v", err)
			}
			syncOther()
			if _, err := v.Validate(context.Background(), access); !errors.Is(err, resource.ErrInvalid) {
				t.Fatalf("after its sync the other replica: %v, want resource.ErrInvalid (the revoked grant's token refused)", err)
			}
			e.now = e.now.Add(DefaultAccessLifetime + token.Leeway) // the tokens' last valid instant
			if err := e.st.Collect(context.Background(), e.now); err != nil {
				t.Fatal(err)
			}
			syncOther()
			if _, err := v.Validate(context.Background(), access); !errors.Is(err, resource.ErrInvalid) {
				t.Fatalf("at the token's last valid instant, after Collect, the other replica: %v, want resource.ErrInvalid (the revoked grant's token refused)", err)
			}
			if _, err := v.Validate(context.Background(), control); err != nil {
				t.Fatalf("at the same instant the other replica refuses an unrevoked grant's token: %v, want it accepted", err)
			}
		})
	}
}

// afterTwoRefreshes signs in, refreshes twice a quarter hour apart (the first refresh rotates the
// first sign-in's refresh token), syncs the other replica, and has act revoke the grant through the
// first sign-in's tokens, half an hour after they were issued. It returns the access token the last
// refresh issued, at that same instant.
func afterTwoRefreshes(t *testing.T, e *env, syncOther func(), act func(first map[string]any)) string {
	t.Helper()
	first := e.offline(t)
	e.now = e.now.Add(DefaultAccessLifetime / 4)
	res, next := e.refresh(t, first["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK || next["refresh_token"] == nil {
		t.Fatalf("refreshing: %d %v, want 200 with a refresh token", res.StatusCode, next)
	}
	e.now = e.now.Add(DefaultAccessLifetime / 4)
	res, tokens := e.refresh(t, next["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK || tokens["access_token"] == nil {
		t.Fatalf("refreshing again: %d %v, want 200 with an access token", res.StatusCode, tokens)
	}
	syncOther()
	act(first)
	return tokens["access_token"].(string)
}

// revokeOwn asks /revoke, as the client, to revoke tok, and fails unless it answers 200.
func revokeOwn(t *testing.T, e *env, tok any) {
	t.Helper()
	if res := e.revokeToken(t, tok.(string), clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("/revoke: %d, want 200", res.StatusCode)
	}
}

func TestRefreshGraceIsBounded(t *testing.T) {
	e := newEnv(t)
	for _, d := range []time.Duration{-time.Second, MaxRefreshGrace + time.Second} {
		t.Run(d.String(), func(t *testing.T) {
			cfg := e.cfg
			cfg.RefreshGrace = d
			if _, err := New(cfg); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestRefreshIsAuditedAsATokenIssueAndObservedAsAnIdPCall(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
		t.Fatalf("refresh: %d %v", res.StatusCode, body)
	}
	issued := e.auditEvents(t, "token_issued")
	if len(issued) != 2 {
		t.Fatalf("token_issued records = %d, want 2 (the code redemption and the refresh)", len(issued))
	}
	wantFields(t, "token_issued", issued[1], map[string]any{"outcome": "success", "client_id": clientID,
		"grant_id": firstGrant(e.st), "user_key": issued[0]["user_key"]})
	if want := "refresh success"; len(e.idpOps) == 0 || e.idpOps[len(e.idpOps)-1] != want {
		t.Fatalf("IdP observations = %v, want the last to be %q", e.idpOps, want)
	}
	if strings.Contains(e.audit.String(), rt) || strings.Contains(e.audit.String(), token.RefreshPrefix) {
		t.Fatal("a refresh token reached the audit stream")
	}
}

// Both ways a reuse is caught, by the broker (outside the grace window) and by the store (a race
// another replica won), are audited as a revocation.
func TestRefreshTokenReuseIsAuditedAsARevocation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reuse func(t *testing.T, e *env, rt string)
	}{
		{"seen by the broker", func(t *testing.T, e *env, rt string) { e.refresh(t, rt, ""); e.refresh(t, rt, "") }},
		{"reported by the store", func(t *testing.T, e *env, rt string) {
			e.st.Fail(store.ErrReused, "RotateRefreshToken")
			e.refresh(t, rt, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			tc.reuse(t, e, e.offline(t)["refresh_token"].(string))
			revoked := e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": firstGrant(e.st)})
			if !strings.Contains(fmt.Sprint(revoked["reason"]), "refresh token reused") {
				t.Errorf("grant_revoked.reason = %v, want it to say the refresh token was reused", revoked["reason"])
			}
			if !strings.Contains(e.logs.String(), "refresh token reused; grant revoked") {
				t.Errorf("no operator warning for the reuse in the log: %s", e.logs.String())
			}
		})
	}
}

func TestClientRevocationIsAudited(t *testing.T) {
	e := newEnv(t)
	body := e.offline(t)
	if res := e.revokeToken(t, body["refresh_token"].(string), clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", res.StatusCode)
	}
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"outcome": "success", "client_id": clientID, "grant_id": firstGrant(e.st),
		"reason": "the client revoked a token (RFC 7009)"})
	if res := e.revokeToken(t, body["refresh_token"].(string), clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("second revoke: %d", res.StatusCode)
	}
	if n := len(e.auditEvents(t, "grant_revoked")); n != 1 {
		t.Fatalf("grant_revoked records = %d after revoking an already revoked token, want still 1", n)
	}
}

// idpAccess is the IdP access token a grant hands out, and until when.
type idpAccess struct {
	token  string
	expiry time.Time
}

// heldIdPAccess is what the first grant hands out now.
func (e *env) heldIdPAccess(t *testing.T) idpAccess {
	t.Helper()
	token, expiry, err := e.b.IdPAccessToken(context.Background(), firstGrant(e.st))
	if err != nil {
		t.Fatal(err)
	}
	return idpAccess{token, expiry}
}

// A gate that cannot decide (not a Denial) is a server error on refresh, as at sign-in: the grant
// and our refresh token survive, and nothing is audited as a denial. The IdP's new refresh token is
// kept (#92), its access token is not (#1247), so the refresh after the gate recovers works without
// a new sign-in, whatever the IdP does with its refresh tokens.
func TestGateFailureOnRefreshKeepsTheGrantAndTheIdPsNewRefreshToken(t *testing.T) {
	for _, tc := range []struct {
		name string
		idp  fakeidp.Option
	}{
		{"IdP refresh token single use", fakeidp.WithSingleUseRefreshTokens(true)}, // the IdP revoked the token the grant held
		{"IdP keeps its refresh token", fakeidp.WithRefreshTokenRotation(false)},   // the grant keeps the old one
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gateErr error
			e := newEnv(t, func(c *Config) {
				c.Gate = gateFunc(func(context.Context, idp.Identity) error { return gateErr })
			})
			e.fake.Set(tc.idp)
			rt := e.offline(t)["refresh_token"].(string)
			before := e.heldIdPAccess(t)
			gateErr = errors.New("directory lookup failed")
			res, body := e.refresh(t, rt, "")
			wantOAuthError(t, res, body, http.StatusInternalServerError, "server_error")
			if e.grantGone(t, firstGrant(e.st)) {
				t.Fatal("a gate failure revoked the grant")
			}
			if n := len(e.auditEvents(t, "access_denied")) + len(e.auditEvents(t, "grant_revoked")); n != 0 {
				t.Fatalf("a gate failure was audited as a denial or revocation (%d records)", n)
			}
			if e.heldIdPAccess(t) != before {
				t.Error("the grant holds an IdP access token of an identity the gate has not let in")
			}
			gateErr = nil
			res, body = e.refresh(t, rt, "")
			if res.StatusCode != http.StatusOK {
				t.Fatalf("refresh after the gate recovered: %d %v, want 200 without a new sign-in", res.StatusCode, body)
			}
		})
	}
}

// The IdP spends its refresh token as it answers, before byward can check the new ID token. When the
// check can't be made for now, the IdP's new refresh token is kept, so the refresh after the IdP's keys
// can be read works without a new sign-in (#1247). The new access token is not: nothing has checked it,
// and IdPAccessToken hands out what the grant holds.
func TestARefreshWhoseIDTokenCannotBeCheckedYetKeepsOnlyTheIdPsNewRefreshToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tokens fakeidp.Option
		keys   fakeidp.Option
		wait   time.Duration // from the sign-in's key fetch to the refresh
		status int
		code   string
	}{
		{"the JWKS is down", fakeidp.WithSingleUseRefreshTokens(true), fakeidp.WithJWKSUnavailable(true), idp.MinJWKSRefresh, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"the JWKS is down, and the IdP keeps its refresh token", fakeidp.WithRefreshTokenRotation(false), fakeidp.WithJWKSUnavailable(true), idp.MinJWKSRefresh, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"a new key, too soon to fetch the JWKS again", fakeidp.WithSingleUseRefreshTokens(true), fakeidp.WithJWKSUnavailable(false), 0, http.StatusInternalServerError, "server_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.fake.Set(tc.tokens)
			rt := e.offline(t)["refresh_token"].(string)
			before := e.heldIdPAccess(t)
			e.fake.RotateKeys(t)
			e.fake.Set(tc.keys)
			e.now = e.now.Add(tc.wait)
			for range 2 { // the second presents the refresh token the first kept
				res, body := e.refresh(t, rt, "")
				wantOAuthError(t, res, body, tc.status, tc.code)
				if e.heldIdPAccess(t) != before {
					t.Error("the grant holds an IdP access token that nothing has checked")
				}
			}
			e.fake.Set(fakeidp.WithJWKSUnavailable(false))
			e.now = e.now.Add(idp.MinJWKSRefresh)
			if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
				t.Fatalf("refresh once the keys can be read: %d %v, want 200 without a new sign-in", res.StatusCode, body)
			}
			if e.heldIdPAccess(t) == before {
				t.Error("the refresh that checked the IdP's tokens did not store its access token")
			}
		})
	}
}

// A refresh keeps nothing over what another replica's refresh of the same grant stored while this one
// was at the IdP or the gate (#1247): the client uses that refresh's answer, so On-Behalf-Of must get
// its IdP access token, not the older one this replica read. The grant's lock is one replica's.
func TestARefreshThatFailsKeepsWhatAnotherReplicaStoredMeanwhile(t *testing.T) {
	for _, atGate := range []bool{false, true} {
		t.Run(fmt.Sprintf("at the gate %v", atGate), func(t *testing.T) {
			gate := func() error { return nil }
			e := newEnv(t, func(c *Config) {
				c.Gate = gateFunc(func(context.Context, idp.Identity) error { return gate() })
			})
			rt := e.offline(t)["refresh_token"].(string)
			before, other := e.heldIdPAccess(t), e.otherReplica(t)
			var stored idpAccess
			meanwhile := func() {
				if res, body := other.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
					t.Errorf("the other replica's refresh: %d %v, want 200", res.StatusCode, body)
				}
				stored = e.heldIdPAccess(t)
			}
			if atGate {
				gate = func() error {
					gate = func() error { return nil } // the other replica's gate decides
					meanwhile()
					return errors.New("directory lookup failed")
				}
			} else {
				real := e.b.cfg.IdP
				e.b.cfg.IdP = refresherFunc{IdP: real, refresh: func(ctx context.Context, old string) (*idp.Identity, idp.Tokens, error) {
					_, fresh, err := real.Refresh(ctx, old)
					if err != nil {
						return nil, idp.Tokens{}, err
					}
					meanwhile()
					down := idp.TokenCheckError(idp.ErrKeysUnavailable, "")
					return nil, idp.UncheckedTokens(down, fresh.RefreshToken), down
				}}
			}
			if res, _ := e.refresh(t, rt, ""); res.StatusCode < http.StatusInternalServerError {
				t.Fatalf("the refresh that could not finish: %d, want a server error", res.StatusCode)
			}
			if stored == before || e.heldIdPAccess(t) != stored {
				t.Error("the grant no longer holds the IdP access token the other replica stored")
			}
			if strings.Contains(e.logs.String(), "keeping the IdP's new tokens failed") {
				t.Error("losing to the other replica was logged as a failure")
			}
		})
	}
}

// rotateKeys changes the key directory as an operator does (add files, remove files) and restarts
// the broker: a new one is built from the same configuration with every box and the sealer on the
// reloaded ring, over the same store and IdP.
func (e *env) rotateKeys(t *testing.T, add, remove []string) {
	t.Helper()
	for _, id := range add {
		sealingkey.Write(t, e.keyDir, id)
	}
	for _, id := range remove {
		if err := os.Remove(filepath.Join(e.keyDir, id)); err != nil {
			t.Fatal(err)
		}
	}
	ring, err := token.LoadKeyRing(e.keyDir, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return e.now }
	cfg := e.cfg
	e.sealer, _ = token.NewSealer(ring, resourceID)
	e.idpBox, _ = token.NewBox(ring, token.PurposeIdPTokens, clock)
	cfg.Resources[0].Sealer, cfg.IdPTokenBox = e.sealer, e.idpBox
	cfg.LoginBox, _ = token.NewBox(ring, token.PurposeLogin, clock)
	cfg.ConsentBox, _ = token.NewBox(ring, token.PurposeConsent, clock)
	e.start(t, cfg)
}

// wantIdleExpiryAfterRemovingK1 removes the old key k1 and refreshes with rt: by now rt must have
// idle-expired (invalid_grant), so the grant survives. A revoked grant means the refresh reached IdP
// tokens no key opens any more, so rt outlived the documented key retirement.
func (e *env) wantIdleExpiryAfterRemovingK1(t *testing.T, rt string) {
	t.Helper()
	e.rotateKeys(t, nil, []string{"k1"})
	res, body := e.refresh(t, rt, "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	if e.grantGone(t, firstGrant(e.st)) { // the grant lives 30 days; only the unreadable-key path revokes it
		t.Fatal("the grant was revoked: the refresh token outlived the documented key retirement")
	}
}

// The key-retirement rule (docs/how-to/sealing-keys.md): every refresh re-seals a grant's IdP tokens
// with the current signing key, and a refresh token unused for DefaultRefreshIdleLifetime expires. So once
// the new key has sealed for keyRetirement, every grant that can still refresh is sealed with it,
// and removing the old key costs no sign-in.
func TestAnOldKeyCanGoOnceItHasNotSealedForTheDocumentedPeriod(t *testing.T) {
	t.Run("a grant refreshed under the new key survives the old key's removal", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string) // IdP tokens sealed with k1
		e.rotateKeys(t, []string{"k2"}, nil)         // k2 seals from now on
		e.now = e.now.Add(DefaultRefreshIdleLifetime - time.Hour)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh under k2 before k1 goes: %d %v", res.StatusCode, body)
		}
		e.rotateKeys(t, nil, []string{"k1"})
		e.now = e.now.Add(time.Hour)
		if res, body := e.refresh(t, body["refresh_token"].(string), ""); res.StatusCode != http.StatusOK {
			t.Fatalf("refresh after k1 was removed: %d %v (the IdP tokens were not re-sealed with k2)", res.StatusCode, body)
		}
		if e.grantGone(t, firstGrant(e.st)) {
			t.Fatal("the grant was revoked")
		}
	})
	t.Run("a grant not refreshed since cannot refresh anyway by then", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		e.rotateKeys(t, []string{"k2"}, nil)
		e.now = e.now.Add(DefaultRefreshIdleLifetime) // its refresh token idle-expires now, whatever the keys
		e.wantIdleExpiryAfterRemovingK1(t, rt)
	})
	t.Run("a refresh token rotated just before the restart idle-expires in time", func(t *testing.T) {
		e := newEnv(t)
		res, body := e.refresh(t, e.offline(t)["refresh_token"].(string), "") // rotated (and re-sealed) under k1
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh under k1: %d %v", res.StatusCode, body)
		}
		e.rotateKeys(t, []string{"k2"}, nil)
		e.now = e.now.Add(DefaultRefreshIdleLifetime) // the rotated token's idle window ends now
		e.wantIdleExpiryAfterRemovingK1(t, body["refresh_token"].(string))
	})
	t.Run("a sign-in redeemed just after the restart is covered by the documented period", func(t *testing.T) {
		e := newEnv(t)
		code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code") // IdP tokens sealed with k1
		e.rotateKeys(t, []string{"k2"}, nil)
		e.now = e.now.Add(CodeLifetime - time.Second) // redeemed under k2, its IdP tokens still under k1
		res, body := e.redeem(t, code, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("redeem: %d %v", res.StatusCode, body)
		}
		e.now = e.now.Add(keyRetirement - (CodeLifetime - time.Second))
		e.wantIdleExpiryAfterRemovingK1(t, body["refresh_token"].(string))
	})
	t.Run("removing the old key earlier ends the grants not refreshed since", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		e.rotateKeys(t, []string{"k2"}, []string{"k1"}) // k1 removed at once
		e.now = e.now.Add(time.Hour)
		res, body := e.refresh(t, rt, "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
		if !e.grantGone(t, firstGrant(e.st)) {
			t.Fatal("a grant whose IdP tokens no key opens was kept")
		}
	})
}

// keyRetirement is the period the docs tell operators to keep an old key after the new one starts
// sealing (docs/how-to/sealing-keys.md, step 4).
const keyRetirement = 15 * 24 * time.Hour

// The documented period covers the longest a refreshable grant can keep IdP tokens sealed with the
// old key: a code redeemed up to CodeLifetime after its callback, then DefaultRefreshIdleLifetime unused.
func TestTheDocumentedKeyRetirementPeriodCoversEveryRefreshableGrant(t *testing.T) {
	if keyRetirement < CodeLifetime+DefaultRefreshIdleLifetime {
		t.Fatalf("key retirement %v is shorter than CodeLifetime + DefaultRefreshIdleLifetime (%v)", keyRetirement, CodeLifetime+DefaultRefreshIdleLifetime)
	}
	days := fmt.Sprintf("%d days", int(keyRetirement/(24*time.Hour)))
	keys, err := os.ReadFile("../../docs/how-to/sealing-keys.md")
	if err != nil {
		t.Fatal(err)
	}
	harden, err := os.ReadFile("../../docs/how-to/harden-a-deployment.md")
	if err != nil {
		t.Fatal(err)
	}
	for doc, b := range map[string][]byte{"sealing-keys.md": keys, "harden-a-deployment.md": harden} {
		if !strings.Contains(string(b), days) {
			t.Errorf("%s does not state the key-retirement period %q", doc, days)
		}
	}
}

// noRefreshToken is an IdP that, like a misconfigured preset, returns no refresh token.
type noRefreshToken struct{ IdP }

func (n noRefreshToken) Callback(ctx context.Context, q url.Values, l idp.Login) (idp.Identity, idp.Tokens, error) {
	id, toks, err := n.IdP.Callback(ctx, q, l)
	toks.RefreshToken = ""
	return id, toks, err
}

// A sign-in that would refresh but got no IdP refresh token gets no proxy refresh token either
// (its first refresh would only revoke the grant), and a warning naming the IdP, so an adapter that
// stopped asking for one shows in the log rather than as hourly sign-ins.
func TestASignInThatWouldRefreshButGotNoIdPRefreshTokenWarnsAndGetsNoRefreshToken(t *testing.T) {
	for name, tc := range map[string]struct {
		scope       string
		strip       bool // the IdP returns no refresh token
		noGrant     bool // the client did not register the refresh_token grant
		warn, fresh bool // a warning; a proxy refresh token
	}{
		"the IdP gave none":                                           {"mcp offline_access", true, false, true, false},
		"the IdP gave one":                                            {"mcp offline_access", false, false, false, true},
		"without offline_access, the IdP gave none":                   {"mcp", true, false, true, false},
		"a client without the refresh_token grant, the IdP gave none": {"mcp offline_access", true, true, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) {
				if tc.strip {
					c.IdP = noRefreshToken{c.IdP}
				}
				if tc.noGrant {
					withoutRefreshGrant(c)
				}
			})
			code := e.signIn(t, url.Values{"scope": {tc.scope}}).Query().Get("code")
			res, body := e.redeem(t, code, nil)
			if res.StatusCode != http.StatusOK || (body["refresh_token"] != nil) != tc.fresh {
				t.Fatalf("token: %d %v, want a refresh token %v", res.StatusCode, body, tc.fresh)
			}
			lines := e.logRecords(t, "the IdP returned no refresh token, so this grant cannot refresh")
			if len(lines) > 1 || (len(lines) == 1) != tc.warn ||
				(tc.warn && (lines[0]["level"] != "WARN" || lines[0]["idp"] != "entra" || lines[0]["client_id"] != clientID)) {
				t.Fatalf("warnings %v, want one naming the IdP: %v", lines, tc.warn)
			}
		})
	}
}

// ADR-0017 amendment 2026-11-07: with On-Behalf-Of on, an access token never outlives the IdP
// access token it rides on (minus the margin), at the code exchange and at every refresh; without
// it, the usual hour.
func TestAccessTokensAreCappedAtTheIdPTokenWhenOnBehalfOfIsOn(t *testing.T) {
	for _, c := range []struct {
		name    string
		cap     bool
		idpLife time.Duration
		want    time.Duration
		warning string // the not-capped warning's values at the code exchange (L159); "" for none
	}{
		{"on", true, 20 * time.Minute, 20*time.Minute - IdPTokenMargin, ""},
		{"off", false, 20 * time.Minute, DefaultAccessLifetime, ""},
		// Capping at or before now would fail a request whose code or refresh token is spent.
		{"on, IdP token within the margin", true, 30 * time.Second, DefaultAccessLifetime, `"idp_token_expires_in":"30s","margin":"1m0s"`},
		// A cap leaving almost no life would hand out expires_in 0.
		{"on, IdP token just past the margin", true, IdPTokenMargin + time.Second, DefaultAccessLifetime, `"idp_token_expires_in":"1m1s","margin":"1m0s"`},
		{"on, the shortest cap", true, IdPTokenMargin + MinCappedLifetime, MinCappedLifetime, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(cfg *Config) { cfg.Resources[0].CapAccessToIdPToken = c.cap })
			e.fake.Set(fakeidp.WithTokenLifetime(c.idpLife))
			body := e.offline(t)
			if got := body["expires_in"].(float64); got != c.want.Seconds() {
				t.Fatalf("code exchange: expires_in %v, want %v", got, c.want.Seconds())
			}
			const notCapped = "the IdP access token expires too soon to cap the access token to it (within the margin plus the shortest capped lifetime)"
			switch logs := e.logs.String(); {
			case c.warning == "" && strings.Contains(logs, notCapped):
				t.Fatalf("a not-capped warning where the token was capped or the cap is off: %s", logs)
			case c.warning != "" && (!strings.Contains(logs, notCapped) || !strings.Contains(logs, c.warning)):
				t.Fatalf("want the not-capped warning with %s, so the operator sees how close it was: %s", c.warning, logs)
			}
			e.now = e.now.Add(15 * time.Minute)
			res, refreshed := e.refresh(t, body["refresh_token"].(string), "")
			if res.StatusCode != http.StatusOK {
				t.Fatalf("refresh: %d %v", res.StatusCode, refreshed)
			}
			if got := refreshed["expires_in"].(float64); got != c.want.Seconds() {
				t.Fatalf("refresh: expires_in %v, want %v (from the renewed IdP token)", got, c.want.Seconds())
			}
		})
	}
}

// A refresh error with no fix to name fails that refresh (500) and keeps the grant: only SignInAgain
// ends a session, and neither a misbehaving IdP nor an error of no known kind (not an *idp.Error,
// such as a bug in an adapter; #342) is the user's session ending. The failure is logged at error
// level with the request and the error but no reason, and raises no alert.
func TestARefreshErrorWithNoFixFailsTheRequestKeepsTheGrantAndRaisesNoAlert(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		text string // the error as the log line quotes it
	}{
		{"the IdP broke the protocol", &idp.Error{Class: idp.Fatal, Err: errors.New("token endpoint returned a success without tokens")},
			"idp: fatal: token endpoint returned a success without tokens"},
		{"an error of no known kind", errors.New("plain failure"), "plain failure"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var refreshErr error
			e := newEnv(t, func(cfg *Config) {
				real := cfg.IdP
				cfg.IdP = refresherFunc{IdP: real, refresh: func(ctx context.Context, rt string) (*idp.Identity, idp.Tokens, error) {
					if refreshErr != nil {
						return nil, idp.Tokens{}, refreshErr
					}
					return real.Refresh(ctx, rt)
				}}
			})
			rt := e.offline(t)["refresh_token"].(string)
			refreshErr = c.err
			res, body := e.refresh(t, rt, "")
			wantOAuthError(t, res, body, http.StatusInternalServerError, "server_error")
			if e.grantGone(t, firstGrant(e.st)) || len(e.auditEvents(t, "grant_revoked")) != 0 {
				t.Fatal("the refresh error revoked the grant")
			}
			if got := e.idpOps[len(e.idpOps)-1]; got != "refresh rejected" {
				t.Errorf("IdP observation %q, want refresh rejected", got)
			}
			logs := e.logs.String()
			lines := regexp.MustCompile(`(?m)^.*"msg":"IdP refresh failed".*$`).FindAllString(logs, -1)
			if len(lines) != 1 {
				t.Fatalf("want one refresh failure line, got %d:\n%s", len(lines), logs)
			}
			line := lines[0]
			for _, want := range []string{`"level":"ERROR"`, `"error":"` + c.text + `"`} {
				if !strings.Contains(line, want) {
					t.Errorf("the refresh failure line lacks %s:\n%s", want, logs)
				}
			}
			if !regexp.MustCompile(`"request_id":"[^"]+"`).MatchString(line) {
				t.Errorf("the refresh failure line has no request_id:\n%s", logs)
			}
			if strings.Contains(line, `"reason":`) {
				t.Errorf("the refresh failure line names a fix it does not have:\n%s", logs)
			}
			if len(e.alerts) != 0 || strings.Contains(logs, `"alert":`) {
				t.Errorf("the refresh error raised an alert %v:\n%s", e.alerts, logs)
			}
			refreshErr = nil
			if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
				t.Fatalf("refresh once the IdP recovered: %d %v, want 200 without a new sign-in", res.StatusCode, body)
			}
		})
	}
}

// Each refresh failure from the IdP is logged with the IdP's error, its fix and its own error code,
// trace ID and correlation ID as fields (ADR-0021 §7), each only when present, so a query on
// idp_error_code finds refresh failures as it finds sign-in ones. A session the IdP ended logs all
// that on its one revocation line.
func TestARefreshFailureFromTheIdPLogsItsErrorFields(t *testing.T) {
	for _, c := range []struct {
		name, oauth, msg, level string
		class                   idp.Class
	}{
		{"the IdP ended the session", "invalid_grant", "the IdP ended the session; grant revoked", "WARN", idp.SignInAgain},
		{"the IdP is unavailable", "temporarily_unavailable", "IdP refresh unavailable", "WARN", idp.Unavailable},
		{"the IdP failed the refresh", "invalid_request", "IdP refresh failed", "ERROR", idp.Fatal},
	} {
		for _, set := range []bool{true, false} {
			with := "with error code, trace ID, correlation ID and hint"
			if !set {
				with = "with none of them"
			}
			t.Run(c.name+", "+with, func(t *testing.T) {
				ie := &idp.Error{Class: c.class, OAuth: c.oauth, Err: errors.New("refresh error")}
				if set {
					ie.Code, ie.TraceID, ie.CorrelationID, ie.OperatorHint = 70008, "trace-1", "corr-1", "hint-1"
				}
				refreshErr := fmt.Errorf("adapter: %w", ie) // wrapped, as an adapter may return it
				e := newEnv(t, func(cfg *Config) {
					cfg.IdP = refresherFunc{IdP: cfg.IdP, refresh: func(context.Context, string) (*idp.Identity, idp.Tokens, error) {
						return nil, idp.Tokens{}, refreshErr
					}}
				})
				e.refresh(t, e.offline(t)["refresh_token"].(string), "")
				lines := e.logRecords(t, c.msg)
				if len(lines) != 1 {
					t.Fatalf("want one %q line, got %v", c.msg, lines)
				}
				rec := lines[0]
				if rec["error"] != refreshErr.Error() {
					t.Errorf("the line's error is %v, want the IdP error %q", rec["error"], refreshErr.Error())
				}
				fields := map[string]any{"reason": nil, "idp_error_code": nil, "trace_id": nil, "correlation_id": nil} // unset: absent
				if set {
					fields = map[string]any{"reason": "hint-1", "idp_error_code": float64(70008), "trace_id": "trace-1", "correlation_id": "corr-1"}
				}
				for k, want := range fields {
					if !fieldIs(rec, k, want) {
						t.Errorf("field %s = %v, want %v (nil: absent): %v", k, rec[k], want, rec)
					}
				}
				if c.class == idp.SignInAgain && rec["idp"] != "entra" {
					t.Errorf("the revocation line does not name the IdP: %v", rec)
				}
				if rec["level"] != c.level {
					t.Errorf("level %v, want %s", rec["level"], c.level)
				}
			})
		}
	}
}

// A client whose registration drops the refresh_token grant between the callback and the code's
// redemption (a CIMD document refetched without it) gets no refresh token: the token endpoint checks
// the grant again, so the IdP tokens are not held for 30 days for a client that may not refresh.
func TestAClientThatDropsTheRefreshGrantBeforeRedemptionGetsNoRefreshToken(t *testing.T) {
	grants := new(atomic.Bool)
	grants.Store(true)
	e := newEnv(t, func(c *Config) { c.Clients = refreshGrantWhen{c.Clients, grants} })
	code := e.signIn(t, url.Values{"scope": {"mcp"}}).Query().Get("code")
	grants.Store(false)
	e.redeemWithoutRefresh(t, code)
	if g, err := e.st.Grant(context.Background(), firstGrant(e.st)); err != nil || !g.ExpiresAt.Equal(e.now.Add(DefaultAccessLifetime)) {
		t.Fatalf("grant %+v, %v: want it to end with the access token", g, err)
	}
}

// When the client cannot be looked up at the callback, the sign-in still completes, but the grant
// gets no refresh token, and the operator sees why in a warning, rather than hourly sign-ins with no
// trace.
func TestAClientLookupFailureAtTheCallbackGivesNoRefreshAndWarns(t *testing.T) {
	down := new(atomic.Bool)
	e := newEnv(t, func(c *Config) { c.Clients = downWhen{c.Clients, down} })
	ck, cb := e.startLogin(t, url.Values{"scope": {"mcp offline_access"}})
	down.Store(true)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{ck})
	down.Store(false)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d, want the redirect to the client", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	e.redeemWithoutRefresh(t, loc.Query().Get("code"))
	if !strings.Contains(e.logs.String(), `"msg":"looking up the client failed, so this grant cannot refresh"`) || !strings.Contains(e.logs.String(), `"client_id":"`+clientID+`"`) {
		t.Fatalf("no warning naming the client:\n%s", e.logs.String())
	}
}

// A stored DCR registration whose redirect URI today's rules refuse fails the lookup at the callback.
// The warning the operator gets shows that URI as logs may, never its user information or query
// (security invariant 2, #462).
func TestAStoredRegistrationRefusedAtTheCallbackIsLoggedWithoutItsUserInformationOrQuery(t *testing.T) {
	clients, at := memory.New(), time.Unix(1_800_000_000, 0) // the registry's clock, apart from the broker's
	stored := store.Client{ID: registration.DCRIDPrefix + "c3RvcmVkLWNsaWVudC0wMQ", CreatedAt: at.Add(-time.Hour), ExpiresAt: at.Add(time.Hour),
		Metadata: []byte(`{"client_name":"App","redirect_uris":["https://alice:pa55word@app.example/cb?code=s3cret"]}`)}
	if _, err := clients.CreateClient(context.Background(), stored, 10); err != nil {
		t.Fatal(err)
	}
	dcr := registration.NewDCRRegistry(registration.DCRConfig{Store: clients, JTI: registration.NewStoreJTICache(memory.New()),
		Now: func() time.Time { return at }, Scopes: []string{"mcp", "offline_access"}})
	stale := new(atomic.Bool)
	e := newEnv(t, func(c *Config) { c.Clients = staleWhen{c.Clients, stale, dcr, stored.ID} })
	ck, cb := e.startLogin(t, url.Values{"scope": {"mcp offline_access"}})
	stale.Store(true)
	res := e.do(t, "GET", "/callback/entra?"+cb.RawQuery, nil, []*http.Cookie{ck})
	stale.Store(false)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d, want the redirect to the client", res.StatusCode)
	}
	logs := e.logs.String()
	if !strings.Contains(logs, `"msg":"looking up the client failed, so this grant cannot refresh"`) ||
		!strings.Contains(logs, "redirect URI https://app.example/cb rejected") {
		t.Fatalf("no warning naming the refused URI as logs may show it:\n%s", logs)
	}
	for _, secret := range []string{"alice", "pa55word", "s3cret"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("the log quotes %q:\n%s", secret, logs)
		}
	}
}

// staleWhen is the registry; while stale holds, it answers every lookup as dcr answers for id.
type staleWhen struct {
	registration.Registry
	stale *atomic.Bool
	dcr   *registration.DCRRegistry
	id    string
}

func (s staleWhen) Client(ctx context.Context, id string) (registration.Client, error) {
	if s.stale.Load() {
		return s.dcr.Client(ctx, s.id)
	}
	return s.Registry.Client(ctx, id)
}

// downWhen is the registry, unreachable while down holds.
type downWhen struct {
	registration.Registry
	down *atomic.Bool
}

func (d downWhen) Client(ctx context.Context, id string) (registration.Client, error) {
	if d.down.Load() {
		return failingRegistry{}.Client(ctx, id)
	}
	return d.Registry.Client(ctx, id)
}

// failingRegistry is a client registry that cannot be reached.
type failingRegistry struct{}

func (failingRegistry) Client(context.Context, string) (registration.Client, error) {
	return nil, fmt.Errorf("%w: refetch timed out", registration.ErrUnavailable)
}

// A grant whose resource this server no longer serves is refused at refresh, even when the one
// resource served now is the default: the grant may have been consented for another resource (a
// resources file's, before a return to the flat settings), and a grant belongs to one resource
// (ADR-0035 §4).
func TestARefreshOfAGrantForAResourceNoLongerServedIsRefused(t *testing.T) {
	e := newEnv(t)
	rt := e.offline(t)["refresh_token"].(string)
	other := anotherResource(t, "https://mcp.example.com/a", "mcp")
	other.Default = true
	cfg := e.cfg
	cfg.Resources = []Resource{other}
	e.start(t, cfg)
	res, body := e.refresh(t, rt, "")
	if res.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh of a grant for %s at a server serving only %s: %d %v; want 400 invalid_grant", resourceID, other.URL, res.StatusCode, body["error"])
	}
}

// A redemption past MaxGrantsPerSubject ends the user's oldest redeemed grant, never the
// redemption: that grant's access token is refused on this replica at once, before the deny list
// syncs, and its refresh token is refused. The eviction is audited as grant_revoked with reason
// grant_cap and the user's key, and counted; the new redemption gets its tokens. The sign-in before
// it ends nothing: only a redemption counts toward this cap (#1179).
func TestARedemptionPastTheGrantCapEndsTheUsersOldestRedeemedGrant(t *testing.T) {
	evictions := 0
	e := newEnv(t, func(c *Config) { c.ObserveEviction = func() { evictions++ } })
	first := e.offline(t)
	oldest := e.st.GrantIDs()[0]
	g, err := e.st.Store.Grant(context.Background(), oldest)
	if err != nil {
		t.Fatal(err)
	}
	for range MaxGrantsPerSubject - 1 {
		e.now = e.now.Add(time.Millisecond) // each grant its own CreatedAt, so the oldest is the first
		e.offline(t)
	}
	if err := e.b.Deny().Sync(context.Background()); err != nil { // fresh, so validNow sees only local adds from here
		t.Fatal(err)
	}
	if evictions != 0 || !e.validNow(t, first["access_token"].(string)) {
		t.Fatalf("%d evictions at the cap, first token valid %v; want none and valid", evictions, e.validNow(t, first["access_token"].(string)))
	}
	e.now = e.now.Add(time.Millisecond)
	code := e.signIn(t, url.Values{"scope": {"mcp offline_access"}}).Query().Get("code")
	if evictions != 0 || e.grantGone(t, oldest) {
		t.Fatalf("the sign-in past the cap: %d evictions, oldest grant gone %v; want none and kept", evictions, e.grantGone(t, oldest))
	}
	if res, body := e.redeem(t, code, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("the new sign-in's code: %d %v", res.StatusCode, body)
	}
	if evictions != 1 || !e.grantGone(t, oldest) {
		t.Fatalf("%d evictions, oldest grant gone %v; want 1 and gone", evictions, e.grantGone(t, oldest))
	}
	if e.validNow(t, first["access_token"].(string)) {
		t.Fatal("the evicted grant's access token is still valid on this replica")
	}
	res, body := e.refresh(t, first["refresh_token"].(string), "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"reason": "grant_cap", "grant_id": oldest, "user_key": g.Subject})
}

// Sign-ins nobody redeems never end the user's redeemed grant (#1179), however many: a third-party
// page can force them (a silent sign-in it starts, whose code goes to the real client), but only
// MaxPendingGrantsPerSubject of them live at once, and each past it ends the oldest unredeemed one.
// The user's grant in use keeps its access token and refreshes.
func TestUnredeemedSignInsNeverEndTheUsersRedeemedGrant(t *testing.T) {
	e := newEnv(t)
	first := e.offline(t)
	kept := e.st.GrantIDs()[0]
	for range MaxGrantsPerSubject + 5 {
		e.now = e.now.Add(time.Millisecond)
		e.signIn(t, nil)
	}
	if err := e.b.Deny().Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.grantGone(t, kept) || !e.validNow(t, first["access_token"].(string)) {
		t.Fatalf("after %d unredeemed sign-ins: grant gone %v, access token valid %v; want kept and valid", MaxGrantsPerSubject+5, e.grantGone(t, kept), e.validNow(t, first["access_token"].(string)))
	}
	for _, rec := range e.auditEvents(t, "grant_revoked") {
		if rec["grant_id"] == kept {
			t.Fatalf("the redeemed grant was revoked: %v", rec)
		}
	}
	if n := len(e.auditEvents(t, "grant_revoked")); n != MaxGrantsPerSubject+5-MaxPendingGrantsPerSubject {
		t.Fatalf("%d grant_revoked records, want %d: one for each unredeemed sign-in past the pending cap", n, MaxGrantsPerSubject+5-MaxPendingGrantsPerSubject)
	}
	if res, body := e.refresh(t, first["refresh_token"].(string), ""); res.StatusCode != http.StatusOK {
		t.Fatalf("refresh of the redeemed grant: %d %v", res.StatusCode, body)
	}
}

// A sign-in past MaxPendingGrantsPerSubject ends the user's oldest unredeemed sign-in, never the new
// one: the old code then redeems to invalid_grant, the eviction is audited as grant_revoked with
// reason grant_cap, and the new code redeems.
func TestASignInPastThePendingCapEndsTheUsersOldestUnredeemedSignIn(t *testing.T) {
	evictions := 0
	e := newEnv(t, func(c *Config) { c.ObserveEviction = func() { evictions++ } })
	oldCode := e.signIn(t, nil).Query().Get("code")
	oldest := e.st.GrantIDs()[0]
	g, err := e.st.Store.Grant(context.Background(), oldest)
	if err != nil {
		t.Fatal(err)
	}
	for range MaxPendingGrantsPerSubject - 1 {
		e.now = e.now.Add(time.Millisecond)
		e.signIn(t, nil)
	}
	if evictions != 0 || e.grantGone(t, oldest) {
		t.Fatalf("at the pending cap: %d evictions, oldest gone %v; want none and kept", evictions, e.grantGone(t, oldest))
	}
	e.now = e.now.Add(time.Millisecond)
	code := e.signIn(t, nil).Query().Get("code")
	if evictions != 1 || !e.grantGone(t, oldest) {
		t.Fatalf("%d evictions, oldest unredeemed grant gone %v; want 1 and gone", evictions, e.grantGone(t, oldest))
	}
	e.oneAuditEvent(t, "grant_revoked", map[string]any{"reason": "grant_cap", "grant_id": oldest, "user_key": g.Subject})
	res, body := e.redeem(t, oldCode, nil)
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	if res, body := e.redeem(t, code, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("the new sign-in's code: %d %v", res.StatusCode, body)
	}
}
