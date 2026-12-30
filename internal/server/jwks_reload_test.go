package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// keyReloadCase is one kind of IdP-signed token a proxy accepts with no sign-in, so that nothing but
// the token itself makes byward look at the IdP's keys.
type keyReloadCase struct {
	fake *fakeidp.IdP
	// mint signs a token with the IdP's current key.
	mint func() string
	// present gives the token to the proxy's public handler and returns the status.
	present func(t *testing.T, tok string) int
	refused int // the status for a token whose key is not listed
	// unavailable is the status once the keys can no longer be used.
	unavailable int
	logs        *logsink.Buffer
	// discovered says the keys' URL came from the discovery document, so a restart can find a new one.
	discovered bool
}

func appTokenReload(t *testing.T) keyReloadCase {
	t.Helper()
	p := newAppProxy(t, func(p *appProxy) []string {
		idpHTTPClient = &http.Client{Transport: oneShot{p.fake.Transport()}} // newAppProxy restores it
		return nil
	})
	p.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close") // no idle connection holds the fake clock
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}
	return keyReloadCase{fake: p.fake, refused: http.StatusUnauthorized, unavailable: http.StatusUnauthorized, logs: p.logs,
		mint: func() string {
			return p.fake.Mint(entraClaims(p.withRole.ServicePrincipalID, p.withRole.ID, time.Hour, nil))
		},
		present: func(t *testing.T, tok string) int {
			t.Helper()
			r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			r.Header = mcpHeader(tok)
			w := httptest.NewRecorder()
			p.public.ServeHTTP(w, r)
			return w.Code
		}}
}

func idJAGReload(t *testing.T) keyReloadCase {
	t.Helper()
	orig := idpHTTPClient
	idpHTTPClient = &http.Client{Transport: oneShot{http.DefaultTransport}}
	t.Cleanup(func() { idpHTTPClient = orig })
	e := newIDJAGEnv(t)
	return keyReloadCase{fake: e.fake, refused: http.StatusBadRequest, unavailable: http.StatusServiceUnavailable, logs: e.logs, discovered: true,
		mint: func() string {
			now := time.Now()
			return e.fake.MintWithHeader("RS256", fakeidp.TypIDJAG, map[string]any{"iss": e.fake.Issuer(), "sub": e.fake.User().Subject, "aud": oboPublic,
				"client_id": agent, "jti": fakeidp.NewGUID(), "resource": oboPublic + "/mcp", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
		},
		present: func(t *testing.T, tok string) int {
			t.Helper()
			// The form is redeem's, whose real connection would hold the fake clock.
			form := url.Values{"grant_type": {registration.GrantJWTBearer}, "assertion": {tok}, "client_id": {agent}, "client_secret": {agentSecret}}
			status, body := postForm(e.proxy.Public.Handler, oboPublic+"/token", form)
			if (body["access_token"] != nil) != (status == http.StatusOK) {
				t.Fatalf("/token: %d %v", status, body["error"])
			}
			return status
		}}
}

var keyReloadCases = map[string]func(*testing.T) keyReloadCase{"app-only token": appTokenReload, "ID-JAG": idJAGReload}

// #1300: a key the IdP withdrew stops being accepted an hour after byward last loaded the keys, on the
// first token that comes then: nothing else has made byward load them again, and no token has named a
// key it does not know. The IdP's new key works at once.
func TestAKeyTheIdPWithdrewIsRefusedAnHourAfterTheLastLoad(t *testing.T) {
	for name, build := range keyReloadCases {
		t.Run(name, func(t *testing.T) {
			c := build(t)
			synctest.Test(t, func(t *testing.T) {
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Fatalf("setup: a token signed by a published key: %d", s)
				}
				time.Sleep(time.Hour + time.Minute)
				withdrawn := c.mint()
				c.fake.RotateKeys(t)
				c.fake.RetireOldKeys()
				if s := c.present(t, withdrawn); s != c.refused {
					t.Errorf("a token signed by the withdrawn key: %d, want %d", s, c.refused)
				}
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("a token signed by the new key: %d, want 200", s)
				}
			})
		})
	}
}

// While the IdP's keys can't be loaded again, tokens signed by a known key are accepted for a day after
// the last load, and a warning tells the operator until when.
func TestTokensAreAcceptedForADayWhileTheIdPsKeysCannotBeReloaded(t *testing.T) {
	for name, build := range keyReloadCases {
		t.Run(name, func(t *testing.T) {
			c := build(t)
			synctest.Test(t, func(t *testing.T) {
				loaded := time.Now()
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Fatalf("setup: with the JWKS up: %d", s)
				}
				c.fake.Set(fakeidp.WithJWKSUnavailable(true))
				time.Sleep(time.Until(loaded.Add(23 * time.Hour)))
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("23 h after the last load: %d, want 200", s)
				}
				synctest.Wait() // the warning is written after the callers are served
				warned := c.logs.String()
				if !strings.Contains(warned, "reloading the IdP's signing keys failed") || !strings.Contains(warned, "are used until "+loaded.Add(24*time.Hour).UTC().Format(time.RFC3339)) {
					t.Errorf("no warning that says when the keys stop being used:\n%s", warned)
				}
				if got := strings.Contains(warned, "if the IdP has moved its keys, restart byward"); got != c.discovered {
					t.Errorf("the warning advises a restart: %v, want %v:\n%s", got, c.discovered, warned)
				}
				time.Sleep(time.Until(loaded.Add(24*time.Hour + time.Minute)))
				if s := c.present(t, c.mint()); s != c.unavailable {
					t.Errorf("a day after the last load: %d, want %d", s, c.unavailable)
				}
				if l := c.logs.String(); !c.discovered && !strings.Contains(l, `"reason":"keys_unavailable"`) {
					t.Errorf("the app-only token's refusal is not recorded as keys_unavailable:\n%s", l)
				}
				c.fake.Set(fakeidp.WithJWKSUnavailable(false))
				time.Sleep(time.Minute)
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("once the JWKS answers again: %d, want 200", s)
				}
			})
		})
	}
}
