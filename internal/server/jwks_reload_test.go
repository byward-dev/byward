package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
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
	refused int
	// down has the IdP's JWKS answer 503.
	down *atomic.Bool
	logs *logsink.Buffer
	// discovered says the keys' URL came from the discovery document, so a restart can find a new one.
	discovered bool
}

// keysDown answers 503 for the JWKS while down is set.
type keysDown struct {
	next http.RoundTripper
	down *atomic.Bool
}

func (k keysDown) RoundTrip(r *http.Request) (*http.Response, error) {
	if k.down.Load() && strings.HasSuffix(r.URL.Path, "/keys") {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Request: r}, nil
	}
	return k.next.RoundTrip(r)
}

func appTokenReload(t *testing.T) keyReloadCase {
	t.Helper()
	down := &atomic.Bool{}
	p := newAppProxy(t, func(p *appProxy) []string {
		idpHTTPClient = &http.Client{Transport: keysDown{oneShot{p.fake.Transport()}, down}} // newAppProxy restores it
		return nil
	})
	p.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close") // no idle connection holds the fake clock
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}
	return keyReloadCase{fake: p.fake, refused: http.StatusUnauthorized, down: down, logs: p.logs,
		mint: func() string {
			now := time.Now()
			return p.fake.Mint(map[string]any{"iss": "https://login.microsoftonline.com/" + fixtureTenant + "/v2.0", "aud": fixtureClientID, "tid": fixtureTenant,
				"oid": p.withRole.ServicePrincipalID, "sub": p.withRole.ServicePrincipalID, "azp": p.withRole.ID, "ver": "2.0", "idtyp": "app",
				"roles": []string{"MCP.Invoke"}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix()})
		},
		present: func(t *testing.T, tok string) int {
			t.Helper()
			r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			r.Header.Set("Authorization", "Bearer "+tok)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			w := httptest.NewRecorder()
			p.public.ServeHTTP(w, r)
			return w.Code
		}}
}

func idJAGReload(t *testing.T) keyReloadCase {
	t.Helper()
	down := &atomic.Bool{}
	orig := idpHTTPClient
	idpHTTPClient = &http.Client{Transport: keysDown{oneShot{http.DefaultTransport}, down}}
	t.Cleanup(func() { idpHTTPClient = orig })
	e := newIDJAGEnv(t)
	return keyReloadCase{fake: e.fake, refused: http.StatusBadRequest, down: down, logs: e.logs, discovered: true,
		mint: func() string {
			now := time.Now()
			return e.fake.MintWithHeader("RS256", fakeidp.TypIDJAG, map[string]any{"iss": e.fake.Issuer(), "sub": e.fake.User().Subject, "aud": oboPublic,
				"client_id": agent, "jti": fakeidp.NewGUID(), "resource": oboPublic + "/mcp", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
		},
		present: func(t *testing.T, tok string) int {
			t.Helper()
			form := url.Values{"grant_type": {registration.GrantJWTBearer}, "assertion": {tok}, "client_id": {agent}, "client_secret": {agentSecret}}
			r := httptest.NewRequest(http.MethodPost, oboPublic+"/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			e.proxy.Public.Handler.ServeHTTP(w, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || (body["access_token"] != nil) != (w.Code == http.StatusOK) {
				t.Fatalf("/token: %d %v %v", w.Code, body["error"], err)
			}
			return w.Code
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
				c.down.Store(true)
				time.Sleep(time.Until(loaded.Add(23 * time.Hour)))
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("23 h after the last load: %d, want 200", s)
				}
				warned := c.logs.String()
				if !strings.Contains(warned, "reloading the IdP's signing keys failed") || !strings.Contains(warned, "are used until "+loaded.Add(24*time.Hour).UTC().Format(time.RFC3339)) {
					t.Errorf("no warning that says when the keys stop being used:\n%s", warned)
				}
				if got := strings.Contains(warned, "if the IdP has moved its keys, restart byward"); got != c.discovered {
					t.Errorf("the warning advises a restart: %v, want %v:\n%s", got, c.discovered, warned)
				}
				time.Sleep(time.Until(loaded.Add(24*time.Hour + time.Minute)))
				if s := c.present(t, c.mint()); s == http.StatusOK {
					t.Error("a day after the last load the token is still accepted")
				}
				c.down.Store(false)
				time.Sleep(time.Minute)
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("once the JWKS answers again: %d, want 200", s)
				}
			})
		})
	}
}
