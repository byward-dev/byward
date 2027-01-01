package server

import (
	"io"
	"net/http"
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
	// unavailable is the status once the keys can no longer be used, and record the audit reason then.
	unavailable int
	record      string
	logs        *logsink.Buffer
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
	return keyReloadCase{fake: p.fake, refused: http.StatusUnauthorized, unavailable: http.StatusUnauthorized, record: "keys_unavailable", logs: p.logs,
		mint: func() string {
			return p.fake.Mint(entraClaims(p.withRole.ServicePrincipalID, p.withRole.ID, time.Hour, nil))
		},
		present: func(t *testing.T, tok string) int {
			t.Helper()
			return mcpPing(p.public, tok).Code
		}}
}

func idJAGReload(t *testing.T) keyReloadCase { return idJAGReloadOver(t, http.DefaultTransport) }

// idJAGReloadOver is idJAGReload with byward's requests to the IdP going through base.
func idJAGReloadOver(t *testing.T, base http.RoundTripper) keyReloadCase {
	t.Helper()
	useIdPClient(t, &http.Client{Transport: oneShot{base}})
	e := newIDJAGEnv(t)
	return keyReloadCase{fake: e.fake, refused: http.StatusBadRequest, unavailable: http.StatusServiceUnavailable, record: "temporarily_unavailable", logs: e.logs,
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
				time.Sleep(time.Until(loaded.Add(24*time.Hour + time.Minute)))
				if s := c.present(t, c.mint()); s != c.unavailable {
					t.Errorf("a day after the last load: %d, want %d", s, c.unavailable)
				}
				if l := c.logs.String(); !strings.Contains(l, `"reason":"`+c.record+`"`) {
					t.Errorf("the refusal is not recorded as %s:\n%s", c.record, l)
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

// movedKeys is an IdP that serves its keys at /moved-keys too, where the fake's own path then answers
// as old says.
type movedKeys struct {
	old func(*http.Request) (*http.Response, error) // nil until the keys have moved
}

func (m *movedKeys) RoundTrip(r *http.Request) (*http.Response, error) {
	switch {
	case r.URL.Path == "/moved-keys":
		r = r.Clone(r.Context())
		r.URL.Path = "/keys"
	case r.URL.Path == "/keys" && m.old != nil:
		return m.old(r)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// movingCases are what an IdP's old URL answers once its keys have moved.
var movingCases = map[string]func(oldKeys string) (int, string){
	"the old URL is gone":                   func(string) (int, string) { return http.StatusNotFound, "" },
	"the old URL still serves the old keys": func(oldKeys string) (int, string) { return http.StatusOK, oldKeys },
}

// movingReload is idJAGReload with an IdP whose keys move to another URL when move is called.
func movingReload(t *testing.T, old func(oldKeys string) (int, string)) (c keyReloadCase, move func()) {
	t.Helper()
	m := &movedKeys{}
	c = idJAGReloadOver(t, m)
	res, err := (&http.Client{Transport: oneShot{http.DefaultTransport}}).Get(c.fake.JWKSURL(""))
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("setup: the keys before they move: %d, %v", res.StatusCode, err)
	}
	return c, func() {
		m.old = func(r *http.Request) (*http.Response, error) {
			status, body := old(string(oldKeys))
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		c.fake.Set(fakeidp.WithDiscoveryMember("jwks_uri", c.fake.Issuer()+"/moved-keys"))
	}
}

// #1337: an IdP that moves its keys to another URL is followed without a restart, whether its old URL
// is gone or still serves the old keys: a withdrawn key is refused once the keys byward has are an hour
// old. The steps are the second copy of TestAKeyTheIdPWithdrewIsRefusedAnHourAfterTheLastLoad's.
func TestAKeyWithdrawnAtAMovedURLIsRefusedAfterAnHour(t *testing.T) {
	for name, old := range movingCases {
		t.Run(name, func(t *testing.T) {
			c, move := movingReload(t, old)
			synctest.Test(t, func(t *testing.T) {
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Fatalf("setup: a token signed by a published key: %d", s)
				}
				move()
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

// Within the hour, the first token that names a key only the new URL has makes byward look there.
func TestANewKeyAtAMovedURLWorksWithinTheHour(t *testing.T) {
	for name, old := range movingCases {
		t.Run(name, func(t *testing.T) {
			c, move := movingReload(t, old)
			synctest.Test(t, func(t *testing.T) {
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Fatalf("setup: a token signed by a published key: %d", s)
				}
				move()
				c.fake.RotateKeys(t)
				time.Sleep(time.Minute)
				if s := c.present(t, c.mint()); s != http.StatusOK {
					t.Errorf("a token signed by the new key, a minute after the move: %d, want 200", s)
				}
			})
		})
	}
}
