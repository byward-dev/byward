package broker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/clientdocs"
	"github.com/byward-dev/byward/internal/token"
)

// withLifetimesOf sets the three configurable lifetimes; zero keeps a default.
func withLifetimesOf(access, grant, idle time.Duration) func(*Config) {
	return func(c *Config) { c.AccessLifetime, c.GrantLifetime, c.RefreshIdleLifetime = access, grant, idle }
}

// restartWith starts the broker again over the same store, with new lifetimes, as an operator's
// restart after changing the settings does.
func (e *env) restartWith(t *testing.T, access, grant, idle time.Duration) {
	t.Helper()
	cfg := e.cfg
	withLifetimesOf(access, grant, idle)(&cfg)
	e.start(t, cfg)
}

// The longest grant ends inside a dynamically registered client's registration (DCRLifetime less
// the smallest renewal, ADR-0006 amendment for #722). A literal, so that changing either constant is a
// deliberate change here too.
func TestTheLongestGrantIs89Days(t *testing.T) {
	if MaxGrantLifetime != 2136*time.Hour {
		t.Fatalf("MaxGrantLifetime is %v, want 2136h (89 days)", MaxGrantLifetime)
	}
}

func TestTheConsentPageWordsALifetimeWithoutUnderstatingIt(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Minute:             "up to 1 minute",
		5 * time.Minute:         "up to 5 minutes",
		90 * time.Minute:        "up to 2 hours",
		time.Hour:               "up to 1 hour",
		36 * time.Hour:          "up to 36 hours",
		24 * time.Hour:          "up to 1 day",
		168 * time.Hour:         "up to 7 days",
		720 * time.Hour:         "up to 30 days",
		2136 * time.Hour:        "up to 89 days",
		24*time.Hour + 1:        "up to 25 hours",
		59*time.Minute + 1e9:    "up to 60 minutes",
		47*time.Hour + 1:        "up to 48 hours",
		time.Hour + time.Minute: "up to 2 hours",
	} {
		if got := upTo(d); got != want {
			t.Errorf("upTo(%v) = %q, want %q", d, got, want)
		}
	}
}

// New refuses a lifetime outside ADR-0006 §5's bounds, whoever builds the broker; the settings'
// refusals, which name the setting, are config's (TestTokenLifetimesAreRefusedOutsideTheirBounds).
func TestTheBrokerRefusesALifetimeOutsideItsBounds(t *testing.T) {
	for _, tc := range []struct {
		name                string
		access, grant, idle time.Duration
		ok                  bool
	}{
		{"the defaults", 0, 0, 0, true},
		{"every lower bound", 5 * time.Minute, time.Hour, 5 * time.Minute, true},
		{"every upper bound", time.Hour, 2136 * time.Hour, 2136 * time.Hour, true},
		{"access under 5 minutes", 4 * time.Minute, 0, 0, false},
		{"access over an hour", time.Hour + time.Minute, 0, 0, false},
		{"grant under an hour", 5 * time.Minute, 59 * time.Minute, 5 * time.Minute, false},
		{"grant over 89 days", 0, 2136*time.Hour + time.Minute, 0, false},
		{"idle over the grant", 0, 168 * time.Hour, 0, false},
		{"idle under the access token", 30 * time.Minute, 0, 29 * time.Minute, false},
		{"not whole minutes", 0, 0, 336*time.Hour + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newEnv(t).cfg
			withLifetimesOf(tc.access, tc.grant, tc.idle)(&cfg)
			if _, err := New(cfg); (err == nil) != tc.ok {
				t.Fatalf("New: %v, want ok %v", err, tc.ok)
			}
		})
	}
}

// A minted access token lasts the configured access-token lifetime.
func TestAnAccessTokenLastsTheConfiguredLifetime(t *testing.T) {
	e := newEnv(t, withLifetimesOf(5*time.Minute, 0, 0))
	body := e.offline(t)
	if c := e.opened(t, body); !c.ExpiresAt.Equal(e.now.Add(5*time.Minute)) || body["expires_in"] != float64(300) {
		t.Fatalf("exp %v, expires_in %v: want 5 minutes from now", c.ExpiresAt, body["expires_in"])
	}
	e.now = e.now.Add(time.Minute)
	res, next := e.refresh(t, body["refresh_token"].(string), "")
	if res.StatusCode != http.StatusOK || !e.opened(t, next).ExpiresAt.Equal(e.now.Add(5*time.Minute)) {
		t.Fatalf("refresh: %d %v, want a token lasting 5 minutes", res.StatusCode, next)
	}
}

// A refresh token unused for the configured idle lifetime is refused; one used just before is not.
// Both the first refresh token (issued at the redemption) and a rotated one get it.
func TestARefreshTokenIdleExpiresAfterTheConfiguredIdleLifetime(t *testing.T) {
	t.Run("the first refresh token", func(t *testing.T) {
		e := newEnv(t, withLifetimesOf(0, 48*time.Hour, 2*time.Hour))
		rt := e.offline(t)["refresh_token"].(string)
		e.now = e.now.Add(2 * time.Hour)
		res, body := e.refresh(t, rt, "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
	t.Run("a rotated refresh token", func(t *testing.T) {
		e := newEnv(t, withLifetimesOf(0, 48*time.Hour, 2*time.Hour))
		rt := e.offline(t)["refresh_token"].(string)
		e.now = e.now.Add(2*time.Hour - time.Second)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh inside the idle lifetime: %d %v", res.StatusCode, body)
		}
		e.now = e.now.Add(2 * time.Hour)
		res, body = e.refresh(t, body["refresh_token"].(string), "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
}

// A grant ends at the configured absolute lifetime, however often it refreshes, and its last access
// token is capped at that end.
func TestAGrantEndsAtTheConfiguredAbsoluteLifetime(t *testing.T) {
	e := newEnv(t, withLifetimesOf(0, 3*time.Hour, time.Hour))
	rt := e.offline(t)["refresh_token"].(string)
	end := e.now.Add(3 * time.Hour) // from the redemption
	var body map[string]any
	for range 3 {
		e.now = e.now.Add(50 * time.Minute)
		var res *http.Response
		if res, body = e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
			t.Fatalf("refresh at %v: %d %v", e.now.Sub(t0), res.StatusCode, body)
		}
		rt = body["refresh_token"].(string)
	}
	if exp := e.opened(t, body).ExpiresAt; !exp.Equal(end) {
		t.Fatalf("the last access token expires %v, want the grant's end %v", exp, end)
	}
	e.now = end
	res, body := e.refresh(t, rt, "")
	wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
}

// The store keeps a revocation, and so the deny list, for the longest access token, whatever the
// setting (ADR-0006 §3): a token minted under a 1 h lifetime and revoked stays refused after a
// restart that lowered the lifetime to 5 minutes, until its own exp. Another token of the same age, not revoked, still passes,
// so the refusal is the revocation's.
func TestARevokedTokenStaysRefusedAfterARestartThatShortensTheLifetime(t *testing.T) {
	e := newEnv(t)
	revoked, kept := e.offline(t)["access_token"].(string), e.offline(t)["access_token"].(string)
	if !e.valid(t, revoked) || !e.valid(t, kept) {
		t.Fatal("the fresh tokens do not pass")
	}
	e.now = e.now.Add(time.Minute)
	if res := e.revokeToken(t, revoked, clientID); res.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", res.StatusCode)
	}
	e.restartWith(t, 5*time.Minute, 0, time.Hour)
	for _, at := range []time.Duration{7 * time.Minute, 30 * time.Minute, time.Hour + token.Leeway} {
		e.now = t0.Add(at)
		// The proxy's collector drops revocations older than store.GrantRevocationRetention.
		if err := e.st.Collect(context.Background(), e.now); err != nil {
			t.Fatal(err)
		}
		if e.valid(t, revoked) {
			t.Fatalf("the revoked token passes %v after it was minted", at)
		}
		if !e.valid(t, kept) {
			t.Fatalf("the token not revoked is refused %v after it was minted", at)
		}
	}
}

// A grant keeps the lifetime it was created with across a restart with a new setting, shorter or
// longer: its end does not move. A new idle lifetime applies from its next rotation.
func TestAnExistingGrantKeepsItsLifetimeAcrossARestart(t *testing.T) {
	t.Run("shortened", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		e.restartWith(t, 0, 24*time.Hour, 24*time.Hour)
		e.now = t0.Add(23 * time.Hour)
		res, body := e.refresh(t, rt, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("refresh: %d %v", res.StatusCode, body)
		}
		e.now = t0.Add(46 * time.Hour) // past the new 24 h grant lifetime, inside the new idle one
		if res, body = e.refresh(t, body["refresh_token"].(string), ""); res.StatusCode != http.StatusOK {
			t.Fatalf("the grant created for 30 days ended at the new 24 h: %d %v", res.StatusCode, body)
		}
		e.now = e.now.Add(24 * time.Hour) // the rotated token got the new idle lifetime
		res, body = e.refresh(t, body["refresh_token"].(string), "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
	t.Run("lengthened", func(t *testing.T) {
		e := newEnv(t)
		rt := e.offline(t)["refresh_token"].(string)
		redeemed := e.now
		e.restartWith(t, 0, 2136*time.Hour, 0)
		for _, at := range []time.Duration{300 * time.Hour, 600 * time.Hour} {
			e.now = redeemed.Add(at)
			res, body := e.refresh(t, rt, "")
			if res.StatusCode != http.StatusOK {
				t.Fatalf("refresh at %v: %d %v", at, res.StatusCode, body)
			}
			rt = body["refresh_token"].(string)
		}
		e.now = redeemed.Add(720 * time.Hour)
		res, body := e.refresh(t, rt, "")
		wantOAuthError(t, res, body, http.StatusBadRequest, "invalid_grant")
	})
}

// The IdP tokens sealed at the callback last the configured grant lifetime, not the default 30 days:
// a grant set to 60 days refreshes for the first time on day 31.
func TestTheSealedIdPTokensLastTheConfiguredGrantLifetime(t *testing.T) {
	e := newEnv(t, withLifetimesOf(0, 1440*time.Hour, 1440*time.Hour))
	rt := e.offline(t)["refresh_token"].(string)
	e.now = e.now.Add(31 * 24 * time.Hour)
	if res, body := e.refresh(t, rt, ""); res.StatusCode != http.StatusOK {
		t.Fatalf("the first refresh on day 31 of a 60-day grant: %d %v", res.StatusCode, body)
	}
}

// The consent page shows the configured lifetimes: the grant's for a client that registered the
// refresh_token grant, one access token's otherwise (TestRefreshNeedsTheRefreshTokenGrant's client).
func TestTheConsentPageShowsTheConfiguredLifetime(t *testing.T) {
	for _, tc := range []struct {
		access, grant time.Duration
		want          string
	}{
		{0, 0, "up to 30 days"},
		{0, 168 * time.Hour, "up to 7 days"},
		{0, 36 * time.Hour, "up to 36 hours"},
		{0, time.Hour, "up to 1 hour"},
	} {
		e := newEnv(t, withLifetimesOf(tc.access, tc.grant, time.Hour))
		if text := visibleText(e.showConsent(t, url.Values{"scope": {"mcp"}}).body); !strings.Contains(text, tc.want+",") {
			t.Errorf("grant %v: consent page lacks %q: %s", tc.grant, tc.want, text)
		}
	}
	// The document of TestRefreshNeedsTheRefreshTokenGrant: a client without the refresh_token grant.
	doc, _ := json.Marshal(map[string]any{"client_id": appDoc, "client_name": "Example App", "grant_types": []string{"authorization_code"},
		"redirect_uris": []string{"https://auth.example.com/cb"}})
	e := newEnv(t, withLifetimesOf(5*time.Minute, 0, 0), withCIMD(clientdocs.Serve(t, clientdocs.Doc{ClientID: appDoc, Body: doc})))
	q := url.Values{"client_id": {appDoc}, "redirect_uri": {"https://auth.example.com/cb"}, "scope": {"mcp offline_access"}}
	if text := visibleText(e.showConsent(t, q).body); !strings.Contains(text, "up to 5 minutes,") {
		t.Fatalf("a client without the refresh_token grant: consent page lacks %q: %s", "up to 5 minutes", text)
	}
}
