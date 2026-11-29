package config

import (
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
)

// The longest refresh-token lifetime is 89 days: a dynamically registered client's 90 days less the
// smallest renewal (ADR-0006 amendment for #722). A literal, so changing either constant is deliberate.
func TestTheLongestRefreshTokenLifetimeIs89Days(t *testing.T) {
	if maxRefreshTokenLifetime != 2136*time.Hour {
		t.Fatalf("maxRefreshTokenLifetime is %v, want 2136h", maxRefreshTokenLifetime)
	}
}

func TestTokenLifetimesDefaultAndAcceptTheirBounds(t *testing.T) {
	for _, tc := range []struct {
		name                string
		env                 []string
		access, grant, idle time.Duration
	}{
		{"defaults", nil, time.Hour, 720 * time.Hour, 336 * time.Hour},
		{"lower bounds", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=5m", "BYWARD_REFRESH_TOKEN_LIFETIME=1h", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=5m"}, 5 * time.Minute, time.Hour, 5 * time.Minute},
		{"upper bounds", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=2136h", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=2136h"}, time.Hour, 2136 * time.Hour, 2136 * time.Hour},
		{"idle equal to the access token", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=30m", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=30m"}, 30 * time.Minute, 720 * time.Hour, 30 * time.Minute},
		{"idle equal to the grant", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=168h", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=168h"}, time.Hour, 168 * time.Hour, 168 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := load(t, nil, tc.env...)
			if err != nil {
				t.Fatal(err)
			}
			if c.AccessTokenLifetime != tc.access || c.RefreshTokenLifetime != tc.grant || c.RefreshTokenIdleLifetime != tc.idle {
				t.Fatalf("got %v, %v, %v; want %v, %v, %v", c.AccessTokenLifetime, c.RefreshTokenLifetime, c.RefreshTokenIdleLifetime, tc.access, tc.grant, tc.idle)
			}
		})
	}
}

// Each refusal names the setting; an idle lifetime outside the other two names both settings and the
// value each would need (#722).
func TestTokenLifetimesAreRefusedOutsideTheirBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"access under 5 minutes", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=4m"}, "BYWARD_ACCESS_TOKEN_LIFETIME: want a duration from 5m to 1h in whole minutes, such as 1h; got 4m0s: it is out of range"},
		{"access over an hour", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=61m"}, "BYWARD_ACCESS_TOKEN_LIFETIME: want a duration from 5m to 1h in whole minutes, such as 1h; got 1h1m0s: it is out of range"},
		{"access not a duration", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=hourly"}, "BYWARD_ACCESS_TOKEN_LIFETIME: want a duration"},
		{"access not whole minutes", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=10m30s"}, "BYWARD_ACCESS_TOKEN_LIFETIME: want a duration from 5m to 1h in whole minutes, such as 1h; got 10m30s: it is not a whole number of minutes"},
		{"grant under an hour", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=59m"}, "BYWARD_REFRESH_TOKEN_LIFETIME: want a duration from 1h to 2136h (89 days) in whole minutes, such as 720h; got 59m0s: it is out of range"},
		{"grant over 89 days", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=2137h"}, "BYWARD_REFRESH_TOKEN_LIFETIME: want a duration from 1h to 2136h (89 days) in whole minutes, such as 720h; got 2137h0m0s: it is out of range"},
		{"grant not whole minutes", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=720h0m1s"}, "BYWARD_REFRESH_TOKEN_LIFETIME: want a duration from 1h to 2136h (89 days) in whole minutes, such as 720h; got 720h0m1s: it is not a whole number of minutes"},
		{"idle over 89 days", []string{"BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=2137h"}, "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME: want a duration from the access-token lifetime to the refresh-token lifetime in whole minutes, such as 336h; got 2137h0m0s: it is out of range"},
		{"idle not whole minutes", []string{"BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=336h0m1s"}, "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME: want a duration from the access-token lifetime to the refresh-token lifetime in whole minutes, such as 336h; got 336h0m1s: it is not a whole number of minutes"},
		// The default idle lifetime (14 days) is longer than a lowered grant: the operator sets both.
		{"idle over the grant", []string{"BYWARD_REFRESH_TOKEN_LIFETIME=168h"}, "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME 336h0m0s is longer than BYWARD_REFRESH_TOKEN_LIFETIME 168h0m0s: set BYWARD_REFRESH_TOKEN_IDLE_LIFETIME to 168h0m0s or less, or BYWARD_REFRESH_TOKEN_LIFETIME to 336h0m0s or more"},
		{"idle under the access token", []string{"BYWARD_ACCESS_TOKEN_LIFETIME=30m", "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME=10m"}, "BYWARD_REFRESH_TOKEN_IDLE_LIFETIME 10m0s is shorter than BYWARD_ACCESS_TOKEN_LIFETIME 30m0s: set BYWARD_REFRESH_TOKEN_IDLE_LIFETIME to 30m0s or more, or BYWARD_ACCESS_TOKEN_LIFETIME to 10m0s or less"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, nil, tc.env...)
			if !isConfigError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a config error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// Config and the broker each hold the lifetimes' bounds and defaults (config refuses with the setting's
// name, broker.New refuses whoever builds a broker). They must stay equal: a test-only import, since
// config does not import the broker.
func TestTheLifetimeBoundsAndDefaultsMatchTheBrokers(t *testing.T) {
	for name, pair := range map[string][2]time.Duration{
		"access minimum":  {minAccessTokenLifetime, broker.MinAccessLifetime},
		"access maximum":  {maxAccessTokenLifetime, broker.MaxAccessLifetime},
		"refresh minimum": {minRefreshTokenLifetime, broker.MinGrantLifetime},
		"refresh maximum": {maxRefreshTokenLifetime, broker.MaxGrantLifetime},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: config %v, broker %v", name, pair[0], pair[1])
		}
	}
	for setting, want := range map[string]time.Duration{
		"access-token-lifetime":       broker.DefaultAccessLifetime,
		"refresh-token-lifetime":      broker.DefaultGrantLifetime,
		"refresh-token-idle-lifetime": broker.DefaultRefreshIdleLifetime,
	} {
		if d, err := time.ParseDuration(lookup(setting).Default); err != nil || d != want {
			t.Errorf("%s: registry default %q (%v), broker default %v", setting, lookup(setting).Default, err, want)
		}
	}
}
