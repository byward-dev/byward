package server

import (
	"context"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/token"
)

// A warning shows its fix after the setting it names; one without a setting (the access gate's,
// or check --offline's "authentication is off") shows its message alone, with no fix, in check
// and in doctor.
func TestAWarningNamesItsSettingInItsFixAndOneWithoutASettingShowsNoFix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		w        Warning
		wantLine string
		wantFix  string
	}{
		{"with a setting", Warning{Message: "m", Setting: "BYWARD_X", Fix: "do y"}, "m (BYWARD_X: do y)", "BYWARD_X: do y"},
		{"without a setting", Warning{Message: "m", Fix: "do y"}, "m", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.w.String(); got != tc.wantLine {
				t.Errorf("check line %q, want %q", got, tc.wantLine)
			}
			want := doctor.Result{Class: doctor.ClassProxy, Name: "configuration", Status: doctor.Warn, Message: "m", Fix: tc.wantFix}
			if got := tc.w.result(doctor.CheckConfiguration); got != want {
				t.Errorf("doctor result %+v\nwant %+v", got, want)
			}
		})
	}
}

// Each box the proxy wires, and each it hands the broker, seals for the purpose its name says: what
// an earlier build sealed for that purpose, and from #938 with that purpose's key, still opens after
// an upgrade. Within one build a swap (consent for the consent hint, say) would go unseen, since a
// box opens what it sealed.
func TestEachWiredBoxSealsForItsOwnPurpose(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	broker := captureBroker(t, nil)
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, a) })
	parts, err := loadAuthParts(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := a.w.cfg.Resources[0] // the same resource as a gateway: what buildResource gives a gateway resource
	up := gw.Upstream          // the flat upstream, under a name
	up.Name = "a"
	gw.Gateway = []config.Upstream{up}
	gwUnit, err := buildResource(&gw, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		box     *token.Box
		purpose token.Purpose
	}{
		{"unit/gateway sessions", gwUnit.gateway.sessions.Box, token.PurposeGatewaySession},
		{"unit/gateway parks", gwUnit.gateway.parks.Box, token.PurposeRequestState},
		{"unit/gateway relay", gwUnit.gateway.parks.Relay, token.PurposeRelay},
		{"parts/login", parts.loginBox, token.PurposeLogin},
		{"parts/IdP tokens", parts.idpBox, token.PurposeIdPTokens},
		{"parts/consent", parts.consentBox, token.PurposeConsent},
		{"parts/consent hint", parts.hintBox, token.PurposeConsentHint},
		{"parts/MCP session", parts.sessionBox, token.PurposeMCPSession},
		{"parts/gateway session", parts.gatewayBox, token.PurposeGatewaySession},
		{"parts/request state", parts.requestStateBox, token.PurposeRequestState},
		{"parts/relay", parts.relayBox, token.PurposeRelay},
		{"broker/LoginBox", broker.LoginBox, token.PurposeLogin},
		{"broker/IdPTokenBox", broker.IdPTokenBox, token.PurposeIdPTokens},
		{"broker/ConsentBox", broker.ConsentBox, token.PurposeConsent},
		{"broker/ConsentHintBox", broker.ConsentHintBox, token.PurposeConsentHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := tc.box.Seal([]byte(tc.name), time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			want, err := token.NewBox(parts.ring, tc.purpose, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := want.Open(sealed); err != nil || string(got) != tc.name {
				t.Fatalf("the %s box's seal opens for %q as %q, %v; want it sealed for that purpose", tc.name, tc.purpose, got, err)
			}
		})
	}
}

// Without authentication the gateway's two boxes share a key ring made at start, and each seals for its
// own purpose: neither opens the other's seal, so a session ID is never read as a requestState.
func TestTheNoAuthGatewayBoxesSealForTheirOwnPurposes(t *testing.T) {
	seals, err := noAuthSeals(Observability{})
	if err != nil {
		t.Fatal(err)
	}
	boxes := map[string]*token.Box{"sessions": seals.sessions.Box, "parks": seals.parks.Box}
	for name, box := range boxes {
		sealed, err := box.Seal([]byte(name), time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		for other, opener := range boxes {
			got, err := opener.Open(sealed)
			if opens := err == nil && string(got) == name; opens != (other == name) {
				t.Errorf("the %s box's seal opens with the %s box: %v, want %v", name, other, opens, other == name)
			}
		}
	}
}
