package server

import (
	"context"
	"testing"
	"time"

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

// Each box the proxy wires seals for the purpose its name says: what an earlier build sealed for
// that purpose, and from #938 with that purpose's key, still opens after an upgrade. Within one
// build a swap would go unseen, since a box opens what it sealed.
func TestEachWiredBoxSealsForItsOwnPurpose(t *testing.T) {
	parts, err := loadAuthParts(loadConfig(t, "https://mcp.example.com/mcp"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		box     *token.Box
		purpose token.Purpose
	}{
		{"login", parts.loginBox, token.PurposeLogin},
		{"IdP tokens", parts.idpBox, token.PurposeIdPTokens},
		{"consent", parts.consentBox, token.PurposeConsent},
		{"consent hint", parts.hintBox, token.PurposeConsentHint},
		{"MCP session", parts.sessionBox, token.PurposeMCPSession},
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

// The broker gets each box for its own purpose. A swap where the boxes are handed over (consent for
// the consent hint, say) would pass within one build, since a box opens what it sealed, but every
// consent and hint cookie sealed by another build would stop opening (#938).
func TestTheBrokerGetsEachBoxForItsOwnPurpose(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	got := captureBroker(t, nil)
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, a) })
	parts, err := loadAuthParts(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		box     *token.Box
		purpose token.Purpose
	}{
		{"LoginBox", got.LoginBox, token.PurposeLogin},
		{"IdPTokenBox", got.IdPTokenBox, token.PurposeIdPTokens},
		{"ConsentBox", got.ConsentBox, token.PurposeConsent},
		{"ConsentHintBox", got.ConsentHintBox, token.PurposeConsentHint},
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
			if opened, err := want.Open(sealed); err != nil || string(opened) != tc.name {
				t.Fatalf("the broker's %s does not seal for %q: %q, %v", tc.name, tc.purpose, opened, err)
			}
		})
	}
}
