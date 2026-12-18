package token

import (
	"strings"
	"testing"
)

// The purposes are a closed set whose values are bound into every sealed artifact and derive
// their keys, so each value is pinned. A Box takes only the five Box purposes: the Sealer's
// two, a misspelling and the empty purpose are refused.
func TestNewBoxTakesOnlyTheBoxPurposes(t *testing.T) {
	ring := boxRing(t, "k1")
	for _, tc := range []struct {
		purpose Purpose
		value   string
		box     bool
	}{
		{PurposeLogin, "login", true},
		{PurposeIdPTokens, "idp-tokens", true},
		{PurposeConsent, "consent", true},
		{PurposeConsentHint, "consent-hint", true},
		{PurposeMCPSession, "mcp-session", true},
		{PurposeGatewaySession, "gateway-session", true},
		{PurposeRequestState, "request-state", true},
		{PurposeAccessToken, "access-token", false},
		{PurposeCode, "code", false},
		{"logins", "logins", false},
		{"", "", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			if string(tc.purpose) != tc.value {
				t.Fatalf("purpose %q, want the value %q", tc.purpose, tc.value)
			}
			b, err := NewBox(ring, tc.purpose, nil)
			if tc.box != (err == nil) || tc.box != (b != nil) {
				t.Fatalf("NewBox(%q) = %v, %v; want a box: %v", tc.purpose, b, err, tc.box)
			}
			if !tc.box && !strings.Contains(err.Error(), "is not a box purpose") {
				t.Fatalf("NewBox(%q) error %q, want it to name the purpose as refused", tc.purpose, err)
			}
		})
	}
	if _, err := NewBox(nil, PurposeLogin, nil); err == nil {
		t.Fatal("NewBox took a nil key ring")
	}
}
