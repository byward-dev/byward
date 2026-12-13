package token

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// The purposes are a closed set whose values are bound into every sealed artifact and, from #938,
// derive their keys, so each value is pinned. A Box takes only the five Box purposes: the Sealer's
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

// The ring keeps each key file's bytes beside its AEAD, for #938 to derive per-purpose keys from.
func TestTheRingKeepsEachKeysBytes(t *testing.T) {
	files := map[string]string{
		"k1": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
		"k2": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
	}
	ring := mustRing(t, keyDir(t, files))
	for id, b64 := range files {
		want, _ := base64.StdEncoding.DecodeString(b64)
		if got := ring.byID[id].material; !bytes.Equal(got, want) {
			t.Errorf("key %s keeps %x, want the file's bytes %x", id, got, want)
		}
	}
	if !bytes.Equal(ring.signing.material, ring.byID["k2"].material) {
		t.Error("the signing key does not keep its bytes")
	}
}
