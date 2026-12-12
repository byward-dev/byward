package doctor

import (
	"runtime"
	"testing"
)

// GODEBUG's x509sslcertoverrideplatform is read as Go reads it: the last entry wins, and only "0"
// keeps the platform verifier.
func TestGODEBUGIsReadAsGoReadsIt(t *testing.T) {
	for _, tc := range []struct{ godebug, want string }{
		{"", ""},
		{"x509sslcertoverrideplatform=0", "0"},
		{"http2client=0,x509sslcertoverrideplatform=0", "0"},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform=1", "1"},
		{"x509sslcertoverrideplatform=00", "00"},
		{"xx509sslcertoverrideplatform=0", ""},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform", "0"},
		{" x509sslcertoverrideplatform=0", ""},
		{"x509sslcertoverrideplatform=0#pattern", "0"},
		{"x509sslcertoverrideplatform= 0", " 0"},
	} {
		if got := godebugValue(tc.godebug, "x509sslcertoverrideplatform"); got != tc.want {
			t.Errorf("godebugValue(%q) = %q, want %q", tc.godebug, got, tc.want)
		}
	}
}

// With GODEBUG x509sslcertoverrideplatform=0, Go keeps a platform verifier and ignores SSL_CERT_FILE
// and SSL_CERT_DIR; on Linux there is no platform verifier either way.
func TestTrustSettingsFollowGODEBUGOnAPlatformVerifier(t *testing.T) {
	platform := runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "ios"
	t.Setenv("SSL_CERT_FILE", "/nonexistent")
	for _, tc := range []struct {
		godebug           string
		verifier, ignored bool
	}{
		{"", platform, false},
		{"x509sslcertoverrideplatform=0", false, platform},
		{"x509sslcertoverrideplatform=0,x509sslcertoverrideplatform=1", platform, false},
	} {
		t.Setenv("GODEBUG", tc.godebug)
		if s := SystemTrustSettings(); s.PlatformVerifier != tc.verifier || s.SettingsIgnored != tc.ignored {
			t.Errorf("GODEBUG=%q on %s: %+v; want PlatformVerifier %v, SettingsIgnored %v", tc.godebug, runtime.GOOS, s, tc.verifier, tc.ignored)
		}
	}
}

// KeyExchange warns when GODEBUG turns off a hybrid post-quantum key exchange (#777), read as Go
// reads it: only "0" turns one off, and the last entry wins. tlsmlkem=0 turns off all three, so its
// warning comes first.
func TestKeyExchangeWarnsWhenGODEBUGTurnsOffAHybridPostQuantumKeyExchange(t *testing.T) {
	const on = "hybrid post-quantum key exchanges on: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024"
	const all = "GODEBUG tlsmlkem=0 turns off every hybrid post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024): TLS connections agree a classical one only"
	const secp = "GODEBUG tlssecpmlkem=0 turns off the hybrid post-quantum key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024; X25519MLKEM768 stays on"
	for _, tc := range []struct {
		godebug, message, fix string
	}{
		{"", on, ""},
		{"tlsmlkem=1,tlssecpmlkem=1", on, ""},
		{"tlsmlkem=00", on, ""},
		{"tlsmlkem=0,tlsmlkem=1", on, ""},
		{"tlsmlkem=0", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"http2client=0,tlsmlkem=0#pattern", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"tlssecpmlkem=0,tlsmlkem=0", all, "remove tlsmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
		{"tlssecpmlkem=0", secp, "remove tlssecpmlkem=0 from GODEBUG (docs/security-posture.md, Cryptography)"},
	} {
		want := Pass
		if tc.fix != "" {
			want = Warn
		}
		if c := KeyExchange(tc.godebug); c.Name != CheckTLSKeyExchange.Name() || c.Status != want || c.Message != tc.message || c.Fix != tc.fix {
			t.Errorf("GODEBUG=%q: %+v; want %s %q, fix %q", tc.godebug, c, want, tc.message, tc.fix)
		}
	}
}
