package doctor

import (
	"crypto/x509"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// SystemTrustSettings are the settings Go reads its roots from in this process, whether a platform
// verifier is in use or kept by GODEBUG x509sslcertoverrideplatform=0 (both settings then ignored),
// and the number of roots Go loaded.
func SystemTrustSettings() TrustSettings {
	platform := runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "ios"
	// Go 1.27's default replaces the platform verifier; x509sslcertoverrideplatform=0 keeps it.
	ignored := platform && godebugValue(os.Getenv("GODEBUG"), "x509sslcertoverrideplatform") == "0"
	s := TrustSettings{CertFile: os.Getenv("SSL_CERT_FILE"), CertDir: os.Getenv("SSL_CERT_DIR"), PlatformVerifier: platform && !ignored, SettingsIgnored: ignored}
	if pool, err := x509.SystemCertPool(); err == nil {
		s.RootCount = len(pool.Subjects()) //nolint:staticcheck // SA1019: the only count of the system pool, shown, never used to verify
	}
	return s
}

// KeyExchange reports whether GODEBUG turns off a hybrid post-quantum key exchange that Go's TLS
// enables by default, on byward's TLS listener and its outbound connections alike, since neither
// sets CurvePreferences (#777). crypto/tls reads tlsmlkem and tlssecpmlkem as off only at "0".
func KeyExchange(godebug string) Result {
	const fix = "remove %s from GODEBUG (docs/security-posture.md, Cryptography)"
	switch {
	case godebugValue(godebug, "tlsmlkem") == "0":
		return CheckTLSKeyExchange.Result(Warn, "GODEBUG tlsmlkem=0 turns off every hybrid post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024): TLS connections agree a classical one only",
			fmt.Sprintf(fix, "tlsmlkem=0"))
	case godebugValue(godebug, "tlssecpmlkem") == "0":
		return CheckTLSKeyExchange.Result(Warn, "GODEBUG tlssecpmlkem=0 turns off the hybrid post-quantum key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024; X25519MLKEM768 stays on",
			fmt.Sprintf(fix, "tlssecpmlkem=0"))
	}
	return CheckTLSKeyExchange.Result(Pass, "hybrid post-quantum key exchanges on: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024", "")
}

// godebugValue is the value GODEBUG gives key, as Go parses it (internal/godebug): the last
// key=value entry wins, an entry without = is skipped, and a #bisect pattern is not part of the value.
func godebugValue(godebug, key string) string {
	v := ""
	for _, kv := range strings.Split(godebug, ",") {
		if k, val, ok := strings.Cut(kv, "="); ok && k == key {
			v, _, _ = strings.Cut(val, "#")
		}
	}
	return v
}
