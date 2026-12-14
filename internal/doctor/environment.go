package doctor

import (
	"crypto/fips140"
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

// FIPSMode is how this process runs Go's cryptography (crypto/fips140): whether FIPS 140-3 mode
// is on, whether it is enforced (GODEBUG fips140=only), and the Go Cryptographic Module's version:
// the GOFIPS140 version the binary was built with, or "latest" for the standard library's own.
type FIPSMode struct {
	Enabled, Enforced bool
	Version           string
}

// SystemFIPSMode is this process's FIPSMode. Doctor runs as its own process, so it reports the
// mode the proxy has when it runs the same binary with the same GODEBUG.
func SystemFIPSMode() FIPSMode {
	return FIPSMode{Enabled: fips140.Enabled(), Enforced: fips140.Enforced(), Version: fips140.Version()}
}

// fipsCertificates are the CMVP certificates of the validated Go Cryptographic Modules, by version
// (go.dev/doc/security/fips140). The FIPS 140-3 variant pins v1.26.0 (ADR-0019, amendment of
// 2026-12-13); TestEveryPinnedFIPSModuleIsValidated checks the build files name a version listed here.
var fipsCertificates = map[string]string{
	"v1.0.0":  "#5247",
	"v1.26.0": "#5581",
}

// FIPS reports FIPS 140-3 mode and the module that provides it (#190). FIPS 140-3 mode with a module
// that has no CMVP certificate, a FIPS build with the mode turned off, and the enforcing mode Go
// means for testing are warnings; the standard build with the mode off passes.
func FIPS(m FIPSMode) Result {
	const guide = " (docs/how-to/fips.md)"
	certificate, validated := fipsCertificates[m.Version]
	switch {
	case !m.Enabled && m.Version == "latest":
		return CheckFIPS.Result(Pass, "off: this is the standard build; the FIPS 140-3 variant is the -fips image and archives", "")
	case !m.Enabled:
		return CheckFIPS.Result(Warn, "off, although this binary is built with the Go Cryptographic Module "+m.Version+": GODEBUG fips140=off turns FIPS 140-3 mode off",
			"remove fips140=off from GODEBUG"+guide)
	case !validated:
		return CheckFIPS.Result(Warn, "on, but with the Go Cryptographic Module "+m.Version+", which has no CMVP certificate",
			"run the -fips image or archive, built with a validated module"+guide)
	case m.Enforced:
		return CheckFIPS.Result(Warn, "on and enforced (GODEBUG fips140=only), with the Go Cryptographic Module "+m.Version+" (CMVP certificate "+certificate+"): an algorithm that is not approved fails, a mode Go means for testing, not production",
			"set GODEBUG fips140=on, or leave it unset, in production"+guide)
	}
	return CheckFIPS.Result(Pass, "on, with the Go Cryptographic Module "+m.Version+" (CMVP certificate "+certificate+")", "")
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
