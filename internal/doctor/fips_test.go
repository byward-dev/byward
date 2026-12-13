package doctor

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"testing"
)

// SystemFIPSMode is the mode the test binary's build and GODEBUG set, read independently of
// crypto/fips140: a GOFIPS140 version in the build information turns FIPS 140-3 mode on unless
// GODEBUG says fips140=off, GODEBUG fips140=on or only turns it on in any build, and only enforces
// it. mise run test:fips runs this built with the module (#190).
func TestSystemFIPSModeIsTheModeTheBuildAndGODEBUGSet(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build information")
	}
	want := FIPSMode{Version: "latest"}
	for _, s := range info.Settings {
		if m := regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+`).FindString(s.Value); s.Key == "GOFIPS140" && m != "" {
			want = FIPSMode{Enabled: true, Version: m}
		}
	}
	switch godebugValue(os.Getenv("GODEBUG"), "fips140") {
	case "off":
		want.Enabled = false
	case "on":
		want.Enabled = true
	case "only":
		want.Enabled, want.Enforced = true, true
	}
	if got := SystemFIPSMode(); got != want {
		t.Fatalf("SystemFIPSMode() = %+v; want %+v from the build information and GODEBUG=%q", got, want, os.Getenv("GODEBUG"))
	}
}

// FIPS reports FIPS 140-3 mode and the module providing it (#190): a pass for the standard build with
// the mode off and for a validated module with the mode on; a warning for the FIPS build with the mode
// turned off, for the mode on with a module that has no CMVP certificate, and for the enforcing mode.
func TestFIPSReportsTheModeAndTheModule(t *testing.T) {
	const guide = " (docs/how-to/fips.md)"
	for _, tc := range []struct {
		name         string
		mode         FIPSMode
		want         Status
		message, fix string
	}{
		{"the standard build", FIPSMode{Version: "latest"}, Pass,
			"off: this is the standard build; the FIPS 140-3 variant is the -fips image and archives", ""},
		{"the FIPS build", FIPSMode{Enabled: true, Version: "v1.26.0"}, Pass,
			"on, with the Go Cryptographic Module v1.26.0 (CMVP certificate #5581)", ""},
		{"a build with the first validated module", FIPSMode{Enabled: true, Version: "v1.0.0"}, Pass,
			"on, with the Go Cryptographic Module v1.0.0 (CMVP certificate #5247)", ""},
		{"the FIPS build with fips140=off", FIPSMode{Version: "v1.26.0"}, Warn,
			"off, although this binary is built with the Go Cryptographic Module v1.26.0: GODEBUG fips140=off turns FIPS 140-3 mode off",
			"remove fips140=off from GODEBUG" + guide},
		{"the standard build with fips140=on", FIPSMode{Enabled: true, Version: "latest"}, Warn,
			"on, but with the Go Cryptographic Module latest, which has no CMVP certificate",
			"run the -fips image or archive, built with a validated module" + guide},
		{"a module with no certificate", FIPSMode{Enabled: true, Version: "v1.27.0"}, Warn,
			"on, but with the Go Cryptographic Module v1.27.0, which has no CMVP certificate",
			"run the -fips image or archive, built with a validated module" + guide},
		{"the FIPS build with fips140=only", FIPSMode{Enabled: true, Enforced: true, Version: "v1.26.0"}, Warn,
			"on and enforced (GODEBUG fips140=only), with the Go Cryptographic Module v1.26.0 (CMVP certificate #5581): an algorithm that is not approved fails, a mode Go means for testing, not production",
			"set GODEBUG fips140=on, or leave it unset, in production" + guide},
		{"the standard build with fips140=only", FIPSMode{Enabled: true, Enforced: true, Version: "latest"}, Warn,
			"on, but with the Go Cryptographic Module latest, which has no CMVP certificate",
			"run the -fips image or archive, built with a validated module" + guide},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c := FIPS(tc.mode); c.Class != ClassProxy || c.Name != "FIPS 140-3 mode" || c.Status != tc.want || c.Message != tc.message || c.Fix != tc.fix {
				t.Errorf("%+v: %+v; want %s %q, fix %q", tc.mode, c, tc.want, tc.message, tc.fix)
			}
		})
	}
}

// The FIPS 140-3 variant's module is pinned by version in each build file and script that builds or
// checks it (ADR-0019, amendment of 2026-12-13): every one names the same version, and that version
// has a CMVP certificate doctor names. An alias ("certified", "inprocess", "latest") fails: at Go
// 1.27.5 "certified" names v1.0.0, the module without ML-DSA.
func TestEveryPinnedFIPSModuleIsValidated(t *testing.T) {
	// A version (v1.26.0) or an alias; a shell variable such as GOFIPS140=$setting is not a pin.
	pinned := regexp.MustCompile(`GOFIPS140\s*=\s*"?(v[0-9.]+|[a-z]+)\b|fips_module=(v[0-9.]+|[a-z]+)\b`)
	versions := map[string][]string{}
	for _, f := range []string{".goreleaser.yaml", "mise.toml", "scripts/dist-check.sh", "scripts/image-smoke.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", f)) //nolint:gosec // G304: a repository file the test names
		if err != nil {
			t.Fatal(err)
		}
		found := pinned.FindAllStringSubmatch(string(b), -1)
		if len(found) == 0 {
			t.Errorf("%s pins no FIPS module (GOFIPS140= or fips_module=)", f)
		}
		for _, m := range found {
			v := m[1] + m[2]
			versions[v] = append(versions[v], f)
		}
	}
	if len(versions) != 1 {
		t.Fatalf("the files pin different FIPS modules: %v", versions)
	}
	for v := range versions {
		if _, ok := fipsCertificates[v]; !ok {
			t.Errorf("the pinned FIPS module %s has no CMVP certificate in fipsCertificates", v)
		}
	}
}
