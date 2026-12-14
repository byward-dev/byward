package server

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/assertionkey"
	"github.com/byward-dev/byward/internal/token"
)

// discovered is what both discovery documents say about the assertion's keys, as a verifier reads it.
type discovered struct {
	JWKSURI string   `json:"jwks_uri"`
	Algs    []string `json:"id_token_signing_alg_values_supported"`
}

func discoveredKeys(t *testing.T, a asserting) []discovered {
	t.Helper()
	var docs []discovered
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		var doc discovered
		if code, body := getBody(t, a.public, "mcp.example.com", path); code != http.StatusOK || json.Unmarshal([]byte(body), &doc) != nil {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		docs = append(docs, doc)
	}
	return docs
}

// onlyKeysOf reports whether the JWKS body holds at least one key, and every key's kty is kty. It
// reads each key's kty, not the body as text: a random base64url coordinate can spell "AKP" (#1028).
func onlyKeysOf(t *testing.T, body, kty string) bool {
	t.Helper()
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		t.Fatalf("JWKS %s: %v", body, err)
	}
	for _, k := range set.Keys {
		if k.Kty != kty {
			return false
		}
	}
	return len(set.Keys) > 0
}

// Discovery's jwks_uri names the JWKS that holds the signing key: the EC one while an EC key signs,
// the ML-DSA one while an ML-DSA key signs, and a rotation flips it either way (#817). Beside it,
// id_token_signing_alg_values_supported lists that document's algorithms, which go-oidc reads. The default
// JWKS stays EC only on both listeners, the ML-DSA one is served beside it while an ML-DSA key is
// loaded, and the assertion the upstream gets verifies with the document discovery names.
func TestDiscoveryNamesTheJWKSHoldingTheSigningKeyAndARotationFlipsIt(t *testing.T) {
	dir := assertionkey.EmptyDir(t)
	const ecURI, mlURI = "https://mcp.example.com/.well-known/jwks.json", "https://mcp.example.com/.well-known/jwks-ml-dsa.json"
	for _, step := range []struct {
		name    string
		add     func()
		wantURI string
		alg     jose.SignatureAlgorithm
		mlDoc   bool
	}{
		{"an EC key alone", func() { assertionkey.Write(t, dir, "k1", false) }, ecURI, jose.ES256, false},
		{"switch: an ML-DSA key with a later name", func() { assertionkey.WriteMLDSA(t, dir, "k2", mldsa.MLDSA65()) }, mlURI, jose.MLDSA65, true},
		{"switch back: an EC key with a later name", func() { assertionkey.Write(t, dir, "k3", false) }, ecURI, jose.ES256, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			step.add()
			a := newAsserting(t, "BYWARD_ASSERTION_KEYS_DIR="+dir)
			for _, d := range discoveredKeys(t, a) {
				if d.JWKSURI != step.wantURI || len(d.Algs) != 1 || d.Algs[0] != string(step.alg) {
					t.Fatalf("discovery %+v, want jwks_uri %s and the algorithm %s", d, step.wantURI, step.alg)
				}
			}
			for _, l := range []struct {
				name, host string
				h          http.Handler
			}{{"public", "mcp.example.com", a.public}, {"internal", "127.0.0.1", a.internal}} {
				code, def := getBody(t, l.h, l.host, jwksPath)
				if code != http.StatusOK || !onlyKeysOf(t, def, "EC") {
					t.Errorf("%s %s: %d %s, want EC keys only", l.name, jwksPath, code, def)
				}
				code, ml := getBody(t, l.h, l.host, jwksMLDSAPath)
				if served := code == http.StatusOK; served != step.mlDoc || (served && !onlyKeysOf(t, ml, "AKP")) {
					t.Errorf("%s %s: %d %s, want served %v, AKP keys only", l.name, jwksMLDSAPath, code, ml, step.mlDoc)
				}
			}
			got := a.call(t, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code"}, nil)
			raw, _ := strings.CutPrefix(got.Header.Get("Authorization"), "Bearer ")
			verifiedAs(t, jwksAt(t, a.public, "mcp.example.com", strings.TrimPrefix(step.wantURI, "https://mcp.example.com")), raw, a.cfg.Resources[0].Upstream.URL.String(), step.alg)
			tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{step.alg})
			if err != nil {
				t.Fatal(err)
			}
			if want := "signing with key " + tok.Headers[0].KeyID + " (" + string(step.alg) + ")"; !strings.Contains(a.logs.String(), want) {
				t.Errorf("the startup log lacks %q:\n%s", want, a.logs)
			}
		})
	}
}

// An ML-DSA-87 signing key warns at every start, for its header size; ML-DSA-65 and ES256 do not.
func TestAnMLDSA87SigningKeyWarnsOfItsHeaderSize(t *testing.T) {
	for name, tc := range map[string]struct {
		params *mldsa.Parameters
		warns  bool
	}{
		"ES256":     {nil, false},
		"ML-DSA-65": {ptr(mldsa.MLDSA65()), false},
		"ML-DSA-87": {ptr(mldsa.MLDSA87()), true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := assertionkey.EmptyDir(t)
			if tc.params == nil {
				assertionkey.Write(t, dir, "k1", false)
			} else {
				assertionkey.WriteMLDSA(t, dir, "k1", *tc.params)
			}
			cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ASSERTION_KEYS_DIR="+dir)
			parts, err := loadAuthParts(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			warnings, err := configWarnings(cfg, parts)
			if err != nil {
				t.Fatal(err)
			}
			var found []string
			for _, w := range warnings {
				if strings.Contains(w.Message, "ML-DSA") {
					found = append(found, w.String())
				}
			}
			want := "the identity assertion is signed with ML-DSA-87, which makes its header about 6.7 KB, close to the 8 KiB header limits common in front of upstreams (BYWARD_ASSERTION_KEYS_DIR: sign with an ML-DSA-65 key instead (docs/how-to/identity-assertion.md))"
			if tc.warns != (len(found) == 1) || (tc.warns && found[0] != want) {
				t.Fatalf("warnings %q, want the ML-DSA-87 one %v", found, tc.warns)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// Doctor checks every JWKS document the proxy serves and names the signing key's algorithm, with the
// ML-DSA key signing and with the EC key signing beside it (#817).
func TestDoctorChecksBothJWKSDocumentsAndNamesTheSigningAlgorithm(t *testing.T) {
	for name, tc := range map[string]struct {
		ec, ml      string
		want, other string
	}{
		"the ML-DSA key signs": {"k1", "k2", "/.well-known/jwks-ml-dsa.json, which serves the signing key k2 (ML-DSA-65); ", "/.well-known/jwks.json answers too"},
		"the EC key signs":     {"k2", "k1", "/.well-known/jwks.json, which serves the signing key k2 (ES256); ", "/.well-known/jwks-ml-dsa.json answers too"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := assertionkey.EmptyDir(t)
			assertionkey.Write(t, dir, tc.ec, false)
			assertionkey.WriteMLDSA(t, dir, tc.ml, mldsa.MLDSA65())
			got := runProxy(t, "BYWARD_ASSERTION_KEYS_DIR="+dir).doctor(t)["identity assertion keys (discovery)"]
			if got.Status != doctor.Pass || !strings.Contains(got.Message, tc.want) || !strings.HasSuffix(got.Message, tc.other) {
				t.Fatalf("identity assertion keys (discovery): %+v, want it to pass naming %q and %q", got, tc.want, tc.other)
			}
		})
	}
}
