package assertion

import (
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/assertionkey"
	"github.com/byward-dev/byward/internal/testutil/golden"
)

// keyFile is one key file a test writes: its ID and its type.
type keyFile struct {
	id     string
	mldsa  *mldsa.Parameters // nil for P-256
	wantAs jose.SignatureAlgorithm
}

var (
	ml44, ml65, ml87 = mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()
	ecFile           = func(id string) keyFile { return keyFile{id, nil, jose.ES256} }
	mlFile           = func(id string, p *mldsa.Parameters, alg jose.SignatureAlgorithm) keyFile { return keyFile{id, p, alg} }
)

// loadFiles writes files into a fresh key directory and loads it.
func loadFiles(t *testing.T, files ...keyFile) *Keys {
	t.Helper()
	dir := assertionkey.EmptyDir(t)
	for _, f := range files {
		if f.mldsa == nil {
			writeKey(t, dir, f.id, false)
		} else {
			assertionkey.WriteMLDSA(t, dir, f.id, *f.mldsa)
		}
	}
	k, err := LoadKeys(dir, noCheck)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The default JWKS never holds an AKP key, whatever key files the directory holds and whichever
// signs: an AKP key beside an EC key makes many verifiers refuse the whole set, and so stop verifying
// ES256 too (#789). The ML-DSA JWKS holds exactly the ML-DSA keys, each with its own alg (#817).
func TestTheDefaultJWKSNeverHoldsAnAKPKeyWithAnyMixOfKeyFiles(t *testing.T) {
	for name, files := range map[string][]keyFile{
		"EC only":                    {ecFile("k1"), ecFile("k2")},
		"ML-DSA only":                {mlFile("k1", &ml65, jose.MLDSA65)},
		"EC signs, ML-DSA beside it": {mlFile("k1", &ml65, jose.MLDSA65), ecFile("k2")},
		"ML-DSA signs, EC beside it": {ecFile("k1"), mlFile("k2", &ml65, jose.MLDSA65)},
		"every parameter set and EC": {mlFile("a", &ml44, jose.MLDSA44), ecFile("b"), mlFile("c", &ml65, jose.MLDSA65), mlFile("d", &ml87, jose.MLDSA87), ecFile("e")},
	} {
		t.Run(name, func(t *testing.T) {
			k := loadFiles(t, files...)
			ec, ml := map[string]bool{}, map[string]jose.SignatureAlgorithm{}
			for _, f := range files {
				if f.mldsa == nil {
					ec[f.id] = true
				} else {
					ml[f.id] = f.wantAs
				}
			}
			body, err := json.Marshal(k.JWKS())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), "AKP") || !strings.HasPrefix(string(body), `{"keys":[`) {
				t.Fatalf("the default JWKS is %s, want EC keys only", body)
			}
			var def struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(body, &def); err != nil || len(def.Keys) != len(ec) {
				t.Fatalf("the default JWKS has %d keys, want the %d EC ones: %s", len(def.Keys), len(ec), body)
			}
			for _, j := range def.Keys {
				if j["kty"] != "EC" || j["alg"] != "ES256" || !ec[j["kid"].(string)] {
					t.Errorf("the default JWKS holds %v", j)
				}
			}
			mlSet := k.MLDSAJWKS()
			if len(mlSet.Keys) != len(ml) || k.HasMLDSA() != (len(ml) > 0) {
				t.Fatalf("the ML-DSA JWKS has %d keys, want %d; HasMLDSA %v", len(mlSet.Keys), len(ml), k.HasMLDSA())
			}
			mlBody, _ := json.Marshal(mlSet)
			var akp struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(mlBody, &akp); err != nil {
				t.Fatal(err)
			}
			for _, j := range akp.Keys {
				if j["kty"] != "AKP" || j["alg"] != string(ml[j["kid"].(string)]) || j["use"] != "sig" || j["priv"] != nil {
					t.Errorf("the ML-DSA JWKS holds %v", j)
				}
			}
			last := files[0]
			for _, f := range files {
				if f.id > last.id {
					last = f
				}
			}
			if k.SigningAlgorithm() != last.wantAs || k.SignsMLDSA() != (last.mldsa != nil) {
				t.Errorf("signing %s (ML-DSA %v), want %s, the key whose ID sorts last", k.SigningAlgorithm(), k.SignsMLDSA(), last.wantAs)
			}
		})
	}
}

// Each key type signs with its own algorithm, and the header is pinned: alg from the key, typ
// at+jwt, kid the file name (#817). The claims are the same as ES256's, which
// TestAnAssertionCarriesExactlyTheDocumentedHeaderAndClaims pins.
func TestEachKeyTypeSignsWithItsAlgorithm(t *testing.T) {
	headers := map[string]any{}
	for _, f := range []keyFile{ecFile("k1"), mlFile("k1", &ml44, jose.MLDSA44), mlFile("k1", &ml65, jose.MLDSA65), mlFile("k1", &ml87, jose.MLDSA87)} {
		k := loadFiles(t, f)
		m, err := NewMinter(k, issuer, audience, everyClaim, func() time.Time { return time.Now() })
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := m.Mint(resource.Identity{Subject: "tid:oid", ClientID: "claude-code", PrincipalType: resource.PrincipalUser})
		if err != nil {
			t.Fatal(err)
		}
		// Only the key's own algorithm is accepted, and only with the set the proxy publishes it in.
		tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{f.wantAs})
		if err != nil {
			t.Fatalf("%s: %v", f.wantAs, err)
		}
		set := k.JWKS()
		if f.mldsa != nil {
			set = k.MLDSAJWKS()
		}
		var c jwt.Claims
		if err := tok.Claims(set.Key("k1")[0].Key, &c); err != nil || c.Audience[0] != audience {
			t.Fatalf("%s: verifying with the published set: %v", f.wantAs, err)
		}
		h := tok.Headers[0]
		headers[string(f.wantAs)] = map[string]any{"alg": h.Algorithm, "kid": h.KeyID, "typ": h.ExtraHeaders["typ"]}
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(headers); err != nil {
		t.Fatal(err)
	}
	golden.Check(t, filepath.Join("testdata", "assertion-headers.golden.json"), buf.String(),
		"each key type's assertion header is a public interface (ADR-0016, #817): alg comes from the key, typ is at+jwt, kid is the file name")
}

// The ML-DSA JWKS as served round-trips through go-jose on Go 1.27: parsed back from its JSON, it
// verifies an ML-DSA assertion, as an upstream on go-jose v4.1.9 does.
func TestTheMLDSAJWKSRoundTripsThroughGoJose(t *testing.T) {
	k := loadFiles(t, ecFile("k1"), mlFile("k2", &ml65, jose.MLDSA65))
	body, err := json.Marshal(k.MLDSAJWKS())
	if err != nil {
		t.Fatal(err)
	}
	var parsed jose.JSONWebKeySet
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Keys) != 1 || parsed.Keys[0].Algorithm != "ML-DSA-65" || !parsed.Keys[0].IsPublic() {
		t.Fatalf("parsing %s: %v", body, err)
	}
	m, _ := NewMinter(k, issuer, audience, everyClaim, nil)
	raw, _, err := m.Mint(resource.Identity{Subject: "tid:oid", ClientID: "claude-code", PrincipalType: resource.PrincipalUser})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.MLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	var c jwt.Claims
	if err := tok.Claims(parsed.Key(tok.Headers[0].KeyID)[0].Key, &c); err != nil || c.Issuer != issuer {
		t.Fatalf("verifying with the parsed set: %v", err)
	}
	if _, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256}); err == nil {
		t.Fatal("an ES256-only verifier parsed an ML-DSA assertion")
	}
}

// mldsaPKCS8 is a PEM PKCS#8 ML-DSA key of the parameter set whose OID ends in arc (17, 18 or 19 for
// ML-DSA-44, -65 or -87) and whose private key is inner: the form, not a working key.
func mldsaPKCS8(t *testing.T, arc int, inner []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, arc}}, inner})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Go 1.27 reads only seed-only ML-DSA keys. OpenSSL's default form (seed and expanded key) is refused
// with the command that converts it, and the expanded-only form, which holds no seed to convert,
// with the command that creates a new one (#817).
func TestAnMLDSAKeyThatIsNotSeedOnlyIsRefusedWithTheWayToOne(t *testing.T) {
	seed := make([]byte, 32)
	expanded := make([]byte, 4032) // only the CHOICE tag is read, so one size serves every parameter set
	both, _ := asn1.Marshal(struct{ Seed, Expanded []byte }{seed, expanded})
	expandedOnly, _ := asn1.Marshal(expanded)
	type refusal struct {
		pem          []byte
		inErr, notIn string
	}
	cases := map[string]refusal{
		"another form":         {mldsaPKCS8(t, 18, []byte{0x05, 0x00}), "want an ECDSA P-256 private key (ES256) or a seed-only ML-DSA private key", "openssl"},
		"an empty private key": {mldsaPKCS8(t, 18, nil), "want an ECDSA P-256 private key (ES256) or a seed-only ML-DSA private key", "openssl"},
	}
	for arc, set := range map[int]string{17: "ML-DSA-44", 18: "ML-DSA-65", 19: "ML-DSA-87"} {
		cases[set+" in OpenSSL's default form"] = refusal{mldsaPKCS8(t, arc, both), "openssl pkey -in <this file> -provparam ml-dsa.output_formats=seed-only", "cannot be converted"}
		cases[set+" in the expanded-only form"] = refusal{mldsaPKCS8(t, arc, expandedOnly), "without its seed, which cannot be converted; want seed-only: create one with openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only", "openssl pkey"}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := assertionkey.EmptyDir(t)
			write(t, dir, "k1", tc.pem)
			_, err := LoadKeys(dir, noCheck)
			if err == nil || !strings.HasPrefix(err.Error(), `assertion key file "k1": `) || !strings.Contains(err.Error(), tc.inErr) || strings.Contains(err.Error(), tc.notIn) {
				t.Fatalf("err = %v, want %q", err, tc.inErr)
			}
		})
	}
}
