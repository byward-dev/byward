package server

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/byward-dev/byward/internal/testutil/assertionkey"
	"github.com/byward-dev/byward/internal/token"
)

// get answers path on h, as host.
func get(h http.Handler, host, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://"+host+path, nil))
	return rec
}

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
		if rec := get(a.public, "mcp.example.com", path); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		docs = append(docs, doc)
	}
	return docs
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
				def := get(l.h, l.host, jwksPath)
				if def.Code != http.StatusOK || strings.Contains(def.Body.String(), "AKP") || !strings.Contains(def.Body.String(), `"kty":"EC"`) {
					t.Errorf("%s %s: %d %s, want EC keys only", l.name, jwksPath, def.Code, def.Body)
				}
				ml := get(l.h, l.host, jwksMLDSAPath)
				if served := ml.Code == http.StatusOK; served != step.mlDoc || (served && (strings.Contains(ml.Body.String(), `"EC"`) || !strings.Contains(ml.Body.String(), `"kty":"AKP"`))) {
					t.Errorf("%s %s: %d %s, want served %v, AKP keys only", l.name, jwksMLDSAPath, ml.Code, ml.Body, step.mlDoc)
				}
			}
			got := a.call(t, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code"}, nil)
			raw, _ := strings.CutPrefix(got.Header.Get("Authorization"), "Bearer ")
			tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{step.alg})
			if err != nil {
				t.Fatalf("the upstream's assertion: %v, want %s", err, step.alg)
			}
			var set jose.JSONWebKeySet
			if rec := get(a.public, "mcp.example.com", strings.TrimPrefix(step.wantURI, "https://mcp.example.com")); json.Unmarshal(rec.Body.Bytes(), &set) != nil {
				t.Fatalf("the discovered JWKS: %s", rec.Body)
			}
			keys := set.Key(tok.Headers[0].KeyID)
			var c jwt.Claims
			if len(keys) != 1 || tok.Claims(keys[0].Key, &c) != nil ||
				c.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{a.cfg.Resources[0].Upstream.URL.String()}, Time: time.Now()}, 0) != nil {
				t.Fatalf("the assertion does not verify with the discovered JWKS %s", step.wantURI)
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
