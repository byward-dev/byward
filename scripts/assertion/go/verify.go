// Contract test (ADR-0016 §8): an upstream verifier that knows only EC keys, on go-jose v4.1.7, the
// last release before ML-DSA (go.mod says why). It accepts the proxy's assertion, verified against
// the proxy's JWKS with ES256 only, and refuses one for another audience, an expired one and one
// signed with another key, and every ML-DSA assertion when the fixture holds some. It also checks that this go-jose cannot read an ML-DSA (AKP) key, so it
// still stands for a verifier that predates ML-DSA.
//
//	go run . <fixture dir>   (scripts/assertion/run.sh)
package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fixture is what internal/testutil/assertionfixture writes to tokens.json.
type fixture struct {
	Issuer        string `json:"issuer"`
	Audience      string `json:"audience"`
	Subject       string `json:"subject"`
	ClientID      string `json:"client_id"`
	Valid         string `json:"valid"`
	WrongAudience string `json:"wrong_audience"`
	Expired       string `json:"expired"`
	OtherKey      string `json:"other_key"`
}

type claims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verify <fixture dir>")
		os.Exit(2)
	}
	failed, err := run(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL", err)
		os.Exit(1)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func run(dir string) (failed int, err error) {
	if err := knowsNoAKP(); err != nil {
		return 0, err
	}
	fmt.Println("ok   this go-jose cannot read an ML-DSA (AKP) key")
	var keys jose.JSONWebKeySet
	if err := readJSON(filepath.Join(dir, "jwks.json"), &keys); err != nil {
		return 0, fmt.Errorf("the proxy's JWKS: %w", err)
	}
	var f fixture
	if err := readJSON(filepath.Join(dir, "tokens.json"), &f); err != nil {
		return 0, err
	}
	if c, err := verify(f.Valid, keys, f); err != nil || c.Subject != f.Subject || c.ClientID != f.ClientID {
		fmt.Fprintf(os.Stderr, "FAIL valid assertion: %v %+v\n", err, c)
		failed++
	} else {
		fmt.Println("ok   valid assertion accepted")
	}
	for _, tc := range []struct{ name, token string }{{"wrong_audience", f.WrongAudience}, {"expired", f.Expired}, {"other_key", f.OtherKey}} {
		if tc.token == "" {
			fmt.Fprintf(os.Stderr, "FAIL %s: missing from tokens.json\n", tc.name)
			failed++
		} else if _, err := verify(tc.token, keys, f); err == nil {
			fmt.Fprintf(os.Stderr, "FAIL %s: accepted\n", tc.name)
			failed++
		} else {
			fmt.Printf("ok   %s refused (%v)\n", tc.name, err)
		}
	}
	// With ML-DSA assertions in the fixture (#817), this verifier, which reads only the EC set at
	// /.well-known/jwks.json, refuses every one of them: none is let through by mistake.
	var m fixture
	switch err := readJSON(filepath.Join(dir, "tokens-ml-dsa.json"), &m); {
	case errors.Is(err, os.ErrNotExist):
		fmt.Println("skip ML-DSA cases: no tokens-ml-dsa.json in the fixture")
	case err != nil:
		return failed, err
	default:
		for _, tc := range []struct{ name, token string }{{"valid", m.Valid}, {"wrong_audience", m.WrongAudience}, {"expired", m.Expired}, {"other_key", m.OtherKey}} {
			if tc.token == "" {
				fmt.Fprintf(os.Stderr, "FAIL ML-DSA %s: missing from tokens-ml-dsa.json\n", tc.name)
				failed++
			} else if _, err := verify(tc.token, keys, m); err == nil {
				fmt.Fprintf(os.Stderr, "FAIL ML-DSA %s: accepted by an EC-only verifier\n", tc.name)
				failed++
			} else {
				fmt.Printf("ok   ML-DSA %s refused (%v)\n", tc.name, err)
			}
		}
	}
	return failed, nil
}

// --- an EC-only verifier, as an upstream on go-jose writes one ---

// verify checks token as docs/reference/identity-assertion.md says: ES256 only, typ at+jwt, the key
// named by kid in the proxy's JWKS, the proxy's issuer, this upstream's audience, 30 s of leeway.
func verify(token string, keys jose.JSONWebKeySet, f fixture) (claims, error) {
	var c claims
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return c, err
	}
	if len(tok.Headers) != 1 {
		return c, errors.New("not one signature")
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		return c, fmt.Errorf("typ %q, want at+jwt", typ)
	}
	k := keys.Key(h.KeyID)
	if len(k) != 1 {
		return c, fmt.Errorf("no key %q in the JWKS", h.KeyID)
	}
	if err := tok.Claims(k[0].Key, &c); err != nil {
		return c, err
	}
	err = c.ValidateWithLeeway(jwt.Expected{Issuer: f.Issuer, AnyAudience: jwt.Audience{f.Audience}, Time: time.Now()}, 30*time.Second)
	return c, err
}

// --- end of the verifier ---

// knowsNoAKP fails when this go-jose reads an ML-DSA public key (an AKP JWK, RFC 9964), alone or in
// a key set: a go-jose that does no longer stands for a verifier that predates ML-DSA. The key is
// a real ML-DSA-44 one, so a go-jose that knows AKP cannot refuse it for its size.
func knowsNoAKP() error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return err
	}
	akp := fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","kid":"m1","use":"sig","pub":%q}`, base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()))
	var one jose.JSONWebKey
	if err := json.Unmarshal([]byte(akp), &one); err == nil {
		return errors.New("this go-jose reads an AKP key: pin a release before ML-DSA (go.mod)")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(`{"keys":[`+akp+`]}`), &set); err == nil {
		return errors.New("this go-jose reads a key set holding an AKP key: pin a release before ML-DSA (go.mod)")
	}
	return nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the lane's fixture directory, from the command line
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
