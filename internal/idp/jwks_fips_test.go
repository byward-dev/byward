package idp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/rerun"
)

// Under GODEBUG fips140=only, crypto/sha1 panics, and go-jose takes the SHA-1 thumbprint of every
// key with an x5c chain (#1123). ParseJWKS returns ErrX5CNeedsSHA1 instead of panicking, so neither
// doctor nor a static client's key set crashes the process. Enforcement is read once per process,
// so the parse runs in a child.
func TestParseJWKSOfAnX5CChainUnderFIPS140OnlyIsAnError(t *testing.T) {
	if rerun.Child() {
		_, err := ParseJWKS(x5cKeySet(t))
		fmt.Printf("ERR=%v\nIS=%v\n", err, errors.Is(err, ErrX5CNeedsSHA1))
		return
	}
	out := rerun.Run(t, "TestParseJWKSOfAnX5CChainUnderFIPS140OnlyIsAnError", "GODEBUG=fips140=only")
	if !strings.Contains(out, "IS=true") || !strings.Contains(out, "ERR="+ErrX5CNeedsSHA1.Error()) {
		t.Fatalf("child output %q; want ErrX5CNeedsSHA1", out)
	}
}

// Outside fips140=only the same key set parses, its key kept.
func TestParseJWKSKeepsAKeyWithAnX5CChain(t *testing.T) {
	set, err := ParseJWKS(x5cKeySet(t))
	if err != nil || len(set.Keys) != 1 || len(set.Keys[0].Certificates) != 1 {
		t.Fatalf("ParseJWKS: %+v, %v; want the one key with its certificate", set, err)
	}
}

// x5cKeySet is a JWK Set of one P-256 key with a self-signed x5c chain.
func x5cKeySet(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "k"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	// Built by hand: go-jose's MarshalJSON takes the same SHA-1 thumbprint and panics too.
	b, err := json.Marshal(map[string]any{"keys": []map[string]any{{"kty": "EC", "crv": "P-256", "kid": "k", "use": "sig", "alg": "ES256",
		"x": b64.EncodeToString(key.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
		"x5c": []string{base64.StdEncoding.EncodeToString(der)}}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
