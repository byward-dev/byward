package idp

import (
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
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
	if !strings.Contains(out, "IS=true") || !strings.Contains(out, "ERR=idp: JWKS: a key's x5c chain needs a SHA-1 thumbprint, which GODEBUG fips140=only refuses") {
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

// x5cKeySet is the fake IdP's served JWK Set, whose keys carry an x5c chain as Entra's do. The fake
// is built without enforcement: its kid is itself a SHA-1 thumbprint.
func x5cKeySet(t *testing.T) []byte {
	t.Helper()
	var f *fakeidp.IdP
	fips140.WithoutEnforcement(func() { f = fakeidp.New(t, fakeidp.Generic) })
	resp, err := http.Get(f.JWKSURL(""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
