package token

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The KDF is NIST SP 800-108r1-upd1's KDF in feedback mode with HMAC-SHA256, an empty IV and an
// 8-bit counter after the fixed data. These are NIST's ACVP KDF-1.0 vectors for exactly that form
// (usnistgov/ACVP-Server, gen-val/json-files/KDF-1.0/internalProjection.json at a4636bcb: kdfMode
// feedback, macMode HMAC-SHA2-256, counterLocation "after fixed data", counterLength 8,
// zeroLengthIv true), at the 256-bit length byward derives and at 1024 bits, which takes several
// blocks.
func TestTheKDFMatchesNISTsFeedbackModeVectors(t *testing.T) {
	for _, v := range []struct{ name, keyIn, fixedData, keyOut string }{
		{"tgId 2626 tcId 5251", "D9805AE1A96E539655A05F4FC7EA40CDD052B9FE004E84AE850572D1523ED0DD", "619FD50E31778CA131B50E7FFA9FEA43",
			"27B820C7AF99DC53D40791FED5A2AFD22B5E0D2F898178477B012A6CACDB398D"},
		{"tgId 2626 tcId 5252", "4EEF179835B0C6B65D9DEB577C9B5B8A1C6F12DF0DFFF36F326271BA91A0CB15", "58FD4AAC9E23FA2F4326F8B17E830A10",
			"BD873A84B239490BFF025F7FCDD0395D9B4C541C2CF7C542EF907653E5260D7F"},
		{"tgId 2618 tcId 5235", "3D43412BA90603CB01FF89BAF673D0342F4A4274E25C59D4A0AD8456E517C586", "12BDBFF79CAA31D2C81179C32BCAE577",
			"E52C4CAE07FD2D17BC2DDFB9B4AE94012977DAA31FCA089A647D34EEE3A8A6E3CB0CC53827419CD623CA0C7E3BC21085" +
				"F52B43F963EB0B468881C39010E81D9EAE441BC528684BDF3611C882387073369084820CAAA6456373B91A18658C1DB0" +
				"DC4CC74AD4C246BAAE76BF31045C0BC91FD92DC4E3CA763BB468BC5EF97DBF2F"},
		{"tgId 2618 tcId 5236", "7239A1909756D82D177E9745B91E81DBD2E9184A76CB695543CEF34C937B9EEE", "0BE9ECCF134D8F0CC7D8B91A0ECD1447",
			"59376F9B41115E35EFE591021FC2225F7CF1C9C2DA24374028A32A339F96FDF853B5F2210EF508FA0BDAB66B07D4D1F9" +
				"8D74FBA668A181035674B870F6BE8417D5346742E37321009C97230CF6E7F8F9631A2951902B462E5CCE27A7FEA88733" +
				"8BFA68E05748E11C6789C9B013CF218C8922E213AE4B9C5EDB5B195E8FAD3AB8"},
	} {
		t.Run(v.name, func(t *testing.T) {
			kin, _ := hex.DecodeString(v.keyIn)
			fixed, _ := hex.DecodeString(v.fixedData)
			got, err := kdf(kin, string(fixed), len(v.keyOut)/2)
			if err != nil {
				t.Fatal(err)
			}
			if g := strings.ToUpper(hex.EncodeToString(got)); g != v.keyOut {
				t.Fatalf("KDF output\n%s\nwant\n%s", g, v.keyOut)
			}
		})
	}
}

// derivedKeyRing's one key, k1; derivedKeys are its key for each purpose, computed outside Go with
// Python's hmac (HMAC-SHA256 of the fixed data followed by the counter byte 0x01). A change to the
// derivation changes them, and every artifact sealed with the derived keys would stop opening.
const derivedKeyRing = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

var derivedKeys = map[Purpose]string{
	PurposeLogin:          "0debf9051c48baa889fda664b971263c3e5c5522dff4b326552426cf1c564d4f",
	PurposeIdPTokens:      "d7265c153ffc2588ef5922293e6a5dc76c934c03f759ab48c5ad8d965f1f8b4a",
	PurposeConsent:        "58e40244b0c4c466abf7909ce23500ed32d9c4c8aea1920f72a2bca8d1b4819b",
	PurposeConsentHint:    "2a2001e85ee25c1c46654fefc39572031813eee7ad1a183fb9aac191668556d4",
	PurposeMCPSession:     "a06d2ca1eac5e0adbc699957003997a090e32708a236cf402ffcc8b4112e300f",
	PurposeGatewaySession: "4444187082d58048bfb5c2f7027b8b8861b9cd8289361a8dc3f81d66e8419839",
	PurposeRequestState:   "9a220c554dadd80540fc218bcc9755a02b94cb42ebe6427b5c992c6260094d29",
	PurposeRelay:          "94e29116fe0483035fb7e796de45aa81fa4ef420d77a5e6343fca2305120de6b",
	PurposeAccessToken:    "70fd197fd5fc7dafc15b1094e0e53f0497439b8c4edbd9784e055d9967c75dbb",
	PurposeCode:           "501bab7b6593a7cfd297cbd3d07bf93bb2d5f93bb072cc9ddd29c3ce16026a9c",
}

func aeadFor(t *testing.T, k []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(k)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ringKeyAEAD is AES-256-GCM under the key file's own bytes, with nothing derived: how v0.8, and
// step 1 of #938 (#987), sealed every artifact.
func ringKeyAEAD(t *testing.T, keyB64 string) cipher.AEAD {
	t.Helper()
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil {
		t.Fatal(err)
	}
	return aeadFor(t, k)
}

// pinnedAEAD is purpose p's pinned key (derivedKeys) as an AEAD.
func pinnedAEAD(t *testing.T, p Purpose) cipher.AEAD {
	t.Helper()
	k, err := hex.DecodeString(derivedKeys[p])
	if err != nil {
		t.Fatal(err)
	}
	return aeadFor(t, k)
}

// Each purpose's key is pinned, and the ring opens with it what that key sealed: every purpose has a
// key of its own, under the fixed data pinned here.
func TestEachPurposeDerivesItsPinnedKey(t *testing.T) {
	if got, want := fixedData(PurposeLogin), "login\x00byward sealing key, format 1\x01\x00"; got != want {
		t.Fatalf("fixed data %q, want %q", got, want)
	}
	if len(derivedKeys) != len(purposes) {
		t.Fatalf("%d pinned keys for %d purposes", len(derivedKeys), len(purposes))
	}
	k := mustRing(t, keyDir(t, map[string]string{"k1": derivedKeyRing})).byID["k1"]
	ad := []byte("associated data")
	for p := range derivedKeys {
		t.Run(string(p), func(t *testing.T) {
			sealed := pinnedAEAD(t, p).Seal(nil, nil, []byte(p), ad) //nolint:gosec // G407: random nonce from the AEAD
			if got, err := k.open(p, sealed, ad); err != nil || string(got) != string(p) {
				t.Fatalf("the ring does not open what %s's pinned key sealed: %q, %v", p, got, err)
			}
		})
	}
}

// What the ring seals for one purpose opens for no other purpose, nor under the ring key itself,
// even with the same associated data: the purposes are separated by their keys, not only by what
// each binds as associated data.
func TestAnArtifactSealedForOnePurposeOpensUnderNoOtherKey(t *testing.T) {
	k := mustRing(t, keyDir(t, map[string]string{"k1": derivedKeyRing})).byID["k1"]
	ad := []byte("the same associated data")
	for _, p := range purposes {
		sealed := k.seal(p, nil, []byte("x"), ad)
		for _, q := range purposes {
			if _, err := k.open(q, sealed, ad); (err == nil) != (p == q) {
				t.Errorf("sealed for %s, opened for %s: %v", p, q, err)
			}
		}
		if _, err := ringKeyAEAD(t, derivedKeyRing).Open(nil, nil, sealed, ad); err == nil {
			t.Errorf("sealed for %s, opened under the ring key itself", p)
		}
	}
}

// sealedArtifact is one kind of artifact the ring seals, under derivedKeyRing's key k1: a Box of one
// purpose, or one of the Sealer's token types.
type sealedArtifact struct {
	purpose Purpose
	// seal seals an artifact through the production path.
	seal func(t *testing.T) string
	// split returns what the AEAD sealed in s, and the associated data it was sealed with.
	split func(t *testing.T, s string) (body, ad []byte)
	// forge seals a valid artifact's plaintext with a, laid out as this build lays it out.
	forge func(a cipher.AEAD) string
	// open opens s through the production path.
	open func(s string) error
}

// sealedArtifacts are every Box purpose, plus Access and Code. Purposes are literals, so a swapped
// purpose mapping fails.
func sealedArtifacts(t *testing.T) []sealedArtifact {
	t.Helper()
	now, exp := time.Unix(1_800_000_000, 0), time.Unix(4_102_444_800, 0)
	ring := mustRing(t, keyDir(t, map[string]string{"k1": derivedKeyRing}))
	decode := func(t *testing.T, s string) []byte {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var as []sealedArtifact
	for _, p := range []Purpose{"login", "idp-tokens", "consent", "consent-hint", "mcp-session", "gateway-session", "request-state", "gateway-relay"} {
		b, err := NewBox(ring, p, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		header := binary.BigEndian.AppendUint64(append([]byte{boxVersion, 2}, "k1"...), uint64(exp.Unix())) //nolint:gosec // G115: a positive constant
		ad := b.ad("k1", exp.Unix())
		as = append(as, sealedArtifact{
			purpose: p,
			seal: func(t *testing.T) string {
				s, err := b.Seal([]byte("plain"), exp)
				if err != nil {
					t.Fatal(err)
				}
				return s
			},
			split: func(t *testing.T, s string) ([]byte, []byte) { return decode(t, s)[len(header):], ad },
			forge: func(a cipher.AEAD) string {
				return base64.RawURLEncoding.EncodeToString(a.Seal(slices.Clone(header), nil, []byte("plain"), ad)) //nolint:gosec // G407: random nonce from the AEAD
			},
			open: func(s string) error { _, err := b.Open(s); return err },
		})
	}
	s := sealerFor(t, ring, resourceA)
	code := claims()
	code.ClientID = ""
	for _, tc := range []struct {
		typ     Type
		purpose Purpose
		claims  Claims
	}{
		{Access, "access-token", claims()},
		{Code, "code", code},
	} {
		header := append([]byte{formatVersion, 2}, "k1"...) // as handSealToken lays it out
		ad := s.ad(tc.typ, "k1")
		tok, err := s.Seal(tc.typ, tc.claims)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := s.openPlain(tc.typ, tok)
		if err != nil {
			t.Fatal(err)
		}
		as = append(as, sealedArtifact{
			purpose: tc.purpose,
			seal:    func(t *testing.T) string { return mustSeal(t, s, tc.typ, tc.claims) },
			split: func(t *testing.T, tok string) ([]byte, []byte) {
				return decode(t, strings.TrimPrefix(tok, tc.typ.prefix()))[len(header):], ad
			},
			forge: func(a cipher.AEAD) string {
				return handSealToken(tc.typ, formatVersion, "k1", plain, ad, func(dst, plain, ad []byte) []byte {
					return a.Seal(dst, nil, plain, ad) //nolint:gosec // G407: random nonce from the AEAD
				})
			},
			open: func(tok string) error { _, err := s.Open(tc.typ, tok); return err },
		})
	}
	if len(as) != len(purposes) {
		t.Fatalf("%d sealed artifacts for %d purposes: add the new purpose above", len(as), len(purposes))
	}
	return as
}

// Every Box and every token is sealed with its own purpose's derived key: it opens under that
// purpose's pinned key, and under neither the ring key itself nor another purpose's pinned key.
func TestEveryBoxAndTokenIsSealedWithItsPurposesDerivedKey(t *testing.T) {
	for _, a := range sealedArtifacts(t) {
		t.Run(string(a.purpose), func(t *testing.T) {
			body, ad := a.split(t, a.seal(t))
			for q := range derivedKeys {
				if _, err := pinnedAEAD(t, q).Open(nil, nil, body, ad); (err == nil) != (q == a.purpose) {
					t.Errorf("sealed for %s, opened under %s's key: %v", a.purpose, q, err)
				}
			}
			if _, err := ringKeyAEAD(t, derivedKeyRing).Open(nil, nil, body, ad); err == nil {
				t.Error("sealed with the ring key itself")
			}
		})
	}
}

// What the ring key itself sealed, as v0.8 and step 1 (#987) sealed every artifact, does not open:
// the upgrade from v0.8 signs every user out once. The same artifact sealed with the purpose's
// derived key opens, so the refusal is the key's and not the layout's.
func TestAnArtifactTheRingKeyItselfSealedDoesNotOpen(t *testing.T) {
	for _, a := range sealedArtifacts(t) {
		t.Run(string(a.purpose), func(t *testing.T) {
			if err := a.open(a.forge(pinnedAEAD(t, a.purpose))); err != nil {
				t.Fatalf("the same artifact sealed with the derived key: %v", err)
			}
			if err := a.open(a.forge(ringKeyAEAD(t, derivedKeyRing))); !errors.Is(err, errOpen) {
				t.Fatalf("sealed with the ring key itself: %v, want errOpen", err)
			}
		})
	}
}
