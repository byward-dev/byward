package token

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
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
	PurposeLogin:       "0debf9051c48baa889fda664b971263c3e5c5522dff4b326552426cf1c564d4f",
	PurposeIdPTokens:   "d7265c153ffc2588ef5922293e6a5dc76c934c03f759ab48c5ad8d965f1f8b4a",
	PurposeConsent:     "58e40244b0c4c466abf7909ce23500ed32d9c4c8aea1920f72a2bca8d1b4819b",
	PurposeConsentHint: "2a2001e85ee25c1c46654fefc39572031813eee7ad1a183fb9aac191668556d4",
	PurposeMCPSession:  "a06d2ca1eac5e0adbc699957003997a090e32708a236cf402ffcc8b4112e300f",
	PurposeAccessToken: "70fd197fd5fc7dafc15b1094e0e53f0497439b8c4edbd9784e055d9967c75dbb",
	PurposeCode:        "501bab7b6593a7cfd297cbd3d07bf93bb2d5f93bb072cc9ddd29c3ce16026a9c",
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
	for p, want := range derivedKeys {
		t.Run(string(p), func(t *testing.T) {
			key, _ := hex.DecodeString(want)
			sealed := aeadFor(t, key).Seal(nil, nil, []byte(p), ad) //nolint:gosec // G407: random nonce from the AEAD
			if got, err := k.open(p, sealed, ad); err != nil || string(got) != string(p) {
				t.Fatalf("the ring does not open what %s's pinned key sealed: %q, %v", p, got, err)
			}
			if _, err := k.raw.Open(nil, nil, sealed, ad); err == nil {
				t.Fatalf("the ring key itself opens what %s's derived key sealed", p)
			}
		})
	}
}

// What one purpose's key sealed opens under no other purpose's key, nor under the ring key itself,
// even with the same associated data: the purposes are separated by their keys, not only by what
// each binds as associated data.
func TestAnArtifactSealedForOnePurposeOpensUnderNoOtherKey(t *testing.T) {
	k := boxRing(t, "k1").byID["k1"]
	ad := []byte("the same associated data")
	for _, p := range purposes {
		sealed := k.derived[p].Seal(nil, nil, []byte("x"), ad) //nolint:gosec // G407: random nonce from the AEAD
		for _, q := range purposes {
			if _, err := k.open(q, sealed, ad); (err == nil) != (p == q) {
				t.Errorf("sealed for %s, opened for %s: %v", p, q, err)
			}
		}
		if _, err := k.raw.Open(nil, nil, sealed, ad); err == nil {
			t.Errorf("sealed for %s, opened under the ring key itself", p)
		}
	}
}

// sealedLikeNextRelease makes seal, within f, seal as the next minor release will: with the derived
// keys.
func sealedLikeNextRelease(t *testing.T, f func()) {
	t.Helper()
	sealWithDerivedKeys = true
	defer func() { sealWithDerivedKeys = false }()
	f()
}

// lastReleaseOpen opens a sealed box or token body as the previous release did: AES-256-GCM under the key file's own
// bytes, with nothing derived.
func lastReleaseOpen(t *testing.T, keyB64 string, body, ad []byte) ([]byte, error) {
	t.Helper()
	k, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		t.Fatal(err)
	}
	return aeadFor(t, k).Open(nil, nil, body, ad)
}

// One release apart, both ways (expand, then contract): what this release seals, the previous
// release opens, so a replica not yet upgraded, or a rollback, keeps every artifact; what the next
// release seals with the derived keys, this release opens, so its replicas, and a rollback from it,
// keep them too.
func TestThisReleaseAndTheReleasesBesideItOpenEachOthersBoxes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	exp := now.Add(time.Minute)
	ring := mustRing(t, keyDir(t, map[string]string{"k1": derivedKeyRing}))
	for _, p := range []Purpose{"login", "idp-tokens", "consent", "consent-hint", "mcp-session"} {
		t.Run(string(p), func(t *testing.T) {
			b, err := NewBox(ring, p, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			// body is a box without its layout byte, key ID and expiry: what the AEAD sealed.
			body := func(s string) []byte {
				raw, _ := base64.RawURLEncoding.DecodeString(s)
				return raw[2+len("k1")+8:]
			}
			ours, err := b.Seal([]byte("this release"), exp)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := lastReleaseOpen(t, derivedKeyRing, body(ours), b.ad("k1", exp.Unix())); err != nil || string(got) != "this release" {
				t.Fatalf("the previous release opens this release's box as %q, %v", got, err)
			}
			var next string
			sealedLikeNextRelease(t, func() { next, err = b.Seal([]byte("next release"), exp) })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := lastReleaseOpen(t, derivedKeyRing, body(next), b.ad("k1", exp.Unix())); err == nil {
				t.Fatal("the next release sealed with the ring key itself, not the derived key")
			}
			key, _ := hex.DecodeString(derivedKeys[p])
			if _, err := aeadFor(t, key).Open(nil, nil, body(next), b.ad("k1", exp.Unix())); err != nil {
				t.Fatalf("the next release did not seal with %s's pinned key: %v", p, err)
			}
			if got, err := b.Open(next); err != nil || string(got) != "next release" {
				t.Fatalf("this release opens the next release's box as %q, %v", got, err)
			}
		})
	}
}

// The same for the proxy's tokens: access tokens and codes, each under its own purpose's key.
func TestThisReleaseAndTheReleasesBesideItOpenEachOthersTokens(t *testing.T) {
	s := sealerFor(t, mustRing(t, keyDir(t, map[string]string{"k1": derivedKeyRing})), resourceA)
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
		t.Run(string(tc.purpose), func(t *testing.T) {
			body := func(tok string) []byte {
				raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, tc.typ.prefix()))
				return raw[2+len("k1"):]
			}
			ours := mustSeal(t, s, tc.typ, tc.claims)
			if _, err := lastReleaseOpen(t, derivedKeyRing, body(ours), s.ad(tc.typ, "k1")); err != nil {
				t.Fatalf("the previous release does not open this release's token: %v", err)
			}
			var next string
			sealedLikeNextRelease(t, func() { next = mustSeal(t, s, tc.typ, tc.claims) })
			if _, err := lastReleaseOpen(t, derivedKeyRing, body(next), s.ad(tc.typ, "k1")); err == nil {
				t.Fatal("the next release sealed with the ring key itself, not the derived key")
			}
			key, _ := hex.DecodeString(derivedKeys[tc.purpose])
			if _, err := aeadFor(t, key).Open(nil, nil, body(next), s.ad(tc.typ, "k1")); err != nil {
				t.Fatalf("the next release did not seal with %s's pinned key: %v", tc.purpose, err)
			}
			if got, err := s.Open(tc.typ, next); err != nil || got.GrantID != tc.claims.GrantID {
				t.Fatalf("this release opens the next release's token as %+v, %v", got, err)
			}
		})
	}
}
