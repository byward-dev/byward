package token

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

// goldenKey seals goldenAccess and goldenCode; a fixed key, so the tokens below open in every run.
const goldenKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"

// goldenAccess is a format-2 access token with every asserted claim, sealed with goldenKey's
// access-token key for resourceA by v0.9 (#985). Clients hold such tokens across an upgrade, so it
// must keep opening.
const goldenAccess = "byw_at_AgZnb2xkZW4HCyfPnN2vhtSQX1cqOX_bnkm35PrvZgewxPRHHvqIWAsiJXZde9BxqytGMzZD7Z4-pzKoTqRMs8A58WFW09_f6msQedDcS4kHjXo2-Od6RiuSva-Lk70-OivjGguIpSlFXn1AJyLZR_8E-HAluMes4YLTm4p_qntnHDW1DMzW_0sgQcroloZ6mBNuyIh1MA48QpbnXD7L-I-Srpp52x1EiSgm0vFojb2Ic7J-8K1Xeq3a2kCTbC-ToOSU-1ojXPZt0VKxcBlKbE-AJGAgs8JASb1dJhecTvhbTWYZ-BisYA"

// goldenCode is a code for claims(), with no client, sealed with goldenKey's code key for resourceA
// by v0.9 (#985).
const goldenCode = "byw_ac_AgZnb2xkZW6ZthgAV0wDbZajY7xEykkHj-XKylosmUK7yLhoa8TynOZyccovy95QnYYDeGTafZXVxWjifa24o1G-ZDOL1Gfx57iiXkBZH0Y8qGIWNWs85aaivTvY6t5ZWqxFH2cWGQ"

// goldenBoxKey seals goldenBoxes as key k1: derivedKeyRing, whose purposes' keys are pinned in
// derivedKeys. It protects nothing.
const goldenBoxKey = derivedKeyRing

// goldenBoxes holds, for each Box purpose, a box sealed with goldenBoxKey's key for that purpose by
// v0.9 (#985), expiring in 2100. Boxes outlive releases: every grant's IdP tokens, remembered
// consents, sign-ins in flight and MCP session IDs are stored in them, so each must keep opening.
var goldenBoxes = map[Purpose]string{
	PurposeLogin:          "AgJrMQAAAAD0hlcAUXlcAVXY1tRqlodCkSa2-s3acHKyb2x4rF1lwnVDqkXXHC4VWejq0WO0lH94tNeRJnChKA",
	PurposeIdPTokens:      "AgJrMQAAAAD0hlcAHoNa8g3hRvUxTKDF40xbKqaJ4QLQBeteexSn9cL5XxM5GXt3AIqLR2k1Qu42fl0Sm0giGut_Aopb",
	PurposeConsent:        "AgJrMQAAAAD0hlcAlyawhK7z5SWy6fOn0FyLrn379pu3IRdCPhDSm7rCx-uc13wF_sMqlI7ot7cFIVeUwx2Sa2u1",
	PurposeConsentHint:    "AgJrMQAAAAD0hlcAuy72vn-gt4dmtFYc4L3jukMqn5axKLCADxu98-HpM6fdG8iU0W6VCP06MvV3VafAubIRGHokUnVRpNk",
	PurposeMCPSession:     "AgJrMQAAAAD0hlcAKW4ZoWenDjufJ05qxdVhk4jNOkhOwH-sSE1_0m4USjXKRQmBfDd2Dq7QbTuz43kzUbBh-x8ECjVvEg",
	PurposeGatewaySession: "AgJrMQAAAAD0hlcAcpENn7dzCpRp588LFMHyiSYSVbhBB_g_ONTFAYvSvO7Q2YGWKTCWJXfjDx5pIg8LlsCMHudYCPKyb35IRPg", // sealed outside Go, with Python's cryptography, as v0.9 lays out a box (#967)
	PurposeRequestState:   "AgJrMQAAAAD0hlcA204EdU4pjGRQRQUSJQbW7e_VKz6GHg25TYBguvRZZjVCtzn-qv4-lESLy3cKjkNaK5ZlXT8jcvoyHG2f",    // the same way (#976)
	PurposeRelay:          "AgJrMQAAAAD0hlcAWTb3atlCG143sxfe4TXQpB9ry4dy5uhxAQt4Mf9cO0CoA9jxUdrs5NXTF3AATkoeTM0sEhJwA1xdF3gW",    // the same way (#977)
}

// Artifacts sealed by v0.8, or by step 1 of #938 (#987), with the ring key itself. They do not
// open since #985; each would open if the ring key still opened.
const (
	// v08Access is goldenAccess's claims, sealed with goldenKey by an earlier build (v0.8 and before
	// sealed the same way).
	v08Access = "byw_at_AgZnb2xkZW4D7zbO1LtAOJ3u0jVepVxhED-5KGVgWZHbaAOWby679Nn-5OVSYCm4Gyf9fBUPS7dA2IXpy9kYYKGQizu8iGyj3BgVnUMUpHmL3ZmE7W4sl4l8uSP3Vn7fILRaxqENR5YUJMn-V9iClM-hx6J-8tFRvZVRgtZSs-F0B2Ne0sZdx7KMZ8_r8BAc3GMYUccL86CwzaPYVXiCqfNn7oRzJoYtazuCvYDsqOLYh2mR79vhTz5rRvN25dMYjzacdtMdTw4cPZDydun_clgwgZ6WTIkjVEXuEgNSm1WyCT7jkOMbOw"
	// v08Code is goldenCode's claims, sealed by step 1 with goldenKey.
	v08Code = "byw_ac_AgZnb2xkZW74HDnxaXLYuL9m0gmWOZza25lM5i3k7E-Gp3NwSOqg0zzlaWrUlY-11LzfzrxQBYnpPdn7sC4tWOzQUU6pCfCYVweljo4z2lh6a9uX2AUINevTq3NZcRSViK-XMFQHWg"
	// v08LoginBox is a login box sealed by v0.2.0's layout with goldenBoxKey, expiring in 2100.
	v08LoginBox = "AgJrMQAAAAD0hlcAw5RYjIcB06RDHCZDmZ7JsAA-_EuTUYbe2q0JYdO7y87kNVO6tuF4PdX1IzoIlw2wn4RI"
	// v08IdPTokensBox is an idp-tokens box sealed by step 1 with goldenBoxKey, expiring in 2100.
	v08IdPTokensBox = "AgJrMQAAAAD0hlcAVi3OVOG44I3k-OAzjiraDdxm0iAmfCca0Z-ZZ_xW_PquOtCg9IPfV8eB"
)

// goldenWire is the sealed JSON of goldenClaims: the wire names a token's claims keep.
const goldenWire = `{"gid":"g-1","sub":"tid-1:oid-1","iat":1793966400,"exp":1793970000,"cid":"client-1",` +
	`"rol":["byward.user","byward.admin"],"grp":["g1","g2"],"eml":"alex@contoso.example","emv":true,"nam":"Alex Doe"}`

func goldenClaims() Claims {
	c := claims()
	c.Roles, c.Groups, c.Email, c.EmailVerified, c.Name = []string{"byward.user", "byward.admin"}, []string{"g1", "g2"}, "alex@contoso.example", true, "Alex Doe"
	return c
}

func goldenSealer(t *testing.T) *Sealer {
	t.Helper()
	return sealerFor(t, mustRing(t, keyDir(t, map[string]string{"golden": goldenKey})), resourceA)
}

// An access token sealed by an earlier build, with every asserted claim, opens with the same claims.
func TestAnAccessTokenSealedByAnEarlierBuildOpensWithItsClaims(t *testing.T) {
	got, err := goldenSealer(t).Open(Access, goldenAccess)
	if err != nil {
		t.Fatalf("the golden token does not open: %v", err)
	}
	want := goldenClaims()
	if !got.IssuedAt.Equal(want.IssuedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("times %v, %v; want %v, %v", got.IssuedAt, got.ExpiresAt, want.IssuedAt, want.ExpiresAt)
	}
	got.IssuedAt, got.ExpiresAt = want.IssuedAt, want.ExpiresAt
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("claims %+v; want %+v", got, want)
	}
}

// A code sealed by an earlier build opens with its claims.
func TestACodeSealedByAnEarlierBuildOpensWithItsClaims(t *testing.T) {
	got, err := goldenSealer(t).Open(Code, goldenCode)
	if err != nil {
		t.Fatalf("the golden code does not open: %v", err)
	}
	if want := claims(); got.GrantID != want.GrantID || got.Subject != want.Subject || !got.ExpiresAt.Equal(want.ExpiresAt) || got.ClientID != "" {
		t.Fatalf("claims %+v; want %+v without a client", got, want)
	}
}

// A box of each purpose sealed by an earlier build opens, for its own purpose only.
func TestABoxSealedByAnEarlierBuildOpensForItsPurpose(t *testing.T) {
	ring := mustRing(t, keyDir(t, map[string]string{"k1": goldenBoxKey}))
	if len(goldenBoxes) != len(boxPurposes) {
		t.Fatalf("%d golden boxes for %d box purposes", len(goldenBoxes), len(boxPurposes))
	}
	for p, sealed := range goldenBoxes {
		t.Run(string(p), func(t *testing.T) {
			for _, q := range boxPurposes {
				b, err := NewBox(ring, q, func() time.Time { return time.Unix(1_800_000_000, 0) })
				if err != nil {
					t.Fatal(err)
				}
				got, err := b.Open(sealed)
				if q == p && (err != nil || string(got) != "sealed for "+string(p)+" by v0.9") {
					t.Fatalf("Open = %q, %v; want the box an earlier build sealed", got, err)
				}
				if q != p && err == nil {
					t.Fatalf("opened for %s", q)
				}
			}
		})
	}
}

// What v0.8 or step 1 (#987) sealed with the ring key itself is refused: the upgrade from v0.8 signs
// every user out once.
func TestWhatV08SealedWithTheRingKeyItselfIsRefused(t *testing.T) {
	ring := mustRing(t, keyDir(t, map[string]string{"k1": goldenBoxKey}))
	box := func(p Purpose) *Box {
		b, err := NewBox(ring, p, func() time.Time { return time.Unix(1_800_000_000, 0) })
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		name string
		open func() error
	}{
		{"access token", func() error { _, err := goldenSealer(t).Open(Access, v08Access); return err }},
		{"code", func() error { _, err := goldenSealer(t).Open(Code, v08Code); return err }},
		{"login box", func() error { _, err := box(PurposeLogin).Open(v08LoginBox); return err }},
		{"idp-tokens box", func() error { _, err := box(PurposeIdPTokens).Open(v08IdPTokensBox); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.open(); !errors.Is(err, errOpen) {
				t.Fatalf("Open: %v, want errOpen", err)
			}
		})
	}
}

// A new access token seals its claims under the same wire names, and leaves out the claims it does
// not carry, so an earlier build (another replica during a rolling upgrade, or a rollback) still
// opens it, and a token without claims stays small.
func TestAccessTokensSealTheirClaimsUnderTheSameWireNames(t *testing.T) {
	s := goldenSealer(t)
	for _, c := range []struct {
		name   string
		claims Claims
		wire   string
	}{
		{"every claim", goldenClaims(), goldenWire},
		{"no claims", claims(), `{"gid":"g-1","sub":"tid-1:oid-1","iat":1793966400,"exp":1793970000,"cid":"client-1"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			plain, err := s.openPlain(Access, mustSeal(t, s, Access, c.claims))
			if err != nil {
				t.Fatal(err)
			}
			if string(plain) != c.wire {
				t.Fatalf("sealed JSON\n%s\nwant\n%s", plain, c.wire)
			}
		})
	}
}
