package logging_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/sealingkey"
	"github.com/byward-dev/byward/internal/token"
)

// mintedTokens are a real token of every type internal/token seals, and a refresh token, as the
// broker issues them (#828): what a client holds and may send in any header byward logs. Every
// sealed type is tried, so a new one fails TestEveryBearerTokenBywardIssuesIsRedactedInALog until
// the secret catalogue lists its prefix.
func mintedTokens(t *testing.T) map[string]string {
	t.Helper()
	ring, err := token.LoadKeyRing(sealingkey.Dir(t), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := token.NewSealer(ring, "https://mcp.example.com/mcp")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	minted := map[string]string{}
	for ty := range 256 {
		var refusals []error
		for _, clientID := range []string{"", "client-1"} { // a code carries no client ID, an access token one
			claims := token.Claims{GrantID: "g-1", Subject: "tid-1:oid-1", ClientID: clientID, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
			if tok, err := sealer.Seal(token.Type(ty), claims); err == nil {
				minted[fmt.Sprintf("sealed type %d", ty)] = tok
				refusals = nil
				break
			} else {
				refusals = append(refusals, err)
			}
		}
		if len(refusals) > 0 && refusals[0].Error() != "token: wrong token type" {
			t.Fatalf("sealed type %d seals with neither claim set (%v); give this test claims it seals", ty, refusals)
		}
	}
	if len(minted) < 2 {
		t.Fatalf("minted %d sealed types, want the access token and the code at least", len(minted))
	}
	refresh, _ := token.NewRefreshToken() // the hash is what the store keeps
	minted["refresh token"] = refresh
	return minted
}

// #828: each of byward's own bearer tokens, minted for real, is redacted wherever a log shows a
// string attribute, in either format, alone or as a client might wrap it; origin_rejected logged one
// sent as the Origin header in clear. The printing-surface walk (cmd/byward/walk_test.go) takes
// each kind to every surface.
func TestEveryBearerTokenBywardIssuesIsRedactedInALog(t *testing.T) {
	for kind, tok := range mintedTokens(t) {
		for _, v := range []string{tok, "https://" + tok, "access_token=" + tok, `{"t":"` + tok + `"}`} {
			if !logging.LooksSecret(v) {
				t.Errorf("%s: LooksSecret(<%d bytes>) = false, want true", kind, len(v))
			}
			for _, format := range []string{"json", "text"} {
				var b bytes.Buffer
				logging.New(&b, format).Info("audit origin_rejected", "origin", v)
				if strings.Contains(b.String(), tok) || !strings.Contains(b.String(), "[REDACTED]") {
					t.Errorf("%s, %s: the line shows the token or no [REDACTED]: %s", kind, format, b.String())
				}
			}
		}
	}
}

// The names byward gives its cookies, and its MCP session IDs, start byw_ too, but are no bearer
// secret (#828): they are logged as they are.
func TestBywardsCookieNamesAndSessionIDsAreNotRedacted(t *testing.T) {
	for _, v := range []string{"__Host-byw_login_" + "0123456789abcdef", "__Host-byw_consent_" + "0a1b2c3d", "__Host-byw_hint_" + "0a1b2c3d",
		"byw_login_" + "0123456789abcdef", "byw_ms_" + strings.Repeat("Q7", 40)} {
		if logging.LooksSecret(v) {
			t.Errorf("LooksSecret(%q) = true, want false", v)
		}
	}
}
