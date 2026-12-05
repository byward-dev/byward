package logging_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/origin"
	"github.com/byward-dev/byward/internal/testutil/sealingkey"
	"github.com/byward-dev/byward/internal/token"
)

// mintedTokens are a real access token, authorization code and refresh token, as the broker issues
// them (#828): what a client holds and may send in any header byward logs.
func mintedTokens(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	sealingkey.Write(t, dir, "k1")
	ring, err := token.LoadKeyRing(dir, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := token.NewSealer(ring, "https://mcp.example.com/mcp")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := token.Claims{GrantID: "g-1", Subject: "tid-1:oid-1", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	code, err := sealer.Seal(token.Code, claims)
	if err != nil {
		t.Fatal(err)
	}
	claims.ClientID = "client-1"
	access, err := sealer.Seal(token.Access, claims)
	if err != nil {
		t.Fatal(err)
	}
	refresh, _ := token.NewRefreshToken()
	return map[string]string{"access token": access, "authorization code": code, "refresh token": refresh}
}

// #828: each of byward's own tokens, minted for real, is redacted wherever a log shows a string
// attribute, in either format, alone or as a client might wrap it; origin_rejected logged one sent as
// the Origin header in clear.
func TestEveryTokenBywardIssuesIsRedactedInALog(t *testing.T) {
	for kind, tok := range mintedTokens(t) {
		for _, v := range []string{tok, "Bearer " + tok, "https://" + tok, "access_token=" + tok} {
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

// #828 as found: each real token a client sends as its Origin, as its Host or in its path is
// refused or served without the token reaching the audit stream or the request log.
func TestARealTokenInAClientsOriginHostOrPathNeverReachesTheLogs(t *testing.T) {
	allowed := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for kind, tok := range mintedTokens(t) {
		for _, tc := range []struct {
			where   string
			handler func(*audit.Log, *slog.Logger) http.Handler
			set     func(*http.Request)
		}{
			{"Origin", func(rec *audit.Log, _ *slog.Logger) http.Handler {
				return origin.Origins(rec, []string{"https://app.example"}, allowed)
			},
				func(r *http.Request) { r.Header.Set("Origin", tok) }},
			{"Host", func(rec *audit.Log, _ *slog.Logger) http.Handler {
				return origin.Hosts(rec, []string{"mcp.example.com"}, allowed)
			},
				func(r *http.Request) { r.Host = tok }},
			{"path", func(_ *audit.Log, log *slog.Logger) http.Handler { return logging.Middleware(log, allowed) },
				func(r *http.Request) { r.URL.Path = "/" + tok }},
		} {
			var b bytes.Buffer
			log := logging.New(&b, "json")
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			r.Host = "mcp.example.com"
			tc.set(r)
			tc.handler(audit.New(log, nil, time.Now), log).ServeHTTP(httptest.NewRecorder(), r)
			if strings.Contains(b.String(), tok) || !strings.Contains(b.String(), "[REDACTED]") {
				t.Errorf("%s in the %s: the log shows the token or no [REDACTED]: %s", kind, tc.where, b.String())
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
