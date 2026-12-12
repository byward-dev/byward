package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// idjagClaims are a valid ID-JAG's claims from issuer for the user.
func idjagClaims(issuer string, u fakeidp.User) map[string]any {
	return map[string]any{"iss": issuer, "sub": u.Subject, "aud": "https://byward.example", "client_id": "mcp-client",
		"jti": "jti-1", "iat": now().Unix(), "exp": now().Unix() + 300, "groups": []string{"g1"}}
}

// An ID-JAG of the configured issuer, typed oauth-id-jag+jwt and signed with its keys, gives the
// user it names, as an ID token would (ADR-0034 §2, §5); the claims the broker checks are passed on.
func TestAnIDJAGOfTheIssuerGivesItsUser(t *testing.T) {
	e := newEnv(t, Config{GroupsClaim: "groups"})
	u := e.fake.User()
	raw := e.fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(e.fake.Issuer(), u))
	id, err := e.p.IDJAG(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != u.Subject || id.Issuer != e.fake.Issuer() || len(id.Groups) != 1 || id.Groups[0] != "g1" || id.Claims["jti"] != "jti-1" || id.Claims["client_id"] != "mcp-client" {
		t.Fatalf("identity = %+v", id)
	}
}

// Every ID-JAG the adapter cannot vouch for is refused as Fatal: another typ (an ID token, a plain
// JWT, the typ in another case), another issuer, another key's signature, HMAC, or no subject.
func TestAnIDJAGTheAdapterCannotVouchForIsRefused(t *testing.T) {
	e := newEnv(t, Config{})
	u := e.fake.User()
	good := idjagClaims(e.fake.Issuer(), u)
	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for kk, vv := range good {
			c[kk] = vv
		}
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	other := fakeidp.New(t, fakeidp.Generic)
	for name, raw := range map[string]string{
		"no typ":                  e.fake.MintWithHeader("RS256", "", good),
		"an ID token's typ":       e.fake.MintWithHeader("RS256", "JWT", good),
		"the typ in upper case":   e.fake.MintWithHeader("RS256", strings.ToUpper(TypIDJAG), good),
		"another issuer":          e.fake.MintWithHeader("RS256", TypIDJAG, with("iss", "https://other.example")),
		"no issuer":               e.fake.MintWithHeader("RS256", TypIDJAG, with("iss", nil)),
		"another key's signature": other.MintWithHeader("RS256", TypIDJAG, good),
		"no subject":              e.fake.MintWithHeader("RS256", TypIDJAG, with("sub", nil)),
		"not a JWT":               "not-a-jwt",
		"HMAC":                    hs256(t, TypIDJAG, good),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := e.p.IDJAG(context.Background(), raw)
			if err == nil || idp.ClassOf(err) != idp.Fatal {
				t.Fatalf("err = %v, want a Fatal refusal", err)
			}
		})
	}
}

// hs256 is a JWT with typ, signed HS256 with a key anyone could guess.
func hs256(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]any{"alg": "HS256", "typ": typ}) + "." + enc(claims)
	mac := hmac.New(sha256.New, []byte("guessable-key-of-at-least-32-bytes"))
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// When the IdP's keys cannot be fetched for now, the ID-JAG is not refused: the error is
// Unavailable, so the broker answers 503 and the client tries again.
func TestAnIDJAGWhoseKeysCannotBeFetchedIsUnavailable(t *testing.T) {
	p, err := New(Config{Issuer: "https://idp.example", ClientID: "c", RedirectURL: redirect, HTTPClient: &http.Client{Transport: refused{}}})
	if err != nil {
		t.Fatal(err)
	}
	p.fetch.Backoff = 0
	if _, err := p.IDJAG(context.Background(), "a.b.c"); err == nil || idp.ClassOf(err) != idp.Unavailable {
		t.Fatalf("err = %v, want Unavailable", err)
	}
}

// With the okta preset the ID-JAG issuer is the origin of the custom authorization server's issuer,
// Okta's org authorization server (ADR-0034 §2): its keys come from that origin's own discovery
// document, whose issuer must be exactly the origin; an ID-JAG from the custom server is refused.
func TestOktaIDJAGsComeFromTheOrgAuthorizationServer(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now))
	var org *httptest.Server
	orgIssuer := func() string { return org.URL }
	org = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": orgIssuer(), "authorization_endpoint": org.URL + "/authorize",
			"token_endpoint": org.URL + "/token", "jwks_uri": fake.Issuer() + "/keys"})
	}))
	t.Cleanup(org.Close)
	p, err := New(Config{Preset: "okta", Issuer: org.URL + "/oauth2/default", ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if p.IDJAGIssuer() != org.URL {
		t.Fatalf("IDJAGIssuer() = %s, want the origin %s", p.IDJAGIssuer(), org.URL)
	}
	u := fake.User()
	id, err := p.IDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL, u)))
	if err != nil || id.Subject != u.Subject || id.Issuer != org.URL {
		t.Fatalf("org server's ID-JAG: %+v, %v", id, err)
	}
	if _, err := p.IDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL+"/oauth2/default", u))); idp.ClassOf(err) != idp.Fatal || err == nil {
		t.Fatalf("custom server's ID-JAG: err = %v, want Fatal", err)
	}
	// A discovery document at the origin that names another issuer is refused, as at sign-in.
	orgIssuer = func() string { return org.URL + "/oauth2/default" }
	p2, _ := New(Config{Preset: "okta", Issuer: org.URL + "/oauth2/default", ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: now})
	if _, err := p2.IDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL, u))); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("org discovery naming another issuer: err = %v", err)
	}
}
