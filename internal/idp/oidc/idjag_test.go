package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/testutil/closedport"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// broker is the audience an ID-JAG must name: the broker's issuer.
const broker = "https://byward.example"

// idjagClaims are a valid ID-JAG's claims from issuer for the user.
func idjagClaims(issuer string, u fakeidp.User) map[string]any {
	return map[string]any{"iss": issuer, "sub": u.Subject, "aud": broker, "client_id": "mcp-client",
		"jti": "jti-1", "iat": now().Unix(), "exp": now().Unix() + 300, "groups": []string{"g1"}}
}

// with is claims c with k set to v, or removed when v is nil.
func with(c map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for kk, vv := range c {
		out[kk] = vv
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

// An ID-JAG of the configured issuer, typed oauth-id-jag+jwt and signed with its keys, gives the
// user it names, as an ID token would (ADR-0034 §2, §5), and what the broker judges: jti,
// client_id, resource, scope and exp. aud may be a one-element array; exp may be up to an hour
// ahead and iat up to the leeway ahead.
func TestAnIDJAGOfTheIssuerGivesItsUser(t *testing.T) {
	e := newEnv(t, Config{GroupsClaim: "groups"})
	u := e.fake.User()
	good := idjagClaims(e.fake.Issuer(), u)
	exp := now().Add(5 * time.Minute)
	for name, tc := range map[string]struct {
		claims    map[string]any
		resources []string
		scope     string
		exp       time.Time
	}{
		"the least it needs":        {claims: good, exp: exp},
		"aud as a one-element list": {claims: with(good, "aud", []string{broker}), exp: exp},
		"one resource":              {claims: with(good, "resource", broker+"/mcp"), resources: []string{broker + "/mcp"}, exp: exp},
		"two resources":             {claims: with(good, "resource", []string{broker + "/a", broker + "/b"}), resources: []string{broker + "/a", broker + "/b"}, exp: exp},
		"a scope":                   {claims: with(good, "scope", "mcp:tools"), scope: "mcp:tools", exp: exp},
		"exp an hour ahead":         {claims: with(good, "exp", now().Add(time.Hour+idp.Leeway).Unix()), exp: now().Add(time.Hour + idp.Leeway)},
		"no iat":                    {claims: with(good, "iat", nil), exp: exp},
		"iat within the leeway":     {claims: with(good, "iat", now().Add(idp.Leeway).Unix()), exp: exp},
		"an aud_tenant, ignored":    {claims: with(good, "aud_tenant", "tenant-1"), exp: exp},
		"a null tenant, as absent":  {claims: with(good, "tenant", json.RawMessage("null")), exp: exp},
	} {
		t.Run(name, func(t *testing.T) {
			id, j, err := e.p.VerifyIDJAG(context.Background(), e.fake.MintWithHeader("RS256", TypIDJAG, tc.claims), broker)
			if err != nil {
				t.Fatal(err)
			}
			if id.Subject != u.Subject || id.Issuer != e.fake.Issuer() || !slices.Equal(id.Groups, []string{"g1"}) {
				t.Errorf("identity = %+v", id)
			}
			want := idp.IDJAG{Issuer: e.fake.Issuer(), ID: "jti-1", ClientID: "mcp-client", Resources: tc.resources, Scope: tc.scope, Expiry: tc.exp}
			if j.Issuer != want.Issuer || j.ID != want.ID || j.ClientID != want.ClientID || !slices.Equal(j.Resources, want.Resources) || j.Scope != want.Scope || !j.Expiry.Equal(want.Expiry) {
				t.Errorf("ID-JAG = %+v, want %+v", j, want)
			}
		})
	}
}

func TestAnIDJAGKeyFetchUsesConfiguredClient(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClock(now), fakeidp.WithTLS())
	p, err := New(Config{Preset: "okta", Issuer: fake.Issuer() + "/oauth2/default", ClientID: "c", RedirectURL: redirect,
		HTTPClient: fake.HTTPClient(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	u := fake.User()
	id, _, err := p.VerifyIDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(fake.Issuer(), u)), broker)
	if err != nil || id.Subject != u.Subject || id.Issuer != fake.Issuer() {
		t.Fatalf("ID-JAG: identity %+v, error %v", id, err)
	}
}

// Every ID-JAG the adapter cannot vouch for is refused as Fatal: another typ (an ID token, a plain
// JWT, the typ in another case), another issuer, another key's signature, HMAC, no subject, an
// audience other than the broker only, a time claim out of bounds, no jti or client_id, a binding
// (cnf) or authorization_details it cannot honour, a tenant it cannot check, a scope that is not a
// string, and a resource claim that is not URLs (ADR-0034 §2-§4).
func TestAnIDJAGTheAdapterCannotVouchForIsRefused(t *testing.T) {
	e := newEnv(t, Config{})
	u := e.fake.User()
	good := idjagClaims(e.fake.Issuer(), u)
	mint := func(k string, v any) string { return e.fake.MintWithHeader("RS256", TypIDJAG, with(good, k, v)) }
	other := fakeidp.New(t, fakeidp.Generic)
	for name, raw := range map[string]string{
		"no typ":                  e.fake.MintWithHeader("RS256", "", good),
		"an ID token's typ":       e.fake.MintWithHeader("RS256", "JWT", good),
		"the typ in upper case":   e.fake.MintWithHeader("RS256", strings.ToUpper(TypIDJAG), good),
		"another issuer":          mint("iss", "https://other.example"),
		"no issuer":               mint("iss", nil),
		"another key's signature": other.MintWithHeader("RS256", TypIDJAG, good),
		"no subject":              mint("sub", nil),
		"a subject no user key":   mint("sub", " alice"),
		"not a JWT":               "not-a-jwt",
		"HMAC":                    hs256(t, TypIDJAG, good),
		"another audience":        mint("aud", "https://other.example"),
		"a second audience":       mint("aud", []string{broker, "https://other.example"}),
		"no audience":             mint("aud", nil),
		"no exp":                  mint("exp", nil),
		"expired":                 mint("exp", now().Add(-idp.Leeway).Unix()),
		"exp over an hour ahead":  mint("exp", now().Add(time.Hour+idp.Leeway+time.Second).Unix()),
		"iat in the future":       mint("iat", now().Add(idp.Leeway+time.Second).Unix()),
		"nbf in the future":       mint("nbf", now().Add(idp.Leeway+time.Second).Unix()),
		"no jti":                  mint("jti", nil),
		"a jti too long":          mint("jti", strings.Repeat("j", idp.MaxJTILen+1)),
		"no client_id":            mint("client_id", nil),
		"cnf":                     mint("cnf", map[string]any{"jkt": "thumbprint"}),
		"authorization_details":   mint("authorization_details", []map[string]any{{"type": "x"}}),
		"a tenant":                mint("tenant", "tenant-1"),
		"an empty tenant":         mint("tenant", ""),
		"a tenant not a string":   mint("tenant", 7),
		"an empty resource":       mint("resource", ""),
		"an empty resource list":  mint("resource", []string{}),
		"a resource not a string": mint("resource", []any{broker, 7}),
		"a resource object":       mint("resource", map[string]any{"url": broker}),
		"a scope list":            mint("scope", []string{"mcp"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := e.p.VerifyIDJAG(context.Background(), raw, broker)
			if err == nil || idp.ClassOf(err) != idp.Fatal {
				t.Fatalf("err = %v, want a Fatal refusal", err)
			}
		})
	}
}

// The refusal of a tenant claim, which the broker logs, tells the operator what the issuer must be
// and never the claim's value (ADR-0034 §2).
func TestAnIDJAGRefusedForItsTenantSaysWhatTheIssuerMustBe(t *testing.T) {
	e := newEnv(t, Config{})
	claims := with(idjagClaims(e.fake.Issuer(), e.fake.User()), "tenant", "tenant-1")
	_, _, err := e.p.VerifyIDJAG(context.Background(), e.fake.MintWithHeader("RS256", TypIDJAG, claims), broker)
	if err == nil || !strings.Contains(err.Error(), "the issuer must belong to one organization") || strings.Contains(err.Error(), "tenant-1") {
		t.Fatalf("err = %v, want one that names the issuer's rule and not the tenant", err)
	}
}

// An ID-JAG names its user by sub (ADR-0034 §3, §8): without one it is refused even where the
// adapter reads the user from another claim, which config refuses beside BYWARD_ID_JAG.
func TestAnIDJAGWithoutSubIsRefusedWhateverTheSubjectClaim(t *testing.T) {
	e := newEnv(t, Config{SubjectClaim: "email"})
	claims := with(with(idjagClaims(e.fake.Issuer(), e.fake.User()), "sub", nil), "email", "user@example.com")
	if _, _, err := e.p.VerifyIDJAG(context.Background(), e.fake.MintWithHeader("RS256", TypIDJAG, claims), broker); err == nil || idp.ClassOf(err) != idp.Fatal {
		t.Fatalf("err = %v, want a Fatal refusal", err)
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
	if _, _, err := p.VerifyIDJAG(context.Background(), "a.b.c", broker); err == nil || idp.ClassOf(err) != idp.Unavailable {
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
	clock := fakeclock.New(now())
	p, err := New(Config{Preset: "okta", Issuer: org.URL + "/oauth2/default", ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	p.fetch.Backoff = 0
	logs := &logsink.Buffer{}
	p.LogFailedKeyReloads(slog.New(slog.NewJSONHandler(logs, nil)))
	if p.IDJAGIssuer() != org.URL {
		t.Fatalf("IDJAGIssuer() = %s, want the origin %s", p.IDJAGIssuer(), org.URL)
	}
	u := fake.User()
	id, _, err := p.VerifyIDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL, u)), broker)
	if err != nil || id.Subject != u.Subject || id.Issuer != org.URL {
		t.Fatalf("org server's ID-JAG: %+v, %v", id, err)
	}
	if _, _, err := p.VerifyIDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL+"/oauth2/default", u)), broker); idp.ClassOf(err) != idp.Fatal || err == nil {
		t.Fatalf("custom server's ID-JAG: err = %v, want Fatal", err)
	}
	// The origin's keys are a set of their own, whose failed reload is logged as the issuer's is (#1300).
	fake.Set(fakeidp.WithJWKSUnavailable(true))
	clock.Advance(idp.JWKSReloadAge)
	_, _, _ = p.VerifyIDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL, u)), broker)
	logged(t, logs, "reloading the IdP's signing keys failed")
	// A discovery document at the origin that names another issuer is refused, as at sign-in.
	orgIssuer = func() string { return org.URL + "/oauth2/default" }
	p2, _ := New(Config{Preset: "okta", Issuer: org.URL + "/oauth2/default", ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: now})
	if _, _, err := p2.VerifyIDJAG(context.Background(), fake.MintWithHeader("RS256", TypIDJAG, idjagClaims(org.URL, u)), broker); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("org discovery naming another issuer: err = %v", err)
	}
}

// Doctor's ID-JAG issuer check (ADR-0034 §2) passes when the issuer's discovery names it and its key
// set has a signing key, and fails, naming which issuer, when discovery, the keys or the key set fail.
// With okta, the issuer is the org authorization server, the origin of the configured one.
func TestDoctorChecksTheIDJAGIssuerAndItsKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		okta     bool
		gone     bool // the configured issuer does not answer
		client   bool
		issuer   func(origin string) string // what the origin's discovery names
		keys     string                     // the origin's key set; "" serves none (404)
		want     doctor.Status
		msg, fix string
		notFix   string // what the fix must not say
	}{
		"the configured issuer":      {want: doctor.Pass, msg: "from the configured issuer: its discovery matches and its key set has 1 signing key(s)"},
		"the configured issuer gone": {gone: true, want: doctor.Fail, msg: "from the configured issuer, whose discovery failed", fix: "reaches the IdP", notFix: "Okta"},
		"okta's org server":          {okta: true, issuer: func(o string) string { return o }, keys: "fake", want: doctor.Pass, msg: "from the org authorization server, the origin of BYWARD_OIDC_ISSUER: its discovery matches"},
		"okta's org server misnamed": {okta: true, issuer: func(o string) string { return o + "/oauth2/default" }, keys: "fake", want: doctor.Fail, msg: "whose discovery failed", fix: "Okta custom domain"},
		"keys out of reach":          {okta: true, issuer: func(o string) string { return o }, want: doctor.Fail, msg: "cannot fetch the signing keys of the org authorization server"},
		"no signing key":             {okta: true, issuer: func(o string) string { return o }, keys: `{"keys":[]}`, want: doctor.Fail, msg: "has no signing key"},
		"not a key set":              {okta: true, issuer: func(o string) string { return o }, keys: `{"keys":7}`, want: doctor.Fail, msg: "is not a JWK Set: idp: JWKS:"},
		"an IdP only the configured client reaches": {client: true, want: doctor.Pass,
			msg: "from the configured issuer: its discovery matches and its key set has 1 signing key(s)"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeOpts := []fakeidp.Option{fakeidp.WithClock(now)}
			if tc.client {
				fakeOpts = append(fakeOpts, fakeidp.WithTLS())
			}
			fake := fakeidp.New(t, fakeidp.Generic, fakeOpts...)
			issuer := fake.Issuer()
			if tc.gone {
				issuer = "http://" + closedport.Addr(t)
			}
			if tc.okta {
				var org *httptest.Server
				org = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.URL.Path == "/.well-known/openid-configuration":
						_ = json.NewEncoder(w).Encode(map[string]string{"issuer": tc.issuer(org.URL), "authorization_endpoint": org.URL + "/authorize",
							"token_endpoint": org.URL + "/token", "jwks_uri": org.URL + "/keys"})
					case r.URL.Path == "/keys" && tc.keys == "fake":
						res, err := http.Get(fake.Issuer() + "/keys")
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadGateway)
							return
						}
						defer func() { _ = res.Body.Close() }()
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.Copy(w, res.Body)
					case r.URL.Path == "/keys" && tc.keys != "":
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, tc.keys)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(org.Close)
				issuer = org.URL + "/oauth2/default"
			}
			preset := ""
			if tc.okta {
				preset = "okta"
			}
			cfg := Config{Preset: preset, Issuer: issuer, ClientID: "c", RedirectURL: redirect, AllowLoopbackHTTP: true, Now: now}
			if tc.client {
				cfg.HTTPClient = fake.HTTPClient()
			}
			p, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			p.fetch.Backoff = 0
			r := p.DiagnoseIDJAG(context.Background())
			if r.Name != doctor.CheckIDJAGIssuer.Name() || r.Status != tc.want || !strings.Contains(r.Message, tc.msg) || !strings.Contains(r.Fix, tc.fix) {
				t.Fatalf("%v %q (fix %q), want %v containing %q (fix %q)", r.Status, r.Message, r.Fix, tc.want, tc.msg, tc.fix)
			}
			if (tc.want == doctor.Fail) == (r.Fix == "") {
				t.Fatalf("%v with fix %q: a failure has a fix, a pass none", r.Status, r.Fix)
			}
			if tc.notFix != "" && strings.Contains(r.Fix, tc.notFix) {
				t.Fatalf("fix %q names %q", r.Fix, tc.notFix)
			}
		})
	}
}
