package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/answerbody"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// oidcEnv is authEnv with an OIDC IdP (BYWARD_IDP=idpName) instead of Entra; the gate is left empty
// and allowed.
func oidcEnv(t *testing.T, idpName, issuer, clientID, secret string, extra ...string) []string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "oidc-secret")
	if err := os.WriteFile(file, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	env := slices.DeleteFunc(authEnv(t), func(kv string) bool { return strings.HasPrefix(kv, "BYWARD_ENTRA_") })
	return append(env, append([]string{"BYWARD_IDP=" + idpName, "BYWARD_OIDC_ISSUER=" + issuer, "BYWARD_OIDC_CLIENT_ID=" + clientID,
		"BYWARD_OIDC_CLIENT_SECRET_FILE=" + file, "BYWARD_GATE_ALLOW_EMPTY=true"}, extra...)...)
}

// loadOIDC loads a development-mode configuration for an OIDC IdP (a fake serves http on loopback).
func loadOIDC(t *testing.T, idpName, issuer, clientID string, extra ...string) *config.Config {
	t.Helper()
	cfg, _, err := config.Load([]string{"--dev"}, append(oidcEnv(t, idpName, issuer, clientID, "s3cret", extra...),
		"BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The wiring end to end with a generic OIDC IdP: the static client signs a user in through
// /callback/oidc and gets a code, and the IdP calls are labelled oidc.
func TestTheWiredServerSignsInThroughAnOIDCIdP(t *testing.T) {
	const public = "https://mcp.example.com"
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/oidc"}}
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app))
	// The fake serves http on loopback, which only development mode accepts for an issuer.
	cfg := loadOIDC(t, "oidc", fake.Issuer(), app.ID, "BYWARD_OIDC_SCOPES=groups")
	var logs logsink.Buffer
	srv, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(srv.Public.Handler)
	t.Cleanup(h.Close)
	b := newTestBrowser(t, h.URL, public)
	send := b.send
	q := authorizeQuery(url.Values{"redirect_uri": {"http://127.0.0.1:5555/callback"}})
	page := send(http.MethodGet, "/authorize?"+q.Encode(), nil, nil)
	body := answerbody.Read(t, page)
	host := strings.TrimPrefix(fake.Issuer(), "http://")
	// The technical details list the scopes asked of the IdP, the extra one included.
	if page.StatusCode != http.StatusOK || !strings.Contains(body, "sign in with "+host+" next") || !strings.Contains(body, "<code>groups</code>") {
		t.Fatalf("consent page: %d, want it to name the IdP by its issuer's host %s", page.StatusCode, host)
	}
	allow := b.allow(page, body)
	idpRes, err := fake.HTTPClient().Get(allow.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = idpRes.Body.Close()
	cb, _ := url.Parse(idpRes.Header.Get("Location"))
	if cb.Path != "/callback/oidc" {
		t.Fatalf("the IdP returned to %s, want /callback/oidc", cb.Path)
	}
	back := send(http.MethodGet, cb.Path+"?"+cb.RawQuery, nil, allow.Cookies())
	if back.StatusCode != http.StatusFound || !strings.Contains(back.Header.Get("Location"), "code=") {
		t.Fatalf("callback: %d to %q", back.StatusCode, back.Header.Get("Location"))
	}
	if m := internalMetrics(t, srv.Internal.Handler); !strings.Contains(m, `idp="oidc"`) || strings.Contains(m, `idp="entra"`) {
		t.Fatalf("IdP metrics not labelled oidc:\n%s", m)
	}
	// Startup tells the operator the redirect URI to register at the IdP, and nothing secret.
	if l := logs.String(); !strings.Contains(l, "register this redirect URI with the IdP app: https://mcp.example.com/callback/oidc") || strings.Contains(l, "s3cret") {
		t.Fatalf("startup log lacks the redirect URI or holds the secret:\n%s", l)
	}
}

// With Google, the gate refuses a user outside its hosted domains, whether it lists one domain
// (which Google also gets as the hd hint) or two: a 403 page, an access_denied event naming
// hosted_domain, a callback the IdP metrics count as a success, and no ERROR line (#1022). A user of
// a listed domain signs in.
func TestGoogleRefusesAUserOutsideTheHostedDomainsAtTheGate(t *testing.T) {
	const public = "https://mcp.example.com"
	for name, domains := range map[string]string{"one domain": "contoso.example", "two domains": "contoso.example,fabrikam.example"} {
		for user, hd := range map[string]string{"another Workspace": "other.example", "a consumer account": "", "a listed domain": "contoso.example"} {
			t.Run(name+"/"+user, func(t *testing.T) {
				app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/google"}}
				fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app), fakeidp.WithUser(fakeidp.User{Email: "alex@example.com", EmailVerified: true, HostedDomain: hd}))
				cfg := loadOIDC(t, "google", fake.Issuer(), app.ID, "BYWARD_GATE_HOSTED_DOMAINS="+domains)
				var logs logsink.Buffer
				srv, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
				if err != nil {
					t.Fatal(err)
				}
				h := httptest.NewServer(srv.Public.Handler)
				t.Cleanup(h.Close)
				back := newTestBrowser(t, h.URL, public).callback(fake, nil)
				denied := auditRecords(t, logs.String(), audit.AccessDenied)
				if hd == "contoso.example" {
					if back.StatusCode != http.StatusFound || !strings.Contains(back.Header.Get("Location"), "code=") || len(denied) != 0 {
						t.Fatalf("a listed domain: %d to %q and %d access_denied events, want a redirect with the code", back.StatusCode, back.Header.Get("Location"), len(denied))
					}
					return
				}
				if back.StatusCode != http.StatusForbidden {
					t.Errorf("callback: %d, want the gate's 403", back.StatusCode)
				}
				if len(denied) != 1 || denied[0]["reason"] != "hosted_domain" {
					t.Errorf("access_denied events %v, want one naming hosted_domain", denied)
				}
				if strings.Contains(logs.String(), `"level":"ERROR"`) {
					t.Errorf("an ERROR line for a gate refusal:\n%s", logs.String())
				}
				if m := internalMetrics(t, srv.Internal.Handler); !strings.Contains(m, `operation="callback",outcome="success"`) || strings.Contains(m, `outcome="rejected"`) {
					t.Errorf("the IdP callback is not counted as a success:\n%s", m)
				}
			})
		}
	}
}

// With Google, the gate reads hd again in the ID token of every refresh. A user whose token still names
// the hosted domain stays signed in; one whose token names another, or none, is refused, the grant is
// revoked, and the audit has access_denied with hosted_domain and the grant's ID right after a login
// the same gate let in: how an IdP that left hd out of its refreshed tokens would show (#1297).
func TestGoogleHostedDomainsAreCheckedAgainAtARefresh(t *testing.T) {
	const public = "https://mcp.example.com"
	for name, tc := range map[string]struct {
		hd   string // in the refreshed ID token
		stay bool
	}{
		"the same hosted domain": {"contoso.example", true},
		"another hosted domain":  {"other.example", false},
		"no hosted domain":       {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/google"}}
			user := fakeidp.User{Subject: "alex-sub", Email: "alex@contoso.example", EmailVerified: true, HostedDomain: "contoso.example"}
			s := &oidcSession{fake: fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app), fakeidp.WithUser(user))}
			s.cfg = loadOIDC(t, "google", s.fake.Issuer(), app.ID, "BYWARD_GATE_HOSTED_DOMAINS=contoso.example",
				"BYWARD_OIDC_SCOPES=offline_access") // the fake gives a refresh token for it; Google goes by access_type=offline
			var logs logsink.Buffer
			var err error
			if s.srv, err = New(context.Background(), s.cfg, slog.New(slog.NewJSONHandler(&logs, nil))); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.srv.closeStore() })
			s.h = httptest.NewServer(s.srv.Public.Handler)
			t.Cleanup(s.h.Close)
			s.b = newTestBrowser(t, s.h.URL, public)
			done, _ := url.Parse(s.b.signIn(s.fake, url.Values{"scope": {"mcp offline_access"}}).Header.Get("Location"))
			s.tokens(t, url.Values{"grant_type": {"authorization_code"}, "code": {done.Query().Get("code")}, "client_id": {"test-app"},
				"redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}})

			user = s.fake.User() // with the OID the fake gave it, by which it reissues the current claims
			user.HostedDomain = tc.hd
			s.fake.Set(fakeidp.WithUser(user))
			if tc.stay {
				s.refresh(t)
				if denied := auditRecords(t, logs.String(), audit.AccessDenied); len(denied) != 0 {
					t.Errorf("access_denied events %v, want none", denied)
				}
				return
			}
			res := s.b.send(http.MethodPost, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.renewal}, "client_id": {"test-app"}}, nil)
			var body struct{ Error string }
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil || res.StatusCode != http.StatusBadRequest || body.Error != "invalid_grant" {
				t.Errorf("refresh: %d %q (%v), want 400 invalid_grant", res.StatusCode, body.Error, err)
			}
			login := auditRecords(t, logs.String(), audit.Login)
			if len(login) != 1 || login[0]["outcome"] != "success" || login[0]["grant_id"] == nil {
				t.Fatalf("login events %v, want one success with its grant_id", login)
			}
			denied := auditRecords(t, logs.String(), audit.AccessDenied)
			if len(denied) != 1 || denied[0]["reason"] != "hosted_domain" || denied[0]["user_key"] != "alex-sub" || denied[0]["idp"] != "google" || denied[0]["grant_id"] != login[0]["grant_id"] {
				t.Errorf("access_denied events %v, want one naming hosted_domain, the user, google and the login's grant", denied)
			}
			revoked := auditRecords(t, logs.String(), audit.GrantRevoked)
			if len(revoked) != 1 || revoked[0]["grant_id"] != login[0]["grant_id"] || revoked[0]["reason"] != "the access gate refused the user on refresh; grant revoked" {
				t.Errorf("grant_revoked events %v, want the login's grant, refused by the gate", revoked)
			}
		})
	}
}

// Outside development mode an http issuer refuses to start, naming the settings family.
func TestAnHTTPIssuerNeedsDevelopmentMode(t *testing.T) {
	cfg, _, err := config.Load(nil, append(oidcEnv(t, "oidc", "http://127.0.0.1:9000", "c", "s3cret"),
		"BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), cfg, discard); err == nil || !strings.Contains(err.Error(), "BYWARD_OIDC_*") || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("New with an http issuer outside development mode: %v", err)
	}
}

// The adapter follows config's decision, not --dev itself: with development mode on but no
// loopback-issuer relaxation recorded, an http issuer is still refused, so the adapter is never
// relaxed without the startup log saying so (security invariant 12, #355).
func TestTheIdPAdapterIsRelaxedOnlyByTheRecordedRelaxation(t *testing.T) {
	ip, err := newIdentityProvider(oidcConfig("oidc", func(c *config.Config) {
		c.OIDCIssuer, c.Dev, c.OIDCLoopbackHTTP = "http://127.0.0.1:9000", true, false
	}), nil)
	if err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("an http issuer without the recorded relaxation: %v, %v; want it refused", ip, err)
	}
}

// With an OIDC IdP the upstream's assertion is still byward's own: iss is byward's issuer, never
// the IdP's, sub is the IdP's subject claim as the user key, and the opted-in claims come from the
// IdP's ID token (ADR-0016 §1).
func TestAnOIDCUsersAssertionIsByWardsWithTheIdPsSubject(t *testing.T) {
	user := fakeidp.User{Subject: "248289761001", Name: "Jane", Groups: []string{"mcp-users"}}
	c := oidcAssertion(t, user, "BYWARD_ASSERTION_CLAIMS=groups,name")
	if c["iss"] != "https://mcp.example.com" || c["sub"] != user.Subject || c["client_id"] != "test-app" || c["name"] != "Jane" || !reflect.DeepEqual(c["groups"], []any{"mcp-users"}) {
		t.Fatalf("assertion claims %v", c)
	}
}

// An OIDC IdP's email is asserted only when its email_verified is true, unless the operator opted
// in to unverified emails; email_verified says which (ADR-0016, 2026-11-07 amendment).
func TestAnOIDCUsersEmailIsAssertedOnlyWhenVerifiedOrTheOperatorOptedIn(t *testing.T) {
	const email = "jane@example.com"
	for _, tc := range []struct {
		name             string
		verified, absent bool // the user's email_verified; absent: the IdP sends no such claim
		optIn            bool // BYWARD_ASSERTION_UNVERIFIED_EMAIL
		wantEmail        any  // nil: left out
		wantVerified     any  // email_verified; nil: left out
	}{
		{name: "verified", verified: true, wantEmail: email, wantVerified: true},
		{name: "unverified is left out"},
		{name: "no email_verified claim is left out", verified: true, absent: true},
		{name: "unverified with the opt-in", optIn: true, wantEmail: email, wantVerified: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := []string{"BYWARD_ASSERTION_CLAIMS=email"}
			if tc.optIn {
				settings = append(settings, "BYWARD_ASSERTION_UNVERIFIED_EMAIL=true")
			}
			s := signInOIDC(t, []fakeidp.Option{fakeidp.WithUser(fakeidp.User{Subject: "u1", Email: email, EmailVerified: tc.verified}),
				fakeidp.WithoutEmailVerified(tc.absent)}, settings...)
			if c := s.assertion(t); c["email"] != tc.wantEmail || c["email_verified"] != tc.wantVerified {
				t.Fatalf("email %v, email_verified %v; want %v, %v", c["email"], c["email_verified"], tc.wantEmail, tc.wantVerified)
			}
		})
	}
}

// Every refresh decides again from the IdP's new ID token: an email verified at sign-in and
// unverified now is no longer asserted as verified.
func TestARefreshAssertsTheEmailAsTheIdPVerifiesItNow(t *testing.T) {
	const email = "jane@example.com"
	for _, tc := range []struct {
		name         string
		optIn        bool
		wantEmail    any
		wantVerified any
	}{
		{"left out", false, nil, nil},
		{"unverified with the opt-in", true, email, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := []string{"BYWARD_ASSERTION_CLAIMS=email"}
			if tc.optIn {
				settings = append(settings, "BYWARD_ASSERTION_UNVERIFIED_EMAIL=true")
			}
			// The same OID: the fake reissues a user's current claims only to that user.
			user := fakeidp.User{Subject: "u1", OID: fakeidp.NewGUID(), Email: email, EmailVerified: true}
			s := signInOIDC(t, []fakeidp.Option{fakeidp.WithUser(user)}, settings...)
			if c := s.assertion(t); c["email"] != email || c["email_verified"] != true {
				t.Fatalf("at sign-in: email %v, email_verified %v; want %s, true", c["email"], c["email_verified"], email)
			}
			user.EmailVerified = false
			s.fake.Set(fakeidp.WithUser(user))
			s.refresh(t)
			if c := s.assertion(t); c["email"] != tc.wantEmail || c["email_verified"] != tc.wantVerified {
				t.Fatalf("after refresh: email %v, email_verified %v; want %v, %v", c["email"], c["email_verified"], tc.wantEmail, tc.wantVerified)
			}
		})
	}
}

// oidcSession is a client signed in through a generic OIDC IdP: its tokens, the proxy and the
// upstream behind it.
type oidcSession struct {
	fake            *fakeidp.IdP
	cfg             *config.Config
	srv             *Servers
	h               *httptest.Server
	b               *testBrowser
	up              *fakeupstream.Server
	access, renewal string // the access and refresh tokens
}

// oidcAssertion signs user in through a generic OIDC IdP with the settings given, makes one MCP
// request, and returns the claims of the verified assertion the upstream got.
func oidcAssertion(t *testing.T, user fakeidp.User, settings ...string) map[string]any {
	t.Helper()
	return signInOIDC(t, []fakeidp.Option{fakeidp.WithUser(user)}, settings...).assertion(t)
}

// signInOIDC wires the proxy to a fake generic OIDC IdP set up by idp, with the settings given, and
// signs a client in for mcp and offline_access.
func signInOIDC(t *testing.T, idp []fakeidp.Option, settings ...string) *oidcSession {
	t.Helper()
	const public = "https://mcp.example.com"
	s := &oidcSession{up: fakeupstream.New()}
	t.Cleanup(s.up.Close)
	app := fakeidp.Client{ID: fakeidp.NewGUID(), Secrets: []string{"s3cret"}, RedirectURIs: []string{public + "/callback/oidc"}}
	s.fake = fakeidp.New(t, fakeidp.Generic, append([]fakeidp.Option{fakeidp.WithClient(app)}, idp...)...)
	var err error
	if s.cfg, _, err = config.Load([]string{"--dev"}, append(oidcEnv(t, "oidc", s.fake.Issuer(), app.ID, "s3cret", settings...),
		"BYWARD_PUBLIC_URL="+public+"/mcp", "BYWARD_UPSTREAM_URL="+s.up.URL+"/mcp"), os.ReadFile); err != nil {
		t.Fatal(err)
	}
	if s.srv, err = New(context.Background(), s.cfg, discard); err != nil {
		t.Fatal(err)
	}
	s.h = httptest.NewServer(s.srv.Public.Handler)
	t.Cleanup(s.h.Close)
	s.b = newTestBrowser(t, s.h.URL, public)
	back := s.b.signIn(s.fake, url.Values{"scope": {"mcp offline_access"}})
	done, _ := url.Parse(back.Header.Get("Location"))
	s.tokens(t, url.Values{"grant_type": {"authorization_code"}, "code": {done.Query().Get("code")}, "client_id": {"test-app"},
		"redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}})
	return s
}

// tokens posts form to /token and keeps the tokens it answers with.
func (s *oidcSession) tokens(t *testing.T, form url.Values) {
	t.Helper()
	res := s.b.send(http.MethodPost, "/token", form, nil)
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil || body.AccessToken == "" {
		t.Fatalf("token: %d %v", res.StatusCode, err)
	}
	s.access, s.renewal = body.AccessToken, body.RefreshToken
}

// refresh redeems the session's refresh token for new tokens.
func (s *oidcSession) refresh(t *testing.T) {
	t.Helper()
	if s.renewal == "" {
		t.Fatal("no refresh token")
	}
	s.tokens(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.renewal}, "client_id": {"test-app"}})
}

// assertion makes one MCP request with the session's access token and returns the claims of the
// verified assertion the upstream got.
func (s *oidcSession) assertion(t *testing.T) map[string]any {
	t.Helper()
	raw := mcpAssertion(t, s.h.URL, "mcp.example.com", s.up, s.access)
	return verified(t, jwks(t, s.srv.Public.Handler, "mcp.example.com"), raw, s.cfg.Resources[0].Upstream.URL.String())
}

// A stdio process for an OIDC user runs under byward's issuer with the IdP's subject, as an Entra
// user's does (ADR-0016 §6).
func TestAStdioProcessForAnOIDCUserHasByWardsIssuer(t *testing.T) {
	cfg := loadOIDC(t, "keycloak", "http://127.0.0.1:9/realms/acme", "c")
	var got stdio.Identity
	var ok bool
	h := resource.Guard(resource.Metadata{Resource: cfg.PublicURL}, oneSubject("f:2a5e-kc-sub"), nil,
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got, ok = stdioIdentity(cfg)(r) }))
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Header.Set("Authorization", "Bearer t")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !ok || got.Subject != "f:2a5e-kc-sub" || got.Issuer != "https://mcp.example.com" {
		t.Fatalf("stdio identity %+v, %v", got, ok)
	}
}

// oneSubject admits every token as the same subject.
type oneSubject string

func (s oneSubject) Validate(context.Context, string) (resource.Identity, error) {
	return resource.Identity{Subject: string(s)}, nil
}

// The roles and groups claims the operator names reach both the access gate and the identity
// assertion through the wired server; with the settings unset, the top-level roles claim does (#286).
// The defaults are pinned per preset in config and the gate, and in the adapter.
func TestTheRolesAndGroupsClaimsReachTheGateAndTheAssertion(t *testing.T) {
	const nsRoles, nsGroups = "https://byward.dev/roles", "https://byward.dev/groups"
	asserted := "BYWARD_ASSERTION_CLAIMS=roles,groups"
	for name, tc := range map[string]struct {
		claims   map[string]any
		settings []string
		key      string // the asserted claim that must be [mcp]
	}{
		"roles by default, the top-level claim": {map[string]any{"roles": []string{"mcp"}, nsRoles: []string{"other"}},
			[]string{"BYWARD_GATE_ROLES=mcp", asserted}, "roles"},
		"a named roles claim": {map[string]any{"roles": []string{"other"}, nsRoles: []string{"mcp"}},
			[]string{"BYWARD_OIDC_ROLES_CLAIM=" + nsRoles, "BYWARD_GATE_ROLES=mcp", asserted}, "roles"},
		"a named groups claim": {map[string]any{"groups": []string{"other"}, nsGroups: []string{"mcp"}},
			[]string{"BYWARD_OIDC_GROUPS_CLAIM=" + nsGroups, "BYWARD_GATE_GROUPS=mcp", asserted}, "groups"},
	} {
		t.Run(name, func(t *testing.T) {
			got := oidcAssertion(t, fakeidp.User{Claims: tc.claims}, tc.settings...)
			if v, _ := got[tc.key].([]any); len(v) != 1 || v[0] != "mcp" {
				t.Fatalf("asserted %s %v, want [mcp]", tc.key, got[tc.key])
			}
		})
	}
}
