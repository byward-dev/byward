package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/byward-dev/byward/internal/assertion"
	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/assertionkey"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// asserting is the proxy, wired as in production, in front of a fake HTTP upstream.
type asserting struct {
	cfg      *config.Config
	public   http.Handler
	internal http.Handler
	up       *fakeupstream.Server
	sealer   *token.Sealer
	logs     *bytes.Buffer // everything the proxy logged
}

func newAsserting(t *testing.T, extra ...string) asserting {
	t.Helper()
	return newAssertingLogged(t, "text", extra...)
}

// newAssertingLogged is newAsserting with the proxy's logs in format, json or text.
func newAssertingLogged(t *testing.T, format string, extra ...string) asserting {
	t.Helper()
	up := fakeupstream.New()
	t.Cleanup(up.Close)
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_URL="+up.URL+"/mcp", "BYWARD_INTERNAL_LISTEN=127.0.0.1:0")
	cfg, _, err := config.Load(nil, append(env, extra...), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	s, err := New(context.Background(), cfg, logging.New(&logs, format)) // the proxy's logger, with its key allowlist
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	sealer := proxySealer(t, cfg)
	return asserting{cfg: cfg, public: s.Public.Handler, internal: s.Internal.Handler, up: up, sealer: sealer, logs: &logs}
}

// call sends an MCP request with a proxy token for c and returns the request the upstream got.
func (a asserting) call(t *testing.T, c token.Claims, header http.Header) fakeupstream.Request {
	t.Helper()
	rec := a.send(t, context.Background(), c, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, header)
	if rec.Code != http.StatusOK {
		t.Fatalf("MCP request: %d %s", rec.Code, rec.Body)
	}
	got, ok := a.up.Last()
	if !ok {
		t.Fatal("the upstream got no request")
	}
	return got
}

// mcpAssertion sends one MCP request to the proxy at base with the access token, as Host host
// when it is not empty, and returns the assertion the upstream got.
func mcpAssertion(t *testing.T, base, host string, up *fakeupstream.Server, access string) string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if host != "" {
		r.Host = host
	}
	r.Header = mcpHeader(access)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	got, ok := up.Last()
	if res.StatusCode != http.StatusOK || !ok {
		t.Fatalf("MCP request: %d, upstream reached %v", res.StatusCode, ok)
	}
	raw, _ := strings.CutPrefix(got.Header.Get("Authorization"), "Bearer ")
	return raw
}

// jwks fetches the JWKS from h, as an upstream's verifier does.
func jwks(t *testing.T, h http.Handler, host string) jose.JSONWebKeySet {
	t.Helper()
	return jwksAt(t, h, host, jwksPath)
}

// jwksAt fetches the JWKS document at path from h.
func jwksAt(t *testing.T, h http.Handler, host, path string) jose.JSONWebKeySet {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var set jose.JSONWebKeySet
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusOK || json.Unmarshal(body, &set) != nil || len(set.Keys) == 0 {
		t.Fatalf("JWKS at %s: %d %s", host, rec.Code, body)
	}
	return set
}

// verified checks an assertion with set the way go-sdk's and FastMCP's verifiers do: ES256, the
// kid in the JWKS, typ at+jwt, aud the upstream URL exactly as configured, not expired.
func verified(t *testing.T, set jose.JSONWebKeySet, raw, audience string) map[string]any {
	t.Helper()
	return verifiedAs(t, set, raw, audience, jose.ES256)
}

// verifiedAs is verified with alg as the one algorithm the verifier accepts.
func verifiedAs(t *testing.T, set jose.JSONWebKeySet, raw, audience string, alg jose.SignatureAlgorithm) map[string]any {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{alg})
	if err != nil {
		t.Fatalf("not a JWS: %v", err)
	}
	if typ := tok.Headers[0].ExtraHeaders["typ"]; typ != "at+jwt" {
		t.Fatalf("typ %v", typ)
	}
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatalf("kid %q is not in the JWKS", tok.Headers[0].KeyID)
	}
	var std jwt.Claims
	var all map[string]any
	if err := tok.Claims(keys[0].Key, &std, &all); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{audience}, Time: time.Now()}, 30*time.Second); err != nil {
		t.Fatalf("claims: %v", err)
	}
	return all
}

// The upstream learns who the user is from the assertion, never from the client's token
// (invariant 1, ADR-0016 §2); the JWKS that verifies it is on both listeners (§3).
func TestTheUpstreamGetsAnAssertionItCanVerifyInsteadOfTheClientsToken(t *testing.T) {
	a := newAsserting(t)
	got := a.call(t, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code", Roles: []string{"byward.user"}}, nil)
	raw, ok := strings.CutPrefix(got.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.HasPrefix(raw, token.AccessPrefix) {
		t.Fatalf("upstream Authorization %q", got.Header.Get("Authorization"))
	}
	c := verified(t, jwks(t, a.public, "mcp.example.com"), raw, a.cfg.Resources[0].Upstream.URL.String())
	if c["sub"] != "tid:oid" || c["client_id"] != "claude-code" || c["iss"] != "https://mcp.example.com" ||
		!reflect.DeepEqual(c["roles"], []any{"byward.user"}) {
		t.Fatalf("claims %v", c)
	}
	internal := jwks(t, a.internal, "127.0.0.1")
	if len(internal.Keys) != 1 || internal.Keys[0].KeyID != "k1" {
		t.Fatalf("internal JWKS %+v", internal)
	}
}

// With its own header the assertion still replaces whatever the client sent there, in any
// spelling, and the client's token still never reaches the upstream (ADR-0016 §2, §4).
func TestAClientCannotSupplyTheAssertionHeader(t *testing.T) {
	a := newAsserting(t, "BYWARD_ASSERTION_HEADER=X-Byward-Identity")
	got := a.call(t, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "c"},
		// The underscore spelling is the one only the strip removes (Set overwrites the other); the
		// relay's test has every spelling.
		http.Header{"X_byward_identity": {"Bearer forged"}, "X-Byward-Identity": {"Bearer forged"}})
	if vals := got.Header.Values("X-Byward-Identity"); len(vals) != 1 || strings.Contains(vals[0], "forged") {
		t.Fatalf("assertion header %q", vals)
	}
	if _, ok := got.Header["X_byward_identity"]; ok {
		t.Fatal("the underscore spelling reached the upstream: the strip is not wired")
	}
	if auth := got.Header.Get("Authorization"); auth != "" {
		t.Fatalf("the client's token reached the upstream: %q", auth)
	}
	raw := strings.TrimPrefix(got.Header.Get("X-Byward-Identity"), "Bearer ")
	verified(t, jwks(t, a.public, "mcp.example.com"), raw, a.cfg.Resources[0].Upstream.URL.String())
}

// Without an assertion key the proxy does not start (ADR-0016 §10), naming the setting.
func TestAnHTTPUpstreamWithoutAnAssertionKeyRefusesToStart(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ASSERTION_KEYS_DIR="+assertionkey.EmptyDir(t))
	noKey := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "BYWARD_ASSERTION_KEYS_DIR") && strings.Contains(err.Error(), "has no key files")
	}
	if _, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler)); !noKey(err) {
		t.Fatalf("err = %v", err)
	}
	if _, err := checkOffline(cfg); !noKey(err) {
		t.Fatalf("check --offline: err = %v", err)
	}
}

// A request with no identity to assert is refused and never reaches the upstream without its
// assertion (ADR-0016 §2); Mint's own refusals are the assertion package's tests.
func TestARequestWithoutAnIdentityNeverReachesTheUpstream(t *testing.T) {
	k, err := assertion.LoadKeys(assertionkey.Dir(t), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	m, err := assertion.NewMinter(k, "https://mcp.example.com", "http://u/mcp", resource.Asserted{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := withAssertion(m, slog.New(slog.DiscardHandler), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	rec := httptest.NewRecorder()
	ctx, notRun := answer.WatchNotRun(t.Context())
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil))
	if rec.Code != http.StatusInternalServerError || reached || !notRun() {
		t.Fatalf("status %d, reached the upstream: %v, marked as not run: %v", rec.Code, reached, notRun())
	}
}

// BYWARD_ASSERTION_CLAIMS selects exactly the claims the broker seals, each name its own claim;
// BYWARD_ASSERTION_UNVERIFIED_EMAIL takes effect only with email.
func TestEachAssertionClaimNameSelectsItsOwnClaim(t *testing.T) {
	for _, tc := range []struct {
		claims     string
		unverified bool
		want       resource.Asserted
	}{
		{"none", false, resource.Asserted{}},
		{"roles", false, resource.Asserted{Roles: true}},
		{"groups,email,name", false, resource.Asserted{Groups: true, Email: true, Name: true}},
		{"email", true, resource.Asserted{Email: true, UnverifiedEmail: true}},
		{"roles", true, resource.Asserted{Roles: true}}, // no email to assert unverified
	} {
		env := []string{"BYWARD_ASSERTION_CLAIMS=" + tc.claims}
		if tc.unverified {
			env = append(env, "BYWARD_ASSERTION_UNVERIFIED_EMAIL=true")
		}
		cfg := loadConfig(t, "https://mcp.example.com/mcp", env...)
		if got := brokerResources(cfg, &authParts{})[0].Assert; got != tc.want { // what the broker seals
			t.Errorf("%s, unverified %v: %+v, want %+v", tc.claims, tc.unverified, got, tc.want)
		}
	}
}

// Every start says which emails the assertion leaves out or carries unverified, naming the setting
// that changes it (ADR-0016, 2026-11-07 amendment).
func TestStartupSaysWhichEmailsTheAssertionLeavesOutOrCarriesUnverified(t *testing.T) {
	const optInSetting, claimsSetting = "BYWARD_ASSERTION_UNVERIFIED_EMAIL", "BYWARD_ASSERTION_CLAIMS"
	for _, tc := range []struct {
		name, claims string
		unverified   bool
		entra        bool
		// want is the warning's message, setting and a phrase of its fix; want "" for no warning.
		want, setting, fix string
	}{
		{name: "no email", claims: "roles", entra: true},
		{name: "an OIDC IdP leaves out unverified emails", claims: "email",
			want: "leaves out emails the IdP has not verified", setting: optInSetting, fix: "set it to true"},
		{name: "Entra asserts no email", claims: "email", entra: true,
			want: "Entra never verifies an email", setting: optInSetting, fix: "never authorize on it"},
		{name: "the opt-in carries unverified emails", claims: "email", unverified: true, entra: true,
			want: "carries emails the IdP has not verified", setting: optInSetting, fix: "never authorize on email"},
		{name: "the opt-in without email does nothing", claims: "roles", unverified: true,
			want: optInSetting + " has no effect", setting: claimsSetting, fix: "add email to it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Resources: []config.Resource{{Upstream: config.Upstream{AssertionClaims: strings.Split(tc.claims, ","), AssertionUnverifiedEmail: tc.unverified}}}}
			ws := emailWarnings(cfg, &cfg.Resources[0].Upstream, tc.entra)
			if tc.want == "" {
				if len(ws) != 0 {
					t.Fatalf("warnings %v, want none", ws)
				}
				return
			}
			if len(ws) != 1 || !strings.Contains(ws[0].Message, tc.want) || ws[0].Setting != tc.setting || !strings.Contains(ws[0].Fix, tc.fix) {
				t.Fatalf("warnings %v, want one saying %q, naming %s, with a fix about %q", ws, tc.want, tc.setting, tc.fix)
			}
		})
	}
}

// The email warning reaches the startup log for the IdP in use. (A stdio upstream gets no assertion,
// and config refuses the assertion settings with one.)
func TestTheStartupLogWarnsAboutEmailsForTheIdPInUse(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic)
	for _, tc := range []struct {
		name string
		cfg  func(t *testing.T) *config.Config
		want string
	}{
		{"Entra", func(t *testing.T) *config.Config {
			return loadConfig(t, "https://mcp.example.com/mcp", "BYWARD_ASSERTION_CLAIMS=email")
		}, "Entra never verifies an email"},
		{"an OIDC IdP", func(t *testing.T) *config.Config {
			return loadOIDC(t, "oidc", fake.Issuer(), "c", "BYWARD_ASSERTION_CLAIMS=email")
		}, "leaves out emails the IdP has not verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			s, err := New(context.Background(), tc.cfg(t), slog.New(slog.NewJSONHandler(logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.closeStore() })
			warned := strings.Contains(logs.String(), `"setting":"BYWARD_ASSERTION_UNVERIFIED_EMAIL"`)
			if !warned || !strings.Contains(logs.String(), tc.want) {
				t.Fatalf("no email warning %q in the startup log: %s", tc.want, logs)
			}
		})
	}
}

// stdioAuthConfig is authenticated mode in front of a stdio upstream, with no assertion key
// directory: a stdio upstream gets its identity at spawn, not as an assertion (ADR-0016 §6).
func stdioAuthConfig(t *testing.T, command string) *config.Config {
	t.Helper()
	cfg, _, err := config.Load([]string{"--", command}, append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp",
		"BYWARD_INTERNAL_LISTEN=127.0.0.1:0"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A stdio upstream needs no assertion key, and the proxy serves no JWKS for it.
func TestAStdioUpstreamStartsWithoutAssertionKeysAndServesNoJWKS(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	s, err := New(context.Background(), stdioAuthConfig(t, sh), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	for host, h := range map[string]http.Handler{"mcp.example.com": s.Public.Handler, "127.0.0.1": s.Internal.Handler} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://"+host+"/.well-known/jwks.json", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("JWKS on %s: %d, want 404", host, rec.Code)
		}
	}
}

// The store is opened before the upstream is built, so a failing upstream must close it again.
func TestAnUpstreamThatFailsToStartClosesTheStore(t *testing.T) {
	var st openedStore
	orig := wireStore
	t.Cleanup(func() { wireStore = orig })
	wireStore = func(ctx context.Context, cfg *config.Config, log *slog.Logger, rec *audit.Log) (openedStore, error) {
		s, err := orig(ctx, cfg, log, rec)
		st = s
		return s, err
	}
	if _, err := New(context.Background(), stdioAuthConfig(t, "byward-no-such-command"), slog.New(slog.DiscardHandler)); err == nil || !strings.HasPrefix(err.Error(), "stdio upstream (the command after --): ") {
		t.Fatalf("New = %v, want the missing command", err)
	}
	if st == nil {
		t.Fatal("the store was never opened")
	}
	if _, err := st.Grant(context.Background(), "g"); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the store still answers after New failed: %v", err)
	}
}

// A verifier that only uses OIDC discovery, as MCP Toolbox's generic auth does, finds the keys:
// <issuer>/.well-known/openid-configuration names the issuer and a jwks_uri, the JWKS there
// verifies the assertion the upstream got, and its iss is the discovered issuer (#207).
func TestAVerifierUsingDiscoveryFindsTheAssertionKeys(t *testing.T) {
	a := newAsserting(t)
	got := a.call(t, token.Claims{GrantID: "g1", Subject: "tid:oid", ClientID: "claude-code"}, nil)
	raw, _ := strings.CutPrefix(got.Header.Get("Authorization"), "Bearer ")
	rec := httptest.NewRecorder()
	a.public.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/.well-known/openid-configuration", nil))
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Issuer != "https://mcp.example.com" || doc.JWKSURI != "https://mcp.example.com/.well-known/jwks.json" {
		t.Fatalf("discovery %d: %s", rec.Code, rec.Body)
	}
	u, err := url.Parse(doc.JWKSURI)
	if err != nil {
		t.Fatal(err)
	}
	c := verified(t, jwks(t, a.public, u.Host), raw, a.cfg.Resources[0].Upstream.URL.String())
	if c["iss"] != doc.Issuer {
		t.Fatalf("iss %v, want the discovered issuer %s", c["iss"], doc.Issuer)
	}
}

// A stdio upstream gets no assertion, so the metadata advertises no keys and no algorithms.
func TestAStdioUpstreamAdvertisesNoAssertionKeys(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	s, err := New(context.Background(), stdioAuthConfig(t, sh), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.closeStore() })
	rec := httptest.NewRecorder()
	s.Public.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://mcp.example.com/.well-known/openid-configuration", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "jwks_uri") || strings.Contains(rec.Body.String(), "id_token_signing_alg_values_supported") {
		t.Fatalf("discovery %d: %s", rec.Code, rec.Body)
	}
}

// With a resources file, the assertion keys load when any resource is HTTP, wherever it stands in
// the file; only a file of stdio resources alone needs none. The keys directory is left at its
// default in the test's own data directory, where none is made, so loading them fails.
func TestAssertionKeysLoadWhenAnyResourceIsHTTP(t *testing.T) {
	const stdio = `{"name":"s","path":"/s","upstream-command":["/bin/sh"],"stdio-isolation":"off"}`
	const http = `{"name":"h","path":"/h","upstream-url":"http://u/h"}`
	for _, tc := range []struct {
		name, resources string
		load            bool
	}{
		{"stdio alone", stdio, false},
		{"stdio, then HTTP", stdio + "," + http, true},
		{"HTTP, then stdio", http + "," + stdio, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[`+tc.resources+`]}`, 0o600)
			cfg := loadResourcesFile(t, stdioAuthEnv(t), file)
			keys, err := assertionKeys(cfg)
			switch {
			case tc.load && (err == nil || !strings.Contains(err.Error(), "BYWARD_ASSERTION_KEYS_DIR")):
				t.Errorf("got %v, want the keys loaded and refused for want of BYWARD_ASSERTION_KEYS_DIR", err)
			case !tc.load && (keys != nil || err != nil):
				t.Errorf("got keys %v, error %v, want none loaded", keys != nil, err)
			}
		})
	}
}
