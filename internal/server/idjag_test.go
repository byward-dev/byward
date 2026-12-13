package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// The agent of the ID-JAG tests: its client at the IdP, and the static client byward knows it as,
// with a secret and only the jwt-bearer grant.
const (
	agentAtIdP       = "agent-at-idp"
	agentAtIdPSecret = "agent-idp-s3cret"
	agent            = "agent"
	agentSecret      = "agent-secret-of-at-least-32-bytes!"
)

// newIDJAGEnv is a proxy with an oidc IdP and BYWARD_ID_JAG on, an HTTP upstream, and the static
// client agent, whose client at the fake IdP may get ID-JAGs naming it.
func newIDJAGEnv(t *testing.T) *oboEnv {
	t.Helper()
	return newIDJAGEnvWith(t, "BYWARD_ID_JAG=true")
}

// newIDJAGEnvWith is newIDJAGEnv with BYWARD_ID_JAG as idJAG gives it ("" leaves it unset).
func newIDJAGEnvWith(t *testing.T, idJAG string) *oboEnv {
	t.Helper()
	app := fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, RedirectURIs: []string{oboPublic + "/callback/oidc"}}
	at := fakeidp.Client{ID: agentAtIdP, Secrets: []string{agentAtIdPSecret}, IDJAG: true, IDJAGClientID: agent}
	e := &oboEnv{fake: fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(app), fakeidp.WithClient(at)), logs: &logsink.Buffer{}}
	e.up = fakeupstream.New()
	e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}
	t.Cleanup(e.up.Close)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("agent-secret", agentSecret)
	clients := write("clients.json", `{"clients":[{"client_id":"`+agent+`","token_endpoint_auth_method":"client_secret_post","client_secret_file":"agent-secret","grant_types":["`+registration.GrantJWTBearer+`"]}]}`)
	settings := slices.DeleteFunc(oidcEnv(t, "oidc", e.fake.Issuer(), app.ID, app.Secrets[0]), func(kv string) bool { return strings.HasPrefix(kv, "BYWARD_STATIC_CLIENTS_FILE=") })
	settings = append(settings, "BYWARD_STATIC_CLIENTS_FILE="+clients,
		"BYWARD_PUBLIC_URL="+oboPublic+"/mcp", "BYWARD_UPSTREAM_URL="+e.up.URL+"/mcp")
	if idJAG != "" {
		settings = append(settings, idJAG)
	}
	// The fake serves http on loopback, which only development mode accepts for an issuer.
	e.serve(t, []string{"--dev"}, settings)
	return e
}

// idJAG has the fake IdP exchange the user's ID token, issued to the agent's client there, for an
// ID-JAG to byward (RFC 8693, ADR-0034 §1), and returns the ID token and the ID-JAG.
func (e *oboEnv) idJAG(t *testing.T) (idToken, jag string) {
	t.Helper()
	now := time.Now()
	idToken = e.fake.Mint(map[string]any{"iss": e.fake.Issuer(), "sub": e.fake.User().Subject, "aud": agentAtIdP,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	res, err := http.PostForm(e.fake.TokenURL(""), url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {fakeidp.TokenTypeIDJAG}, "subject_token": {idToken}, "subject_token_type": {fakeidp.TokenTypeIDToken},
		"audience": {oboPublic}, "resource": {oboPublic + "/mcp"}, "client_id": {agentAtIdP}, "client_secret": {agentAtIdPSecret}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("the IdP's ID-JAG: %d %v %v", res.StatusCode, body, err)
	}
	return idToken, body["access_token"].(string)
}

// redeem redeems jag at the proxy's /token as the agent, and returns the status and the body.
func (e *oboEnv) redeem(t *testing.T, jag string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {registration.GrantJWTBearer}, "assertion": {jag}, "client_id": {agent}, "client_secret": {agentSecret}}
	res := e.send(t, http.DefaultClient, "POST", "/token", strings.NewReader(form.Encode()), http.Header{"Content-Type": {"application/x-www-form-urlencoded"}})
	defer func() { _ = res.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, body
}

// ADR-0034 end to end: an ID-JAG the IdP issued for the agent is redeemed once at /token, with no
// sign-in page and no refresh token, for an access token whose MCP request reaches the upstream
// with an identity assertion naming the user; the ID-JAG and the ID token never reach the log.
func TestAnIDJAGFromTheIdPReachesTheUpstreamAsItsUser(t *testing.T) {
	e := newIDJAGEnv(t)
	idToken, jag := e.idJAG(t)
	status, tokens := e.redeem(t, jag)
	if status != http.StatusOK || tokens["access_token"] == nil {
		t.Fatalf("redemption: %d %v", status, tokens)
	}
	if _, ok := tokens["refresh_token"]; ok {
		t.Fatalf("a refresh token was issued: %v", tokens)
	}
	if status, body := e.mcp(t, tokens["access_token"].(string), oboToolsCall, nil); status != http.StatusOK {
		t.Fatalf("MCP request: %d %s", status, body)
	}
	headers := e.upstreamHeaders()
	if len(headers) != 1 {
		t.Fatalf("the upstream got %d requests, want 1", len(headers))
	}
	assertion, _ := strings.CutPrefix(headers[0].Get("Authorization"), "Bearer ")
	if claims := jwtClaims(t, assertion); claims["sub"] != e.fake.User().Subject || claims["client_id"] != agent {
		t.Fatalf("identity assertion sub %v client_id %v, want the user and the agent", claims["sub"], claims["client_id"])
	}
	if status, body := e.redeem(t, jag); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("second redemption: %d %v, want 400 invalid_grant", status, body)
	}
	logs := e.logs.String()
	for name, secret := range map[string]string{"ID-JAG": jag, "ID token": idToken, "access token": tokens["access_token"].(string)} {
		if strings.Contains(logs, secret) {
			t.Errorf("the %s reached the log", name)
		}
	}
}

// The agent, a static client with a secret, is offered the secret methods in the metadata, so an SDK
// that picks its method from that list sends its secret (ADR-0008 §1, amended for #804; mcpc 0.8.0
// sent none without them).
func TestAStaticSecretClientIsOfferedTheSecretMethods(t *testing.T) {
	e := newIDJAGEnv(t)
	res := e.send(t, http.DefaultClient, "GET", "/.well-known/oauth-authorization-server", nil, nil)
	defer func() { _ = res.Body.Close() }()
	var md struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
		Revoke  []string `json:"revocation_endpoint_auth_methods_supported"`
	}
	if err := json.NewDecoder(res.Body).Decode(&md); err != nil {
		t.Fatal(err)
	}
	want := []string{"none", "private_key_jwt", "client_secret_basic", "client_secret_post"}
	if !slices.Equal(md.Methods, want) || !slices.Equal(md.Revoke, want) {
		t.Fatalf("token methods %v, revocation methods %v, want %v", md.Methods, md.Revoke, want)
	}
}

// The agent, registered with client_secret_post, may send its secret by HTTP Basic, as mcpc does
// whatever the client registered (RFC 6749 §2.3.1; ADR-0008 §5, amended for #804); Basic and the
// body at once are refused.
func TestAnAgentMaySendItsSecretByBasic(t *testing.T) {
	for name, tc := range map[string]struct {
		bodySecret bool
		status     int
		errCode    string
	}{
		"Basic only":         {status: http.StatusOK},
		"Basic and the body": {bodySecret: true, status: http.StatusUnauthorized, errCode: "invalid_client"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newIDJAGEnv(t)
			_, jag := e.idJAG(t)
			form := url.Values{"grant_type": {registration.GrantJWTBearer}, "assertion": {jag}}
			if tc.bodySecret {
				form.Set("client_secret", agentSecret)
			}
			h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
			r, _ := http.NewRequest(http.MethodPost, "/", nil)
			r.SetBasicAuth(url.QueryEscape(agent), url.QueryEscape(agentSecret))
			h.Set("Authorization", r.Header.Get("Authorization"))
			res := e.send(t, http.DefaultClient, "POST", "/token", strings.NewReader(form.Encode()), h)
			defer func() { _ = res.Body.Close() }()
			var body map[string]any
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != tc.status || (tc.errCode != "" && body["error"] != tc.errCode) || (tc.errCode == "" && body["access_token"] == nil) {
				t.Fatalf("%d %v, want %d %s", res.StatusCode, body, tc.status, tc.errCode)
			}
		})
	}
}

// An ID token, as the assertion, is refused as invalid_grant, though the IdP's keys signed it
// (ADR-0034 §1). Which check refuses it is the oidc unit tests' to show.
func TestAnIDTokenAsTheAssertionIsRefused(t *testing.T) {
	e := newIDJAGEnv(t)
	idToken, _ := e.idJAG(t)
	if status, body := e.redeem(t, idToken); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("%d %v, want 400 invalid_grant", status, body)
	}
}

// With BYWARD_ID_JAG left off or false, an OIDC proxy redeems no ID-JAG, even for a client that
// lists the grant: the grant is unsupported and the metadata advertises neither it nor the ID-JAG
// profile (ADR-0034 §1, §9).
func TestWithoutTheSettingNoIDJAGIsRedeemed(t *testing.T) {
	for name, setting := range map[string]string{"left unset": "", "set to false": "BYWARD_ID_JAG=false"} {
		t.Run(name, func(t *testing.T) {
			e := newIDJAGEnvWith(t, setting)
			_, jag := e.idJAG(t)
			if status, body := e.redeem(t, jag); status != http.StatusBadRequest || body["error"] != "unsupported_grant_type" {
				t.Fatalf("redemption: %d %v, want 400 unsupported_grant_type", status, body)
			}
			res := e.send(t, http.DefaultClient, "GET", "/.well-known/oauth-authorization-server", nil, nil)
			defer func() { _ = res.Body.Close() }()
			var md map[string]any
			if err := json.NewDecoder(res.Body).Decode(&md); err != nil {
				t.Fatal(err)
			}
			if _, ok := md["authorization_grant_profiles_supported"]; ok || slices.Contains(md["grant_types_supported"].([]any), any(registration.GrantJWTBearer)) {
				t.Fatalf("metadata advertises ID-JAGs: %v", md)
			}
		})
	}
}

// Doctor checks the ID-JAG issuer only with BYWARD_ID_JAG on, and warns for a resource whose upstream
// needs the user's IdP token, which refuses ID-JAGs (ADR-0034, ADR-0036 §7), naming the setting.
func TestDoctorChecksIDJAGRedemptionOnlyWithTheSettingOn(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, TokenExchange: true}))
	for name, tc := range map[string]struct {
		env   []string
		want  []doctor.Status
		warns string
	}{
		"left unset":              {},
		"on":                      {env: []string{"BYWARD_ID_JAG=true"}, want: []doctor.Status{doctor.Pass}},
		"on, with token exchange": {env: []string{"BYWARD_ID_JAG=true", "BYWARD_OBO_AUDIENCE=downstream-api"}, want: []doctor.Status{doctor.Pass, doctor.Warn}, warns: "BYWARD_OBO_AUDIENCE"},
	} {
		t.Run(name, func(t *testing.T) {
			ip, err := newIdentityProvider(loadOIDC(t, "oidc", fake.Issuer(), "byward", tc.env...), nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []doctor.Result
			for _, r := range ip.diagnose(context.Background(), time.Now()) {
				if r.Name == doctor.CheckIDJAGIssuer.Name() {
					got = append(got, r)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("%d ID-JAG results %+v, want %d", len(got), got, len(tc.want))
			}
			for i, r := range got {
				if r.Status != tc.want[i] {
					t.Fatalf("result %d: %v %q, want %v", i, r.Status, r.Message, tc.want[i])
				}
				if r.Status == doctor.Warn && (!strings.Contains(r.Message, "refuses ID-JAGs") || !strings.Contains(r.Fix, tc.warns)) {
					t.Fatalf("warning %q (fix %q), want it to name %s", r.Message, r.Fix, tc.warns)
				}
			}
		})
	}
}

// With several resources, doctor warns only for the one whose upstream needs the user's IdP token,
// naming that resource and its own obo-audience key (ADR-0036 §7).
func TestDoctorNamesTheResourceThatRefusesIDJAGs(t *testing.T) {
	e := severalServerWith(t, severalOptions{exchange: true, env: []string{"BYWARD_ID_JAG=true"},
		keys: map[string]map[string]any{"b": {"obo-audience": "api-b", "obo-scopes": []string{"api-b"}}}})
	ip, err := newIdentityProvider(e.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var warns []doctor.Result
	for _, r := range ip.diagnose(context.Background(), time.Now()) {
		if r.Name == doctor.CheckIDJAGIssuer.Name() && r.Status == doctor.Warn {
			warns = append(warns, r)
		}
	}
	if len(warns) != 1 || warns[0].Resource != "b" || !strings.Contains(warns[0].Fix, "resource b: obo-audience") {
		t.Fatalf("ID-JAG warnings %+v, want one for resource b naming its obo-audience", warns)
	}
}
