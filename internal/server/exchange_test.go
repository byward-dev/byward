package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/oidc"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakeupstream"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// newExchangeEnv is oboEnv with an oidc IdP's RFC 8693 token exchange (ADR-0033) to downstream-api
// instead of Entra's On-Behalf-Of: with the keycloak preset, through the client scope that adds the
// audience, as #430's spike set Keycloak up; with auth0, by the Custom API client exchange-client of
// byward's API, which the sign-in asks for, as #747's live run set Auth0 up; with plain oidc, by the
// audience alone. opts configure the fake.
func newExchangeEnv(t *testing.T, idpName string, opts ...fakeidp.Option) *oboEnv {
	t.Helper()
	return newExchangeEnvWithKey(t, idpName, nil, nil, opts...)
}

// newExchangeEnvWithKey is newExchangeEnv whose auth0 exchange client authenticates with key
// (BYWARD_OBO_CLIENT_KEY_FILE, RS256 as measured, #775) instead of its secret, which the fake then
// refuses, and with the settings env besides; nil and nil are newExchangeEnv.
func newExchangeEnvWithKey(t *testing.T, idpName string, key *fakeidp.Certificate, env []string, opts ...fakeidp.Option) *oboEnv {
	t.Helper()
	app := fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}, RedirectURIs: []string{oboPublic + "/callback/" + idpName},
		TokenExchange: true, ExchangeScopes: map[string]string{"downstream-api": "downstream-api"}}
	e := &oboEnv{fake: fakeidp.New(t, fakeidp.Generic, append([]fakeidp.Option{fakeidp.WithClient(app)}, opts...)...), logs: &logsink.Buffer{}}
	exchange := []string{"BYWARD_OBO_AUDIENCE=downstream-api"}
	switch idpName {
	case "keycloak":
		e.fake.Set(fakeidp.WithIssuer(e.fake.URL() + "/realms/byward"))
		exchange = append(exchange, "BYWARD_OBO_SCOPES=downstream-api")
	case "auth0":
		const api = "https://byward.example.com/api"
		client := fakeidp.Client{ID: "exchange-client", Secrets: []string{"exchange-s3cret"}, ResourceServer: api,
			TokenExchange: true, ExchangeAudiences: map[string]bool{"downstream-api": true}}
		credential, file := "BYWARD_OBO_CLIENT_SECRET_FILE", []byte("exchange-s3cret")
		if key != nil {
			client.Secrets, client.Certificates = nil, []*fakeidp.Certificate{key}
			credential, file = "BYWARD_OBO_CLIENT_KEY_FILE", fakeidp.PrivateKeyPEM(t, key.Key)
			exchange = append(exchange, "BYWARD_OBO_CLIENT_KEY_ID="+key.ThumbprintSHA256(), "BYWARD_OBO_CLIENT_KEY_ALG=RS256")
		}
		e.fake.Set(fakeidp.WithIssuer(e.fake.URL()+"/"), fakeidp.WithClient(client))
		path := filepath.Join(t.TempDir(), "exchange-credential")
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		exchange = append(exchange, "BYWARD_OBO_CLIENT_ID=exchange-client", credential+"="+path, "BYWARD_OIDC_AUDIENCE="+api)
	}
	e.up = fakeupstream.New()
	e.up.Handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}
	t.Cleanup(e.up.Close)
	settings := append(oidcEnv(t, idpName, e.fake.Issuer(), app.ID, app.Secrets[0], exchange...),
		"BYWARD_PUBLIC_URL="+oboPublic+"/mcp", "BYWARD_UPSTREAM_URL="+e.up.URL+"/mcp")
	settings = append(settings, env...)
	// The fake serves http on loopback, which only development mode accepts for an issuer.
	e.serve(t, []string{"--dev"}, settings)
	return e
}

// ADR-0033: with Keycloak, every request to the HTTP upstream carries a token exchanged for the
// signed-in user's stored access token, for the audience alone and issued to byward's client, in
// the downstream header (a client's copy removed), from the cache after the first. The exchange is
// exactly RFC 8693's request, never resource; the proxy's access token does not outlive the stored
// IdP token; no token reaches the log.
func TestUpstreamGetsATokenExchangedForTheUser(t *testing.T) {
	const idpLife = 20 * time.Minute
	e := newExchangeEnv(t, "keycloak", fakeidp.WithTokenLifetime(idpLife))
	tokens := e.signIn(t)
	if got := tokens["expires_in"].(float64); got > (idpLife - broker.IdPTokenMargin).Seconds() {
		t.Fatalf("expires_in %v: the access token outlives the IdP token it rides on", got)
	}
	access := tokens["access_token"].(string)
	for range 2 {
		if status, body := e.mcp(t, access, oboToolsCall, http.Header{"X-Byward-Downstream-Token": {"Bearer forged"}}); status != http.StatusOK {
			t.Fatalf("MCP request: %d %s", status, body)
		}
	}
	headers := e.upstreamHeaders()
	if len(headers) != 2 {
		t.Fatalf("the upstream got %d requests, want 2", len(headers))
	}
	first := headers[0].Values("X-Byward-Downstream-Token")
	if len(headers) != 2 || len(first) != 1 || !strings.HasPrefix(first[0], "Bearer ") || headers[1].Get("X-Byward-Downstream-Token") != first[0] {
		t.Fatalf("downstream headers %q then %q: want our one token, the same from the cache", first, headers[1].Values("X-Byward-Downstream-Token"))
	}
	tok := strings.TrimPrefix(first[0], "Bearer ")
	if claims := jwtClaims(t, tok); claims["aud"] != "downstream-api" || claims["azp"] != "byward" {
		t.Fatalf("downstream token aud %v azp %v, want downstream-api issued to byward", claims["aud"], claims["azp"])
	}
	exchanges := e.fake.Exchanges()
	if len(exchanges) != 1 || exchanges[0].Has("resource") || exchanges[0].Get("audience") != "downstream-api" || exchanges[0].Get("scope") != "downstream-api" ||
		exchanges[0].Get("subject_token") == "" || exchanges[0].Get("subject_token") == access {
		t.Fatalf("exchanges %v: want one, for the audience and scope, with the stored IdP token, never resource", exchanges)
	}
	assertion, _ := strings.CutPrefix(headers[0].Get("Authorization"), "Bearer ")
	for name, values := range headers[0] {
		for _, v := range values {
			if strings.Contains(v, access) || strings.Contains(v, exchanges[0].Get("subject_token")) {
				t.Errorf("header %s carries an inbound token", name)
			}
		}
	}
	if assertion == "" || assertion == tok {
		t.Fatal("the upstream got no identity assertion beside the downstream token")
	}
	logs := e.logs.String()
	if strings.Contains(logs, tok) || strings.Contains(logs, exchanges[0].Get("subject_token")) {
		t.Error("a token reached the log")
	}
	if !strings.Contains(logs, `"msg":"token exchange","reason":"downstream API downstream-api with scopes downstream-api;`) {
		t.Errorf("the startup log does not name the token exchange's API; log: %s", logs)
	}
	if strings.Contains(logs, "does not list the token-exchange grant") {
		t.Error("a warning about a grant the discovery document lists")
	}
	metrics := e.metrics(t)
	for _, want := range []string{`byward_downstream_tokens_total{outcome="issued"} 1`, `byward_downstream_tokens_total{outcome="cached"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// ADR-0033 §4 (#747): with Auth0, the sign-in asks for byward's API (BYWARD_OIDC_AUDIENCE), and the
// exchange is made by its Custom API client (BYWARD_OBO_CLIENT_ID) with that client's own secret or,
// since #775, its own key (BYWARD_OBO_CLIENT_KEY_FILE), never the sign-in client's credential; the upstream gets the exchanged token. The fake exchanges only a subject
// token for byward's API, so the token's audience is shown too.
func TestAuth0ExchangesByItsCustomAPIClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  *fakeidp.Certificate
	}{{"with its secret", nil}, {"with its key", fakeidp.NewCertificate(t)}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExchangeEnvWithKey(t, "auth0", tc.key, nil)
			access := e.signIn(t)["access_token"].(string)
			if status, body := e.mcp(t, access, oboToolsCall, nil); status != http.StatusOK || strings.Contains(body, `"isError":true`) {
				t.Fatalf("MCP request: %d %s", status, body)
			}
			exchanges := e.fake.Exchanges()
			if len(exchanges) != 1 || exchanges[0].Get("client_id") != "exchange-client" || exchanges[0].Get("audience") != "downstream-api" {
				t.Fatalf("exchanges %v: want one by exchange-client, for downstream-api", exchanges)
			}
			// The fake verified the credential; this pins which one was sent.
			if secret, assertion := exchanges[0].Get("client_secret"), exchanges[0].Get("client_assertion"); tc.key == nil && (secret != "exchange-s3cret" || assertion != "") ||
				tc.key != nil && (secret != "" || jwtClaims(t, assertion)["sub"] != "exchange-client") {
				t.Fatalf("the exchange sent a secret %v and an assertion %v: want only the exchange client's own credential", secret != "", assertion != "")
			}
			headers := e.upstreamHeaders()
			if len(headers) != 1 || !strings.HasPrefix(headers[0].Get("X-Byward-Downstream-Token"), "Bearer ") {
				t.Fatalf("upstream headers %v: want one request with the exchanged token", headers)
			}
			if claims := jwtClaims(t, strings.TrimPrefix(headers[0].Get("X-Byward-Downstream-Token"), "Bearer ")); claims["aud"] != "downstream-api" || claims["azp"] != "exchange-client" {
				t.Fatalf("upstream token aud %v azp %v: want the exchanged token, for downstream-api, issued to exchange-client", claims["aud"], claims["azp"])
			}
		})
	}
}

// ADR-0033 §4: an audience alone, as plain OIDC takes it, turns the token exchange on as
// fully as an audience with scopes: the proxy's access token is capped at the stored IdP token's
// expiry, the exchange's alert series are seeded, and the request carries the audience and no
// scope field. (The fake answers as Keycloak, which refuses an audience without its client scope;
// that answer is not what this test is about.)
func TestAnAudienceAloneTurnsTheTokenExchangeOn(t *testing.T) {
	const idpLife = 20 * time.Minute
	e := newExchangeEnv(t, "oidc", fakeidp.WithTokenLifetime(idpLife))
	if !regexp.MustCompile(`byward_idp_alerts_total\{idp="oidc",operation="on_behalf_of",reason="[a-z_]+"\} 0`).MatchString(e.metrics(t)) {
		t.Error("the token exchange's alert series are not seeded")
	}
	tokens := e.signIn(t)
	if got := tokens["expires_in"].(float64); got > (idpLife - broker.IdPTokenMargin).Seconds() {
		t.Fatalf("expires_in %v: the access token outlives the IdP token it rides on", got)
	}
	e.mcp(t, tokens["access_token"].(string), oboToolsCall, nil)
	if exchanges := e.fake.Exchanges(); len(exchanges) != 1 || exchanges[0].Get("audience") != "downstream-api" || exchanges[0].Has("scope") {
		t.Fatalf("exchanges %v: want one, for the audience, with no scope field", exchanges)
	}
	if logs := e.logs.String(); !strings.Contains(logs, `"msg":"token exchange","reason":"downstream API downstream-api; access tokens are capped`) {
		t.Errorf("the startup log does not name the audience alone; log: %s", logs)
	}
}

// ADR-0033 §6: Keycloak's refusals are answered in the proxy's name with the existing outcomes, never
// 401 or 403, and nothing reaches the upstream. The operator's line carries the outcome, the OAuth
// code's fixed hint and, for a refused credential, the alert; never the IdP's error_description,
// and never an Entra admin-consent URL.
func TestTokenExchangeRefusalsAreAnsweredInTheProxysName(t *testing.T) {
	for _, c := range []struct {
		name    string
		fail    func(e *oboEnv)
		outcome string
		answer  string // in the response body
		reason  string // the refusal line's reason starts with it
		alert   string // the alert reason, "" for none
		idp     string // "" for keycloak
	}{
		{"the client is outside the token's audience", func(e *oboEnv) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.ClientNotInAudience))
		}, "consent_required", "needs an administrator to grant access to the application downstream-api",
			"consent_required: the IdP does not let byward's client get a token for downstream-api (access_denied): on byward's client, turn on Standard token exchange", "", ""},
		{"the client scope is not on byward's client", func(e *oboEnv) { e.fake.ChangeClient("byward", func(c *fakeidp.Client) { c.ExchangeScopes = nil }) },
			"consent_required", "needs an administrator to grant access to the application downstream-api",
			"consent_required: the IdP does not let byward's client get a token for downstream-api (invalid_scope)", "", ""},
		{"the client scope has no Audience mapper", func(e *oboEnv) {
			e.fake.ChangeClient("byward", func(c *fakeidp.Client) { c.ExchangeScopes = map[string]string{"downstream-api": ""} })
		}, "failed", "could not get access to the application downstream-api on your behalf",
			"failed: the IdP refused the token exchange (invalid_request); the causes it reports this way: on byward's client, turn on Standard token exchange", "", ""},
		{"the switch is off", func(e *oboEnv) { e.fake.ChangeClient("byward", func(c *fakeidp.Client) { c.TokenExchange = false }) },
			"failed", "could not get access", "failed: the IdP refused the token exchange (invalid_request)", "", ""},
		{"the user's session ended", func(e *oboEnv) { e.fake.EndSessions() }, "failed", "could not get access",
			"failed: the IdP refused the token exchange (invalid_request)", "", ""},
		{"a wrong secret", func(e *oboEnv) {
			e.fake.ChangeClient("byward", func(c *fakeidp.Client) { c.Secrets = []string{"rotated"} })
		},
			"failed", "could not get access", "failed: the IdP refused the proxy's client credential", "credential_rejected", ""},
		{"Keycloak is unavailable", func(e *oboEnv) {
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantTokenExchange, &fakeidp.TemporarilyUnavailable))
		}, "unavailable", "temporarily unavailable", "unavailable", "", ""},
		// Auth0's measured answers (#747), with its exchange client.
		{"Auth0: the exchange client's secret is wrong", func(e *oboEnv) {
			e.fake.ChangeClient("exchange-client", func(c *fakeidp.Client) { c.Secrets = []string{"rotated"} })
		}, "failed", "could not get access", "failed: the IdP refused the exchange client's credential: check BYWARD_OBO_CLIENT_ID, and that BYWARD_OBO_CLIENT_SECRET_FILE holds its current secret", "credential_rejected", "auth0"},
		{"Auth0: the exchange client's On-Behalf-Of switch is off", func(e *oboEnv) {
			e.fake.ChangeClient("exchange-client", func(c *fakeidp.Client) { c.TokenExchange = false })
		}, "failed", "could not get access",
			"failed: the IdP refused the token exchange (invalid_request); the causes it reports this way: on the exchange client (BYWARD_OBO_CLIENT_ID", "", "auth0"},
		{"Auth0: an unknown audience", func(e *oboEnv) {
			e.fake.ChangeClient("exchange-client", func(c *fakeidp.Client) { c.ExchangeAudiences = nil })
		}, "consent_required", "needs an administrator to grant access to the application downstream-api",
			"consent_required: the IdP does not let byward's client get a token for downstream-api (invalid_target)", "", "auth0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.idp == "" {
				c.idp = "keycloak"
			}
			e := newExchangeEnv(t, c.idp)
			access := e.signIn(t)["access_token"].(string)
			c.fail(e)
			status, body := e.mcp(t, access, oboToolsCall, nil)
			if status != http.StatusOK || !strings.Contains(body, c.answer) || !strings.Contains(body, `"isError":true`) || !json.Valid([]byte(body)) {
				t.Fatalf("answer %d %s, want 200 with a tool error naming %q", status, body, c.answer)
			}
			if n := len(e.upstreamHeaders()); n != 0 {
				t.Fatalf("the upstream got %d requests without a downstream token", n)
			}
			logs := e.logs.String()
			refusal := regexp.MustCompile(`(?m)^.*"msg":"no downstream token for the upstream request.*$`).FindString(logs)
			if !strings.Contains(refusal, `"reason":"`+c.reason) {
				t.Fatalf("the refusal line lacks reason %q:\n%s", c.reason, logs)
			}
			// One audit record per refusal, with the outcome as its reason, as Entra's are
			// (TestDownstreamRefusalsAreAnsweredInTheProxysName): both exchange kinds answer one cause alike.
			if audit, ok := auditRecord(t, logs, "downstream_token_refused"); !ok || !strings.Contains(audit, `"reason":"`+c.outcome+`"`) ||
				strings.Count(logs, `"event":"downstream_token_refused"`) != 1 {
				t.Fatalf("want one audit record with reason %q, got %q:\n%s", c.outcome, audit, logs)
			}
			if strings.Contains(logs, "admin_consent_url") {
				t.Error("an Entra admin-consent URL for a token exchange")
			}
			for _, description := range []string{fakeidp.ClientNotInAudience.Description, fakeidp.AudienceNotAvailable.Description, fakeidp.ScopeNotOnClient.Description, fakeidp.ExchangeNotEnabled.Description,
				fakeidp.InvalidSubjectToken.Description, fakeidp.ExchangeInvalidClient.Description, fakeidp.TemporarilyUnavailable.Description,
				fakeidp.Auth0ExchangeOff.Description, fakeidp.Auth0UnknownAudience.Description} {
				if strings.Contains(logs, description) {
					t.Errorf("the IdP's error_description %q reached the log", description)
				}
			}
			if strings.Contains(logs, access) || strings.Contains(logs, "eyJ") {
				t.Error("a token reached the log")
			}
			metrics := e.metrics(t)
			if want := `byward_downstream_tokens_total{outcome="` + c.outcome + `"} 1`; !strings.Contains(metrics, want) {
				t.Errorf("metrics lack %s", want)
			}
			alerted := strings.Contains(metrics, `byward_idp_alerts_total{idp="`+c.idp+`",operation="on_behalf_of",reason="`+c.alert+`"} 1`)
			if c.alert == "" {
				alerted = regexp.MustCompile(`byward_idp_alerts_total\{[^}]*\} [1-9]`).MatchString(metrics)
			}
			if alerted != (c.alert != "") || strings.Contains(refusal, `"alert":`) != (c.alert != "") {
				t.Errorf("alert %q: counted or logged wrongly\n%s\n%s", c.alert, metrics, refusal)
			}
		})
	}
}

// ADR-0033 §4: a discovery document without the token-exchange grant is a warning, logged once at
// the first exchange, and doctor's discovery finding; never a refusal: the exchange still runs.
func TestAnUnadvertisedTokenExchangeIsAWarningNotARefusal(t *testing.T) {
	e := newExchangeEnv(t, "keycloak", fakeidp.WithTokenExchangeUnadvertised(true))
	access := e.signIn(t)["access_token"].(string)
	for range 2 {
		if status, body := e.mcp(t, access, oboToolsCall, nil); status != http.StatusOK || len(e.fake.Exchanges()) != 1 {
			t.Fatalf("MCP request: %d %s, %d exchanges; want the exchange to run", status, body, len(e.fake.Exchanges()))
		}
	}
	warnings := regexp.MustCompile(`(?m)^.*"level":"WARN","msg":"the IdP's discovery document does not list the token-exchange grant".*$`).FindAllString(e.logs.String(), -1)
	if len(warnings) != 1 || !strings.Contains(warnings[0], `"setting":"BYWARD_OBO_AUDIENCE"`) || !strings.Contains(warnings[0], `"reason":"check that the IdP lets byward's client use the RFC 8693 token exchange`) {
		t.Fatalf("want one warning naming BYWARD_OBO_AUDIENCE and its fix, got %q", warnings)
	}
	if logs := e.logs.String(); strings.Contains(logs, e.fake.Exchanges()[0].Get("subject_token")) || strings.Contains(logs, "eyJ") {
		t.Error("a token reached the log")
	}
	// Doctor warns only with the exchange on and the grant unlisted.
	for _, c := range []struct {
		unadvertised, exchange bool
		want                   doctor.Status
	}{{true, true, doctor.Warn}, {false, true, doctor.Pass}, {true, false, doctor.Pass}} {
		e.fake.Set(fakeidp.WithTokenExchangeUnadvertised(c.unadvertised))
		var exchange []string
		if c.exchange {
			exchange = []string{"BYWARD_OBO_AUDIENCE=downstream-api", "BYWARD_OBO_SCOPES=downstream-api"}
		}
		ip, err := newIdentityProvider(loadOIDC(t, "keycloak", e.fake.Issuer(), "byward", exchange...), nil)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range ip.diagnose(context.Background(), time.Now()) {
			if r.Name != doctor.CheckDiscovery.Name() {
				continue
			}
			found = true
			warned := c.want == doctor.Warn
			if r.Status != c.want || strings.Contains(r.Message, "token-exchange grant") != warned || strings.Contains(r.Fix, "RFC 8693 token exchange") != warned {
				t.Errorf("unadvertised %v, exchange %v: discovery %v %q, want %v", c.unadvertised, c.exchange, r.Status, r.Message, c.want)
			}
		}
		if !found {
			t.Errorf("unadvertised %v, exchange %v: doctor reported no discovery result", c.unadvertised, c.exchange)
		}
	}
}

// While the IdP's discovery fails, the unadvertised-grant check adds no request of its own: each
// exchange through warnUnadvertised fetches discovery exactly as many times as the bare exchange,
// and nothing is warned (ADR-0033 §4; the check reads the discovery the exchange fetched).
func TestTheUnadvertisedGrantCheckAddsNoDiscoveryFetchWhileTheIdPIsDown(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}}))
	fetches := func(exchange func(p *oidc.Provider) downstream.Exchange) int {
		var n atomic.Int32
		down := discoveryDown{next: fake.Transport(), fetches: &n}
		p, err := oidc.New(oidc.Config{Issuer: fake.Issuer(), ClientID: "byward", ClientAuth: idp.ClientSecret("s3cret"), RedirectURL: oboPublic + "/callback/oidc",
			AllowLoopbackHTTP: true, HTTPClient: &http.Client{Transport: down}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(p)(context.Background(), "user", "idp-token", downstream.Request{Audience: "downstream-api"}); idp.ClassOf(err) != idp.Unavailable {
			t.Fatalf("exchange with discovery down: %v, want unavailable", err)
		}
		return int(n.Load())
	}
	logs := &logsink.Buffer{}
	bare := fetches(func(p *oidc.Provider) downstream.Exchange { return p.TokenExchange })
	wrapped := fetches(func(p *oidc.Provider) downstream.Exchange {
		return warnUnadvertised(p, "BYWARD_OBO_AUDIENCE", logging.New(logs, "json"))
	})
	if bare == 0 || wrapped != bare {
		t.Fatalf("discovery fetched %d times through warnUnadvertised, %d by the bare exchange; want the same", wrapped, bare)
	}
	if strings.Contains(logs.String(), "does not list the token-exchange grant") {
		t.Fatal("a warning about a discovery document that never arrived")
	}
}

// ADR-0033 §4: the unadvertised grant is warned about once, at the first exchange after discovery
// has been read. An exchange while discovery fails warns nothing and leaves the check to a later
// one. The exchanges here are refused before they are sent (no IdP token), so each reaches the
// check; the refusal is Fatal, not the IdP down.
func TestTheUnadvertisedGrantIsWarnedOnceDiscoveryIsRead(t *testing.T) {
	fake := fakeidp.New(t, fakeidp.Generic, fakeidp.WithClient(fakeidp.Client{ID: "byward", Secrets: []string{"s3cret"}}), fakeidp.WithTokenExchangeUnadvertised(true))
	var fetches atomic.Int32
	var open atomic.Bool
	p, err := oidc.New(oidc.Config{Issuer: fake.Issuer(), ClientID: "byward", ClientAuth: idp.ClientSecret("s3cret"), RedirectURL: oboPublic + "/callback/oidc",
		AllowLoopbackHTTP: true, HTTPClient: &http.Client{Transport: discoveryDown{next: fake.Transport(), fetches: &fetches, open: &open}}})
	if err != nil {
		t.Fatal(err)
	}
	logs := &logsink.Buffer{}
	exchange := warnUnadvertised(p, "BYWARD_OBO_AUDIENCE", logging.New(logs, "json"))
	for i, discovery := range []bool{false, true, true} {
		open.Store(discovery)
		if _, err := exchange(context.Background(), "user", "", downstream.Request{Audience: "downstream-api"}); err == nil || idp.ClassOf(err) != idp.Fatal {
			t.Fatalf("exchange %d: %v, want a Fatal refusal before anything is sent", i+1, err)
		}
		want := 0
		if discovery {
			want = 1
		}
		if got := strings.Count(logs.String(), "does not list the token-exchange grant"); got != want {
			t.Fatalf("after exchange %d (discovery up: %v): %d warnings, want %d", i+1, discovery, got, want)
		}
	}
}

// discoveryDown answers discovery requests 503, unless open is set, and counts them; anything else
// goes to next.
type discoveryDown struct {
	next    http.RoundTripper
	fetches *atomic.Int32
	open    *atomic.Bool // nil: always down
}

func (d discoveryDown) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") && (d.open == nil || !d.open.Load()) {
		d.fetches.Add(1)
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}
	return d.next.RoundTrip(r)
}

// An IdP that answers the token exchange with the token byward sent gives the upstream nothing: the call fails, and
// the user's own IdP token stays with byward (invariant 1, #1321).
func TestAnExchangeAnsweredWithTheUsersOwnTokenReachesNoUpstream(t *testing.T) {
	var tokenURL, sent string
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if form, _ := url.ParseQuery(string(body)); form.Get("grant_type") == fakeidp.GrantTokenExchange {
			sent = form.Get("subject_token")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": sent, "token_type": "Bearer", "issued_token_type": fakeidp.TokenTypeAccessToken, "expires_in": 3600})
			return
		}
		to, _ := url.Parse(tokenURL) // the sign-in's requests go on to the fake itself
		r.Body = io.NopCloser(bytes.NewReader(body))
		(&httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) { p.Out.URL, p.Out.Host = to, "" }}).ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	e := newExchangeEnvWithKey(t, "oidc", nil, []string{"BYWARD_OBO_SCOPES=downstream-api"}, fakeidp.WithDiscoveryMember("token_endpoint", front.URL+"/token"))
	tokenURL = e.fake.TokenURL("")
	access := e.signIn(t)["access_token"].(string)
	status, body := e.mcp(t, access, oboToolsCall, nil)
	if sent == "" {
		t.Fatal("byward asked for no token exchange")
	}
	if got := e.upstreamHeaders(); len(got) != 0 {
		t.Errorf("%d requests relayed (the call was answered %d); want none", len(got), status)
	}
	if strings.Contains(body, sent) || strings.Contains(e.logs.String(), sent) {
		t.Errorf("the IdP token is in the answer (%v) or the log (%v)", strings.Contains(body, sent), strings.Contains(e.logs.String(), sent))
	}
}
