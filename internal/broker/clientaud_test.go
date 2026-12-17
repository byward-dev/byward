package broker

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// /token and /revoke accept a client assertion whose aud is the token endpoint (RFC 7523) or the
// issuer alone (RFC 10070 §4, the MCP TypeScript SDK's default), as the metadata advertises them, and
// refuse a near miss of either (#997).
func TestClientAssertionAudIsTheTokenEndpointOrTheIssuerAlone(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	// The client set up as in TestClientAssertionAtTokenAndRevokeIgnoresKeysTheAssertionOffers.
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &cert.Key.PublicKey, KeyID: "k0", Use: "sig", Algorithm: "PS256"}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := staticRegistry(t, `{"clients":[{"client_id":"jwt","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://a.example/cb"],"jwks":`+string(jwks)+`}]}`, nil)
	e := newEnv(t, func(c *Config) { c.Clients = reg })
	var md map[string]any
	res := e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil)
	err = json.NewDecoder(res.Body).Decode(&md)
	_ = res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	advertisedIssuer, okIssuer := md["issuer"].(string)
	advertisedToken, okToken := md["token_endpoint"].(string)
	if !okIssuer || !okToken {
		t.Fatalf("the metadata has no issuer or token_endpoint string: %v", md)
	}
	for _, tc := range []struct {
		name string
		aud  any
		ok   bool
	}{
		{"the token endpoint", advertisedToken, true},
		{"the issuer", advertisedIssuer, true},
		{"the issuer, one-element array", []any{advertisedIssuer}, true},
		{"the issuer and the token endpoint", []any{advertisedIssuer, advertisedToken}, true},
		{"the issuer beside another value", []any{advertisedIssuer, "https://other.example"}, false},
		{"the issuer with a trailing slash", advertisedIssuer + "/", false},
		{"the issuer with a trailing slash, one-element array", []any{advertisedIssuer + "/"}, false},
		{"the token endpoint with a trailing slash", advertisedToken + "/", false},
	} {
		for endpoint, ep := range clientAuthEndpoints {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				s, err := cert.SignJWT("PS256", map[string]any{"kid": "k0"}, map[string]any{"iss": "jwt", "sub": "jwt", "aud": tc.aud,
					"jti": fakeidp.NewGUID(), "iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix()})
				if err != nil {
					t.Fatal(err)
				}
				f := url.Values{"client_id": {"jwt"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {s}}
				for k, v := range ep.form {
					f[k] = v
				}
				res := e.do(t, "POST", "/"+endpoint, f, nil)
				_ = res.Body.Close()
				want := http.StatusUnauthorized
				if tc.ok {
					want = ep.authorized
				}
				if res.StatusCode != want {
					t.Fatalf("aud %v: status %d, want %d", tc.aud, res.StatusCode, want)
				}
			})
		}
	}
}

// Each accepted client assertion's aud form is recorded on token_issued and counted; a form other
// than the issuer alone is warned about once per client, naming the client and the form, never the
// assertion (#1061). Two sign-ins of one client warn once; another client is warned about apart.
func TestAClientAssertionsAudFormIsRecordedAndAnyButTheIssuerWarnedOncePerClient(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &cert.Key.PublicKey, KeyID: "k0", Use: "sig", Algorithm: "PS256"}}})
	if err != nil {
		t.Fatal(err)
	}
	const other = "other-jwt-client"
	client := func(id string) string {
		return `{"client_id":"` + id + `","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["` + clientCB + `"],"jwks":` + string(jwks) + `}`
	}
	for _, tc := range []struct {
		name  string
		aud   func(issuer, tokenEndpoint string) any
		form  string
		warns bool
	}{
		{"the issuer", func(iss, _ string) any { return iss }, "issuer", false},
		{"the issuer, one-element array", func(iss, _ string) any { return []any{iss} }, "issuer", false},
		{"the token endpoint", func(_, te string) any { return te }, "token_endpoint", true},
		{"the token endpoint beside another value", func(_, te string) any { return []any{"https://other.example", te} }, "token_endpoint", true},
		{"the issuer and the token endpoint", func(iss, te string) any { return []any{iss, te} }, "issuer_and_token_endpoint", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var observed []string
			reg := staticRegistry(t, `{"clients":[`+client(clientID)+`,`+client(other)+`]}`, nil)
			e := newEnv(t, func(c *Config) {
				c.Clients = reg
				c.ObserveAssertionAud = func(form string) { observed = append(observed, form) }
			})
			aud := tc.aud(e.cfg.Issuer, e.cfg.Issuer+"/token")
			var assertions []string
			redeem := func(id string) {
				t.Helper()
				s, err := cert.SignJWT("PS256", map[string]any{"kid": "k0"}, map[string]any{"iss": id, "sub": id, "aud": aud,
					"jti": fakeidp.NewGUID(), "iat": e.now.Unix(), "exp": e.now.Add(2 * time.Minute).Unix()})
				if err != nil {
					t.Fatal(err)
				}
				assertions = append(assertions, s)
				code := e.signIn(t, url.Values{"client_id": {id}}).Query().Get("code")
				if res, body := e.redeem(t, code, url.Values{"client_id": {id}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {s}}); res.StatusCode != http.StatusOK {
					t.Fatalf("token: %d %v", res.StatusCode, body)
				}
			}
			redeem(clientID)
			redeem(clientID)
			redeem(other)
			issued := e.auditEvents(t, "token_issued")
			if len(issued) != 3 {
				t.Fatalf("%d token_issued records, want 3", len(issued))
			}
			for _, rec := range issued {
				wantFields(t, "token_issued", rec, map[string]any{"client_assertion_aud": tc.form})
			}
			if want := []string{tc.form, tc.form, tc.form}; !slices.Equal(observed, want) {
				t.Errorf("observed %v, want %v", observed, want)
			}
			var warned []string
			for _, line := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
				var rec map[string]any
				if json.Unmarshal([]byte(line), &rec) != nil || rec["level"] != "WARN" || rec["client_assertion_aud"] == nil {
					continue
				}
				if rec["client_assertion_aud"] != tc.form || !strings.Contains(rec["msg"].(string), "oauth-authorization-server") {
					t.Errorf("warning %v, want the form %s and what to send instead", rec, tc.form)
				}
				warned = append(warned, rec["client_id"].(string))
			}
			want := []string{clientID, other}
			if !tc.warns {
				want = nil
			}
			if !slices.Equal(warned, want) {
				t.Errorf("warnings for %v, want %v", warned, want)
			}
			for _, a := range assertions {
				if strings.Contains(e.logs.String(), a) || strings.Contains(e.audit.String(), a) {
					t.Fatal("a client assertion reached the log")
				}
			}
		})
	}
}
