package broker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// /token and /revoke accept a client assertion whose aud is the token endpoint (RFC 7523) or the
// issuer alone (RFC 10070 §4, the MCP TypeScript SDK's default), as the metadata advertises them, and
// refuse a near miss of either (#997).
func TestClientAssertionAudIsTheTokenEndpointOrTheIssuerAlone(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	reg := staticRegistry(t, `{"clients":[`+jwtClient(t, cert, "jwt")+`]}`, nil)
	e := newEnv(t, func(c *Config) { c.Clients = reg })
	var md map[string]any
	res := e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil)
	err := json.NewDecoder(res.Body).Decode(&md)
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
				f := assertionForm("jwt", e.signedAssertion(t, cert, "jwt", tc.aud))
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

// Each accepted client assertion's aud form is counted at /token and /revoke and recorded on
// token_issued, a refresh's included; a form other than the issuer alone is warned about once per
// client, naming the client and the form, never the assertion (#1061). Two authentications of one
// client warn once; another client is warned about apart.
func TestAClientAssertionsAudFormIsRecordedAndAnyButTheIssuerWarnedOncePerClient(t *testing.T) {
	cert := fakeidp.NewCertificate(t)
	const other = "other-jwt-client"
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
		for _, endpoint := range []string{"token", "revoke"} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				var observed []string
				reg := staticRegistry(t, `{"clients":[`+jwtClient(t, cert, clientID)+`,`+jwtClient(t, cert, other)+`]}`, nil)
				e := newEnv(t, func(c *Config) {
					c.Clients = reg
					c.ObserveAssertionAud = func(form string) { observed = append(observed, form) }
				})
				aud := tc.aud(e.cfg.Issuer, e.cfg.Issuer+"/token")
				var assertions []string
				var refresh string // the first redemption's refresh token, redeemed again with an assertion
				authenticate := func(id string) {
					t.Helper()
					a := e.signedAssertion(t, cert, id, aud)
					assertions = append(assertions, a)
					if endpoint == "revoke" {
						f := assertionForm(id, a)
						f.Set("token", "unknown")
						if res := e.do(t, "POST", "/revoke", f, nil); res.StatusCode != http.StatusOK {
							t.Fatalf("revoke: %d", res.StatusCode)
						}
						return
					}
					code := e.signIn(t, url.Values{"client_id": {id}}).Query().Get("code")
					res, body := e.redeem(t, code, assertionForm(id, a))
					if res.StatusCode != http.StatusOK {
						t.Fatalf("token: %d %v", res.StatusCode, body)
					}
					if rt, ok := body["refresh_token"].(string); ok && refresh == "" {
						refresh = rt
					}
				}
				authenticate(clientID)
				authenticate(clientID)
				authenticate(other)
				want := []string{tc.form, tc.form, tc.form}
				if endpoint == "token" { // a refresh records the form on its token_issued too
					if refresh == "" {
						t.Fatal("no refresh token to redeem")
					}
					f := assertionForm(clientID, e.signedAssertion(t, cert, clientID, aud))
					f.Set("grant_type", "refresh_token")
					f.Set("refresh_token", refresh)
					if res := e.do(t, "POST", "/token", f, nil); res.StatusCode != http.StatusOK {
						t.Fatalf("refresh: %d", res.StatusCode)
					}
					want = append(want, tc.form)
					issued := e.auditEvents(t, "token_issued")
					if len(issued) != 4 {
						t.Fatalf("%d token_issued records, want 4", len(issued))
					}
					for _, rec := range issued {
						wantFields(t, "token_issued", rec, map[string]any{"client_assertion_aud": tc.form})
					}
				}
				if !slices.Equal(observed, want) {
					t.Errorf("observed %v, want %v", observed, want)
				}
				var warned []string
				for _, rec := range e.logRecords(t, assertionAudWarning) {
					if rec["level"] != "WARN" || rec["client_assertion_aud"] != tc.form {
						t.Errorf("warning %v, want WARN with the form %s", rec, tc.form)
					}
					warned = append(warned, fmt.Sprint(rec["client_id"]))
				}
				wantWarned := []string{clientID, other}
				if !tc.warns {
					wantWarned = nil
				}
				if !slices.Equal(warned, wantWarned) {
					t.Errorf("warnings for %v, want %v", warned, wantWarned)
				}
				for _, a := range assertions {
					if strings.Contains(e.logs.String(), a) || strings.Contains(e.audit.String(), a) {
						t.Fatal("a client assertion reached the log")
					}
				}
			})
		}
	}
}

// The table of warned clients is bounded (#1061): each of the first audWarnedClients clients is warned
// about once, and every client after them shares one warning, so a stream of CIMD client IDs cannot
// grow it.
func TestTheAudWarningsHoldABoundedNumberOfClients(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	w := newAudWarnings(func() time.Time { return now })
	for i := range 10_000 {
		id := fmt.Sprintf("https://c%d.example/client.json", i)
		if ok, _ := w.Allow(id); !ok {
			t.Fatalf("client %d not warned about", i)
		}
		if ok, _ := w.Allow(id); ok {
			t.Fatalf("client %d warned about twice", i)
		}
	}
	if ok, _ := w.Allow("https://late-1.example/client.json"); !ok {
		t.Fatal("the first client past the table not warned about")
	}
	now = now.Add(100 * 365 * 24 * time.Hour) // the warnings never lapse
	if ok, _ := w.Allow("https://late-2.example/client.json"); ok {
		t.Fatal("a second client past the table warned about: the table is not bounded")
	}
	if ok, _ := w.Allow("https://c0.example/client.json"); ok {
		t.Fatal("a client warned about again a century later")
	}
}
