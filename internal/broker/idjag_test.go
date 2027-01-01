package broker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/token"
)

// idjagIssuer is the ID-JAG issuer the fake verifier vouches for.
const idjagIssuer = "https://idp.example.com"

// fakeIDJAGs is an IDJAGVerifier that vouches for one ID-JAG, the string "id-jag", or fails with err.
type fakeIDJAGs struct {
	id       idp.Identity
	j        idp.IDJAG
	err      error
	audience string // the audience it was last asked for
}

func (f *fakeIDJAGs) VerifyIDJAG(_ context.Context, raw, audience string) (idp.Identity, idp.IDJAG, error) {
	f.audience = audience
	switch {
	case f.err != nil:
		return idp.Identity{}, idp.IDJAG{}, f.err
	case raw != "id-jag":
		return idp.Identity{}, idp.IDJAG{}, &idp.Error{Class: idp.Fatal, Err: errors.New("not the ID-JAG")}
	}
	return f.id, f.j, nil
}

// newIDJAGs is a verifier vouching for an ID-JAG issued to clientID for a user, valid for 5 minutes.
func newIDJAGs() *fakeIDJAGs {
	return &fakeIDJAGs{id: idp.Identity{Subject: "user-1", Issuer: idjagIssuer, Roles: []string{"reader"}},
		j: idp.IDJAG{Issuer: idjagIssuer, ID: "jti-1", ClientID: clientID, Expiry: t0.Add(5 * time.Minute)}}
}

// withIDJAGs turns ID-JAG redemption on with v.
func withIDJAGs(v IDJAGVerifier) func(*Config) { return func(c *Config) { c.IDJAG = v } }

// redeemIDJAGForm is a jwt-bearer request with the ID-JAG, from clientID with a secret, overridden.
func redeemIDJAGForm(override url.Values) url.Values {
	f := url.Values{"grant_type": {registration.GrantJWTBearer}, "assertion": {"id-jag"}, "client_id": {clientID}, "client_secret": {"s"}}
	for k, v := range override {
		if v == nil {
			f.Del(k)
		} else {
			f[k] = v
		}
	}
	return f
}

// tokenAnswer is a /token response's status and JSON body.
func (e *env) tokenAnswer(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	res := e.do(t, "POST", "/token", form, nil)
	var body map[string]any
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, body
}

// An ID-JAG from an authenticated client that registered the jwt-bearer grant, issued to it, is
// redeemed for one access token (ADR-0034 §6): the response grants the resource's scope and no
// refresh token; the grant holds no IdP tokens and lasts one access lifetime; the verifier was
// asked for the broker's issuer as audience; token_issued says the grant came from an ID-JAG.
func TestAnIDJAGIsRedeemedForOneAccessToken(t *testing.T) {
	v := newIDJAGs()
	e := newEnv(t, withIDJAGs(v))
	status, body := e.tokenAnswer(t, redeemIDJAGForm(nil))
	if status != http.StatusOK || body["token_type"] != "Bearer" || body["scope"] != "mcp" || body["access_token"] == nil {
		t.Fatalf("%d %v", status, body)
	}
	if _, ok := body["refresh_token"]; ok {
		t.Fatalf("a refresh token was issued: %v", body)
	}
	if v.audience != issuer {
		t.Errorf("verified for audience %q, want the broker's issuer %q", v.audience, issuer)
	}
	g, err := e.st.Grant(context.Background(), lastGrant(e.st))
	if err != nil {
		t.Fatal(err)
	}
	if g.ClientID != clientID || g.Subject != "user-1" || g.Issuer != idjagIssuer || g.Resource != resourceID || len(g.IdPTokens) != 0 ||
		!g.ExpiresAt.Equal(t0.Add(DefaultAccessLifetime)) || !slices.Equal(g.Scopes, []string{"mcp"}) {
		t.Errorf("grant %+v", g)
	}
	claims, err := e.sealer.Open(token.Access, body["access_token"].(string))
	if err != nil || claims.Subject != "user-1" || claims.ClientID != clientID || claims.GrantID != g.ID {
		t.Errorf("access token %+v, %v", claims, err)
	}
	recs := e.auditEvents(t, "token_issued")
	if len(recs) != 1 {
		t.Fatalf("token_issued records: %v", recs)
	}
	wantFields(t, "token_issued", recs[0], map[string]any{"grant_origin": "id-jag", "client_id": clientID, "user_key": "user-1", "grant_id": g.ID})
}

// usedClients is a registry whose clients count their uses (useRecorder).
type usedClients struct {
	registration.Registry
	uses int
}

type usedClient struct {
	registration.Client
	r *usedClients
}

func (u *usedClients) Client(ctx context.Context, id string) (registration.Client, error) {
	c, err := u.Registry.Client(ctx, id)
	return usedClient{c, u}, err
}

func (c usedClient) RecordUse(context.Context, time.Time) error { c.r.uses++; return nil }

// A client that redeems ID-JAGs is one in use, as one that redeems a code is: each redemption tells its
// registry so, and a refused one does not (#1406).
func TestAnIDJAGRedemptionRecordsTheClientsUse(t *testing.T) {
	clients := &usedClients{}
	e := newEnv(t, withIDJAGs(newIDJAGs()), func(c *Config) { clients.Registry, c.Clients = c.Clients, clients })
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(url.Values{"assertion": {"another"}})); status != http.StatusBadRequest || clients.uses != 0 {
		t.Fatalf("a refused ID-JAG: %d %v, %d uses, want none", status, body, clients.uses)
	}
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK || clients.uses != 1 {
		t.Fatalf("%d %v, %d uses, want one", status, body, clients.uses)
	}
}

// An ID-JAG's access token carries the roles and groups its resource's caller sets name, as a sign-in's
// does, though the resource asserts none (ADR-0036 §11): its tool permissions decide on them.
func TestAnIDJAGsTokenCarriesTheCallerSetsClaims(t *testing.T) {
	e := newEnv(t, withIDJAGs(newIDJAGs()), func(c *Config) {
		c.Resources[0].Assert = resource.Asserted{}
		c.Resources[0].CallerClaims = func(c resource.Claims) resource.Claims { return resource.Claims{Roles: c.Roles} }
	})
	status, body := e.tokenAnswer(t, redeemIDJAGForm(nil))
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	claims, err := e.sealer.Open(token.Access, body["access_token"].(string))
	if err != nil || !slices.Equal(claims.Roles, []string{"reader"}) {
		t.Errorf("access token %+v, %v; want the caller sets' role reader", claims, err)
	}
}

// An ID-JAG's scope with offline_access is granted without it: no refresh token comes of an ID-JAG
// (ADR-0034 §6), and the response reports the scope granted.
func TestAnIDJAGsOfflineAccessIsNotGranted(t *testing.T) {
	v := newIDJAGs()
	v.j.Scope = "mcp offline_access"
	e := newEnv(t, withIDJAGs(v))
	status, body := e.tokenAnswer(t, redeemIDJAGForm(nil))
	if status != http.StatusOK || body["scope"] != "mcp" || body["refresh_token"] != nil {
		t.Fatalf("%d %v, want scope mcp and no refresh token", status, body)
	}
	if g, err := e.st.Grant(context.Background(), lastGrant(e.st)); err != nil || !slices.Equal(g.Scopes, []string{"mcp"}) {
		t.Fatalf("grant scopes %v, %v", g.Scopes, err)
	}
}

// noJWTBearer is a client that did not register the jwt-bearer grant, as a DCR client never does.
type noJWTBearer struct{ registration.Client }

func (noJWTBearer) AllowsGrantType(g string) bool { return g != registration.GrantJWTBearer }

// redirectDenied is a client whose redirect host the operator denied after lookup (ADR-0008 §9).
type redirectDenied struct{ registration.Client }

func (redirectDenied) Denied() bool { return true }

// deniedRegistry refuses every client lookup as a denylist hit (ADR-0008 §9).
type deniedRegistry struct{}

func (deniedRegistry) Client(context.Context, string) (registration.Client, error) {
	return nil, registration.ErrClientDenied
}

// Each refusal of an ID-JAG redemption has its code (ADR-0034 §1-§5): a client that is unknown,
// denied at lookup or sent no credential is invalid_client; one that may not use the grant, a user
// the gate refuses and a resource that needs a sign-in are access_denied, which a new ID-JAG will
// not change; an ID-JAG that fails its checks, is another client's, names a resource this server
// does not serve or several, or was already spent is invalid_grant; the IdP's keys or the store out
// of reach are 503.
func TestAnIDJAGRedemptionIsRefusedWithItsCode(t *testing.T) {
	served2, _ := url.Parse("https://mcp.example.com/other")
	twoResources := func(c *Config) {
		ring, _ := keyRing(t)
		s, _ := token.NewSealer(ring, served2.String())
		c.Resources = append(c.Resources, Resource{URL: served2, Scope: "mcp2", Sealer: s})
	}
	for name, tc := range map[string]struct {
		opts   []func(*Config)
		change func(*fakeIDJAGs)
		form   url.Values
		status int
		code   string
	}{
		"no credential":                       {form: url.Values{"client_secret": nil}, status: 401, code: "invalid_client"},
		"an unknown client":                   {form: url.Values{"client_id": {"nobody"}}, status: 401, code: "invalid_client"},
		"a client denied at lookup":           {opts: []func(*Config){func(c *Config) { c.Clients = deniedRegistry{} }}, status: 401, code: "invalid_client"},
		"a client without the grant":          {opts: []func(*Config){wrapClients(func(c registration.Client) registration.Client { return noJWTBearer{c} })}, status: 400, code: "access_denied"},
		"a client denied by redirect host":    {opts: []func(*Config){wrapClients(func(c registration.Client) registration.Client { return redirectDenied{c} })}, status: 400, code: "access_denied"},
		"no assertion":                        {form: url.Values{"assertion": nil}, status: 400, code: "invalid_request"},
		"an assertion that is no ID-JAG":      {form: url.Values{"assertion": {"an ID token"}}, status: 400, code: "invalid_grant"},
		"the IdP's keys out of reach":         {change: func(f *fakeIDJAGs) { f.err = &idp.Error{Class: idp.Unavailable, Err: errors.New("keys")} }, status: 503, code: "temporarily_unavailable"},
		"another client's ID-JAG":             {change: func(f *fakeIDJAGs) { f.j.ClientID = otherClientID }, status: 400, code: "invalid_grant"},
		"a resource not served":               {change: func(f *fakeIDJAGs) { f.j.Resources = []string{"https://elsewhere.example/mcp"} }, status: 400, code: "invalid_grant"},
		"two resources":                       {opts: []func(*Config){twoResources}, change: func(f *fakeIDJAGs) { f.j.Resources = []string{resourceID, served2.String()} }, status: 400, code: "invalid_grant"},
		"a resource parameter of another":     {opts: []func(*Config){twoResources}, form: url.Values{"resource": {served2.String()}}, status: 400, code: "invalid_target"},
		"a scope not served":                  {change: func(f *fakeIDJAGs) { f.j.Scope = "admin" }, status: 400, code: "invalid_scope"},
		"a resource that needs a sign-in":     {opts: []func(*Config){func(c *Config) { c.Resources[0].CapAccessToIdPToken = true }}, status: 400, code: "access_denied"},
		"a user the gate refuses":             {opts: []func(*Config){func(c *Config) { c.Gate = roleGate{"admin"} }}, status: 400, code: "access_denied"},
		"a gate that cannot decide":           {opts: []func(*Config){func(c *Config) { c.Gate = brokenGate{} }}, status: 500, code: "server_error"},
		"the store out of reach at the spend": {opts: []func(*Config){func(c *Config) { c.Store = failingStore(errStoreDown, "SpendAssertion") }}, status: 503, code: "temporarily_unavailable"},
		"the store failing at the grant":      {opts: []func(*Config){func(c *Config) { c.Store = failingStore(errStoreDown, "CreateGrant") }}, status: 500, code: "server_error"},
	} {
		t.Run(name, func(t *testing.T) {
			v := newIDJAGs()
			if tc.change != nil {
				tc.change(v)
			}
			e := newEnv(t, append([]func(*Config){withIDJAGs(v)}, tc.opts...)...)
			status, body := e.tokenAnswer(t, redeemIDJAGForm(tc.form))
			if status != tc.status || body["error"] != tc.code {
				t.Fatalf("%d %v, want %d %s", status, body, tc.status, tc.code)
			}
			if len(e.auditEvents(t, "token_issued")) != 0 {
				t.Fatal("a token was issued")
			}
		})
	}
}

// An ID-JAG the adapter refuses is audited with the OAuth error code, and its log line says why, with the
// same request ID, as docs/how-to/id-jag.md tells the operator. The client is not told why.
func TestAnIDJAGTheAdapterRefusesIsLoggedWithWhy(t *testing.T) {
	e := newEnv(t, withIDJAGs(newIDJAGs()))
	status, body := e.tokenAnswer(t, redeemIDJAGForm(url.Values{"assertion": {"an ID token"}}))
	if desc, _ := body["error_description"].(string); status != http.StatusBadRequest || strings.Contains(desc, "not the ID-JAG") {
		t.Fatalf("%d %v, want 400 without the adapter's reason", status, body)
	}
	rejected := e.oneAuditEvent(t, "token_rejected", map[string]any{"reason": "invalid_grant", "request_id": "*"})
	recs := e.logRecords(t, "an ID-JAG was refused")
	if len(recs) != 1 {
		t.Fatalf("want 1 log line on the refusal, got %d: %v", len(recs), recs)
	}
	wantFields(t, "the log line", recs[0], map[string]any{"client_id": clientID, "request_id": rejected["request_id"]})
	if why, _ := recs[0]["error"].(string); !strings.Contains(why, "not the ID-JAG") {
		t.Errorf("error = %q, want the adapter's reason", why)
	}
}

// wrapClients changes every client the env's registry returns with wrap.
func wrapClients(wrap func(registration.Client) registration.Client) func(*Config) {
	return func(c *Config) { c.Clients = clientsChangedBy{inner: c.Clients, change: wrap} }
}

// A gate denial of an ID-JAG's user is audited as at sign-in (ADR-0015 §5): the rule, the client
// and the user key.
func TestAnIDJAGUserTheGateRefusesIsAudited(t *testing.T) {
	e := newEnv(t, withIDJAGs(newIDJAGs()), func(c *Config) { c.Gate = roleGate{"admin"} })
	if status, _ := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusBadRequest {
		t.Fatalf("status %d", status)
	}
	recs := e.auditEvents(t, "access_denied")
	if len(recs) != 1 {
		t.Fatalf("access_denied records: %v", recs)
	}
	wantFields(t, "access_denied", recs[0], map[string]any{"reason": "role", "client_id": clientID, "user_key": "user-1"})
}

// An ID-JAG is redeemed once (ADR-0034 §7): the second redemption is invalid_grant and issues
// nothing, and a refused one (here by the gate) does not spend it.
func TestAnIDJAGIsRedeemedOnce(t *testing.T) {
	allow := true
	e := newEnv(t, withIDJAGs(newIDJAGs()), func(c *Config) {
		c.Gate = gateFunc(func(context.Context, idp.Identity) error {
			if allow {
				return nil
			}
			return denial{}
		})
	})
	allow = false
	if status, _ := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusBadRequest {
		t.Fatalf("denied redemption: %d", status)
	}
	allow = true
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK {
		t.Fatalf("first redemption after a denial: %d %v", status, body)
	}
	// The spend holds until the ID-JAG's exp plus the leeway the verifier allows past it.
	e.now = t0.Add(5*time.Minute + idp.Leeway - time.Second)
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("second redemption, a second before the ID-JAG's exp and leeway: %d %v", status, body)
	}
	if n := len(e.auditEvents(t, "token_issued")); n != 1 {
		t.Fatalf("%d tokens issued, want 1", n)
	}
}

// An ID-JAG's replay key and a client assertion's never meet (ADR-0034 §7): a client assertion
// whose client ID is the ID-JAG issuer, with the ID-JAG's jti, spends iss + 0x00 + jti, which does
// not block the ID-JAG.
func TestAClientAssertionWithAnIDJAGsJTIDoesNotBlockIt(t *testing.T) {
	e := newEnv(t, withIDJAGs(newIDJAGs()))
	assertionKey := sha256.Sum256([]byte(idjagIssuer + "\x00" + "jti-1")) // registration's key: client ID, 0x00, jti
	exp := t0.Add(10 * time.Minute)
	if err := e.st.SpendAssertion(context.Background(), assertionKey, t0, exp); err != nil {
		t.Fatal(err)
	}
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK {
		t.Fatalf("ID-JAG after the assertion: %d %v", status, body)
	}
}

// With the setting off (no verifier) the jwt-bearer grant stays unsupported and the metadata does
// not advertise it or the ID-JAG profile; with it on, both are advertised and the error lists it.
func TestTheJWTBearerGrantIsServedOnlyWithIDJAGsOn(t *testing.T) {
	for name, tc := range map[string]struct {
		opts     []func(*Config)
		grants   []string
		profiles []string
	}{
		"off": {grants: []string{"authorization_code", "refresh_token"}},
		"on": {opts: []func(*Config){withIDJAGs(newIDJAGs())}, grants: []string{"authorization_code", "refresh_token", registration.GrantJWTBearer},
			profiles: []string{"urn:ietf:params:oauth:grant-profile:id-jag"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.opts...)
			var md struct {
				Grants   []string `json:"grant_types_supported"`
				Profiles []string `json:"authorization_grant_profiles_supported"`
			}
			if err := json.NewDecoder(e.do(t, "GET", "/.well-known/oauth-authorization-server", nil, nil).Body).Decode(&md); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(md.Grants, tc.grants) || !slices.Equal(md.Profiles, tc.profiles) {
				t.Errorf("grants %v, profiles %v; want %v, %v", md.Grants, md.Profiles, tc.grants, tc.profiles)
			}
			status, body := e.tokenAnswer(t, url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}})
			desc, _ := body["error_description"].(string)
			if want := "supported: " + strings.Join(tc.grants, ", ") + " ("; status != 400 || body["error"] != "unsupported_grant_type" || !strings.HasPrefix(desc, want) {
				t.Errorf("unsupported grant: %d %v, want it to list %s", status, body, want)
			}
			if tc.profiles == nil {
				if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != 400 || body["error"] != "unsupported_grant_type" {
					t.Errorf("jwt-bearer with the setting off: %d %v", status, body)
				}
			}
		})
	}
}

// An ID-JAG redeemed at one replica is refused at another sharing its store (ADR-0034 §7): the
// spend is the store's, not a replica's memory.
func TestAnIDJAGRedeemedAtOneReplicaIsRefusedAtAnother(t *testing.T) {
	e := newEnv(t, withIDJAGs(newIDJAGs()))
	other := newEnv(t, withIDJAGs(newIDJAGs()), func(c *Config) { c.Store = e.st })
	if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK {
		t.Fatalf("first replica: %d %v", status, body)
	}
	if status, body := other.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("second replica: %d %v, want 400 invalid_grant", status, body)
	}
}

// An ID-JAG's grant holds no IdP tokens, so neither cap on sign-in grants applies to it (ADR-0006,
// amendments 2026-12-18 and 2026-12-27): past MaxGrantsPerSubject exchanges for a signed-in user,
// and a sign-in after them whose code is redeemed (so both caps run), end no grant: the user's first
// sign-in still works, nothing is audited as revoked and nothing is counted.
func TestIDJAGExchangesNeverCountAgainstOrEvictTheUsersSignIns(t *testing.T) {
	evictions := 0
	v := newIDJAGs()
	e := newEnv(t, withIDJAGs(v), func(c *Config) { c.ObserveEviction = func() { evictions++ } })
	first := e.offline(t)
	g, err := e.st.Grant(context.Background(), e.st.GrantIDs()[0])
	if err != nil {
		t.Fatal(err)
	}
	v.id.Subject = g.Subject // the same user key as the sign-in's (ADR-0034 §8)
	for i := range MaxGrantsPerSubject + 1 {
		v.j.ID, v.j.Expiry = fmt.Sprintf("jti-%d", i), e.now.Add(5*time.Minute)
		if status, body := e.tokenAnswer(t, redeemIDJAGForm(nil)); status != http.StatusOK {
			t.Fatalf("exchange %d: %d %v", i, status, body)
		}
	}
	e.offline(t)
	for _, id := range e.st.GrantIDs() {
		if e.grantGone(t, id) {
			t.Fatalf("grant %s was ended", id)
		}
	}
	if n := len(e.st.GrantIDs()); n != MaxGrantsPerSubject+3 {
		t.Fatalf("%d grants created, want %d", n, MaxGrantsPerSubject+3)
	}
	if !e.valid(t, first["access_token"].(string)) || evictions != 0 {
		t.Fatalf("first sign-in's token valid %v, %d evictions; want valid and none", e.valid(t, first["access_token"].(string)), evictions)
	}
	if recs := e.auditEvents(t, "grant_revoked"); len(recs) != 0 {
		t.Fatalf("grant_revoked records %v, want none", recs)
	}
}
