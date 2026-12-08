package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
)

// signInFor signs in for the resource res and returns the token response's access token and
// expires_in.
func (e *severalEnv) signInFor(res string) (access string, expiresIn float64) {
	e.t.Helper()
	code, _ := e.signIn(url.Values{"resource": {res}})
	status, body := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://127.0.0.1/callback"}, "code_verifier": {testVerifier}})
	access, _ = body["access_token"].(string)
	expiresIn, _ = body["expires_in"].(float64)
	if status != http.StatusOK || access == "" {
		e.t.Fatalf("redeeming the code for %s: %d %v", res, status, body)
	}
	return access, expiresIn
}

// Invariant 22 (ADR-0035 §2): each resource's upstream gets only its own resource's downstream
// token, in its own header, for its own downstream API, in both directions, for the same user, by
// Entra's On-Behalf-Of and by a token exchange alike. A client's copy of a resource's header is
// replaced, and the other resource's header never carries a token byward got.
func TestEachUpstreamGetsOnlyItsOwnResourcesDownstreamToken(t *testing.T) {
	files := fakeidp.Client{ID: fakeidp.NewGUID()} // b's downstream API at Entra
	for _, tc := range []struct {
		name       string
		o          severalOptions
		audA, audB string // the downstream token's aud at a's and at b's upstream
	}{
		{"On-Behalf-Of", severalOptions{idp: []fakeidp.Option{fakeidp.WithClient(files)}, keys: map[string]map[string]any{
			"a": {"obo-scopes": []string{graphUserRead}},
			"b": {"obo-scopes": []string{"api://" + files.ID + "/Files.Read"}, "obo-header": "X-Files-Token"},
		}}, fakeidp.GraphAppID, files.ID},
		{"token exchange", severalOptions{exchange: true, keys: map[string]map[string]any{
			"a": {"obo-audience": "api-a", "obo-scopes": []string{"api-a"}},
			"b": {"obo-audience": "api-b", "obo-scopes": []string{"api-b"}, "obo-header": "X-Files-Token"},
		}}, "api-a", "api-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := severalServerWith(t, tc.o)
			sides := []struct{ own, header, otherHeader, aud string }{
				{resourceA, "X-Byward-Downstream-Token", "X-Files-Token", tc.audA},
				{resourceB, "X-Files-Token", "X-Byward-Downstream-Token", tc.audB},
			}
			got := map[string]string{} // each resource's downstream token, as its upstream got it
			for _, c := range sides {
				access, _ := e.tokenFor(c.own)
				h := mcpHeader(access)
				h.Set(c.header, "Bearer forged")
				if w := e.callWith(c.own, h); w.Code != http.StatusOK {
					t.Fatalf("%s: %d %s", c.own, w.Code, w.Body)
				}
				last, _ := e.ups[c.own].Last()
				v := last.Header.Values(c.header)
				if len(v) != 1 || !strings.HasPrefix(v[0], "Bearer ") || strings.Contains(v[0], "forged") {
					t.Fatalf("%s's upstream got %s %q, want byward's one Bearer token, the client's removed", c.own, c.header, v)
				}
				got[c.own] = strings.TrimPrefix(v[0], "Bearer ")
				if aud := jwtClaims(t, got[c.own])["aud"]; aud != c.aud {
					t.Errorf("%s's upstream got a downstream token for %v, want its own API %s", c.own, aud, c.aud)
				}
				if v := last.Header.Values(c.otherHeader); len(v) != 0 {
					t.Errorf("%s's upstream got the other resource's header %s", c.own, c.otherHeader)
				}
			}
			for _, c := range sides {
				other := got[resourceA]
				if c.own == resourceA {
					other = got[resourceB]
				}
				for _, req := range e.ups[c.own].Requests() {
					for name, values := range req.Header {
						if slices.ContainsFunc(values, func(v string) bool { return strings.Contains(v, other) }) {
							t.Errorf("%s's upstream got the other resource's downstream token in %s", c.own, name)
						}
					}
				}
			}
		})
	}
}

// lastHeader is the header name of the last request res's upstream received.
func (e *severalEnv) lastHeader(res, name string) string {
	e.t.Helper()
	last, ok := e.ups[res].Last()
	if !ok {
		e.t.Fatalf("%s's upstream got no request", res)
	}
	return last.Header.Get(name)
}

// On-Behalf-Of is a resource's own (ADR-0035 §2, §11): with it on for a only, a's access token is
// capped at the IdP token's expiry and b's is not; a refusal of a's exchange is answered at a in
// the proxy's name, its error line names resource a, and b, which has no downstream API, is
// still relayed, with no downstream token header.
func TestOnBehalfOfIsOneResourcesOwn(t *testing.T) {
	const idpLife = 20 * time.Minute
	e := severalServerWith(t, severalOptions{idp: []fakeidp.Option{fakeidp.WithTokenLifetime(idpLife)}, keys: map[string]map[string]any{
		"a": {"obo-scopes": []string{graphUserRead}},
	}})
	accessA, lifeA := e.signInFor(resourceA)
	accessB, lifeB := e.signInFor(resourceB)
	if lifeA > (idpLife - broker.IdPTokenMargin).Seconds() {
		t.Errorf("a's access token lasts %vs: it outlives the IdP token its downstream token rides on", lifeA)
	}
	if lifeB != time.Hour.Seconds() {
		t.Errorf("b's access token lasts %vs, want the access-token lifetime (1h): b has no downstream token", lifeB)
	}

	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.ConsentRequired))
	before := len(e.ups[resourceA].Requests())
	w := e.call(resourceA, accessA)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "needs an administrator to grant access to https://graph.microsoft.com") {
		t.Fatalf("a refused: %d %s, want 200 with the proxy's answer", w.Code, w.Body)
	}
	if len(e.ups[resourceA].Requests()) != before {
		t.Error("a's refused request reached a's upstream")
	}
	var line map[string]any
	for _, l := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(l, "no downstream token for the upstream request") {
			_ = json.Unmarshal([]byte(l), &line)
		}
	}
	if reason, _ := line["reason"].(string); line["resource"] != "a" || !strings.HasPrefix(reason, "consent_required: ") {
		t.Errorf("the refusal's error line %v, want resource a and the reason consent_required; log:\n%s", line, e.logs)
	}

	if w := e.call(resourceB, accessB); w.Code != http.StatusOK {
		t.Fatalf("b, beside a's refusal: %d %s", w.Code, w.Body)
	}
	if got := e.lastHeader(resourceB, "X-Byward-Downstream-Token"); got != "" {
		t.Errorf("b's upstream got a downstream token header %q", got)
	}
}

// A discovery document without the token-exchange grant (ADR-0033 §4) is warned about, at the first
// exchange and in doctor, naming the resource's own obo-audience key, never a flat variable the file
// replaced.
func TestAnUnadvertisedExchangeNamesTheResourcesOwnSetting(t *testing.T) {
	e := severalServerWith(t, severalOptions{exchange: true, idp: []fakeidp.Option{fakeidp.WithTokenExchangeUnadvertised(true)},
		keys: map[string]map[string]any{"a": {"obo-audience": "api-a", "obo-scopes": []string{"api-a"}}}})
	const setting = "BYWARD_RESOURCES_FILE: resource a: obo-audience"
	access, _ := e.tokenFor(resourceA)
	if w := e.call(resourceA, access); w.Code != http.StatusOK {
		t.Fatalf("a: %d %s", w.Code, w.Body)
	}
	if logs := e.logs.String(); !strings.Contains(logs, `"msg":"the IdP's discovery document does not list the token-exchange grant","setting":"`+setting+`"`) {
		t.Errorf("the first exchange's warning does not name %s; log:\n%s", setting, logs)
	}
	ip, err := newIdentityProvider(e.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range ip.diagnose(context.Background(), time.Now()) {
		if r.Name == doctor.CheckDiscovery.Name() {
			found = true
			if r.Status != doctor.Warn || !strings.Contains(r.Message, "the token-exchange grant "+setting+" needs") || strings.Contains(r.Message, "BYWARD_OBO_AUDIENCE") {
				t.Errorf("doctor's discovery: %v %q, want a warning naming %s", r.Status, r.Message, setting)
			}
		}
	}
	if !found {
		t.Error("doctor reported no discovery result")
	}
}
