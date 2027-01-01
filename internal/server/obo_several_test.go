package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/poll"
)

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

// lastHeader is the value of the header name on the last request res's upstream received.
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
// the proxy's name, its error line, audit record and metric name resource a, and b, which has no downstream API, is
// still relayed, with no downstream token header.
func TestOnBehalfOfIsOneResourcesOwn(t *testing.T) {
	const idpLife = 20 * time.Minute
	e := severalServerWith(t, severalOptions{env: []string{internalListen}, idp: []fakeidp.Option{fakeidp.WithTokenLifetime(idpLife)}, keys: map[string]map[string]any{
		"a": {"obo-scopes": []string{graphUserRead}},
	}})
	tokens := map[string]map[string]any{}
	for _, res := range []string{resourceA, resourceB} {
		code, _ := e.signIn(url.Values{"resource": {res}})
		tokens[res] = e.redeemed(code, "")
	}
	accessA, accessB := tokens[resourceA]["access_token"].(string), tokens[resourceB]["access_token"].(string)
	lifeA, lifeB := tokens[resourceA]["expires_in"].(float64), tokens[resourceB]["expires_in"].(float64)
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
	for _, r := range logsink.Records[map[string]any](t, e.logs.String()) {
		if r["msg"] == "no downstream token for the upstream request; answered in the proxy's name" {
			line = r
		}
	}
	if reason, _ := line["reason"].(string); line["resource"] != "a" || !strings.HasPrefix(reason, "consent_required: ") {
		t.Errorf("the refusal's error line %v, want resource a and the reason consent_required; log:\n%s", line, e.logs)
	}
	if refused := auditRecords(t, e.logs.String(), audit.DownstreamTokenRefused); len(refused) != 1 || refused[0]["resource"] != "a" {
		t.Errorf("downstream_token_refused records %v, want one for resource a", refused)
	}
	if want := `byward_downstream_tokens_total{outcome="consent_required",resource="a"} 1`; !strings.Contains(internalMetrics(t, e.internal), want) {
		t.Errorf("/metrics has no %s", want)
	}

	if w := e.call(resourceB, accessB); w.Code != http.StatusOK {
		t.Fatalf("b, beside a's refusal: %d %s", w.Code, w.Body)
	}
	if got := e.lastHeader(resourceB, "X-Byward-Downstream-Token"); got != "" {
		t.Errorf("b's upstream got a downstream token header %q", got)
	}
}

// A discovery document without the token-exchange grant (ADR-0033 §4) is warned about, at each
// resource's first exchange naming that resource's own obo-audience key, and by doctor's check
// naming every resource's, never a flat variable the file replaced.
func TestAnUnadvertisedExchangeNamesTheResourcesOwnSetting(t *testing.T) {
	e := severalServerWith(t, severalOptions{exchange: true, idp: []fakeidp.Option{fakeidp.WithTokenExchangeUnadvertised(true)},
		keys: map[string]map[string]any{"a": {"obo-audience": "api-a", "obo-scopes": []string{"api-a"}}, "b": {"obo-audience": "api-b", "obo-scopes": []string{"api-b"}}}})
	const setting, settingB = "BYWARD_RESOURCES_FILE: resource a: obo-audience", "BYWARD_RESOURCES_FILE: resource b: obo-audience"
	for _, res := range []string{resourceA, resourceB} {
		access, _ := e.tokenFor(res)
		if w := e.call(res, access); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", res, w.Code, w.Body)
		}
	}
	var warned []string
	for _, r := range logsink.Records[struct{ Msg, Setting string }](t, e.logs.String()) {
		if r.Msg == "the IdP's discovery document does not list the token-exchange grant" {
			warned = append(warned, r.Setting)
		}
	}
	if !slices.Equal(warned, []string{setting, settingB}) {
		t.Errorf("the first exchanges at a, then b, warned naming %q, want each its own key: %s, then %s", warned, setting, settingB)
	}
	ip, err := newIdentityProvider(e.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range ip.diagnose(context.Background(), time.Now()) {
		if r.Name == doctor.CheckDiscovery.Name() {
			found = true
			if r.Status != doctor.Warn || !strings.Contains(r.Message, "the token-exchange grant "+setting+", "+settingB+" needs") || strings.Contains(r.Message, "BYWARD_OBO_AUDIENCE") {
				t.Errorf("doctor's discovery: %v %q, want a warning naming %s and %s", r.Status, r.Message, setting, settingB)
			}
		}
	}
	if !found {
		t.Error("doctor reported no discovery result")
	}
}

// #1310: a user's sign-ins share a gateway's lists (ADR-0036 §20), but not a refusal. When Entra refuses one
// sign-in its downstream token, or the upstream that token, its list leaves the upstream out, and another
// sign-in's call still reaches it, whether that one listed before or not.
func TestASignInsRefusedDownstreamTokenDoesNotFailTheUsersOtherSignInAtAGateway(t *testing.T) {
	for _, c := range []struct {
		name                       string
		byTheUpstream, otherListed bool // otherListed: the other sign-in has listed before
	}{
		{"Entra refuses it, the other listed before", false, true},
		{"Entra refuses it, the other did not list", false, false},
		{"the upstream refuses it, the other listed before", true, true},
		{"the upstream refuses it, the other did not list", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true, keys: map[string]map[string]any{"b": {"obo-scopes": []string{graphUserRead}}}})
			var forbidden atomic.Bool
			b := e.ups[resourceB].Handler
			e.ups[resourceB].Handler = func(w http.ResponseWriter, r *http.Request) {
				if forbidden.Load() {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				b(w, r)
			}
			granted, _ := e.tokenFor(gatewayResource)
			refused, _ := e.tokenFor(gatewayResource)
			if c.otherListed {
				if names := readAnswer(t, e.modern(granted, "tools/list", "")).toolNames(); !slices.Contains(names, "b_y") {
					t.Fatalf("the first list holds %v, want b_y in it", names)
				}
			}
			if c.byTheUpstream {
				forbidden.Store(true)
			} else {
				e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.InteractionRequired))
			}
			if names := readAnswer(t, e.modern(refused, "tools/list", "")).toolNames(); slices.Contains(names, "b_y") {
				t.Fatalf("the refused sign-in's list holds %v, want none of b's", names)
			}
			forbidden.Store(false)
			e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, nil))
			if out := e.modern(granted, "tools/call", "b_y").Body.String(); !strings.Contains(out, `"result"`) || strings.Contains(out, `"isError":true`) {
				t.Errorf("the other sign-in's call got %s, want b's answer", out)
			}
		})
	}
}

// Two of a user's sign-ins that are both refused, by Entra or by the upstream, and take turns calling another
// upstream of the gateway cost the refusing side nothing more: each refusal is kept for its own sign-in, and
// neither drops the other's (ADR-0036 §5: one dead server breaks no one else's).
func TestTwoRefusedSignInsTakingTurnsDoNotAskAgain(t *testing.T) {
	for _, byTheUpstream := range []bool{false, true} {
		t.Run(fmt.Sprint("by the upstream: ", byTheUpstream), func(t *testing.T) {
			e := severalServerWith(t, severalOptions{gateway: true, keys: map[string]map[string]any{"b": {"obo-scopes": []string{graphUserRead}}}})
			if byTheUpstream {
				e.ups[resourceB].Handler = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
			} else {
				e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.InteractionRequired))
			}
			one, _ := e.tokenFor(gatewayResource)
			other, _ := e.tokenFor(gatewayResource)
			asked := func() int { // both refusals leave the upstream out of a list, which is logged
				return strings.Count(e.logs.String(), "an upstream is left out of a list")
			}
			call := func(signIn string) {
				t.Helper()
				if out := e.modern(signIn, "tools/call", "a_x").Body.String(); !strings.Contains(out, "called x") {
					t.Fatalf("a call to the healthy upstream got %s", out)
				}
			}
			call(one)
			call(other)
			if n := asked(); n != 2 {
				t.Fatalf("b was asked for its list %d times by two sign-ins' first calls, want 2", n)
			}
			for range 2 {
				call(one)
				call(other)
			}
			if n := asked(); n != 2 {
				t.Errorf("b was asked for its list %d times after more calls in turns, want still 2", n)
			}
		})
	}
}

// A 2025-11-25 upstream's session, and the GET stream that hears its list changes, is the user's, not one
// sign-in's (ADR-0036 §3). A request of a sign-in that is refused its downstream token does not take the
// stream over (#1310): when the upstream ends it, it opens again as the sign-in the upstream answered last.
func TestARefusedSignInDoesNotTakeOverTheGETStreamOfAnUpstreamsSession(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, keys: map[string]map[string]any{"b": {"obo-scopes": []string{graphUserRead}}}})
	legacy := legacyUpstream()
	e.ups[resourceB].Handler = legacy.ServeHTTP
	granted, _ := e.tokenFor(gatewayResource)
	refused, _ := e.tokenFor(gatewayResource)
	if names := readAnswer(t, e.modern(granted, "tools/list", "")).toolNames(); !slices.Contains(names, "b_y") {
		t.Fatalf("the first list holds %v, want b_y in it", names)
	}
	streams := func(open, tries int) func() bool {
		return func() bool { legacy.Lock(); defer legacy.Unlock(); return legacy.Open == open && legacy.Tries == tries }
	}
	poll.Until(t, "the session's GET stream", 10*time.Second, 5*time.Millisecond, streams(1, 1))
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.InteractionRequired))
	if names := readAnswer(t, e.modern(refused, "tools/list", "")).toolNames(); slices.Contains(names, "b_y") {
		t.Fatalf("the refused sign-in's list holds %v", names)
	}
	legacy.Notices <- "" // the upstream ends the stream
	poll.Until(t, "the GET stream opened again", 15*time.Second, 5*time.Millisecond, streams(1, 2))
}
