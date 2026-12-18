package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/token"
)

// A 2025-11-25 upstream's elicitation during a call, through the real relay, parks the call for a
// client that answers elicitation (ADR-0036 §3 as amended): the client gets input_required with
// byward's requestState, and its answer reaches the upstream as the answer to the upstream's own
// request. While parked, the call holds its upstream's in-flight slot (§3 as amended), and frees it
// when it ends: by its answer, or at shutdown, which cancels it at the upstream.
func TestAGatewayCallParkedOnAnElicitationHoldsItsSlotUntilItEnds(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, env: []string{internalListen}})
	e.ups[resourceB].Handler = legacyUpstream().ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	call := func(extra map[string]any) map[string]any {
		t.Helper()
		w := e.modern(access, "tools/call", "b_y", func(params map[string]any) {
			params["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"] = map[string]any{"elicitation": map[string]any{}}
			maps.Copy(params, extra)
		})
		var out map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("answer %d %s", w.Code, w.Body)
		}
		return out
	}
	park := func() string {
		t.Helper()
		out := call(nil)
		res, _ := out["result"].(map[string]any)
		state, _ := res["requestState"].(string)
		if res["resultType"] != "input_required" || !strings.HasPrefix(state, "byw_rs_") {
			t.Fatalf("b_y answered %v, want input_required with byward's requestState", out)
		}
		return state
	}
	inFlight := func(n string) {
		t.Helper()
		want := `byward_upstream_in_flight{kind="request",resource="g",upstream="b"} ` + n
		eventually(t, "/metrics showing "+want, func() bool { return strings.Contains(internalMetrics(t, e.internal), want) })
	}
	state := park()
	inFlight("1")
	out := call(map[string]any{"requestState": state, "inputResponses": map[string]any{"elicitation": map[string]any{"action": "decline"}}})
	if b, _ := json.Marshal(out); !strings.Contains(string(b), `\"action\":\"decline\"`) || !strings.Contains(string(b), `\"id\":\"up-1\"`) {
		t.Errorf("the resumed call answered %s, want the upstream's result holding the client's answer to its request up-1", b)
	}
	inFlight("0")
	park()
	inFlight("1")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.srv.closeUpstream(ctx); err != nil {
		t.Fatalf("closeUpstream: %v", err)
	}
	inFlight("0")
	if n := len(methodRequests(e.ups[resourceB], "notifications/cancelled")); n != 1 {
		t.Errorf("the upstream got %d cancellations, want one, for the call parked at shutdown", n)
	}
}

// A gateway resource's calls park only on a store one replica holds (interim E, until the store relay
// #977): with the PostgreSQL store, shared by several replicas, none parks, with or without
// authentication. Either way its requestState has a box of its own, and each caller's parked calls on
// an upstream are capped at MaxParkedPerCaller.
func TestAGatewayResourceParksOnlyOnAStoreOneReplicaHolds(t *testing.T) {
	for _, dsn := range []string{"", "host=db"} {
		cfg := loadConfig(t, "https://mcp.example.com/mcp")
		a, err := buildAuth(context.Background(), cfg, discard, Observability{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stop(t, a) })
		cfg.StorePostgresDSN = dsn
		gw := cfg.Resources[0]
		up := gw.Upstream // the flat upstream, under a name
		up.Name = "a"
		gw.Gateway = []config.Upstream{up}
		u, err := buildResource(&gw, a)
		if err != nil {
			t.Fatal(err)
		}
		noAuth, err := noAuthSeals(Observability{}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for name, p := range map[string]gateway.Parks{"with authentication": u.gateway.parks, "without authentication": noAuth.parks} {
			if p.Box == nil || p.Shared != (dsn != "") || p.PerCaller != 16 { // a quarter of MaxInFlight's 64
				t.Errorf("store %q, %s: parks %+v, want a box, Shared %v, PerCaller 16", dsn, name, p, dsn != "")
			}
		}
	}
}

// A parked call's answer travels on the call's own in-flight slot: with every slot of its upstream held
// by parked calls, the client's answer still reaches the upstream and resumes the call (#976), where
// a request of its own would get 503.
func TestAParkedCallsAnswerNeedsNoInFlightSlotOfItsOwn(t *testing.T) {
	ring, err := token.NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	box, err := token.NewBox(ring, token.PurposeRequestState, nil)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	g := gateway.New(gateway.Config{Upstreams: []gateway.Upstream{{Name: "b", Handler: admit(1, 1, nil, metrics.Upstream{}, legacyUpstream())}}, // one slot
		Parks: gateway.Parks{Box: box, PerCaller: 1}, ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxListItems: 100,
		MaxCallBytes: 1 << 20, Lifetime: lifetime})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	call := func(extra string) map[string]any {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"b_y","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"` +
			gateway.Version + `","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}` + extra + `}}`
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Mcp-Protocol-Version", gateway.Version)
		r.Header.Set("Mcp-Method", "tools/call")
		r.Header.Set("Mcp-Name", "b_y")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		var out map[string]any
		if json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("answer %d %s", w.Code, w.Body)
		}
		return out
	}
	res, _ := call("")["result"].(map[string]any)
	state, _ := res["requestState"].(string)
	if res["resultType"] != "input_required" {
		t.Fatalf("b_y answered %v, want input_required", res)
	}
	out := call(`,"requestState":"` + state + `","inputResponses":{"elicitation":{"action":"decline"}}`)
	if b, _ := json.Marshal(out); !strings.Contains(string(b), `\"action\":\"decline\"`) {
		t.Errorf("the answer with the upstream's one slot held by its call answered %s, want the call's result holding the answer", b)
	}
}

// A request the upstream sends on its session's GET stream is answered there (#1089) on the GET's
// own stream slot: with the upstream's one in-flight slot held by a parked call, its elicitation on the
// GET stream still gets -32602, where a request of byward's own would get 503 and never reach it.
func TestAnAnswerOnTheGetStreamNeedsNoInFlightSlotAParkedCallHolds(t *testing.T) {
	ring, err := token.NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	box, err := token.NewBox(ring, token.PurposeRequestState, nil)
	if err != nil {
		t.Fatal(err)
	}
	up := legacyUpstream()
	lifetime, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	g := gateway.New(gateway.Config{Upstreams: []gateway.Upstream{{Name: "b", URL: "https://b.example/mcp", Handler: admit(1, 1, nil, metrics.Upstream{}, up)}}, // one slot, as TestAParkedCallsAnswerNeedsNoInFlightSlotOfItsOwn (a 2nd copy)
		Parks: gateway.Parks{Box: box, PerCaller: 1}, Changes: gateway.NewHub(), ListTimeout: 5 * time.Second, CacheFor: time.Minute, MaxListBytes: 1 << 20,
		MaxListItems: 100, MaxCallBytes: 1 << 20, Lifetime: lifetime})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"b_y","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"` +
		gateway.Version + `","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Mcp-Protocol-Version", gateway.Version)
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", "b_y")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"input_required"`) {
		t.Fatalf("b_y answered %d %s, want input_required: the call parked on the one slot", w.Code, w.Body)
	}
	// the GET opens after the call, in the background
	got, _ := askOnGetStream(t, up, `{"jsonrpc":"2.0","id":"get-1","method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object"}}}`)
	if !strings.Contains(got, `"code":-32602`) {
		t.Errorf("the upstream got %s for its request on the GET stream, want -32602", got)
	}
}

// askOnGetStream sends msg, a request with ID "get-1", on the first GET stream up holds, and returns
// byward's answer to it and the headers it came with, failing t without one within 10 s.
func askOnGetStream(t *testing.T, up *fakelegacy.Upstream, msg string) (string, http.Header) {
	t.Helper()
	var session string
	poll.Until(t, "a GET stream", 10*time.Second, 10*time.Millisecond, func() bool {
		up.Lock()
		defer up.Unlock()
		if len(up.Gets) > 0 {
			session, _, _ = strings.Cut(up.Gets[0], "/")
		}
		return session != ""
	})
	up.Notify(t, session, msg)
	var body string
	var header http.Header
	poll.Until(t, "byward's answer to the request on the GET stream", 10*time.Second, 10*time.Millisecond, func() bool {
		up.Lock()
		defer up.Unlock()
		for i, b := range up.Bodies {
			if strings.Contains(b, `"id":"get-1"`) && !strings.Contains(b, `"method"`) {
				body, header = b, up.Calls[i].Header
			}
		}
		return body != ""
	})
	return body, header
}
