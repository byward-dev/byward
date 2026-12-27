package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/metrics"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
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
		return answerMap(t, e.modern(access, "tools/call", "b_y", func(params map[string]any) {
			params["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"] = map[string]any{"elicitation": map[string]any{}}
			maps.Copy(params, extra)
		}))
	}
	park := func() string {
		t.Helper()
		return parkedState(t, call(nil))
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

// A gateway resource parks calls on every store, with and without authentication (interim E is
// gone, #977). With authentication its relay boxes are given, and the store's relay with them: the
// PostgreSQL store's, which replicas share, and none for SQLite, which one replica holds. Without
// authentication its state opens on its own replica only, so it has no relay.
func TestAGatewayResourceParksOnEveryStoreAndRelaysOnTheStoreReplicasShare(t *testing.T) {
	cfg := loadConfig(t, "https://mcp.example.com/mcp")
	a, err := buildAuth(context.Background(), cfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, a) })
	gw := cfg.Resources[0]
	up := gw.Upstream // the flat upstream, under a name
	up.Name = "a"
	gw.Gateway = []config.Upstream{up}
	u, err := buildResource(&gw, a)
	if err != nil {
		t.Fatal(err)
	}
	noAuth, err := noAuthSeals(Observability{})
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]gatewaySeals{"with authentication, on SQLite": u.gateway, "without authentication": noAuth} {
		if p := s.parks; p.Box == nil || p.PerCaller != 16 || s.relay != nil { // a quarter of MaxInFlight's 64
			t.Errorf("%s: parks %+v, relay %v; want a box, PerCaller 16, no relay", name, p, s.relay)
		}
	}
	if u.gateway.parks.Relay == nil || noAuth.parks.Relay != nil {
		t.Errorf("relay boxes %v (authentication) and %v (without); want one only with authentication", u.gateway.parks.Relay, noAuth.parks.Relay)
	}

	// On the PostgreSQL store, its relay reaches the gateway, which takes the answers relayed to it.
	st := &wakeRecorder{relayStore: relayStore{memory.New()}, woke: make(chan struct{}, 1)}
	orig := wireStore
	t.Cleanup(func() { wireStore = orig })
	wireStore = func(context.Context, *config.Config, *slog.Logger, *audit.Log) (openedStore, error) { return st, nil }
	pgCfg := loadConfig(t, "https://mcp.example.com/mcp")
	pgCfg.StorePostgresDSN = "host=db sslmode=verify-full"
	pa, err := buildAuth(context.Background(), pgCfg, discard, Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, pa) })
	pg, err := buildResource(&gw, pa)
	if err != nil {
		t.Fatal(err)
	}
	if any(pg.gateway.relay) != any(st) {
		t.Fatalf("the gateway's seals carry relay %v, want the store's", pg.gateway.relay)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gatewayHandler(ctx, &gw, []http.Handler{http.NotFoundHandler()}, nil, pg.gateway, listChanges{}, discard, Observability{})
	select {
	case <-st.woke:
	case <-time.After(10 * time.Second):
		t.Fatal("the gateway never listened on the store's relay for its answers")
	}
}

// wakeRecorder is a store with a relay that tells woke when a replica listens for its wakeups.
type wakeRecorder struct {
	relayStore
	woke chan struct{}
}

func (w *wakeRecorder) Wakeups(ctx context.Context, replica string) <-chan struct{} {
	select {
	case w.woke <- struct{}{}:
	default:
	}
	return w.relayStore.Wakeups(ctx, replica)
}

// The PostgreSQL store must have a relay, which its gateway resources' parked calls cross replicas
// through; SQLite's is never asked for.
func TestOnlyAStoreReplicasShareGivesItsRelayAndPostgreSQLMustHaveOne(t *testing.T) {
	withRelay, without := relayStore{memory.New()}, plainStore{memory.New()}
	for _, c := range []struct {
		name    string
		dsn     string
		st      openedStore
		relay   bool
		refused bool
	}{
		{"SQLite", "", without, false, false},
		{"SQLite, even with a relay", "", withRelay, false, false},
		{"PostgreSQL with a relay", "host=db", withRelay, true, false},
		{"PostgreSQL without one", "host=db", without, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := storeRelay(&config.Config{StorePostgresDSN: c.dsn}, c.st)
			if (err != nil) != c.refused || (r != nil) != c.relay || (c.relay && any(r) != any(c.st)) {
				t.Errorf("storeRelay = %v, %v; want a relay %v, refused %v", r, err, c.relay, c.refused)
			}
		})
	}
}

// plainStore is an opened store with no relay; relayStore one with the memory store's.
type plainStore struct{ store.Store }

func (plainStore) Ping(context.Context) error { return nil }
func (plainStore) Close() error               { return nil }

type relayStore struct{ *memory.Store }

func (relayStore) Ping(context.Context) error { return nil }
func (relayStore) Close() error               { return nil }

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
		return answerMap(t, w)
	}
	state := parkedState(t, call(""))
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

// A call whose requestState of byward's resumes nothing is audited as a failure with the reason
// request_state_<reason> (#1184): a tampered state (unreadable, as another resource's is, #1167),
// another caller's, another tool's, or one already spent (expired). Its record names the tool the
// client called, as it claims it, but no upstream and no routed tool: the call reached none.
func TestARefusedRequestStateIsAuditedAsAFailureWithItsReason(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	e.ups[resourceB].Handler = legacyUpstream().ServeHTTP
	access, _ := e.tokenFor(gatewayResource)
	other := e.fake.User()
	other.OID = fakeidp.NewGUID()
	e.fake.Set(fakeidp.WithUser(other))
	another, _ := e.tokenFor(gatewayResource)
	call := func(bearer, name string, extra map[string]any) map[string]any {
		t.Helper()
		return answerMap(t, e.modern(bearer, "tools/call", name, func(params map[string]any) {
			params["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"] = map[string]any{"elicitation": map[string]any{}}
			maps.Copy(params, extra)
		}))
	}
	readAnswer(t, e.modern(access, "tools/list", ""))
	readAnswer(t, e.modern(another, "tools/list", ""))
	resume := func(state string) map[string]any {
		return map[string]any{"requestState": state, "inputResponses": map[string]any{"elicitation": map[string]any{"action": "decline"}}}
	}
	state := parkedState(t, call(access, "b_y", nil))
	tampered := state[:len(state)-2] + map[bool]string{true: "AA", false: "AB"}[strings.HasSuffix(state, "AB")]
	spent := parkedState(t, call(access, "b_y", nil))
	if out := call(access, "b_y", resume(spent)); out["error"] != nil {
		t.Fatalf("the call's own answer: %v, want its result", out)
	}
	for _, c := range []struct {
		name, bearer, tool, state, reason string
	}{
		{"a tampered state", access, "b_y", tampered, "request_state_unreadable"},
		{"another caller's", another, "b_y", state, "request_state_other_caller"},
		{"another tool's", access, "a_x", state, "request_state_other_tool"},
		{"a spent state", access, "b_y", spent, "request_state_expired"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
			out := call(c.bearer, c.tool, resume(c.state))
			if errObj, _ := out["error"].(map[string]any); errObj["code"] != float64(-32602) {
				t.Fatalf("answered %v, want -32602", out)
			}
			recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[before:]
			if len(recs) != 1 {
				t.Fatalf("%d mcp_request_handled records, want 1: %v", len(recs), recs)
			}
			r := recs[0]
			if r["outcome"] != audit.Failure || r["reason"] != c.reason || r["mcp_name"] != c.tool {
				t.Errorf("record %v, want a failure, reason %s, mcp_name %s", r, c.reason, c.tool)
			}
			for _, field := range []string{"upstream", "mcp_tool", "permission_rule"} {
				if v, ok := r[field]; ok {
					t.Errorf("record has %s %v, want none: the call reached no upstream", field, v)
				}
			}
		})
	}
}
