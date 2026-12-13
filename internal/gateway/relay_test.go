package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/sealingkey"
	"github.com/byward-dev/byward/internal/token"
)

// memRelay is a Relay in memory, shared by the gateways of one test as the PostgreSQL relay is by
// replicas. noWake makes it a polling-only relay.
type memRelay struct {
	noWake bool
	mu     sync.Mutex
	rows   map[string]memRow
	events [][]byte
	w      Wakers
}

type memRow struct {
	addressee string
	value     []byte
	expires   time.Time
}

func newMemRelay() *memRelay { return &memRelay{rows: map[string]memRow{}} }

func (m *memRelay) Put(_ context.Context, key, addressee string, value []byte, expires time.Time) (bool, error) {
	m.mu.Lock()
	if r, ok := m.rows[key]; ok && time.Now().Before(r.expires) {
		m.mu.Unlock()
		return false, nil
	}
	m.rows[key] = memRow{addressee, value, expires}
	m.mu.Unlock()
	if addressee != "" {
		m.w.Wake(addressee)
	}
	return true, nil
}

func (m *memRelay) Take(_ context.Context, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[key]
	delete(m.rows, key)
	return r.value, ok && time.Now().Before(r.expires), nil
}

func (m *memRelay) TakeFor(_ context.Context, addressee, prefix string) (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]byte{}
	for k, r := range m.rows {
		if r.addressee == addressee && strings.HasPrefix(k, prefix) && time.Now().Before(r.expires) {
			out[k] = r.value
			delete(m.rows, k)
		}
	}
	return out, nil
}

func (m *memRelay) Wait(addressee string) <-chan struct{} {
	if m.noWake {
		return nil
	}
	return m.w.Wait(addressee)
}

func (m *memRelay) Publish(_ context.Context, event []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *memRelay) Events(_ context.Context, after int64) ([][]byte, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := int64(len(m.events))
	if after < 0 || after >= n {
		return nil, n, nil
	}
	return append([][]byte(nil), m.events[after:]...), n, nil
}

func testBox(t *testing.T) *token.Box {
	t.Helper()
	ring, err := token.LoadKeyRing(sealingkey.Dir(t), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	b, err := token.NewBox(ring, "gateway", nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// asker is a 2025-11-25 upstream whose call of ask asks the client rounds times with
// elicitation/create on the call's stream, then answers with every answer it got. It counts the
// sessions it opened, and a POST to /changed sends list_changed on one GET stream of each session.
type asker struct {
	rounds int
	inits  atomic.Int32
	asks   atomic.Int32
	mu     sync.Mutex
	waits  map[string]chan json.RawMessage // the asked request's id → its answer
	gets   map[string][]chan struct{}      // a session's GET streams
	ended  chan struct{}
	once   sync.Once
}

func newAsker(rounds int) *asker {
	return &asker{rounds: rounds, waits: map[string]chan json.RawMessage{}, gets: map[string][]chan struct{}{}, ended: make(chan struct{})}
}

func (u *asker) changed() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, streams := range u.gets {
		if len(streams) > 0 { // a 2025-11-25 server sends a message on one of a session's streams
			streams[0] <- struct{}{}
		}
	}
}

func (u *asker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("Mcp-Session-Id")
	if r.Method == http.MethodGet {
		ch := make(chan struct{}, 4)
		u.mu.Lock()
		u.gets[sid] = append(u.gets[sid], ch)
		u.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		for {
			select {
			case <-ch:
				_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"))
				_ = http.NewResponseController(w).Flush()
			case <-r.Context().Done():
				return
			}
		}
	}
	var m message
	_ = json.NewDecoder(r.Body).Decode(&m)
	switch {
	case m.Method == "server/discover":
		writeError(w, http.StatusBadRequest, m.ID, codeInvalidParams, "Invalid params")
	case m.Method == "initialize":
		n := u.inits.Add(1)
		w.Header().Set("Mcp-Session-Id", "upstream-session-"+strconv.Itoa(int(n)))
		writeResult(w, m.ID, json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true}}}`))
	case m.Method == "" || strings.HasPrefix(m.Method, "notifications/"):
		if m.Method == "" {
			u.mu.Lock()
			ch := u.waits[string(m.ID)]
			u.mu.Unlock()
			if ch != nil {
				ch <- m.Result
			}
		}
		w.WriteHeader(http.StatusAccepted)
	case m.Method == "tools/list":
		writeResult(w, m.ID, json.RawMessage(`{"tools":[{"name":"ask","inputSchema":{"type":"object"}}]}`))
	case m.Method == "tools/call":
		w.Header().Set("Content-Type", "text/event-stream")
		var got []json.RawMessage
		for i := range u.rounds {
			ask := `"srv-` + strconv.Itoa(int(u.asks.Add(1))) + `"`
			ch := make(chan json.RawMessage, 1)
			u.mu.Lock()
			u.waits[ask] = ch
			u.mu.Unlock()
			_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":` + ask + `,"method":"elicitation/create","params":{"message":"round ` + strconv.Itoa(i) + `"}}` + "\n\n"))
			_ = http.NewResponseController(w).Flush()
			select {
			case a := <-ch:
				got = append(got, a)
			case <-r.Context().Done():
				u.once.Do(func() { close(u.ended) })
				return
			}
		}
		b, _ := json.Marshal(got)
		_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":{"content":[],"structuredContent":{"answers":` + string(b) + `}}}` + "\n\n"))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// replicas are n gateways over one upstream and one relay, as n replicas over one store.
func replicas(t *testing.T, n int, up http.Handler, relay Relay, park time.Duration) ([]http.Handler, []*Gateway) {
	t.Helper()
	box := testBox(t)
	var hs []http.Handler
	var gs []*Gateway
	for i := range n {
		g := New(Config{Upstreams: []Upstream{{"a", up}}, Box: box, Relay: relay, Replica: "replica-" + strconv.Itoa(i),
			ParkFor: park, PollEvery: 20 * time.Millisecond, PickupWait: 300 * time.Millisecond})
		t.Cleanup(g.Close)
		gs = append(gs, g)
		hs = append(hs, served(g))
	}
	return hs, gs
}

// parked is a tools/call answer's requestState, and its error's data.reason.
func parked(t *testing.T, body string) (state, reason string) {
	t.Helper()
	var m struct {
		Result struct{ RequestState string }
		Error  struct{ Data struct{ Reason string } }
	}
	if json.Unmarshal([]byte(body), &m) != nil {
		t.Fatalf("not JSON-RPC: %s", body)
	}
	return m.Result.RequestState, m.Error.Data.Reason
}

func answer(t *testing.T, h http.Handler, user, state, said string) string {
	t.Helper()
	_, body := modernCall(t, h, user, "tools/call", map[string]any{"name": "a_ask", "requestState": state,
		"inputResponses": map[string]any{"input": map[string]string{"action": "accept", "said": said}}})
	return body
}

// ADR-0036 §3, design D: a parked call's answer that lands at another replica reaches the replica
// holding the call through the relay, over as many rounds as the upstream asks, with LISTEN-style
// wakes and with polling only.
func TestAParkedCallIsAnsweredAtAnyReplicaOverSeveralRounds(t *testing.T) {
	for _, polling := range []bool{false, true} {
		t.Run(map[bool]string{false: "woken", true: "polling only"}[polling], func(t *testing.T) {
			up := newAsker(2)
			relay := newMemRelay()
			relay.noWake = polling
			h, _ := replicas(t, 2, up, relay, 5*time.Second)
			_, body := modernCall(t, h[0], "alice", "tools/call", map[string]any{"name": "a_ask"})
			first, _ := parked(t, body)
			if first == "" || !strings.HasPrefix(first, statePrefix) {
				t.Fatalf("call at replica 0: %s, want input_required with a sealed requestState", body)
			}
			second, _ := parked(t, answer(t, h[1], "alice", first, "one"))
			if second == "" || second == first {
				t.Fatalf("first answer at replica 1 gave no second round")
			}
			body = answer(t, h[1], "alice", second, "two")
			if !strings.Contains(body, `"said":"one"`) || !strings.Contains(body, `"said":"two"`) || !strings.Contains(body, `"resultType":"complete"`) {
				t.Errorf("second answer at replica 1: %s, want the upstream's result with both answers", body)
			}
		})
	}
}

// Design D: an answer is spent once. A second answer to the same round is refused at the replica
// holding the call, and at another replica from the store alone, even with the holder gone; another
// caller's use of a requestState is refused as invalid, never resumed.
func TestASecondAnswerOrAnotherCallersIsRefused(t *testing.T) {
	up := newAsker(1)
	h, gs := replicas(t, 2, up, newMemRelay(), 5*time.Second)
	_, body := modernCall(t, h[0], "alice", "tools/call", map[string]any{"name": "a_ask"})
	state, _ := parked(t, body)
	if _, reason := parked(t, answer(t, h[1], "bob", state, "x")); reason != reasonInvalidState {
		t.Errorf("bob presenting alice's requestState: reason %q, want %q", reason, reasonInvalidState)
	}
	if body := answer(t, h[1], "alice", state, "one"); !strings.Contains(body, `"said":"one"`) {
		t.Fatalf("alice's answer at replica 1: %s", body)
	}
	if _, reason := parked(t, answer(t, h[0], "alice", state, "again")); reason != reasonAnswered {
		t.Errorf("a second answer at the replica holding the call: reason %q, want %q", reason, reasonAnswered)
	}
	gs[0].Close()
	if _, reason := parked(t, answer(t, h[1], "alice", state, "again")); reason != reasonAnswered {
		t.Errorf("a second answer at the other replica, the holder gone: reason %q, want %q from the store", reason, reasonAnswered)
	}
}

// Design D: when the replica holding a parked call is gone, an answer at another replica is taken
// back after PickupWait and the client is told to call again; the parked call's own replica going
// means nothing else holds it.
func TestAnAnswerForAGoneReplicaSaysCallAgain(t *testing.T) {
	up := newAsker(1)
	h, gs := replicas(t, 2, up, newMemRelay(), 5*time.Second)
	_, body := modernCall(t, h[0], "alice", "tools/call", map[string]any{"name": "a_ask"})
	state, _ := parked(t, body)
	gs[0].Close() // replica 0 stops reading the relay, as a killed one
	start := time.Now()
	body = answer(t, h[1], "alice", state, "one")
	if _, reason := parked(t, body); reason != reasonInvalidState || !strings.Contains(body, "-32602") || !strings.Contains(body, "Call the tool again") {
		t.Errorf("answer for a gone replica: %s, want -32602 with a hint to call again", body)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("answer for a gone replica took %v, want about PickupWait", d)
	}
}

// ADR-0036 §3: a parked call ends at the upstream once it has waited ParkFor, and its requestState
// then no longer opens.
func TestAParkedCallEndsAfterParkFor(t *testing.T) {
	up := newAsker(1)
	h, _ := replicas(t, 1, up, nil, 300*time.Millisecond)
	_, body := modernCall(t, h[0], "alice", "tools/call", map[string]any{"name": "a_ask"})
	state, _ := parked(t, body)
	select {
	case <-up.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("no parked call ended after ParkFor")
	}
	if body := answer(t, h[0], "alice", state, "late"); !strings.Contains(body, reasonInvalidState) {
		t.Errorf("an answer after ParkFor: %s, want %q", body, reasonInvalidState)
	}
}

// ADR-0004 §2, ADR-0036 §10: a 2025-11-25 client session opened at one replica is served at
// another with the same upstream session, sealed in its ID; a changed list heard at one replica
// reaches the session's GET streams at every replica.
func TestALegacySessionIsServedAtEveryReplica(t *testing.T) {
	up := newAsker(0)
	h, _ := replicas(t, 2, up, newMemRelay(), 5*time.Second)
	var urls []string
	for _, x := range h {
		srv := httptest.NewServer(x)
		t.Cleanup(srv.Close)
		urls = append(urls, srv.URL)
	}
	sid := legacyOpen(t, urls[0], "alice")
	if n := up.inits.Load(); n != 1 {
		t.Fatalf("initialize opened %d upstream sessions, want 1", n)
	}
	for i, u := range urls {
		r, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_ask"}}`))
		r.Header.Set("Authorization", "Bearer alice")
		r.Header.Set("Mcp-Session-Id", sid)
		resp, err := http.DefaultClient.Do(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("call at replica %d: %v %v", i, err, resp)
		}
		_ = resp.Body.Close()
	}
	if n := up.inits.Load(); n != 1 {
		t.Errorf("calls at two replicas opened %d upstream sessions, want the sealed one only", n)
	}
	heard := []<-chan struct{}{listenAt(t, urls[0], "alice", sid), listenAt(t, urls[1], "alice", sid)}
	time.Sleep(100 * time.Millisecond) // both replicas' upstream listeners are open
	up.changed()
	for i, ch := range heard {
		if !within(ch, 3*time.Second) {
			t.Errorf("the session's GET stream at replica %d heard no list_changed", i)
		}
	}
	r, _ := http.NewRequest(http.MethodPost, urls[1], strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Authorization", "Bearer bob")
	r.Header.Set("Mcp-Session-Id", sid)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("bob presenting alice's session: %v %v, want 404", err, resp)
	}
}
