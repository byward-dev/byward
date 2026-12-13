package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

// users is the stub validator: a bearer token is the user's subject.
type users struct{}

func (users) Validate(_ context.Context, tok string) (resource.Identity, error) {
	id := resource.Identity{Subject: tok, PrincipalType: resource.PrincipalUser}
	if tok == "short" { // a token with 90 s left
		id.ExpiresAt = time.Now().Add(90 * time.Second)
	}
	return id, nil
}

// served is g behind Guard, so each request carries its user's identity.
func served(g http.Handler) http.Handler {
	u, _ := url.Parse("https://mcp.example.com/mcp")
	return resource.Guard(resource.Metadata{Resource: u, Issuer: "https://mcp.example.com"}, users{}, nil, g)
}

// modernUpstream is a 2026-07-28 upstream whose list for a user is tools(user); a call answers the
// tool's own name. down, when set, makes it answer 500 to everything.
type modernUpstream struct {
	tools func(user string) []string
	down  atomic.Bool
	mu    sync.Mutex
	seen  []seenRequest
}

type seenRequest struct {
	method string
	fanOut bool
	header http.Header
}

func (u *modernUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m message
	_ = json.NewDecoder(r.Body).Decode(&m)
	u.mu.Lock()
	u.seen = append(u.seen, seenRequest{method: m.Method, fanOut: FanOut(r.Context()), header: r.Header.Clone()})
	u.mu.Unlock()
	if u.down.Load() {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	id, _ := resource.IdentityFrom(r.Context())
	switch m.Method {
	case "server/discover":
		writeResult(w, m.ID, json.RawMessage(`{"supportedVersions":["2026-07-28"]}`))
	case "tools/list":
		var tools []map[string]any
		for _, n := range u.tools(id.Subject) {
			tools = append(tools, map[string]any{"name": n, "inputSchema": map[string]any{"type": "object"}})
		}
		b, _ := json.Marshal(map[string]any{"tools": tools})
		writeResult(w, m.ID, b)
	case "tools/call":
		var p struct{ Name string }
		_ = json.Unmarshal(m.Params, &p)
		b, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": p.Name}}})
		writeResult(w, m.ID, b)
	default:
		writeError(w, http.StatusOK, m.ID, codeMethodNotFound, "Method not found")
	}
}

func fixed(names ...string) func(string) []string { return func(string) []string { return names } }

// modernCall sends a 2026-07-28 request as user and returns the status and body.
func modernCall(t *testing.T, h http.Handler, user, method string, params map[string]any) (int, string) {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": modernVersion}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(string(b)))
	r.Header.Set("Authorization", "Bearer "+user)
	r.Header.Set("Mcp-Method", method)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// listed is the tool names of a tools/list answer, and whether it says ttlMs 0.
func listed(t *testing.T, body string) (names []string, partial bool) {
	t.Helper()
	var m struct {
		Result struct {
			Tools []struct{ Name string }
			TTL   *int `json:"ttlMs"`
		}
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("tools/list: %s", body)
	}
	for _, tl := range m.Result.Tools {
		names = append(names, tl.Name)
	}
	return names, m.Result.TTL != nil && *m.Result.TTL == 0
}

// ADR-0036 §11, §20 and §5 as amended: a tool the caller may not use answers byte for byte as a
// missing one, on a live upstream and on one left out of the list; a call resolved to a left-out
// upstream gets a tool result with isError naming it, and the partial list says ttlMs 0.
func TestARefusedToolAnswersExactlyAsAMissingOneOnALiveAndALeftOutUpstream(t *testing.T) {
	a, b := &modernUpstream{tools: fixed("open", "secret")}, &modernUpstream{tools: fixed("x", "hidden")}
	h := served(New(Config{Upstreams: []Upstream{{"a", a}, {"b", b}},
		Visible: func(_ *http.Request, _, tool string) bool { return tool != "secret" && tool != "hidden" }}))
	_, body := modernCall(t, h, "alice", "tools/list", nil)
	if names, partial := listed(t, body); !slices.Equal(names, []string{"a_open", "b_x"}) || partial {
		t.Fatalf("tools/list: %v (partial %t), want a_open and b_x, whole", names, partial)
	}
	same := func(refused, missing string) {
		t.Helper()
		_, r := modernCall(t, h, "alice", "tools/call", map[string]any{"name": refused})
		_, m := modernCall(t, h, "alice", "tools/call", map[string]any{"name": missing})
		if strings.ReplaceAll(r, refused, "NAME") != strings.ReplaceAll(m, missing, "NAME") || !strings.Contains(r, `"code":-32602`) {
			t.Errorf("refused %s: %s\nmissing %s: %s\nwant the same -32602 answer", refused, r, missing, m)
		}
	}
	same("a_secret", "a_nope")
	b.down.Store(true)
	_, body = modernCall(t, h, "alice", "tools/list", nil)
	if names, partial := listed(t, body); !slices.Equal(names, []string{"a_open"}) || !partial {
		t.Fatalf("tools/list with b down: %v (partial %t), want a_open alone, partial", names, partial)
	}
	_, body = modernCall(t, h, "alice", "tools/call", map[string]any{"name": "b_x"})
	if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, "The upstream b is temporarily unavailable.") {
		t.Errorf("a call to b_x with b down: %s, want isError naming b", body)
	}
	same("b_hidden", "b_nope")
}

// ADR-0036 §20: each caller's catalogue is built from the lists the upstream gave that caller, so
// one caller never sees, nor calls, a tool listed for another.
func TestEachCallerSeesAndCallsOnlyTheToolsListedForThem(t *testing.T) {
	a := &modernUpstream{tools: func(user string) []string { return []string{"for_" + user} }}
	h := served(New(Config{Upstreams: []Upstream{{"a", a}}}))
	for _, user := range []string{"alice", "bob"} {
		if _, body := modernCall(t, h, user, "tools/list", nil); !slices.Equal(must(listed(t, body)), []string{"a_for_" + user}) {
			t.Errorf("%s's list: %s, want a_for_%s alone", user, body, user)
		}
	}
	if _, body := modernCall(t, h, "alice", "tools/call", map[string]any{"name": "a_for_bob"}); !strings.Contains(body, `"code":-32602`) {
		t.Errorf("alice calling bob's tool: %s, want -32602", body)
	}
}

func must(names []string, _ bool) []string { return names }

// #917 G7: an upstream whose list is over the item bound is left out of the list, not merged, and
// the omission is reported with its reason.
func TestAnUpstreamListOverItsItemBoundIsLeftOut(t *testing.T) {
	var omitted []string
	h := served(New(Config{Upstreams: []Upstream{{"big", &modernUpstream{tools: fixed("a", "b", "c")}}, {"small", &modernUpstream{tools: fixed("a")}}},
		MaxListItems: 2, Omitted: func(_ *http.Request, up, reason string) { omitted = append(omitted, up+": "+reason) }}))
	_, body := modernCall(t, h, "alice", "tools/list", nil)
	if names, partial := listed(t, body); !slices.Equal(names, []string{"small_a"}) || !partial {
		t.Errorf("tools/list: %v (partial %t), want small_a alone, partial", names, partial)
	}
	if !slices.Equal(omitted, []string{"big: " + errTooManyTools.Error()}) {
		t.Errorf("omitted %v, want big over the item bound", omitted)
	}
}

// ADR-0036 §15, #917 G4 and G1: a list's sub-requests are a fan-out, a routed call's are not, and
// only the routed upstream gets the client's Mcp-Param-* headers, even when the call itself builds
// the catalogue (no list before it), so the fan-out runs within the call's request.
func TestAListFansOutAndACallIsRoutedWithItsParamHeadersOnly(t *testing.T) {
	a, b := &modernUpstream{tools: fixed("t")}, &modernUpstream{tools: fixed("u")}
	h := served(New(Config{Upstreams: []Upstream{{"a", a}, {"b", b}}}))
	params, _ := json.Marshal(map[string]any{"name": "a_t", "_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": modernVersion}})
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":`+string(params)+`}`))
	r.Header.Set("Authorization", "Bearer alice")
	r.Header.Set("Mcp-Param-City", "Utrecht")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"text":"t"`) {
		t.Fatalf("the call: %s", w.Body)
	}
	for _, u := range []*modernUpstream{a, b} {
		for _, s := range u.seen {
			if s.fanOut != (s.method != "tools/call") {
				t.Errorf("%s: fan-out %t", s.method, s.fanOut)
			}
			if got := s.header.Get("Mcp-Param-City"); (got != "") != (u == a && s.method == "tools/call") {
				t.Errorf("%s got Mcp-Param-City %q", s.method, got)
			}
		}
	}
}

// ADR-0036 §4: a 2026-07-28 request whose Mcp-Method or Mcp-Name differs from its body is refused
// with -32020; a batch is refused.
func TestAMismatchedMirroredHeaderOrABatchIsRefused(t *testing.T) {
	h := served(New(Config{Upstreams: []Upstream{{"a", &modernUpstream{tools: fixed("t")}}}}))
	params, _ := json.Marshal(map[string]any{"name": "a_t", "_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": modernVersion}})
	for _, c := range []struct{ name, method, body, want string }{
		{"Mcp-Name", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + string(params) + `}`, `"code":-32020`},
		{"Mcp-Method", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + string(params) + `}`, `"code":-32020`},
		{"batch", "", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `"code":-32600`},
	} {
		r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(c.body))
		r.Header.Set("Authorization", "Bearer alice")
		if c.method != "" {
			r.Header.Set("Mcp-Method", c.method)
		}
		if c.name == "Mcp-Name" {
			r.Header.Set("Mcp-Name", "a_other")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s, want 400 %s", c.name, w.Code, w.Body, c.want)
		}
	}
}

// ADR-0036 §12, #917 G8: a whole list's ttlMs is capped at the token's remaining life.
func TestAListsTTLIsCappedAtTheTokensRemainingLife(t *testing.T) {
	h := served(New(Config{Upstreams: []Upstream{{"a", &modernUpstream{tools: fixed("t")}}}}))
	_, body := modernCall(t, h, "short", "tools/list", nil)
	var m struct {
		Result struct {
			TTL *int64 `json:"ttlMs"`
		}
	}
	if json.Unmarshal([]byte(body), &m) != nil || m.Result.TTL == nil || *m.Result.TTL <= 80_000 || *m.Result.TTL > 90_000 {
		t.Errorf("tools/list for a token with 90 s left: %s, want ttlMs at most 90000", body)
	}
}

// legacySession opens a 2025-11-25 session as user at the live gateway url and returns its ID.
func legacyOpen(t *testing.T, url, user string) string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`))
	r.Header.Set("Authorization", "Bearer "+user)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	return resp.Header.Get("Mcp-Session-Id")
}

// listenAt opens session sid's GET stream as user; the channel gets a value for each list_changed.
func listenAt(t *testing.T, url, user, sid string) <-chan struct{} {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, url, nil)
	r.Header.Set("Authorization", "Bearer "+user)
	r.Header.Set("Mcp-Session-Id", sid)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stream: %v %v", err, resp)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	ch := make(chan struct{}, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			if strings.Contains(string(buf[:n]), "notifications/tools/list_changed") {
				ch <- struct{}{}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

func within(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// ADR-0036 §5, §10: an upstream left out of a caller's list is asked again in the background, and
// once it answers, every session of that caller hears list_changed, and no other caller's does.
func TestAnUpstreamThatRecoversSendsListChangedToEverySessionOfItsCaller(t *testing.T) {
	a := &modernUpstream{tools: fixed("t")}
	a.down.Store(true)
	srv := httptest.NewServer(served(New(Config{Upstreams: []Upstream{{"a", a}}, RetryAfter: 20 * time.Millisecond})))
	t.Cleanup(srv.Close)
	alice1, alice2, bob := legacyOpen(t, srv.URL, "alice"), legacyOpen(t, srv.URL, "alice"), legacyOpen(t, srv.URL, "bob")
	heard := map[string]<-chan struct{}{"alice's first": listenAt(t, srv.URL, "alice", alice1), "alice's second": listenAt(t, srv.URL, "alice", alice2), "bob's": listenAt(t, srv.URL, "bob", bob)}
	r, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Authorization", "Bearer alice")
	r.Header.Set("Mcp-Session-Id", alice1)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	a.down.Store(false)
	for _, who := range []string{"alice's first", "alice's second"} {
		if !within(heard[who], 5*time.Second) {
			t.Errorf("%s session heard no list_changed", who)
		}
	}
	if within(heard["bob's"], 300*time.Millisecond) {
		t.Error("bob's session heard alice's list_changed")
	}
}

// legacyElicitor is a 2025-11-25 upstream whose tools/call of ask asks the client with
// elicitation/create on the call's stream and answers the client's answer, which reaches it as a
// POST of the response. ended is closed when a held call's request ends without an answer.
type legacyElicitor struct {
	answers chan json.RawMessage
	ended   chan struct{}
	once    sync.Once
}

func (u *legacyElicitor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { // no GET stream
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var m message
	_ = json.NewDecoder(r.Body).Decode(&m)
	switch {
	case m.Method == "server/discover":
		writeError(w, http.StatusBadRequest, m.ID, codeInvalidParams, "Invalid params")
	case m.Method == "initialize":
		w.Header().Set("Mcp-Session-Id", "upstream-session")
		writeResult(w, m.ID, json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{"tools":{}}}`))
	case m.Method == "" || strings.HasPrefix(m.Method, "notifications/"): // the client's answer, or a notification
		if m.Method == "" {
			u.answers <- m.Result
		}
		w.WriteHeader(http.StatusAccepted)
	case m.Method == "tools/list":
		writeResult(w, m.ID, json.RawMessage(`{"tools":[{"name":"ask","inputSchema":{"type":"object"}}]}`))
	case m.Method == "tools/call":
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":"srv-1","method":"elicitation/create","params":{"message":"ok?"}}` + "\n\n"))
		_ = http.NewResponseController(w).Flush()
		select {
		case a := <-u.answers:
			_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":{"content":[],"structuredContent":` + string(a) + `}}` + "\n\n"))
		case <-r.Context().Done():
			u.once.Do(func() { close(u.ended) })
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// ADR-0036 §3: a parked call's requestState is the caller's own: another caller presenting it starts
// a call of their own and never resumes it; once it has waited ParkFor, the parked call ends at the
// upstream and its requestState is no longer known.
func TestAParkedCallResumesOnlyForItsCallerAndEndsAfterParkFor(t *testing.T) {
	u := &legacyElicitor{answers: make(chan json.RawMessage, 1), ended: make(chan struct{})}
	h := served(New(Config{Upstreams: []Upstream{{"a", u}}, ParkFor: 300 * time.Millisecond}))
	state := func(body string) string {
		var m struct{ Result struct{ RequestState string } }
		_ = json.Unmarshal([]byte(body), &m)
		return m.Result.RequestState
	}
	_, body := modernCall(t, h, "alice", "tools/call", map[string]any{"name": "a_ask"})
	alices := state(body)
	if alices == "" {
		t.Fatalf("alice's call: %s, want input_required", body)
	}
	_, body = modernCall(t, h, "bob", "tools/call", map[string]any{"name": "a_ask", "requestState": alices, "inputResponses": map[string]any{"input": map[string]string{"action": "accept"}}})
	if bobs := state(body); bobs == "" || bobs == alices {
		t.Errorf("bob presenting alice's requestState: %s, want a parked call of his own", body)
	}
	select {
	case <-u.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("no parked call ended after ParkFor")
	}
	_, body = modernCall(t, h, "alice", "tools/call", map[string]any{"name": "a_ask", "requestState": alices, "inputResponses": map[string]any{"input": map[string]string{"action": "accept"}}})
	if s := state(body); s == "" || s == alices {
		t.Errorf("alice's requestState after ParkFor: %s, want it unknown, so a new call", body)
	}
}
