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

	"github.com/byward-dev/byward/internal/resource"
)

// users is the stub validator: a bearer token is the user's subject.
type users struct{}

func (users) Validate(_ context.Context, tok string) (resource.Identity, error) {
	return resource.Identity{Subject: tok, PrincipalType: resource.PrincipalUser}, nil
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
