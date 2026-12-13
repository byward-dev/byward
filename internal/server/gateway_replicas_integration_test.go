//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// legacyHTTP is a 2025-11-25 HTTP upstream with sessions: echo answers the session it ran in; ask
// asks the client twice with elicitation/create on the call's stream and answers both answers;
// changed() sends list_changed on one GET stream of each session. It counts initializes and keeps
// the session IDs its calls ran in.
type legacyHTTP struct {
	inits atomic.Int32
	mu    sync.Mutex
	waits map[string]chan json.RawMessage
	gets  map[string][]chan struct{}
}

func newLegacyHTTP() *legacyHTTP {
	return &legacyHTTP{waits: map[string]chan json.RawMessage{}, gets: map[string][]chan struct{}{}}
}

func (u *legacyHTTP) changed() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, s := range u.gets {
		if len(s) > 0 {
			s[0] <- struct{}{}
		}
	}
}

func (u *legacyHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("Mcp-Session-Id")
	flush := func() { _ = http.NewResponseController(w).Flush() }
	if r.Method == http.MethodGet {
		ch := make(chan struct{}, 4)
		u.mu.Lock()
		u.gets[sid] = append(u.gets[sid], ch)
		u.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flush()
		for {
			select {
			case <-ch:
				_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"))
				flush()
			case <-r.Context().Done():
				return
			}
		}
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
		Result json.RawMessage `json:"result"`
	}
	_ = json.NewDecoder(r.Body).Decode(&m)
	reply := func(v string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,` + v + `}`)) //nolint:gosec // G705: a test upstream's JSON-RPC answer, never HTML
	}
	switch {
	case m.Method == "server/discover":
		w.WriteHeader(http.StatusBadRequest)
		reply(`"error":{"code":-32602,"message":"Invalid params"}`)
	case m.Method == "initialize":
		n := u.inits.Add(1)
		w.Header().Set("Mcp-Session-Id", "legacy-session-"+strconv.Itoa(int(n)))
		reply(`"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"legacy","version":"1"}}`)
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
		reply(`"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}},{"name":"ask","inputSchema":{"type":"object"}}]}`)
	case m.Method == "tools/call" && strings.Contains(string(m.Params), `"echo"`):
		reply(`"result":{"content":[{"type":"text","text":"session ` + sid + `"}]}`)
	case m.Method == "tools/call":
		w.Header().Set("Content-Type", "text/event-stream")
		var got []json.RawMessage
		for i := range 2 {
			ask := `"ask-` + sid + `-` + strconv.Itoa(i) + `"`
			ch := make(chan json.RawMessage, 1)
			u.mu.Lock()
			u.waits[ask] = ch
			u.mu.Unlock()
			_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":` + ask + `,"method":"elicitation/create","params":{"message":"round ` + strconv.Itoa(i) + `"}}` + "\n\n")) //nolint:gosec // G705: a test upstream's event stream, never HTML
			flush()
			select {
			case a := <-ch:
				got = append(got, a)
			case <-r.Context().Done():
				return
			}
		}
		b, _ := json.Marshal(got)
		_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":{"content":[{"type":"text","text":"answers"}],"structuredContent":{"answers":` + string(b) + `}}}` + "\n\n"))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// modernSeen is modernWeather that keeps the clientInfo name of each call it answers.
type modernSeen struct {
	mu    sync.Mutex
	names []string
}

func (u *modernSeen) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var m struct {
		Method string
		Params struct {
			Meta struct {
				Info struct{ Name string } `json:"io.modelcontextprotocol/clientInfo"`
			} `json:"_meta"`
		}
	}
	if json.Unmarshal(body, &m) == nil && m.Method == "tools/call" {
		u.mu.Lock()
		u.names = append(u.names, m.Params.Meta.Info.Name)
		u.mu.Unlock()
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	modernWeather(w, r)
}

// gatewayPair is two replicas of a gateway resource "g" at /mcp, over one PostgreSQL database, with
// a 2026-07-28 upstream "modern" and a 2025-11-25 upstream "legacy"; access is a signed-in user's
// token for it.
type gatewayPair struct {
	t      *testing.T
	r      [2]*replica
	live   [2]string
	access string
	legacy *legacyHTTP
	modern *modernSeen
}

func startGatewayPair(t *testing.T, srv *pgtest.Server, listen bool) *gatewayPair {
	t.Helper()
	p := &gatewayPair{t: t, legacy: newLegacyHTTP(), modern: &modernSeen{}}
	ups := map[string]http.Handler{"modern": p.modern, "legacy": p.legacy}
	var gups []map[string]any
	for _, name := range []string{"modern", "legacy"} {
		s := httptest.NewServer(ups[name])
		t.Cleanup(s.Close)
		gups = append(gups, map[string]any{"name": name, "upstream-url": s.URL + "/mcp"})
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "resources.json")
	raw, _ := json.Marshal(map[string]any{"resources": []map[string]any{{"name": "g", "path": "/mcp", "upstreams": gups}}})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, kv := range postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "http://unused/mcp") {
		if !strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") && !strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") {
			env = append(env, kv)
		}
	}
	cfg, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	orig := gatewayListen
	gatewayListen = listen
	t.Cleanup(func() { gatewayListen = orig })
	for i := range p.r {
		p.r[i] = startReplica(t, cfg)
		s := p.r[i].s
		t.Cleanup(func() { // before the store: as Run stops them
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.closeUpstream(ctx)
		})
		h := httptest.NewServer(s.Public.Handler)
		t.Cleanup(h.Close)
		p.live[i] = h.URL
	}
	rt := seedSignedInUser(t, p.r[0].wired, "g-grant", time.Now())
	code, body := postRefresh(t, p.r[1].s, rt)
	p.access, _ = body["access_token"].(string)
	if code != http.StatusOK || p.access == "" {
		t.Fatalf("refresh: %d %v", code, body)
	}
	return p
}

// post sends body to replica i with the session sid (none when empty) and returns the response.
func (p *gatewayPair) post(i int, sid, body string, modern bool) *httptest.ResponseRecorder {
	p.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(body))
	r.Header = mcpHeader(p.access)
	if sid != "" {
		r.Header.Set(mcpsession.Header, sid)
	}
	if modern {
		var m struct {
			Method string
			Params struct{ Name string }
		}
		_ = json.Unmarshal([]byte(body), &m)
		r.Header.Set("Mcp-Method", m.Method)
		r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		if m.Params.Name != "" {
			r.Header.Set("Mcp-Name", m.Params.Name)
		}
	}
	w := httptest.NewRecorder()
	p.r[i].s.Public.Handler.ServeHTTP(w, r)
	return w
}

// open initializes a 2025-11-25 session at replica i.
func (p *gatewayPair) open(i int) string {
	p.t.Helper()
	w := p.post(i, "", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy-client","version":"0"}}}`, false)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || !strings.HasPrefix(sid, mcpsession.Prefix) {
		p.t.Fatalf("initialize at replica %d: %d %s", i, w.Code, w.Body)
	}
	return sid
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"modern-client","version":"0"},"io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}`

// call is a 2026-07-28 tools/call of tool at replica i, with extra params members, and its body.
func (p *gatewayPair) call(i int, tool, extra string) string {
	p.t.Helper()
	return p.post(i, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"`+tool+`",`+extra+modernMeta+`}}`, true).Body.String()
}

func requestState(t *testing.T, body string) string {
	t.Helper()
	var m struct{ Result struct{ RequestState string } }
	_ = json.Unmarshal([]byte(body), &m)
	return m.Result.RequestState
}

func answerWith(state, said string) string {
	return `"requestState":"` + state + `","inputResponses":{"input":{"action":"accept","content":{"said":"` + said + `"}}},`
}

// ADR-0036 §10 rewritten (#907 phase 5): gateway mode on two replicas over one PostgreSQL store,
// per era pair, with no affinity: every request goes to either replica.
func TestIntegrationGatewayModeOnTwoReplicas(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)

	t.Run("2026-07-28 client, 2026-07-28 upstream: stateless", func(t *testing.T) {
		p := startGatewayPair(t, srv, true)
		for i := range 2 {
			if body := p.call(i, "modern_forecast", `"arguments":{"city":"x"},`); !strings.Contains(body, `weather {\"city\":\"x\"}`) {
				t.Errorf("call at replica %d: %s", i, body)
			}
		}
	})

	t.Run("2025-11-25 client, 2025-11-25 upstream: its upstream session sealed in the client's", func(t *testing.T) {
		p := startGatewayPair(t, srv, true)
		sid := p.open(0)
		if n := p.legacy.inits.Load(); n != 1 {
			t.Fatalf("initialize opened %d upstream sessions, want 1", n)
		}
		for i := range 2 {
			body := p.post(i, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"legacy_echo"}}`, false).Body.String()
			if !strings.Contains(body, "session legacy-session-1") {
				t.Errorf("call at replica %d: %s, want it in the sealed upstream session", i, body)
			}
		}
		if n := p.legacy.inits.Load(); n != 1 {
			t.Errorf("calls at two replicas opened %d upstream sessions, want the sealed one only", n)
		}
		if n := len(sid); n > 2048 {
			t.Errorf("sealed session ID is %d bytes", n)
		}
		t.Logf("sealed Mcp-Session-Id with one 2025-11-25 upstream: %d bytes", len(sid))
	})

	t.Run("2025-11-25 client, 2026-07-28 upstream: the client's metadata sealed in its session", func(t *testing.T) {
		p := startGatewayPair(t, srv, true)
		sid := p.open(0)
		body := p.post(1, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"modern_forecast","arguments":{}}}`, false).Body.String()
		p.modern.mu.Lock()
		names := append([]string(nil), p.modern.names...)
		p.modern.mu.Unlock()
		if !strings.Contains(body, "weather") || len(names) != 1 || names[0] != "legacy-client" {
			t.Errorf("call at replica 1: %s, upstream saw clientInfo %v; want the session's, from replica 0's initialize", body, names)
		}
	})

	t.Run("a changed list reaches a session's GET streams on both replicas", func(t *testing.T) {
		p := startGatewayPair(t, srv, true)
		sid := p.open(0)
		_ = p.post(1, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, false) // replica 1 adopts the session and listens too
		var streams []<-chan string
		for i := range 2 {
			r, _ := http.NewRequest(http.MethodGet, p.live[i]+"/mcp", nil)
			r.Host = "mcp.example.com"
			r.Header = mcpHeader(p.access)
			r.Header.Set(mcpsession.Header, sid)
			resp, err := http.DefaultClient.Do(r)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("GET stream at replica %d: %v %v", i, err, resp)
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
			lines := make(chan string, 16)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := resp.Body.Read(buf)
					if n > 0 {
						lines <- string(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
			streams = append(streams, lines)
		}
		time.Sleep(300 * time.Millisecond)
		p.legacy.changed()
		for i, lines := range streams {
			if !heard(lines) {
				t.Errorf("the GET stream at replica %d heard no list_changed", i)
			}
		}
	})

	relay := func(t *testing.T, listen bool) {
		p := startGatewayPair(t, srv, listen)
		first := requestState(t, p.call(0, "legacy_ask", `"arguments":{},`))
		if first == "" {
			t.Fatal("no input_required at replica 0")
		}
		second := requestState(t, p.call(1, "legacy_ask", answerWith(first, "one")))
		if second == "" {
			t.Fatal("the first answer at replica 1 gave no second round")
		}
		body := p.call(1, "legacy_ask", answerWith(second, "two"))
		if !strings.Contains(body, `"said":"one"`) || !strings.Contains(body, `"said":"two"`) {
			t.Errorf("the second answer at replica 1: %s, want both answers in the upstream's result", body)
		}
		for i := range 2 {
			if body := p.call(i, "legacy_ask", answerWith(second, "again")); !strings.Contains(body, "already_answered") || !strings.Contains(body, "-32602") {
				t.Errorf("a second answer at replica %d: %s, want -32602 already_answered", i, body)
			}
		}
	}
	t.Run("a parked call answered at the other replica, over two rounds, with LISTEN", func(t *testing.T) { relay(t, true) })
	t.Run("a parked call answered at the other replica, over two rounds, polling only", func(t *testing.T) { relay(t, false) })

	t.Run("the replica holding a parked call is gone: call again", func(t *testing.T) {
		p := startGatewayPair(t, srv, true)
		state := requestState(t, p.call(0, "legacy_ask", `"arguments":{},`))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = p.r[0].s.closeUpstream(ctx) // replica 0's gateway stops, as a killed one
		start := time.Now()
		body := p.call(1, "legacy_ask", answerWith(state, "one"))
		if !strings.Contains(body, "-32602") || !strings.Contains(body, "invalid_request_state") || !strings.Contains(body, "Call the tool again") {
			t.Errorf("answer for a gone replica: %s, want -32602 with a hint to call again", body)
		}
		t.Logf("answer for a gone replica took %v", time.Since(start))
	})
}
