//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/testutil/poll"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// #967, ADR-0036 §10 (a 2025-11-25 client with 2026-07-28 upstreams): two replicas on one PostgreSQL
// store, with the same keys, serve one 2025-11-25 session with no affinity. Opened at one, it lists
// and calls at the other, since its state is sealed in its ID; a tampered ID gets 404 at either.
func TestIntegrationALegacyGatewaySessionMovesBetweenReplicas(t *testing.T) {
	pgtest.Require(t)
	img := pgtest.Images[len(pgtest.Images)-1]
	srv := pgtest.Start(t, img.Image)
	var down atomic.Bool
	upA, upB := httptest.NewServer(gatewayUpstream(&down, "x")), httptest.NewServer(gatewayUpstream(&down, "y"))
	t.Cleanup(upA.Close)
	t.Cleanup(upB.Close)
	// The gateway resource at /mcp (§16), so the seeded grant's resource is its URL.
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
		map[string]any{"name": "a", "upstream-url": upA.URL + "/mcp"}, map[string]any{"name": "b", "upstream-url": upB.URL + "/mcp"}}}}})
	file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
	var env []string
	for _, kv := range postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "unused") {
		if !strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") && !strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") {
			env = append(env, kv)
		}
	}
	cfg, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL="+replicaPublic, "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	a, b := startReplica(t, cfg), startReplica(t, cfg)
	code, body := postRefresh(t, b.s, seedSignedInUser(t, a.wired, "g1", time.Now()))
	access, _ := body["access_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("refresh: %d %v", code, body)
	}
	const target = replicaPublic + "/mcp"
	sid := legacySession(t, a.s.Public.Handler, target, access)
	if got := readAnswer(t, legacyRPC(t, b.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames(); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Fatalf("tools/list at the other replica: %v, want a_x and b_y", got)
	}
	call := readAnswer(t, legacyRPC(t, b.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b_y","arguments":{}}}`))
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called y" {
		t.Errorf("tools/call at the other replica: %+v, want b's answer", call)
	}
	tampered := []byte(sid)
	tampered[len(tampered)-3] ^= 1
	for _, r := range []*replica{a, b} {
		if w := legacyRPC(t, r.s.Public.Handler, target, access, string(tampered), `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`); w.Code != http.StatusNotFound {
			t.Errorf("a tampered session: %d, want 404", w.Code)
		}
	}
}

// #969, ADR-0036 §10 (a 2025-11-25 client with a 2025-11-25 upstream): the client's session with the
// upstream is opened at its initialize at one replica and sealed into its session ID, and the other
// replica adopts it. The upstream sees one initialize, the calls from both replicas in that one
// session under request IDs that never repeat, and no DELETE of it when either replica shuts down.
func TestIntegrationALegacyUpstreamSessionIsSealedAndAdoptedAcrossReplicas(t *testing.T) {
	pgtest.Require(t)
	img := pgtest.Images[len(pgtest.Images)-1]
	srv := pgtest.Start(t, img.Image)
	var mu sync.Mutex
	var inits, deletes int
	seen := map[string]bool{} // "<session>/<request ID>"
	var dup, foreign []string
	legacy := legacyHTTPUpstream() // counted here: its initializes, DELETEs, other sessions and reused request IDs
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &m)
		session := r.Header.Get("Mcp-Session-Id")
		mu.Lock()
		switch {
		case r.Method == http.MethodDelete:
			deletes++
		case m.Method == "server/discover":
		case m.Method == "initialize":
			inits++
		case session != "session-b":
			foreign = append(foreign, session)
			mu.Unlock()
			http.Error(w, "session not found", http.StatusNotFound)
			return
		case m.Method != "" && m.Method != "notifications/initialized":
			if key := session + "/" + string(m.ID); seen[key] {
				dup = append(dup, key)
			} else {
				seen[key] = true
			}
		}
		mu.Unlock()
		legacy(w, r)
	}))
	t.Cleanup(up.Close)
	var env []string
	for _, kv := range postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "unused") {
		if !strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") && !strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") {
			env = append(env, kv)
		}
	}
	at := func(url string) *config.Config { // the gateway resource with l at url, on one store and one set of keys
		raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
			map[string]any{"name": "l", "upstream-url": url + "/mcp"}}}}})
		file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
		cfg, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL="+replicaPublic, "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := at(up.URL)
	a, b := startReplica(t, cfg), startReplica(t, cfg)
	code, body := postRefresh(t, b.s, seedSignedInUser(t, a.wired, "g1", time.Now()))
	access, _ := body["access_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("refresh: %d %v", code, body)
	}
	const target = replicaPublic + "/mcp"
	sid := legacySession(t, a.s.Public.Handler, target, access)
	for i, r := range []*replica{b, a, b} {
		call := readAnswer(t, legacyRPC(t, r.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"l_y","arguments":{}}}`))
		if len(call.Result.Content) != 1 || !strings.Contains(call.Result.Content[0].Text, `"code":-32602`) { // l's call ends once its elicitation is refused
			t.Errorf("call %d: %+v, want l's answer", i, call)
		}
	}
	// A replica whose l is at another URL never sends that server the session sealed for this one: it
	// opens its own there (invariant 21), since the server hands each upstream its URL.
	var elsewhere atomic.Int32
	legacy2 := legacyHTTPUpstream()
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(`"method":"initialize"`)) {
			elsewhere.Add(1)
		}
		legacy2(w, r)
	}))
	t.Cleanup(up2.Close)
	c := startReplica(t, at(up2.URL))
	if call := readAnswer(t, legacyRPC(t, c.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"l_y","arguments":{}}}`)); len(call.Result.Content) != 1 || !strings.Contains(call.Result.Content[0].Text, `"code":-32602`) {
		t.Errorf("a call at a replica with l elsewhere: %+v, want l's answer", call)
	}
	if n := elsewhere.Load(); n != 1 {
		t.Errorf("l at its new URL saw %d initializes, want 1: a session of the replica's own, never the sealed one", n)
	}
	for _, r := range []*replica{a, b, c} { // c too: its GET listener holds l's stream at up2 open until it closes
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := r.s.closeUpstream(ctx); err != nil {
			t.Errorf("closeUpstream: %v", err)
		}
		cancel()
	}
	mu.Lock()
	defer mu.Unlock()
	if inits != 1 || deletes != 0 || len(dup) != 0 || len(foreign) != 0 {
		t.Errorf("the upstream saw %d initializes, %d DELETEs, reused request IDs %v and other sessions %v; want 1, 0, none, none", inits, deletes, dup, foreign)
	}
}

// #970, #979, ADR-0036 §10, invariant 13: two replicas on one PostgreSQL store, each 2025-11-25 session
// with a GET stream at both, and each caller with a 2026-07-28 listen at both. A list_changed a legacy
// upstream sends on one caller's session, which the replica that serves it holds, reaches that
// caller's streams and listens on both replicas and no other caller's; a change of a public list,
// through the store, reaches every stream and listen on both.
func TestIntegrationAListChangeReachesItsCallersStreamsOnBothReplicas(t *testing.T) {
	pgtest.Require(t)
	img := pgtest.Images[len(pgtest.Images)-1]
	srv := pgtest.Start(t, img.Image)
	var down atomic.Bool
	upA, upB := httptest.NewServer(gatewayUpstream(&down, "x")), &notifyingUpstream{streams: map[string]chan string{}}
	b := httptest.NewServer(upB)
	t.Cleanup(upA.Close)
	t.Cleanup(b.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
		map[string]any{"name": "a", "upstream-url": upA.URL + "/mcp"}, map[string]any{"name": "b", "upstream-url": b.URL + "/mcp"}}}}})
	file := fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)
	var env []string
	for _, kv := range postgresEnv(t, srv.DSN(srv.NewDatabase(t)), "unused") {
		if !strings.HasPrefix(kv, "BYWARD_PUBLIC_URL=") && !strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") {
			env = append(env, kv)
		}
	}
	cfg, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL="+replicaPublic, "BYWARD_RESOURCES_FILE="+file), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	one, two := startReplica(t, cfg), startReplica(t, cfg)
	for _, r := range []*replica{one, two} { // before b closes: their listeners hold its GETs
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := r.s.closeUpstream(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	const target = replicaPublic + "/mcp"
	access := map[string]string{}
	for who, subject := range map[string]string{"alice": signedInSubject, "bob": fixtureTenant + ":22222222-2222-2222-2222-2222222222ee"} {
		code, body := postRefresh(t, two.s, seedSignedInUserAs(t, one.wired, "g-"+who, subject, time.Now()))
		access[who], _ = body["access_token"].(string)
		if code != http.StatusOK || access[who] == "" {
			t.Fatalf("refresh for %s: %d %v", who, code, body)
		}
	}
	type stream struct {
		who, at string
		data    <-chan string
	}
	var streams []stream
	sids := map[string]string{}
	for _, who := range []string{"alice", "bob"} {
		sids[who] = legacySession(t, one.s.Public.Handler, target, access[who])
		for at, r := range map[string]*replica{"one": one, "two": two} {
			streams = append(streams, stream{who, at, sseData(t, r.s.Public.Handler, target, access[who], sids[who])},
				stream{who, at + ", listen", listenData(t, r.s.Public.Handler, target, access[who])})
		}
	}
	// alice's call to b at replica one opens her session with b there, and its GET listener.
	call := readAnswer(t, legacyRPC(t, one.s.Public.Handler, target, access["alice"], sids["alice"], `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b_y","arguments":{}}}`))
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "called y" {
		t.Fatalf("tools/call: %+v, want b's answer", call)
	}
	notice := func(kind string) string {
		return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed"}`
	}
	next := func(s stream) string {
		d, _ := ssedata.Next(t, s.data, "event on "+s.who+"'s stream at replica "+s.at, 10*time.Second)
		return d
	}
	// alice's change reaches her streams on both replicas; once it has, both have handed it to every
	// stream it reaches, so a leak to bob is the first thing his streams hold.
	upB.send(t, "s1", notice("tools"))
	for _, s := range streams {
		if s.who == "alice" {
			if got := next(s); got != notice("tools") {
				t.Errorf("alice's stream at replica %s: %s, want her tools change", s.at, got)
			}
		}
	}
	events := one.wired.Store.(store.Events)
	if _, err := events.PublishEvent(context.Background(), store.Event{Resource: "g", Upstream: "a", Kind: "resources", Replica: "elsewhere", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, s := range streams {
		notice := func(kind string) string {
			if strings.HasSuffix(s.at, "listen") { // a listen's names its subscription
				return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
			}
			return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed"}`
		}
		want := []string{notice("resources")}
		if s.who == "alice" {
			want = []string{notice("tools"), notice("resources")}
		}
		var got []string
		for range want {
			select {
			case d := <-s.data:
				got = append(got, d)
			case <-time.After(10 * time.Second):
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s's stream at replica %s: %q, want %q", s.who, s.at, got, want)
		}
	}
	// #979's acceptance: a modern upstream left out of alice's prompts at replica one recovers, and
	// alice's listens on both replicas hear it; bob's, nothing.
	down.Store(true)
	hd := mcpHeader(access["alice"])
	hd.Set("MCP-Protocol-Version", gateway.Version)
	hd.Set("Mcp-Method", "prompts/list")
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"prompts/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+gateway.Version+`"}}}`))
	r.Header = hd
	w := httptest.NewRecorder()
	one.s.Public.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"a_`) {
		t.Fatalf("prompts/list with a down: %d %s, want a left out", w.Code, w.Body)
	}
	down.Store(false) // its background retry, a second later, finds it again
	recovered := `{"jsonrpc":"2.0","method":"notifications/prompts/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
	for _, s := range streams {
		if !strings.HasSuffix(s.at, "listen") {
			continue
		}
		wait := 15 * time.Second
		if s.who == "bob" {
			wait = time.Second // after alice's have come: bob's would have come too
		}
		select {
		case d := <-s.data:
			if s.who == "bob" || d != recovered {
				t.Errorf("%s's %s heard %s, want %s", s.who, s.at, d, map[bool]string{true: "nothing", false: recovered}[s.who == "bob"])
			}
		case <-time.After(wait):
			if s.who == "alice" {
				t.Errorf("alice's %s heard nothing of a's recovery", s.at)
			}
		}
	}
	if t.Failed() {
		t.Logf("one: %s\ntwo: %s", one.logs, two.logs)
	}
}

// sseData opens a 2025-11-25 session's GET stream at h, over a real TLS server, and returns the data
// of its events as they come.
func sseData(t *testing.T, h http.Handler, target, bearer, sid string) <-chan string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, target, nil)
	r.Header = mcpHeader(bearer)
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set(mcpsession.Header, sid)
	r.Header.Set("MCP-Protocol-Version", gateway.LegacyVersion)
	return streamOf(t, h, r, bearer)
}

// listenData opens a 2026-07-28 client's subscriptions/listen with id 7 for every list kind at h, over
// a real TLS server, checks that its first event is the acknowledgement, and returns the data of its
// later events as they come.
func listenData(t *testing.T, h http.Handler, target, bearer string) <-chan string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + gateway.Version +
		`"},"notifications":{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}}`
	r, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header = mcpHeader(bearer)
	r.Header.Set("MCP-Protocol-Version", gateway.Version)
	r.Header.Set("Mcp-Method", "subscriptions/listen")
	data := streamOf(t, h, r, bearer)
	select {
	case d := <-data:
		if !strings.Contains(d, `"method":"notifications/subscriptions/acknowledged"`) {
			t.Fatalf("listen's first event %s, want its acknowledgement", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no acknowledgement")
	}
	return data
}

// streamOf sends r, addressed to its public target, to h over a real TLS server with bearer, and
// returns the data of the events of its stream as they come.
func streamOf(t *testing.T, h http.Handler, r *http.Request, bearer string) <-chan string {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	resp, err := (&http.Client{Transport: &bearerOver{bearer: bearer, srv: srv}}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", r.Method, resp.StatusCode)
	}
	return ssedata.Read(resp.Body)
}

// notifyingUpstream is a 2025-11-25 upstream with a tool y whose sessions each hold a GET stream, on
// which send writes a message. Its sessions are s1, s2, ... in the order they open. It is the third
// 2025-11-25 fake, after the gateway's legacyUpstream (internal/gateway/legacyup_test.go) and
// legacyHTTPUpstream (gateway_test.go); one shared fake in internal/testutil is Ref #1051.
type notifyingUpstream struct {
	mu      sync.Mutex
	n       int
	streams map[string]chan string // by session, once its GET is open
}

func (f *notifyingUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &m)
	result := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": v})
	}
	switch {
	case r.Method == http.MethodDelete:
	case r.Method == http.MethodGet:
		ch := make(chan string)
		f.mu.Lock()
		f.streams[r.Header.Get("Mcp-Session-Id")] = ch
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				w.(http.Flusher).Flush()
			}
		}
	case m.Method == "server/discover":
		http.Error(w, "Bad Request: Missing session ID", http.StatusBadRequest)
	case m.Method == "initialize":
		f.mu.Lock()
		f.n++
		w.Header().Set("Mcp-Session-Id", fmt.Sprint("s", f.n))
		f.mu.Unlock()
		result(map[string]any{"protocolVersion": gateway.LegacyVersion, "capabilities": map[string]any{"tools": map[string]any{"listChanged": true}}, "serverInfo": map[string]any{"name": "b", "version": "1"}})
	case m.Method == "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case m.Method == "tools/list":
		result(map[string]any{"tools": []any{map[string]any{"name": "y", "inputSchema": map[string]any{"type": "object"}}}})
	case m.Method == "tools/call":
		result(map[string]any{"content": []any{map[string]any{"type": "text", "text": "called y"}}})
	}
}

// send writes msg on session's GET stream, once it is open.
func (f *notifyingUpstream) send(t *testing.T, session, msg string) {
	t.Helper()
	var ch chan string
	poll.Until(t, "a GET stream in session "+session, 10*time.Second, 10*time.Millisecond, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		ch = f.streams[session]
		return ch != nil
	})
	ch <- msg
}
