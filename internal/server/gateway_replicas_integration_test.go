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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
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
	for _, r := range []*replica{a, b} {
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
