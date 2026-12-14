//go:build integration

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	file := filepath.Join(t.TempDir(), "resources.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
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
