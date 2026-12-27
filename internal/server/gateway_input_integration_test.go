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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// askingUpstream answers as gatewayUpstream with the one tool ask, whose tools/call asks for input
// with state, and completes with "done" once a retry echoes state; it records each call's
// requestState.
func askingUpstream(state string, mu *sync.Mutex, got *[]string) http.HandlerFunc {
	catalog := gatewayUpstream(new(atomic.Bool), "ask")
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				RequestState string `json:"requestState"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		if req.Method != "tools/call" {
			r.Body = io.NopCloser(bytes.NewReader(body))
			catalog(w, r)
			return
		}
		mu.Lock()
		*got = append(*got, req.Params.RequestState)
		mu.Unlock()
		result := map[string]any{"resultType": "input_required", "requestState": state,
			"inputRequests": map[string]any{"name": map[string]any{"method": "elicitation/create", "params": map[string]any{"message": "your name?",
				"requestedSchema": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}}}}}}
		if req.Params.RequestState == state {
			result = map[string]any{"resultType": "complete", "content": []any{map[string]any{"type": "text", "text": "done"}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
}

// A 2026-07-28 upstream's request for input, asked through one replica, is answered through the other
// (#1122): the gateway keeps no state for it, the retry carries the upstream's requestState as it was
// written, and either replica forwards it to that upstream.
func TestIntegrationAModernUpstreamsRequestForInputIsAnsweredThroughAnotherReplica(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)
	const state = "upstream-own/+=~:1"
	var mu sync.Mutex
	var got []string
	up := httptest.NewServer(askingUpstream(state, &mu, &got))
	t.Cleanup(up.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
		map[string]any{"name": "a", "upstream-url": up.URL + "/mcp"}}}}})
	cfg, _, err := config.Load(nil, append(gatewayPostgresEnv(t, srv), "BYWARD_PUBLIC_URL="+replicaPublic,
		"BYWARD_RESOURCES_FILE="+fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	one, two := startReplica(t, cfg), startReplica(t, cfg)
	for _, r := range []*replica{one, two} {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := r.s.closeUpstream(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	code, body := postRefresh(t, two.s, seedSignedInUserAs(t, one.wired, "g-ann", signedInSubject, time.Now()))
	access, _ := body["access_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("refresh: %d %v", code, body)
	}
	const target = replicaPublic + "/mcp"
	call := func(r *replica, extra map[string]any) map[string]any {
		t.Helper()
		e := &severalEnv{t: t, public: r.s.Public.Handler}
		return answerMap(t, e.modernAt(target, access, "tools/call", map[string]any{"elicitation": map[string]any{}},
			map[string]any{"name": "a_ask", "arguments": map[string]any{}}, func(p map[string]any) {
				for k, v := range extra {
					p[k] = v
				}
			}))
	}
	asked, _ := call(one, nil)["result"].(map[string]any)
	if asked["resultType"] != "input_required" || asked["requestState"] != state || asked["inputRequests"] == nil {
		t.Fatalf("the call at replica one answered %v, want the upstream's request for input with its own state", asked)
	}
	done, _ := call(two, map[string]any{"requestState": asked["requestState"],
		"inputResponses": map[string]any{"name": map[string]any{"action": "accept", "content": map[string]any{"name": "ann"}}}})["result"].(map[string]any)
	if done["resultType"] != "complete" {
		t.Errorf("the retry at replica two answered %v, want the upstream's completed call", done)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != "" || got[1] != state {
		t.Errorf("the upstream got requestStates %q, want none, then its own state back", got)
	}
}
