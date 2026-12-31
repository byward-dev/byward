//go:build integration

package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// A gateway resource whose upstream is another byward's gateway resource (#1207), each with two replicas on
// its own PostgreSQL database and keys: a call the inner one parks is answered through the outer one,
// each round at the other replica of both. The upstream gets each answer once, in one call. The outer
// one's caller presents its own state only: another user of the outer one, who is the same caller to
// the inner one, resumes nothing with it.
func TestIntegrationACallParkedAtAnInnerGatewayIsAnsweredThroughTheOuterOneAtAnyReplica(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)
	pair := func(upstream map[string]any, env ...string) [2]*replica { // two replicas of a byward with the gateway resource g over upstream
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{upstream}}}})
		cfg, _, err := config.Load(nil, append(append(gatewayPostgresEnv(t, srv), env...), "BYWARD_PUBLIC_URL="+replicaPublic,
			"BYWARD_RESOURCES_FILE="+fileAt(t, filepath.Join(t.TempDir(), "resources.json"), string(raw), 0o600)), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		rs := [2]*replica{startReplica(t, cfg), startReplica(t, cfg)}
		for _, r := range rs {
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := r.s.closeUpstream(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		return rs
	}
	signIn := func(rs [2]*replica, id, subject string) string {
		t.Helper()
		code, body := postRefresh(t, rs[0].s, seedSignedInUserAs(t, rs[0].wired, id, subject, time.Now()))
		access, _ := body["access_token"].(string)
		if code != http.StatusOK || access == "" {
			t.Fatalf("refresh for %s: %d %v", id, code, body)
		}
		return access
	}

	legacy := &fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create", Rounds: 2}
	up := httptest.NewServer(legacy)
	t.Cleanup(up.Close)
	inner := pair(map[string]any{"name": "l", "upstream-url": up.URL + "/mcp"})
	var at atomic.Int32 // the inner replica the outer one reaches
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = strings.TrimPrefix(replicaPublic, "https://") // as a proxy in front of the inner byward
		inner[at.Load()].s.Public.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	outer := pair(map[string]any{"name": "in", "upstream-url": front.URL + "/mcp", "upstream-credential-env": "INNER_CREDENTIAL",
		"assertion-header": "X-Byward-Assertion"},
		"INNER_CREDENTIAL=Bearer "+signIn(inner, "g-service", signedInSubject))
	ann := signIn(outer, "g-ann", signedInSubject)
	bob := signIn(outer, "g-bob", fixtureTenant+":22222222-2222-2222-2222-2222222222ee")

	call := func(replica int32, bearer string, extra map[string]any) map[string]any {
		t.Helper()
		at.Store(replica)
		e := &severalEnv{t: t, public: outer[replica].s.Public.Handler}
		return answerMap(t, e.modernAt(replicaPublic+"/mcp", bearer, "tools/call", map[string]any{"elicitation": map[string]any{}},
			map[string]any{"name": "in_l_y", "arguments": map[string]any{}}, func(p map[string]any) { maps.Copy(p, extra) }))
	}
	answering := func(state string, n int) map[string]any {
		return map[string]any{"requestState": state, "inputResponses": map[string]any{"elicitation": map[string]any{"action": "accept", "content": map[string]any{"n": n}}}}
	}
	first := parkedState(t, call(0, ann, nil))
	if er, _ := call(1, bob, answering(first, 9))["error"].(map[string]any); er["code"] != float64(-32602) {
		t.Errorf("another user's answer got %v, want -32602", er)
	}
	second := parkedState(t, call(1, ann, answering(first, 1)))
	done, _ := json.Marshal(call(0, ann, answering(second, 2)))
	for _, want := range []string{`\"n\":1`, `\"n\":2`} {
		if !strings.Contains(string(done), want) {
			t.Errorf("the call's last answer is %s, want the upstream's result with %s", done, want)
		}
	}
	if n := len(legacy.Answered()); n != 2 {
		t.Errorf("the upstream got %d answers, want 2", n)
	}
}
