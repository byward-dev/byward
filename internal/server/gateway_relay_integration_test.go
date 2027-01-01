//go:build integration

package server

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// storeGate is the way of one replica to the store: cut breaks its connections and refuses new ones until mend.
// It is the 2nd TCP forwarder in front of PostgreSQL: internal/store/postgres's proxy (bounded_integration_test.go)
// holds or silences connections instead of breaking them.
type storeGate struct {
	port  string
	mu    sync.Mutex
	shut  bool
	conns map[net.Conn]bool
}

func newStoreGate(t *testing.T, srv *pgtest.Server) *storeGate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	g := &storeGate{port: port, conns: map[net.Conn]bool{}}
	t.Cleanup(func() {
		_ = ln.Close()
		g.cut()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go g.carry(c, net.JoinHostPort(srv.Host, srv.Port))
		}
	}()
	return g
}

// carry copies between c and the store at addr until either closes, or the gate is cut.
func (g *storeGate) carry(c net.Conn, addr string) {
	defer func() { _ = c.Close() }()
	up, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	g.mu.Lock()
	if g.shut {
		g.mu.Unlock()
		return
	}
	g.conns[c] = true
	g.mu.Unlock()
	go func() {
		_, _ = io.Copy(up, c)
		_ = up.Close()
	}()
	_, _ = io.Copy(c, up)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.conns, c)
}

func (g *storeGate) cut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = true
	for c := range g.conns {
		_ = c.Close()
	}
}

func (g *storeGate) mend() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = false
}

// Two replicas of a gateway resource on one PostgreSQL store: the answer to a call parked at one, given at the
// other, resumes the call and its result comes back through the store. When the replica holding the call can't
// reach the store for longer than gateway.PickupWait, the answer is taken back and the client told to call again;
// once it reaches the store, it cancels the call at the upstream, which got no answer (#1414).
func TestIntegrationAParkedCallsAnswerIsRelayedOrTakenBackThroughPostgreSQL(t *testing.T) {
	pgtest.Require(t)
	srv := pgtest.Start(t, pgtest.Images[len(pgtest.Images)-1].Image)
	answered := &fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create"}
	open := &fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create", Stall: true} // its call ends only when cancelled
	upL, upM := httptest.NewServer(answered), httptest.NewServer(open)
	t.Cleanup(upL.Close)
	t.Cleanup(upM.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
		map[string]any{"name": "l", "upstream-url": upL.URL + "/mcp"}, map[string]any{"name": "m", "upstream-url": upM.URL + "/mcp"}}}}})
	env, db := gatewayPostgresEnv(t, srv), srv.NewDatabase(t) // one environment: the replicas share its keys
	gate := newStoreGate(t, srv)
	replicaVia := func(port string) *replica {
		t.Helper()
		dsn, err := url.Parse(srv.DSN(db))
		if err != nil {
			t.Fatal(err)
		}
		dsn.Host = net.JoinHostPort(srv.Host, port)
		dir := t.TempDir()
		cfg, _, err := config.Load(nil, append(slices.Clone(env), "BYWARD_PUBLIC_URL="+replicaPublic,
			"BYWARD_STORE_POSTGRES_DSN_FILE="+fileAt(t, filepath.Join(dir, "dsn"), dsn.String(), 0o600),
			"BYWARD_RESOURCES_FILE="+fileAt(t, filepath.Join(dir, "resources.json"), string(raw), 0o600)), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		r := startReplica(t, cfg)
		r.closeAtEnd(t)
		return r
	}
	holding, other := replicaVia(gate.port), replicaVia(srv.Port)
	access := other.accessAs(t, "g-ann", signedInSubject)
	call := func(r *replica, tool string, extra map[string]any) map[string]any {
		t.Helper()
		// bounded, so that a call that would never end, as m_y's answered by mistake, fails the test instead of hanging it
		bounded := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
			defer cancel()
			r.s.Public.Handler.ServeHTTP(w, req.WithContext(ctx))
		})
		e := &severalEnv{t: t, public: bounded}
		return answerMap(t, e.modernAt(replicaPublic+"/mcp", access, "tools/call", map[string]any{"elicitation": map[string]any{}},
			map[string]any{"name": tool, "arguments": map[string]any{}}, func(p map[string]any) { maps.Copy(p, extra) }))
	}
	answer := func(tool, state string) map[string]any {
		t.Helper()
		return call(other, tool, map[string]any{"requestState": state,
			"inputResponses": map[string]any{"elicitation": map[string]any{"action": "accept", "content": map[string]any{"name": "ann"}}}})
	}

	if done, _ := answer("l_y", parkedState(t, call(holding, "l_y", nil)))["result"].(map[string]any); done["resultType"] != "complete" {
		t.Fatalf("the answer at the other replica got %v, want the call's result", done)
	}
	if n := len(answered.Answered()); n != 1 {
		t.Fatalf("the upstream got %d answers, want one", n)
	}

	state := parkedState(t, call(holding, "m_y", nil))
	gate.cut()
	refusal, _ := answer("m_y", state)["error"].(map[string]any)
	data, _ := refusal["data"].(map[string]any)
	if refusal["code"] != float64(-32602) || data["reason"] != gateway.StateExpired || data["hint"] != "call the tool again without requestState" {
		t.Errorf("an answer the holding replica can't take got %v, want -32602 %s with the hint to call again", refusal, gateway.StateExpired)
	}
	if cancels, ended := open.Cancelled(); len(cancels) != 0 || ended {
		t.Errorf("cancelled %v, ended %t while the replica holding the call can't reach the store; want the call open", cancels, ended)
	}
	gate.mend()
	eventually(t, "the call whose answer was taken back is cancelled at its upstream", func() bool {
		cancels, ended := open.Cancelled()
		return len(cancels) == 1 && ended
	})
	if n := len(open.Answered()); n != 0 {
		t.Errorf("the upstream got %d answers, want none", n)
	}
}
