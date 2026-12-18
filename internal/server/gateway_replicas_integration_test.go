//go:build integration

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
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
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/pgtest"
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
	legacy := legacyUpstream() // it refuses another session with 404 and a reused request ID with 400, so neither call answers
	up := httptest.NewServer(legacy)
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
	legacy2 := legacyUpstream()
	up2 := httptest.NewServer(legacy2)
	t.Cleanup(up2.Close)
	c := startReplica(t, at(up2.URL))
	if call := readAnswer(t, legacyRPC(t, c.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"l_y","arguments":{}}}`)); len(call.Result.Content) != 1 || !strings.Contains(call.Result.Content[0].Text, `"code":-32602`) {
		t.Errorf("a call at a replica with l elsewhere: %+v, want l's answer", call)
	}
	if inits, _, _ := legacy2.Record(); len(inits) != 1 {
		t.Errorf("l at its new URL saw initializes %v, want 1: a session of the replica's own, never the sealed one", inits)
	}
	for _, r := range []*replica{a, b, c} { // c too: its GET listener holds l's stream at up2 open until it closes
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := r.s.closeUpstream(ctx); err != nil {
			t.Errorf("closeUpstream: %v", err)
		}
		cancel()
	}
	inits, deletes, _ := legacy.Record()
	foreign := slices.DeleteFunc(append(legacy.SentFrom(0), legacy.GETSessions()...), func(s string) bool { return s == "" || s == "s1" })
	if len(inits) != 1 || len(deletes) != 0 || len(foreign) != 0 {
		t.Errorf("the upstream saw initializes %v, DELETEs %v and other sessions %v; want 1, none, none", inits, deletes, foreign)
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
	upA, upB := httptest.NewServer(gatewayUpstream(&down, "x")), &fakelegacy.Upstream{Tool: "y", Notices: make(chan string)}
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
	if len(call.Result.Content) != 1 || call.Result.Content[0].Text != "s1:y" {
		t.Fatalf("tools/call: %+v, want b's answer in alice's session s1", call)
	}
	notice := func(kind string) string {
		return `{"jsonrpc":"2.0","method":"notifications/` + kind + `/list_changed"}`
	}
	listenNotice := func(kind string) string { // a listen's names its subscription
		return strings.TrimSuffix(notice(kind), "}") + `,"params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
	}
	noticeOn := func(s stream, kind string) string {
		if strings.HasSuffix(s.at, "listen") {
			return listenNotice(kind)
		}
		return notice(kind)
	}
	next := func(s stream) string {
		d, _ := ssedata.Next(t, s.data, "event on "+s.who+"'s stream at replica "+s.at, 10*time.Second)
		return d
	}
	// alice's change reaches her streams on both replicas; once it has, both have handed it to every
	// stream it reaches, so a leak to bob is the first thing his streams hold.
	upB.Notify(t, "s1", notice("tools"))
	for _, s := range streams {
		if s.who == "alice" {
			if got := next(s); got != noticeOn(s, "tools") {
				t.Errorf("alice's stream at replica %s: %s, want her tools change", s.at, got)
			}
		}
	}
	events := one.wired.Store.(store.Events)
	if _, err := events.PublishEvent(context.Background(), store.Event{Resource: "g", Upstream: "a", Kind: "resources", Replica: "elsewhere", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, s := range streams { // a public list's change reaches every stream; bob's held nothing before it
		if got := next(s); got != noticeOn(s, "resources") {
			t.Errorf("%s's stream at replica %s: %s, want the public resources change", s.who, s.at, got)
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
	recovered := listenNotice("prompts")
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
	r.Header.Set("Mcp-Method", mcpmessage.MethodListen)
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

// #978, ADR-0036 §3's last build step across replicas: a 2025-11-25 upstream's elicitation during a
// call at one replica reaches the client on that call's stream, and the client's answer, posted to the
// other replica on the same PostgreSQL store, goes into the sealed upstream session there (202) and
// completes the call. No log line of either replica holds the answer's content.
func TestIntegrationAnElicitationsAnswerReachesTheUpstreamThroughAnotherReplica(t *testing.T) {
	const canary = "canary-90c2e7"
	pgtest.Require(t)
	img := pgtest.Images[len(pgtest.Images)-1]
	srv := pgtest.Start(t, img.Image)
	up := httptest.NewServer(&fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create", AskID: "9"})
	t.Cleanup(up.Close)
	raw, _ := json.Marshal(map[string]any{"resources": []any{map[string]any{"name": "g", "path": "/mcp", "upstreams": []any{
		map[string]any{"name": "l", "upstream-url": up.URL + "/mcp"}}}}})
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
	declared := strings.Replace(legacyInitialize, `"capabilities":{}`, `"capabilities":{"elicitation":{}}`, 1)
	w := legacyRPC(t, a.s.Public.Handler, target, access, "", declared)
	sid := w.Header().Get(mcpsession.Header)
	if w.Code != http.StatusOK || sid == "" {
		t.Fatalf("initialize: %d %s", w.Code, w.Body)
	}
	// A real listener in front of a, as in TestALegacyClientAnswersALegacyUpstreamsElicitationThroughTheServer.
	atA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host, r.TLS = "mcp.example.com", &tls.ConnectionState{HandshakeComplete: true}
		a.s.Public.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(atA.Close)
	req, _ := http.NewRequest(http.MethodPost, atA.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"l_y","arguments":{}}}`))
	req.Header = mcpHeader(access)
	req.Header.Set(mcpsession.Header, sid)
	req.Header.Set("MCP-Protocol-Version", gateway.LegacyVersion)
	call, err := atA.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = call.Body.Close() })
	next := eventsOf(t, call.Body)
	if asked := next(); !strings.Contains(asked, `"method":"elicitation/create"`) || !strings.Contains(asked, `"id":"l.OQ"`) {
		t.Fatalf("first event %s, want elicitation/create with ID l.OQ (upstream l, its ID 9)", asked)
	}
	if w := legacyRPC(t, b.s.Public.Handler, target, access, sid, `{"jsonrpc":"2.0","id":"l.OQ","result":{"action":"accept","content":{"name":"`+canary+`"}}}`); w.Code != http.StatusAccepted {
		t.Fatalf("the answer at the other replica: %d %s, want 202", w.Code, w.Body)
	}
	if final := next(); !strings.Contains(final, `"id":2`) || !strings.Contains(final, canary) {
		t.Fatalf("the call's answer %s; want ID 2 and the upstream's report of the client's answer", final)
	}
	_, _ = io.Copy(io.Discard, call.Body) // the stream ends once the handler, and its audit record, is done
	for _, r := range []*replica{a, b} {
		if strings.Contains(r.logs.String(), canary) {
			t.Errorf("the answer's content is logged: %s", r.logs)
		}
	}
}
