package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/testutil/landlockhost"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// gatewayProbe calls upstream up's probe tool (fakestdio's -tools: env, open or tokenat) through the
// gateway resource, with path as its argument, and returns its text: probe's gateway form, as a
// gateway calls only tools.
func (e *severalEnv) gatewayProbe(access, up, tool, path string) string {
	e.t.Helper()
	w := e.modern(access, "tools/call", up+"_"+tool, func(p map[string]any) { p["arguments"] = map[string]any{"path": path} })
	a := readAnswer(e.t, w)
	if a.Error != nil || a.Result.IsError || len(a.Result.Content) != 1 {
		e.t.Fatalf("%s_%s: %s", up, tool, w.Body)
	}
	return a.Result.Content[0].Text
}

// gatewayEnviron is the environment of the user's process of upstream up, by name: environ's gateway
// form.
func (e *severalEnv) gatewayEnviron(access, up string) map[string]string {
	e.t.Helper()
	env := map[string]string{}
	for _, kv := range strings.Split(e.gatewayProbe(access, up, "env", ""), "\n") {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	return env
}

// A call to a gateway resource's stdio upstream is audited by the name its client sent, prefix and all
// (ADR-0036 §15): the bridge, which reads the routed call's body too, tells a direct upstream's record only
// (#1307).
func TestACallToAGatewaysStdioUpstreamIsAuditedByItsPrefixedName(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	e.gatewayProbe(access, "a", "env", "")
	records := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if len(records) != 1 || records[0]["mcp_method"] != "tools/call" || records[0]["mcp_name"] != "a_env" || records[0]["mcp_tool"] != "env" {
		t.Errorf("records %v, want one tools/call naming a_env, routed as env", records)
	}
}

// Invariant 24 in a gateway resource (ADR-0036 §14): a stdio upstream's process reaches only its own
// upstream's secrets and downstream token, though both upstreams serve one resource and one user.
// Each upstream's process has its own environment file's values only, and its own token socket,
// which gives its own upstream's downstream token and refuses the other's process. With Landlock
// (Linux, as on CI, where it is required), upstream a's process can open neither b's environment
// file, which byward reads for b, nor b's session directory, which b's own process can; as
// TestAStdioProcessReachesOnlyItsOwnResourcesSecretsAndDownstreamToken checks across resources.
func TestAGatewayStdioUpstreamReachesOnlyItsOwnSecretsAndDownstreamToken(t *testing.T) {
	files := fakeidp.Client{ID: fakeidp.NewGUID()} // b's downstream API
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, idp: []fakeidp.Option{fakeidp.WithClient(files)}, keys: map[string]map[string]any{
		"a": {"obo-scopes": []string{graphUserRead}},
		"b": {"obo-scopes": []string{"api://" + files.ID + "/Files.Read"}},
	}})
	access, _ := e.tokenFor(gatewayResource)
	want := []string{"a_elicit", "a_env", "a_open", "a_tokenat", "b_elicit", "b_env", "b_open", "b_tokenat"}
	if got := readAnswer(t, e.modern(access, "tools/list", "")).toolNames(); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
	envA, envB := e.gatewayEnviron(access, "a"), e.gatewayEnviron(access, "b")
	if envA["SECRET_A"] != stdioSecret("a") || envB["SECRET_B"] != stdioSecret("b") {
		t.Fatalf("a's process has SECRET_A %q, b's SECRET_B %q: each wants its own file's", envA["SECRET_A"], envB["SECRET_B"])
	}
	if _, ok := envA["SECRET_B"]; ok {
		t.Error("a's process has b's secret")
	}
	if _, ok := envB["SECRET_A"]; ok {
		t.Error("b's process has a's secret")
	}
	sockA, sockB := envA["BYWARD_DOWNSTREAM_TOKEN_SOCKET"], envB["BYWARD_DOWNSTREAM_TOKEN_SOCKET"]
	if sockA == "" || sockB == "" || sockA == sockB {
		t.Fatalf("token sockets %q and %q: want one of its own for each upstream's process", sockA, sockB)
	}
	for _, c := range []struct{ up, sock, aud string }{{"a", sockA, fakeidp.GraphAppID}, {"b", sockB, files.ID}} {
		var answer struct {
			AccessToken string `json:"access_token"`
		}
		if got := e.gatewayProbe(access, c.up, "tokenat", c.sock); json.Unmarshal([]byte(got), &answer) != nil || answer.AccessToken == "" {
			t.Fatalf("%s's process asked its own socket and got %q, want a token", c.up, got)
		}
		if aud := jwtClaims(t, answer.AccessToken)["aud"]; aud != c.aud {
			t.Errorf("%s's process got a downstream token for %v, want its own upstream's API %s", c.up, aud, c.aud)
		}
	}
	for _, c := range []struct{ up, sock string }{{"a", sockB}, {"b", sockA}} {
		if got := e.gatewayProbe(access, c.up, "tokenat", c.sock); strings.Contains(got, "access_token") {
			t.Errorf("%s's process asked the other upstream's socket and got a token", c.up)
		}
	}
	// Both upstreams run one program, so their processes' logs name each by its own name.
	started := map[string]bool{}
	for _, rec := range logsink.Records[struct{ Msg, Upstream string }](t, e.logs.String()) {
		if rec.Msg == "upstream process started" {
			started[rec.Upstream] = true
		}
	}
	if !started["a"] || !started["b"] || len(started) != 2 {
		t.Errorf("processes started for upstreams %v, want a and b by name", started)
	}
	if runtime.GOOS != "linux" {
		return // the files below are Landlock's (ADR-0003 as amended for #182), Linux only
	}
	_, err := isolation.ABI()
	landlockhost.Require(t, err)
	dirA, dirB := filepath.Dir(envA["HOME"]), filepath.Dir(envB["HOME"]) // isolation sets HOME inside the session directory
	envFileB := filepath.Join(filepath.Dir(e.cfg.ResourcesFile), "b.env")
	if _, err := os.Stat(envFileB); err != nil { // byward reads it: the probe below must name it
		t.Fatal(err)
	}
	// Controls: each probe works on what is the process's own to reach.
	if got := e.gatewayProbe(access, "b", "open", dirB); got != "ok" {
		t.Fatalf("b's process could not open its own session directory: %q", got)
	}
	if got := e.gatewayProbe(access, "a", "open", dirA); got != "ok" {
		t.Fatalf("a's process could not open its own session directory: %q", got)
	}
	for _, theirs := range []string{envFileB, dirB} {
		if got := e.gatewayProbe(access, "a", "open", theirs); !strings.HasPrefix(got, "error ") {
			t.Errorf("a's process opened b's %s, of the same resource: %q", theirs, got)
		}
	}
}

// A gateway resource's process cap counts all its stdio upstreams' processes together (ADR-0036
// §14): capped at 2, one user's list starts a process of a and of b, which fill it, so another user's
// call to a evicts one of them, audited for resource_cap with the gateway resource. Capped per
// upstream instead, the other user's call would fit.
func TestAGatewayResourcesProcessCapCountsAllItsStdioUpstreams(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, keys: map[string]map[string]any{"g": {"stdio-max-processes-per-resource": "2"}}})
	first, _ := e.tokenFor(gatewayResource)
	if got := readAnswer(t, e.modern(first, "tools/list", "")).toolNames(); len(got) != 8 {
		t.Fatalf("tools %v, want both upstreams' four", got)
	}
	if recs := auditRecords(t, e.logs.String(), "process_evicted"); len(recs) != 0 {
		t.Fatalf("one user's list evicted %v", recs)
	}
	second := e.anotherUsersToken(gatewayResource)
	e.gatewayProbe(second, "a", "env", "")
	if rec := awaitAuditRecord(t, e.logs.String, "process_evicted"); rec["reason"] != "resource_cap" || rec["resource"] != "g" || !slices.Contains([]any{"a", "b"}, rec["upstream"]) {
		t.Errorf("eviction audited with reason %v, resource %v and upstream %v, want resource_cap, g and a or b", rec["reason"], rec["resource"], rec["upstream"])
	}
}

// ADR-0036 §14, #971: through the whole server, a 2025-11-25 client's initialize at a gateway of stdio
// upstreams starts no process and seals no session with them, unlike a 2025-11-25 HTTP upstream,
// whose session it seals (#969): a process started then would live on one replica, which no other
// could end. Its list then starts the processes as a 2026-07-28 client's does.
func TestALegacyClientsInitializeSealsNoStdioUpstreamsSession(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	for _, rec := range logsink.Records[struct{ Msg, Upstream string }](t, e.logs.String()) {
		if rec.Msg == "upstream process started" {
			t.Fatalf("initialize started upstream %s's process, want none", rec.Upstream)
		}
	}
	plain, err := sessionIDOpensAt(t, keyRing(t, e.cfg), token.PurposeGatewaySession, sid, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(plain, &state); err != nil || string(state["r"]) != `"g"` {
		t.Fatalf("the session state %s (%v), want resource g's", plain, err)
	}
	if up, ok := state["u"]; ok {
		t.Errorf("the session state seals upstream sessions %s, want none for stdio upstreams", up)
	}
	got := readAnswer(t, legacyRPC(t, e.public, gatewayResource, access, sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).toolNames()
	if len(got) != 8 {
		t.Errorf("tools/list: %v, want both upstreams' four", got)
	}
}

// declaresElicitation edits modern's params for a client that declares form elicitation, as
// TestAGatewayCallParkedOnAnElicitationHoldsItsSlotUntilItEnds's calls do.
func declaresElicitation(params map[string]any) {
	params["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"] = map[string]any{"elicitation": map[string]any{}}
}

// processesStarted counts the "upstream process started" records of upstream up in e's logs.
func (e *severalEnv) processesStarted(up string) int {
	e.t.Helper()
	n := 0
	for _, rec := range logsink.Records[struct{ Msg, Upstream string }](e.t, e.logs.String()) {
		if rec.Msg == "upstream process started" && rec.Upstream == up {
			n++
		}
	}
	return n
}

// ADR-0036 §3 as amended, §14 (#976, #971): a user's sessions with a 2025-11-25 stdio upstream, so its
// processes, are one per elicitation variant the user's clients declare. One user's client that
// declares elicitation and one that does not hold two processes of upstream a, and each reuses its own.
func TestAStdioUpstreamHasAProcessPerElicitationVariantOfAUser(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	e.gatewayProbe(access, "a", "env", "")
	before := e.processesStarted("a") // the era probe's, then the session's of the client without elicitation
	for range 2 {
		e.gatewayProbe(access, "a", "env", "")
		if a := readAnswer(t, e.modern(access, "tools/call", "a_env", declaresElicitation)); a.Error != nil || a.Result.IsError {
			t.Fatalf("a_env from the eliciting client: %+v", a)
		}
	}
	if n := e.processesStarted("a") - before; n != 1 {
		t.Errorf("upstream a's processes started for the eliciting client: %d, want 1, its variant's own", n)
	}
}

// ADR-0036 §3 as amended, §14 (#976, #971): a call parked on a stdio upstream's elicitation holds its
// process and in-flight slot until the call ends. With BYWARD_STDIO_MAX_PROCESSES_PER_USER at 2, the
// user's calls to a and then b while the call is parked end with b's needing room when the parked
// call's process is the least recently used, so only its lease keeps it from eviction, and the
// client's answer still reaches the process that asked. The answer ends the call, freeing the slot.
func TestACallParkedOnAStdioUpstreamHoldsItsProcessUntilItEnds(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, env: []string{internalListen, "BYWARD_STDIO_MAX_PROCESSES_PER_USER=2"}})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", "")) // a and b, the cap
	call := func(edit func(map[string]any)) map[string]any {
		t.Helper()
		return answerMap(t, e.modern(access, "tools/call", "a_elicit", declaresElicitation, edit))
	}
	state := parkedState(t, call(func(map[string]any) {}))
	inFlight := func(n string) {
		t.Helper()
		want := `byward_upstream_in_flight{kind="request",resource="g",upstream="a"} ` + n
		eventually(t, "/metrics showing "+want, func() bool { return strings.Contains(internalMetrics(t, e.internal), want) })
	}
	inFlight("1")
	// The park evicted a's or b's process; either way, by b's call the parked call's process is the
	// least recently used, and that call needs room.
	e.gatewayProbe(access, "a", "env", "")
	e.gatewayProbe(access, "b", "env", "")
	if n := len(auditRecords(t, e.logs.String(), "process_evicted")); n < 2 {
		t.Fatalf("%d evictions, want at least 2: the park's, and b's call's", n)
	}
	out := call(func(params map[string]any) {
		params["requestState"] = state
		params["inputResponses"] = map[string]any{"elicitation": map[string]any{"action": "decline"}}
	})
	if res, _ := out["result"].(map[string]any); res["action"] != "decline" { // fakestdio's elicit answers with the client's answer
		t.Errorf("the resumed call answered %v, want the process's result, the client's answer", out)
	}
	inFlight("0")
}

// A stdio upstream whose process cap is full is left out of a caller's list as busy, not unavailable
// (#1053, ADR-0036 §14): with BYWARD_STDIO_MAX_PROCESSES at 2, one user's call parked on each
// upstream holds both processes, so no process can be evicted for another user's list.
func TestAListRefusedByAFullProcessCapLeavesItsUpstreamOutAsBusy(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, env: []string{internalListen, "BYWARD_STDIO_MAX_PROCESSES=2", "BYWARD_STDIO_MAX_PROCESSES_PER_USER=2"}})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	for _, tool := range []string{"a_elicit", "b_elicit"} {
		parkedState(t, answerMap(t, e.modern(access, "tools/call", tool, declaresElicitation)))
	}
	second := e.anotherUsersToken(gatewayResource)
	if got := readAnswer(t, e.modern(second, "tools/list", "")).toolNames(); len(got) != 0 {
		t.Fatalf("another user's list with every process held: %v, want none", got)
	}
	omitted := auditRecords(t, e.logs.String(), audit.UpstreamOmitted)
	if len(omitted) != 2 || omitted[0]["reason"] != gateway.OmittedBusy || omitted[1]["reason"] != gateway.OmittedBusy {
		t.Errorf("upstream_omitted records %v, want two, both busy", omitted)
	}
	for _, up := range []string{"a", "b"} {
		if got := internalMetrics(t, e.internal); !strings.Contains(got, `byward_gateway_upstream_omitted_total{reason="busy",resource="g",upstream="`+up+`"} 1`) {
			t.Errorf("/metrics does not count %s's busy omission:\n%s", up, grepLines(got, "upstream_omitted"))
		}
	}
}

// Two calls of one user on one stdio process each ask their user (#1271): the second call's question
// reaches the client under the second call while the first waits, and each answer ends its own call.
// Before, the second call's question went to the parked first call: the second call was timed out,
// and the first, once answered, asked its user the second call's question.
func TestTwoCallsOnOneStdioProcessEachGetTheirOwnQuestionAndAnswer(t *testing.T) {
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, keys: map[string]map[string]any{"b": {"stdio-request-timeout": "10s"}}})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	call := func(message string, extra map[string]any) map[string]any {
		t.Helper()
		params := map[string]any{"name": "b_elicit", "arguments": map[string]any{"message": message, "requestedSchema": map[string]any{"type": "object"}}}
		maps.Copy(params, extra)
		return answerMap(t, e.modernWith(access, "tools/call", nil, params, declaresElicitation))
	}
	states := map[string]string{}
	for _, message := range []string{"first", "second"} {
		out := call(message, nil)
		states[message] = parkedState(t, out)
		if raw, _ := json.Marshal(out); !strings.Contains(string(raw), `"message":"`+message+`"`) {
			t.Fatalf("the %s call asks %s, want its own question", message, raw)
		}
	}
	for _, message := range []string{"first", "second"} {
		out := call(message, map[string]any{"requestState": states[message], "inputResponses": map[string]any{
			"elicitation": map[string]any{"action": "accept", "content": map[string]any{"for": message}}}})
		res, _ := out["result"].(map[string]any)
		if content, _ := res["content"].(map[string]any); content["for"] != message { // fakestdio's elicit answers with the client's answer
			t.Errorf("the %s call, answered, got %v, want its own answer as the result", message, out)
		}
	}
}

// #1403: a call whose 2025-11-25 process acts on it and exits before the call is written whole fails, and is
// not sent again, nor its client told to (#1373): the process may have run it, as this one did. The call is larger than a pipe, so it is never
// written whole.
func TestACallAStdioProcessHadAPartOfWhenItExitedIsNotSentAgain(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	e := severalServerWith(t, severalOptions{stdio: true, gateway: true, keys: map[string]map[string]any{"a": {"upstream-command": []string{bin, "-tools", "-actearly", "-mcp"}}}})
	access, _ := e.tokenFor(gatewayResource)
	e.gatewayProbe(access, "a", "env", "") // opens the session the call goes to
	before := e.processesStarted("a")
	w := e.modern(access, "tools/call", "a_env", func(p map[string]any) { p["arguments"] = map[string]any{"pad": strings.Repeat("a", 256<<10)} })
	a := readAnswer(t, w)
	if told := "The upstream a is temporarily unavailable; the call may have run: check before calling again."; a.Error == nil && !a.Result.IsError || !strings.Contains(w.Body.String(), told) {
		t.Errorf("the call got %s, want an error saying %q", w.Body, told)
	}
	acted := func() (n int) {
		for _, rec := range logsink.Records[struct{ Msg, Upstream, Line string }](t, e.logs.String()) {
			if rec.Msg == "upstream stderr" && rec.Upstream == "a" && rec.Line == "acted" {
				n++
			}
		}
		return n
	}
	eventually(t, "the process to have acted on the call", func() bool { return acted() > 0 })
	if n := e.processesStarted("a") - before; n != 0 || acted() != 1 {
		t.Errorf("acted on %d times, with %d more processes started, want once and none", acted(), n)
	}
}

// modernPost is h's answer to a 2026-07-28 request for method, of the tool name unless it is empty; params
// adds to its params, after a comma. As parkingCall sends its one call.
func modernPost(ctx context.Context, h http.Handler, method, name, params string) *httptest.ResponseRecorder {
	if name != "" {
		params = `,"name":"` + name + `"` + params
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`+params+`}}`))
	r.Header = mcpHeader("")
	r.Header.Set("MCP-Protocol-Version", gateway.Version)
	r.Header.Set("Mcp-Method", method)
	if name != "" {
		r.Header.Set("Mcp-Name", name)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// #1325: a stdio upstream whose process does not read its stdin is left out of a gateway's list when the
// list's own time is up, and not when the request timeout is, which is far longer; the others are listed.
// Another client's call, left half written, holds up every message to the process.
func TestAListLeavesOutAStdioUpstreamThatDoesNotReadInTheListTimeout(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", faketokensocket.Dir(t))
	m, err := stdio.New(stdio.Config{Command: []string{bin, "-modern"}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
	})
	b := stdio.NewBridge(stdio.BridgeConfig{Manager: m, RequestTimeout: time.Minute, Identity: func(*http.Request) (stdio.Identity, bool) {
		return stdio.Identity{Subject: "alice", Issuer: "https://idp.example"}, true
	}})
	if w := modernPost(t.Context(), b, "pauseread", "", ""); !strings.Contains(w.Body.String(), `"paused"`) {
		t.Fatalf("pauseread answered %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second) // this client leaves with its call partly written
	defer cancel()
	modernPost(ctx, b, "echo", "", `,"pad":"`+strings.Repeat("a", 2<<20)+`"`)

	var mu sync.Mutex
	omitted := map[string]string{}
	lifetime, end := context.WithCancel(t.Context())
	defer end()
	const listTimeout = time.Second
	g := gateway.New(gateway.Config{
		Upstreams:   []gateway.Upstream{{Name: "a", Handler: b}, {Name: "b", Handler: gatewayUpstream(&atomic.Bool{}, gatewayTools["b"])}},
		ListTimeout: listTimeout, CacheFor: time.Minute, MaxListBytes: 1 << 20, MaxListItems: 100, MaxCallBytes: 1 << 20, Lifetime: lifetime,
		Omitted: func(_ *http.Request, _ *gateway.Kind, upstream, reason string) {
			mu.Lock()
			defer mu.Unlock()
			omitted[upstream] = reason
		},
	})
	began := time.Now()
	w := modernPost(t.Context(), g, "tools/list", "", "")
	if took := time.Since(began); took < listTimeout || took > 20*listTimeout {
		t.Errorf("the list took %v, want about its own timeout, %v, far from the request timeout, 1m", took, listTimeout)
	}
	if names := readAnswer(t, w).toolNames(); len(names) == 0 || !strings.HasPrefix(names[0], "b_") {
		t.Errorf("listed %v, want b's tools", names)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(omitted) != 1 || omitted["a"] != gateway.OmittedTimeout {
		t.Errorf("left out %v, want a alone, for its timeout", omitted)
	}
}

// steppedClock is a fake clock for the bridge, whose timers still run in real time.
type steppedClock struct{ *fakeclock.Clock }

func (steppedClock) AfterFunc(d time.Duration, f func()) stdio.Timer { return time.AfterFunc(d, f) }

// #1409: once a stdio server is updated to 2026-07-28, a gateway resource serves the first call it makes of
// a new process, whatever error code that process refuses initialize with: 2026-07-28 leaves the code to
// the server. A 2025-11-25 server that refuses one initialize with such a code for a reason of its own is
// not taken for a 2026-07-28 one: the next call is served as before.
func TestAGatewayFollowsAStdioServersInitializeRefusalWhateverItsCode(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, code string
		updated    bool
	}{
		{"updated, method not found", "-32601", true},
		{"updated, unsupported version", "-32022", true},
		{"updated, a code of its own", "-32000", true},
		{"a passing error of a 2025-11-25 server", "-32000", false},
		{"a passing unsupported version of a 2025-11-25 server", "-32022", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("TMPDIR", faketokensocket.Dir(t))
			dir := t.TempDir()
			newer, code := filepath.Join(dir, "newer"), filepath.Join(dir, "code")
			clock := steppedClock{fakeclock.New(time.Now())}
			// The bridge as in TestAListLeavesOutAStdioUpstreamThatDoesNotReadInTheListTimeout (a 2nd copy).
			m, err := stdio.New(stdio.Config{Command: []string{bin, "-tools", "-initcode=" + code, "-modernif=" + newer, "-mcp"}, Clock: clock, Log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = m.Shutdown(ctx)
			})
			b := stdio.NewBridge(stdio.BridgeConfig{Manager: m, RequestTimeout: time.Minute, Identity: func(*http.Request) (stdio.Identity, bool) {
				return stdio.Identity{Subject: "alice", Issuer: "https://idp.example"}, true
			}})
			g := gateway.New(gateway.Config{
				Upstreams:   []gateway.Upstream{{Name: "a", Handler: b}},
				ListTimeout: 10 * time.Second, CacheFor: time.Hour, MaxListBytes: 1 << 20, MaxListItems: 100, MaxCallBytes: 1 << 20, Lifetime: t.Context(), Now: clock.Now,
			})
			call := func(tool, args string) string {
				return modernPost(t.Context(), g, "tools/call", "a_"+tool, `,"arguments":`+args).Body.String()
			}
			const served = "BYWARD_SUBJECT=alice"
			if got := call("env", `{}`); !strings.Contains(got, served) {
				t.Fatalf("the call of the 2025-11-25 server: %s", got)
			}
			clock.Advance(30 * time.Second) // the bridge's record is then old enough to end
			if err := os.WriteFile(code, []byte(c.code), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.updated {
				if err := os.WriteFile(newer, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			call("env", `{"crash":true}`) // the process ends, and the next call needs a new one
			got := call("elicit", `{}`)
			if c.updated {
				if !strings.Contains(got, `"resultType":"input_required"`) {
					t.Errorf("the first call of the updated server: %s, want its 2026-07-28 answer", got)
				}
				return
			}
			if !strings.Contains(got, "temporarily unavailable") {
				t.Errorf("the call whose initialize was refused: %s, want unavailable", got)
			}
			if err := os.Remove(code); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got := call("env", `{}`); !strings.Contains(got, served) {
					t.Errorf("a call once the 2025-11-25 server takes initialize again: %s, want its result", got)
				}
			}
		})
	}
}
