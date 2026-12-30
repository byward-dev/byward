//go:build linux || darwin

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/commanddir"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// fakeStdio builds the fake stdio upstream once for the package, into fakeStdioDir (#298).
// It is built outside the temporary directory, which isolation refuses a command in (commanddir).
var fakeStdio = sync.OnceValues(func() (string, error) {
	dir, err := commanddir.New()
	if err != nil {
		return "", err
	}
	fakeStdioDir = dir // before the build, so a failed one is removed too
	bin := filepath.Join(dir, "fakestdio")
	out, err := exec.Command("go", "build", "-o", bin, "../testutil/fakestdio").CombinedOutput() //nolint:gosec // G204: fixed go command; bin is our temp path
	if err != nil {
		return "", &buildError{out: string(out), err: err}
	}
	return bin, nil
})

type buildError struct {
	out string
	err error
}

func (e *buildError) Error() string {
	return "build fake stdio upstream: " + e.err.Error() + "\n" + e.out
}

// stdioProxy serves the fake stdio upstream behind Guard and the wired session binding, as New
// would, with users alice and bob.
func stdioProxy(t *testing.T, env ...string) (*httptest.Server, *config.Config, *logsink.Buffer) {
	t.Helper()
	return stdioProxyRunning(t, []string{"-mcp"}, env...)
}

// stdioProxyRunning is stdioProxy with the fake upstream's flags.
func stdioProxyRunning(t *testing.T, flags []string, env ...string) (*httptest.Server, *config.Config, *logsink.Buffer) {
	t.Helper()
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), "upstream-env")
	if err := os.WriteFile(envFile, []byte("FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	all := append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_UPSTREAM_ENV_FILE="+envFile)
	cfg, _, err := config.Load(append([]string{"--", bin}, flags...), append(all, env...), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logsink.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	o := Observability{Audit: audit.New(log, nil, time.Now)}
	up, err := newUpstream(cfg, &cfg.Resources[0].Upstream, testPool(cfg), log, o, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = up.shutdown(ctx)
	})
	a, err := buildAuth(context.Background(), cfg, log, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(t, a) })
	srv := httptest.NewServer(Handler(cfg, log, []mount{{resource: &cfg.Resources[0], up: up.handler, validator: twoUsers{"tok-alice": "tid:alice", "tok-bob": "tid:bob"}, sessions: flatUnit(t, a).sessions}}, nil, o))
	t.Cleanup(srv.Close)
	return srv, cfg, logs
}

// mcpPost sends one JSON-RPC message and returns the response and its SSE data lines.
func mcpPost(t *testing.T, srv *httptest.Server, token, session, body string, header ...string) (*http.Response, []string) {
	t.Helper()
	r := mcpRequest(context.Background(), srv, token, body)
	if session != "" {
		r.Header.Set(mcpsession.Header, session)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var events []string
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			events = append(events, d)
		}
	}
	_, _ = io.Copy(io.Discard, res.Body)
	return res, events
}

const initializeBody = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`

// processEnv returns the environment of the session's upstream process.
func processEnv(t *testing.T, srv *httptest.Server, token, session string) []string {
	t.Helper()
	res, events := mcpPost(t, srv, token, session, `{"jsonrpc":"2.0","id":1,"method":"env"}`)
	var m struct{ Result []string }
	if res.StatusCode != http.StatusOK || len(events) != 1 || json.Unmarshal([]byte(events[0]), &m) != nil {
		t.Fatalf("env: status %d, events %q", res.StatusCode, events)
	}
	return m.Result
}

// Invariant 13 for stdio: each legacy-era session has its own process, acting for the user who
// started it, and its session ID is usable by that user only.
func TestEachStdioMCPSessionIsItsOwnUpstreamProcessBoundToItsUserWithNoTokenOrProxySetting(t *testing.T) {
	srv, cfg, logs := stdioProxy(t)
	res, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
	id := res.Header.Get(mcpsession.Header)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(id, mcpsession.Prefix) {
		t.Fatalf("initialize: %d, session %q; want a sealed ID", res.StatusCode, id)
	}
	ring := keyRing(t, cfg)
	box, _ := token.NewBox(ring, token.PurposeMCPSession, nil)
	plain, err := box.Open(strings.TrimPrefix(id, mcpsession.Prefix))
	var bound struct{ S, U, X string }
	if err != nil || json.Unmarshal(plain, &bound) != nil || bound.U != "tid:alice" || bound.X != "stdio:fakestdio" || len(bound.S) != 43 {
		t.Fatalf("the session ID opens as %s (%v); want alice, stdio:fakestdio and a proxy-issued session", plain, err)
	}

	env := processEnv(t, srv, "tok-alice", id)
	for _, want := range []string{"BYWARD_SUBJECT=tid:alice", "BYWARD_ISSUER=https://mcp.example.com", "FOO=bar"} {
		if !slices.Contains(env, want) {
			t.Errorf("upstream env lacks %s: %q", want, env)
		}
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if strings.Contains(kv, "tok-alice") || (strings.HasPrefix(k, "BYWARD_") && k != "BYWARD_SUBJECT" && k != "BYWARD_ISSUER") {
			t.Errorf("upstream env carries %q: no token or proxy setting may reach it", k)
		}
	}

	if res, _ := mcpPost(t, srv, "tok-bob", id, `{"jsonrpc":"2.0","id":1,"method":"env"}`); res.StatusCode != http.StatusNotFound {
		t.Fatalf("bob with alice's session: %d, want 404", res.StatusCode)
	}
	if !strings.Contains(logs.String(), `"event":"session_rejected"`) {
		t.Fatal("bob's attempt was not audited")
	}
	res, _ = mcpPost(t, srv, "tok-bob", "", initializeBody)
	bobID := res.Header.Get(mcpsession.Header)
	if !slices.Contains(processEnv(t, srv, "tok-bob", bobID), "BYWARD_SUBJECT=tid:bob") {
		t.Fatal("bob's session does not run as bob")
	}
	if !slices.Contains(processEnv(t, srv, "tok-alice", id), "BYWARD_SUBJECT=tid:alice") {
		t.Fatal("alice's session changed user")
	}
}

func TestEvictionAtTheUserCapIsAuditedAndEndsTheEvictedMCPSession(t *testing.T) {
	srv, _, logs := stdioProxy(t, "BYWARD_STDIO_MAX_PROCESSES_PER_USER=1")
	first, _ := mcpPost(t, srv, "tok-alice", "", initializeBody)
	if second, _ := mcpPost(t, srv, "tok-alice", "", initializeBody); second.StatusCode != http.StatusOK {
		t.Fatalf("second session: %d, want 200 after evicting the idle first one", second.StatusCode)
	}
	if rec := awaitAuditRecord(t, logs.String, "process_evicted"); rec["reason"] != "user_cap" || rec["user_key"] != "tid:alice" {
		t.Fatalf("eviction record has reason %v, user %v; want user_cap and tid:alice", rec["reason"], rec["user_key"])
	}
	if res, _ := mcpPost(t, srv, "tok-alice", first.Header.Get(mcpsession.Header), `{"jsonrpc":"2.0","id":1,"method":"env"}`); res.StatusCode != http.StatusNotFound {
		t.Fatalf("the evicted session: %d, want 404", res.StatusCode)
	}
}

func TestMissingStdioCommandFailsStartupNamingTheImagePattern(t *testing.T) {
	cfg, _, err := config.Load([]string{"--", "node", "server.js"},
		[]string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_INSECURE_NO_AUTH=true", "PATH=/nonexistent"}, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "/nonexistent")
	_, err = New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err == nil || !strings.HasPrefix(err.Error(), "stdio upstream (the command after --): ") || !strings.Contains(err.Error(), "COPY --from=ghcr.io/byward-dev/byward") {
		t.Fatalf("New = %v, want an error naming the command as given and the COPY --from pattern", err)
	}
}

// auditRecord returns the first audit record for event in JSON log output, as its JSON line.
func auditRecord(t testing.TB, logs, event string) (string, bool) {
	t.Helper()
	for _, raw := range logsink.Records[json.RawMessage](t, logs) {
		var r struct{ Event string }
		if json.Unmarshal(raw, &r) == nil && r.Event == event {
			return string(raw), true
		}
	}
	return "", false
}

// New and Run with a stdio upstream and no authentication: the process runs as the anonymous user,
// the gauge counts it, and Run stops it.
func TestStdioUpstreamWithoutAuthenticationRunsAsTheAnonymousUserAndStopsWithRun(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load([]string{"--", bin, "-mcp"}, []string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp",
		"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN=127.0.0.1:0"}, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), cfg, discard)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(s.Public.Handler)
	t.Cleanup(front.Close)
	post := func(session, body string) *http.Response {
		r, _ := http.NewRequest(http.MethodPost, front.URL+"/mcp", strings.NewReader(body))
		r.Host = "127.0.0.1:8080"
		r.Header = mcpHeader("")
		if session != "" {
			r.Header.Set(mcpsession.Header, session)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res
	}
	res := post("", initializeBody)
	_, _ = io.Copy(io.Discard, res.Body)
	env, _ := io.ReadAll(post(res.Header.Get(mcpsession.Header), `{"jsonrpc":"2.0","id":1,"method":"env"}`).Body)
	for _, want := range []string{"BYWARD_SUBJECT=anonymous", "BYWARD_ISSUER=urn:byward:no-auth"} {
		if !strings.Contains(string(env), want) {
			t.Fatalf("upstream env lacks %s: %s", want, env)
		}
	}
	gauge := func() string {
		for _, line := range strings.Split(internalMetrics(t, s.Internal.Handler), "\n") {
			if strings.HasPrefix(line, "byward_stdio_processes ") {
				return line
			}
		}
		return "no byward_stdio_processes"
	}
	if got := gauge(); got != "byward_stdio_processes 1" {
		t.Fatalf("gauge %q with one MCP session", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, s, discard); err != nil {
		t.Fatal(err)
	}
	if got := gauge(); got != "byward_stdio_processes 0" {
		t.Fatalf("gauge %q after Run returned: the upstream processes were left running", got)
	}
}

func TestUpstreamProcessActsForTheTokensSubjectUnderTheProxysIssuerAndNeedsASubject(t *testing.T) {
	cfg := &config.Config{PublicURL: &url.URL{Scheme: "https", Host: "mcp.example.com", Path: "/mcp"}}
	identity := stdioIdentity(cfg)
	if _, ok := identity(httptest.NewRequest(http.MethodPost, "/mcp", nil)); ok {
		t.Fatal("a request without an identity has a stdio identity")
	}
	users := identities{"tok-alice": {Subject: "tid:alice", GrantID: "grant-a", ClientID: "client-a"}, "tok-empty": {}}
	for token, want := range map[string]stdio.Identity{
		// The grant and client are the request's, for the process's downstream token (ADR-0017).
		"tok-alice": {Subject: "tid:alice", Issuer: "https://mcp.example.com", Grant: "grant-a", Client: "client-a"},
		"tok-empty": {}, // no subject: no user, so no process may start for it
	} {
		var got stdio.Identity
		var ok, reached bool
		resource.Guard(resource.Metadata{Resource: cfg.PublicURL}, users, nil,
			http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached = true; got, ok = identity(r) })).
			ServeHTTP(httptest.NewRecorder(), withBearer(httptest.NewRequest(http.MethodPost, "/mcp", nil), token))
		if !reached {
			t.Fatalf("%s: Guard refused the request, so this test proves nothing", token)
		}
		if ok != (want.Subject != "") || (ok && got != want) {
			t.Fatalf("%s: identity %+v, %v; want %+v", token, got, ok, want)
		}
	}
}

func TestLooseUpstreamEnvFileRefusesToStartInEveryMode(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), "upstream-env")
	if err := os.WriteFile(envFile, []byte("API_KEY=sk-live\n"), 0o644); err != nil { //nolint:gosec // G306: the loose mode is the point
		t.Fatal(err)
	}
	if err := os.Chmod(envFile, 0o644); err != nil { //nolint:gosec // G302: the mode exactly, whatever the umask
		t.Fatal(err)
	}
	for name, env := range map[string][]string{
		"authenticated": append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp"),
		"no auth":       {"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_INSECURE_NO_AUTH=true"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _, err := config.Load([]string{"--", bin, "-mcp"}, append(env, "BYWARD_UPSTREAM_ENV_FILE="+envFile), os.ReadFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := New(context.Background(), cfg, discard); err == nil || !strings.Contains(err.Error(), "BYWARD_UPSTREAM_ENV_FILE") {
				t.Fatalf("New = %v, want a refusal naming BYWARD_UPSTREAM_ENV_FILE", err)
			}
		})
	}
}

// #180, through Run: shutting down fails readiness and ends an open subscriptions/listen with its
// completion result under the client's own id before the stream closes, not by cutting it off
// (2026-07-28 subscriptions). The listen completed, so its request line has no error_type (#533).
func TestShutdownFailsReadinessAndEndsAnOpenListenWithItsCompletionResultBeforeItsStreamCloses(t *testing.T) {
	for name, internal := range map[string]string{"with the internal listener": "127.0.0.1:0", "without it": ""} {
		t.Run(name, func(t *testing.T) { shutdownEndsAnOpenListen(t, internal) })
	}
}

// runStdio starts the proxy through New and Run, without authentication and on a free port, in
// front of the fake stdio upstream run with args, and waits until it listens. internalListen is
// BYWARD_INTERNAL_LISTEN ("" for none). The test's end cancels it.
func runStdio(t *testing.T, internalListen string, args ...string) runningProxy {
	t.Helper()
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(append([]string{"--", bin}, args...), []string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp",
		"BYWARD_INSECURE_NO_AUTH=true", "BYWARD_LISTEN=127.0.0.1:0", "BYWARD_INTERNAL_LISTEN=" + internalListen}, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	logs := newTLSLog()
	s, err := New(context.Background(), cfg, logging.New(logs, "json"))
	if err != nil {
		t.Fatal(err)
	}
	return startRun(t, s, logs)
}

func shutdownEndsAnOpenListen(t *testing.T, internalListen string) {
	p := runStdio(t, internalListen, "-modern")
	s, cancel := p.s, p.cancel
	body := `{"jsonrpc":"2.0","id":"L","method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"toolsListChanged":true}}}`
	r, _ := http.NewRequest(http.MethodPost, "http://"+p.addr+"/mcp", strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	r.Header = mcpHeader("")
	r.Header.Set("MCP-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", "subscriptions/listen")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	events := ssedata.Read(res.Body)
	next := func(what string) (string, bool) { return ssedata.Next(t, events, what, 10*time.Second) }
	if ack, _ := next("acknowledgement"); !strings.Contains(ack, "notifications/subscriptions/acknowledged") {
		t.Fatalf("status %d, first event %s; want the acknowledgement", res.StatusCode, ack)
	}
	cancel()
	var rest []string
	for d, ok := next("completion result or end of stream"); ok; d, ok = next("end of stream") {
		rest = append(rest, d)
	}
	const complete = `{"jsonrpc":"2.0","id":"L","result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":"L"}}}`
	if len(rest) != 1 || !sameJSONValue(rest[0], complete) {
		t.Fatalf("after shutdown the listen got %q, want its completion result only, under its own id", rest)
	}
	probes := http.NewServeMux() // the upstream's drain comes with readiness failing, not instead of it
	s.Health.Register(probes)
	if code, body := getBody(t, probes, "x", "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, `"draining":"fail"`) {
		t.Fatalf("/readyz is %d %s once shutdown has begun, want 503 with draining failing", code, body)
	}
	p.finished(t)
	var listens []map[string]any
	for _, l := range requestLines(t, p.logs.String()) {
		if l["mcp_method"] == "subscriptions/listen" {
			listens = append(listens, l)
		}
	}
	if len(listens) != 1 {
		t.Fatalf("the listen's request lines %v; want one", listens)
	}
	if _, cut := listens[0]["error_type"]; listens[0]["status"] != float64(http.StatusOK) || cut {
		t.Fatalf("the listen's request line %v; want status 200 with no error_type", listens[0])
	}
}

// #529, through Run: the proxy shutting down reaches a request to a stdio upstream through every
// middleware. A legacy initialize its process holds, which Drain does not end, is answered 503 "the
// proxy is shutting down" on a connection that closes, so its MCP client can retry, and nothing is
// logged as a failure of the upstream process.
func TestShutdownAnswersAStdioRequestStillWaitingForItsUpstreamThroughEveryMiddleware(t *testing.T) {
	p := runStdio(t, "", "-mcp", "-init=hold")
	logs, cancel := p.logs, p.cancel
	body := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
	r, _ := http.NewRequest(http.MethodPost, "http://"+p.addr+"/mcp", strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	r.Header = mcpHeader("")
	type answer struct {
		res  *http.Response
		body string
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			answered <- answer{err: err}
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		answered <- answer{res, string(b), err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), `"line":"holding initialize"`) {
		if time.Now().After(deadline) {
			t.Fatalf("the upstream process never held the initialize; logs %s", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel() // the proxy shuts down while the MCP client still waits
	var a answer
	select {
	case a = <-answered:
	case <-time.After(10 * time.Second):
		t.Fatal("the held initialize was never answered")
	}
	if a.err != nil || a.res.StatusCode != http.StatusServiceUnavailable || a.body != "the proxy is shutting down\n" || !a.res.Close {
		t.Fatalf("answer %v %q (error %v); want 503 %q on a connection that closes", a.res, a.body, a.err, "the proxy is shutting down\n")
	}
	p.finished(t)
	if got := logs.String(); failureLogged(got) {
		t.Fatalf("logged %s; want nothing at WARN or above when the proxy's shutdown ends a request", got)
	}
}

// sameJSONValue reports whether got and want are the same JSON value, whatever the key order.
func sameJSONValue(got, want string) bool {
	var g, w any
	return json.Unmarshal([]byte(got), &g) == nil && json.Unmarshal([]byte(want), &w) == nil && reflect.DeepEqual(g, w)
}

// Invariant 13 in the modern era: each user's requests run in that user's own upstream process,
// through the real Guard and session binding, and no token reaches it.
func TestModernEraRequestsRunInTheUsersOwnUpstreamProcessWithNoToken(t *testing.T) {
	srv, _, _ := stdioProxyRunning(t, []string{"-modern"})
	env := func(token string) []string {
		body := `{"jsonrpc":"2.0","id":1,"method":"env","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
		res, events := mcpPost(t, srv, token, "", body, "MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "env")
		var m struct{ Result []string }
		if res.StatusCode != http.StatusOK || len(events) != 1 || json.Unmarshal([]byte(events[0]), &m) != nil {
			t.Fatalf("modern env: status %d, events %q", res.StatusCode, events)
		}
		return m.Result
	}
	for token, user := range map[string]string{"tok-alice": "tid:alice", "tok-bob": "tid:bob"} {
		got := env(token)
		if !slices.Contains(got, "BYWARD_SUBJECT="+user) {
			t.Fatalf("%s's modern request ran as %q", user, got)
		}
		for _, kv := range got {
			if strings.Contains(kv, "tok-") {
				t.Fatalf("a token reached the upstream process: %q", kv)
			}
		}
	}
}

// Every stdio upstream setting reaches the adapter it configures on the path a running proxy takes,
// newUpstream (#732). Each is given alone, with a value other than its default, and the stdio.Config
// or stdio.BridgeConfig that newUpstream builds must carry it. A setting with no row fails the walk,
// so a new one cannot be left unwired.
func TestEveryStdioSettingReachesTheAdapterItConfigures(t *testing.T) {
	type built struct {
		c stdio.Config
		b stdio.BridgeConfig
	}
	envFile := filepath.Join(t.TempDir(), "upstream-env")
	if err := os.WriteFile(envFile, []byte("WALK=732\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A host with Landlock, so the default (auto) isolates and off differs from it on every host.
	real, sessions, extra := hostIsolation, t.TempDir(), t.TempDir()
	hostIsolation = func() isolationHost {
		h := real()
		h.abi, h.filter, h.tempDir = func() (int, error) { return 8, nil }, func() error { return nil }, sessions
		return h
	}
	t.Cleanup(func() { hostIsolation = real })
	extraResolved, err := filepath.EvalSymlinks(extra)
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]struct {
		value   string
		observe func(built) any
		want    any
	}{
		"upstream-command":              {`["/bin/sh","-c","exit 0"]`, func(u built) any { return u.c.Command }, []string{"/bin/sh", "-c", "exit 0"}},
		"stdio-isolation":               {"off", func(u built) any { return u.c.Isolation == nil }, true},
		"stdio-isolation-file-metadata": {"allow", func(u built) any { return u.c.Isolation != nil && u.c.Isolation.AllowFileMetadata }, true},
		"stdio-isolation-paths": {extra + ":rw", func(u built) any {
			if u.c.Isolation == nil {
				return nil
			}
			return u.c.Isolation.Paths
		}, []isolation.Rule{{Path: extraResolved, Access: isolation.Full, Exact: true}}},
		"upstream-env":                     {envFile, func(u built) any { return u.c.Env["WALK"] }, "732"},
		"stdio-max-processes":              {"99", func(u built) any { n, _ := u.c.Pool.Caps(); return n }, 99},
		"stdio-max-processes-per-user":     {"5", func(u built) any { _, n := u.c.Pool.Caps(); return n }, 5},
		"stdio-max-processes-per-resource": {"3", func(u built) any { return u.c.Pool.ResourceCap(u.c.Resource) }, 3},
		"stdio-stream-idle-timeout":        {"15m", func(u built) any { return u.c.StreamIdleTimeout }, 15 * time.Minute},
		"stdio-request-timeout":            {"2m", func(u built) any { return u.b.RequestTimeout }, 2 * time.Minute},
	}
	var seen built
	origManager, origBridge := newStdio, newStdioBridge
	newStdio = func(c stdio.Config) (*stdio.Manager, error) { seen.c = c; return origManager(c) }
	newStdioBridge = func(c stdio.BridgeConfig) *stdio.Bridge { seen.b = c; return origBridge(c) }
	t.Cleanup(func() { newStdio, newStdioBridge = origManager, origBridge })
	const command = "BYWARD_UPSTREAM_COMMAND="
	build := func(t *testing.T, set ...string) built {
		t.Helper()
		env := append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp")
		if !slices.ContainsFunc(set, func(kv string) bool { return strings.HasPrefix(kv, command) }) {
			env = append(env, command+`["/bin/sh"]`)
		}
		cfg, _, err := config.Load(nil, append(env, set...), os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		seen = built{}
		_, up, _, err := buildMounts(context.Background(), cfg, make([]*unit, 1), nil, slog.New(slog.DiscardHandler), Observability{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { up.kill() })
		return seen
	}
	walked := map[string]bool{}
	for _, s := range config.SettingsIn(config.GroupStdioUpstream) {
		walked[s.Name] = true
		t.Run(s.Name, func(t *testing.T) {
			row, ok := rows[s.Name]
			if !ok {
				t.Fatalf("no row says where the stdio adapter gets %s: add one", s.Name)
			}
			if got := row.observe(build(t)); reflect.DeepEqual(got, row.want) {
				t.Fatalf("without %s the adapter already gets %v: the row's value must not be the default", s.Name, got)
			}
			if got := row.observe(build(t, s.EnvToSet()+"="+row.value)); !reflect.DeepEqual(got, row.want) {
				t.Fatalf("%s=%s reached the adapter as %v, want %v", s.EnvToSet(), row.value, got, row.want)
			}
		})
	}
	for name := range rows {
		if !walked[name] {
			t.Errorf("the row for %s names no stdio upstream setting", name)
		}
	}
}

// A stdio upstream's Manager gets what processReaper gives, the process's one Reaper (#1183), which
// ends the descendants that left their process group; in a test binary, which is no child
// subreaper, there is none.
func TestAStdioUpstreamsManagerGetsTheProcesssReaper(t *testing.T) {
	if processReaper() != nil {
		t.Fatal("a test binary has a Reaper: it would take the children other tests start for orphans")
	}
	shared := &stdio.Reaper{}
	origReaper, origManager := processReaper, newStdio
	var got []*stdio.Reaper
	processReaper = func() *stdio.Reaper { return shared }
	newStdio = func(c stdio.Config) (*stdio.Manager, error) { got = append(got, c.Reaper); return origManager(c) }
	t.Cleanup(func() { processReaper, newStdio = origReaper, origManager })
	env := append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", `BYWARD_UPSTREAM_COMMAND=["/bin/sh"]`)
	cfg, _, err := config.Load(nil, env, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	_, up, _, err := buildMounts(context.Background(), cfg, make([]*unit, 1), nil, slog.New(slog.DiscardHandler), Observability{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.kill() })
	if len(got) != 1 || got[0] != shared {
		t.Fatalf("the Managers got %v, want the process's Reaper", got)
	}
}

// A stdio eviction is audited with the evicted process's user and open streams, and, for a gateway
// upstream's process, its resource and upstream by their configured names; a direct resource's names
// no upstream (observability.md).
func TestEachStdioEvictionIsAuditedWithItsOpenStreams(t *testing.T) {
	cfg, _, err := config.Load([]string{"--", "/bin/server"}, append(stdioAuthEnv(t), "BYWARD_PUBLIC_URL=https://mcp.example.com/mcp"), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	gatewayUp := cfg.Resources[0].Upstream
	gatewayUp.Resource, gatewayUp.Name = "g", "files"
	for _, tc := range []struct {
		name               string
		u                  config.Upstream
		resource, upstream any
	}{
		{"the flat settings' upstream", cfg.Resources[0].Upstream, nil, nil},
		{"a gateway upstream", gatewayUp, "g", "files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &logsink.Buffer{}
			log := logging.New(logs, "json") // the production logger: it drops any field it does not allow
			sc := stdioConfig(&tc.u, testPool(cfg), "server", log, Observability{Audit: audit.New(log, nil, time.Now)})
			sc.Evicted(stdio.Eviction{ID: stdio.Identity{Subject: "tid:alice"}, Reason: "upstream_cap", OpenStreams: 2})
			recs := auditRecords(t, logs.String(), "process_evicted")
			if len(recs) != 1 {
				t.Fatalf("process_evicted records %v, want one", recs)
			}
			if rec := recs[0]; rec["reason"] != "upstream_cap" || rec["user_key"] != "tid:alice" || rec["open_streams"] != 2.0 || rec["resource"] != tc.resource || rec["upstream"] != tc.upstream {
				t.Errorf("record %v, want upstream_cap for tid:alice with 2 open streams, resource %v and upstream %v", rec, tc.resource, tc.upstream)
			}
		})
	}
}

// testPool is the process pool buildMounts makes from cfg's caps, for a test that builds one
// upstream itself.
func testPool(cfg *config.Config) *stdio.Pool {
	return newPool(cfg)
}
