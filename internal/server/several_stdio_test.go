package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/landlockhost"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// stdioSession is one MCP session of a stdio resource of severalOptions.stdio: its resource URL,
// the access token and the session ID.
type stdioSession struct {
	res, access, id string
}

// openStdio signs in for res and initializes an MCP session there, which starts the user's process.
func (e *severalEnv) openStdio(res string) stdioSession {
	e.t.Helper()
	access, _ := e.tokenFor(res)
	w := e.rpcWith(res, mcpHeader(access), initializeBody)
	if w.Code != http.StatusOK || w.Header().Get(mcpsession.Header) == "" {
		e.t.Fatalf("initialize at %s: %d %s", res, w.Code, w.Body)
	}
	return stdioSession{res: res, access: access, id: w.Header().Get(mcpsession.Header)}
}

// rpcWith posts the JSON-RPC body to res with the header h.
func (e *severalEnv) rpcWith(res string, h http.Header, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodPost, res, strings.NewReader(body))
	r.Header = h
	w := httptest.NewRecorder()
	e.public.ServeHTTP(w, r)
	return w
}

// ask calls method with params in s and decodes its result into out, as sessionResult reads the one
// SSE event's result.
func (e *severalEnv) ask(s stdioSession, method string, params, out any) {
	e.t.Helper()
	p, _ := json.Marshal(params)
	h := mcpHeader(s.access)
	h.Set(mcpsession.Header, s.id)
	w := e.rpcWith(s.res, h, `{"jsonrpc":"2.0","id":2,"method":"`+method+`","params":`+string(p)+`}`)
	body := w.Body.String()
	i := strings.Index(body, "data: ")
	if w.Code != http.StatusOK || i < 0 {
		e.t.Fatalf("%s at %s: %d %s", method, s.res, w.Code, body)
	}
	data, _, _ := strings.Cut(body[i+len("data: "):], "\n")
	var msg struct{ Result json.RawMessage }
	if err := json.Unmarshal([]byte(data), &msg); err != nil || json.Unmarshal(msg.Result, out) != nil {
		e.t.Fatalf("%s at %s: no result in %q", method, s.res, data)
	}
}

// environ is the environment of s's process, by name.
func (e *severalEnv) environ(s stdioSession) map[string]string {
	e.t.Helper()
	var list []string
	e.ask(s, "env", struct{}{}, &list)
	env := map[string]string{}
	for _, kv := range list {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	return env
}

// probe is what s's process gets when it calls method (open or tokenat) on path.
func (e *severalEnv) probe(s stdioSession, method, path string) string {
	e.t.Helper()
	var got string
	e.ask(s, method, map[string]string{"path": path}, &got)
	return got
}

// Invariant 24 (ADR-0035 §7): a stdio process reaches only its own resource's secrets and downstream
// token. A's MCP session is refused at b. Each resource's process has its own environment file's values only, and its token socket
// gives its own resource's downstream token; asked by a process of the other resource, a socket
// refuses. With Landlock (Linux, as on CI), a process of a can open neither b's environment file nor
// b's session directory, which b's own process can.
func TestAStdioProcessReachesOnlyItsOwnResourcesSecretsAndDownstreamToken(t *testing.T) {
	files := fakeidp.Client{ID: fakeidp.NewGUID()} // b's downstream API
	e := severalServerWith(t, severalOptions{stdio: true, idp: []fakeidp.Option{fakeidp.WithClient(files)}, keys: map[string]map[string]any{
		"a": {"obo-scopes": []string{graphUserRead}},
		"b": {"obo-scopes": []string{"api://" + files.ID + "/Files.Read"}},
	}})
	a, b := e.openStdio(resourceA), e.openStdio(resourceB)
	h := mcpHeader(b.access) // b's token with a's session: never a's process
	h.Set(mcpsession.Header, a.id)
	if w := e.rpcWith(resourceB, h, `{"jsonrpc":"2.0","id":1,"method":"env"}`); w.Code != http.StatusNotFound {
		t.Fatalf("a's MCP session at b: %d %s, want 404", w.Code, w.Body)
	}
	envA, envB := e.environ(a), e.environ(b)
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
		t.Fatalf("token sockets %q and %q: want one of its own for each process", sockA, sockB)
	}
	for _, c := range []struct {
		s    stdioSession
		sock string
		aud  string
	}{{a, sockA, fakeidp.GraphAppID}, {b, sockB, files.ID}} {
		var answer struct {
			AccessToken string `json:"access_token"`
		}
		if got := e.probe(c.s, "tokenat", c.sock); json.Unmarshal([]byte(got), &answer) != nil || answer.AccessToken == "" {
			t.Fatalf("%s's process asked its own socket and got %q, want a token", c.s.res, got)
		}
		if aud := jwtClaims(t, answer.AccessToken)["aud"]; aud != c.aud {
			t.Errorf("%s's process got a downstream token for %v, want its own resource's API %s", c.s.res, aud, c.aud)
		}
	}
	for _, c := range []struct {
		s    stdioSession
		sock string
	}{{a, sockB}, {b, sockA}} {
		if got := e.probe(c.s, "tokenat", c.sock); strings.Contains(got, "access_token") {
			t.Errorf("%s's process asked the other resource's socket and got a token", c.s.res)
		}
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
	if got := e.probe(b, "open", dirB); got != "ok" {
		t.Fatalf("b's process could not open its own session directory: %q", got)
	}
	if got := e.probe(a, "open", dirA); got != "ok" {
		t.Fatalf("a's process could not open its own session directory: %q", got)
	}
	for _, theirs := range []string{envFileB, dirB} {
		if got := e.probe(a, "open", theirs); !strings.HasPrefix(got, "error ") {
			t.Errorf("a's process opened b's %s: %q", theirs, got)
		}
	}
}

// Invariant 24 across upstreams (#1165): under auto, the directory an upstream's command names is a
// rule of its own, and a process of another upstream that may write there cannot move that rule. A's
// process replaces /srv/shared/docs, which b's command names, with a link to byward's keys
// directory; b's next process then fails to start (the launcher refuses a link where an exact rule
// is), where before it was allowed the keys. Linux with Landlock only.
func TestALinkOneUpstreamPlantsCannotMoveAnotherUpstreamsCommandDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Landlock is Linux only")
	}
	_, err := isolation.ABI()
	landlockhost.Require(t, err)
	shared, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	docs := filepath.Join(shared, "docs")
	if err := os.Mkdir(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	e := severalServerWith(t, severalOptions{stdio: true, keys: map[string]map[string]any{
		"a": {"stdio-isolation-paths": []string{shared + ":rw"}},
		"b": {"upstream-command": []string{bin, "-mcp", docs}},
	}})
	a, b := e.openStdio(resourceA), e.openStdio(resourceB)
	// Controls: b's process reads the directory its command names, and not the keys.
	if got := e.probe(b, "open", docs); got != "ok" {
		t.Fatalf("b's process could not open %s, which its command names: %q", docs, got)
	}
	if got := e.probe(b, "open", e.cfg.KeysDir); !strings.HasPrefix(got, "error ") {
		t.Fatalf("b's process opened byward's keys directory before any link: %q", got)
	}
	var got string
	e.ask(a, "relink", map[string]string{"path": docs, "target": e.cfg.KeysDir}, &got)
	if got != "ok" {
		t.Fatalf("a's process could not replace %s, inside its :rw path, with a link: %q", docs, got)
	}
	w := e.rpcWith(resourceB, mcpHeader(b.access), initializeBody) // a new MCP session: b's next process
	if w.Code == http.StatusOK {
		next := stdioSession{res: resourceB, access: b.access, id: w.Header().Get(mcpsession.Header)}
		t.Fatalf("b's next process started through the link a's process planted; it opens byward's keys directory: %q", e.probe(next, "open", e.cfg.KeysDir))
	}
	if w.Code != http.StatusBadGateway { // the launcher refuses the link: the start fails closed
		t.Fatalf("b's next start: %d %s, want 502", w.Code, w.Body)
	}
	if logs := e.logs.String(); !strings.Contains(logs, "isolation: rule for "+docs+": too many levels of symbolic links") {
		t.Errorf("b's next start failed, but no log names the link at %s as why:\n%s", docs, logs)
	}
}

// Whether a process may change file metadata is its own upstream's setting (#1183): a's, allowed, changes
// the mode of byward's key file and of b's session directory, neither of which it can open; b's, beside
// it in the same byward, is refused with EPERM on both and on its own file. Linux with Landlock only.
func TestOnlyTheUpstreamAllowedToChangesFileMetadata(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Landlock is Linux only")
	}
	_, err := isolation.ABI()
	landlockhost.Require(t, err)
	e := severalServerWith(t, severalOptions{stdio: true, keys: map[string]map[string]any{"a": {"stdio-isolation-file-metadata": "allow"}}})
	a, b := e.openStdio(resourceA), e.openStdio(resourceB)
	dirB := filepath.Dir(e.environ(b)["HOME"])
	keys, err := os.ReadDir(e.cfg.KeysDir)
	if err != nil || len(keys) == 0 {
		t.Fatalf("no key in %s: %v", e.cfg.KeysDir, err)
	}
	key := filepath.Join(e.cfg.KeysDir, keys[0].Name())
	mode := func(path string) os.FileMode {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	t.Cleanup(func() { _ = os.Chmod(dirB, 0o700) }) //nolint:gosec // G302: a directory needs x, for its removal
	for _, path := range []string{key, dirB} {
		before := mode(path)
		if got := e.probe(b, "chmod", path); !strings.HasSuffix(got, "operation not permitted") || mode(path) != before {
			t.Errorf("b's process changed the mode of %s: %q, now %v", path, got, mode(path))
		}
	}
	for _, path := range []string{key, dirB} {
		if got := e.probe(a, "open", path); !strings.HasPrefix(got, "error ") {
			t.Errorf("a's process opened %s: %q; Landlock holds for it too", path, got)
		}
		if got := e.probe(a, "chmod", path); got != "ok" || mode(path) != 0o666 {
			t.Errorf("a's process, allowed to, did not change the mode of %s: %q, now %v", path, got, mode(path))
		}
	}
}

// Every stdio upstream's lifecycle is the proxy's (ADR-0035 §7): each is drained and killed, and
// each is stopped at once, so one's stop does not wait for another's to end; their stop errors are
// all returned. None is no lifecycle at all.
func TestTheProxysStdioLifecycleReachesEveryStdioUpstream(t *testing.T) {
	if got := allUpstreams(nil); got.drain != nil || got.shutdown != nil || got.kill != nil {
		t.Fatal("no stdio upstream has a lifecycle")
	}
	var mu sync.Mutex
	calls := map[string]int{}
	count := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		calls[what]++
	}
	var arrived sync.WaitGroup // both stops have started
	arrived.Add(2)
	errA, errB := errors.New("a timed out"), errors.New("b timed out")
	fake := func(name string, err error) *upstream {
		return &upstream{
			drain: func() { count("drain " + name) },
			shutdown: func(ctx context.Context) error {
				count("shutdown " + name)
				arrived.Done()
				both := make(chan struct{})
				go func() { arrived.Wait(); close(both) }()
				select { // one stop after the other would wait here until ctx ends
				case <-both:
					return err
				case <-ctx.Done():
					return ctx.Err()
				}
			},
			kill: func() { count("kill " + name) },
		}
	}
	all := allUpstreams([]*upstream{fake("a", errA), fake("b", errB)})
	all.drain()
	all.kill()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := all.shutdown(ctx); !errors.Is(err, errA) || !errors.Is(err, errB) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown = %v, want a's and b's errors alone: both stops at once", err)
	}
	want := map[string]int{"drain a": 1, "drain b": 1, "kill a": 1, "kill b": 1, "shutdown a": 1, "shutdown b": 1}
	if !maps.Equal(calls, want) {
		t.Errorf("calls %v, want %v", calls, want)
	}
}

// The stdio caps count every stdio resource's processes (ADR-0035 §7): the user's cap, reached by
// a session at b, evicts the user's process at a, and an upstream's own cap
// (stdio-max-processes-per-resource) evicts its own resource's process only. Each eviction is
// audited with its tier's reason and the evicted process's resource, and ends the evicted MCP session.
func TestTheStdioCapsCountEveryResourcesProcesses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		o       severalOptions
		second  string // where the user's second session starts
		reason  string
		evicted bool // whether the first session, at a, ends
	}{
		{"the user's cap, across resources", severalOptions{env: []string{"BYWARD_STDIO_MAX_PROCESSES_PER_USER=1"}}, resourceB, "user_cap", true},
		{"a's own cap", severalOptions{keys: map[string]map[string]any{"a": {"stdio-max-processes-per-resource": "1"}}}, resourceA, "resource_cap", true},
		{"a's own cap leaves b alone", severalOptions{keys: map[string]map[string]any{"a": {"stdio-max-processes-per-resource": "1"}}}, resourceB, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.stdio = true
			e := severalServerWith(t, tc.o)
			first := e.openStdio(resourceA)
			e.openStdio(tc.second)
			h := mcpHeader(first.access)
			h.Set(mcpsession.Header, first.id)
			if !tc.evicted {
				if w := e.rpcWith(resourceA, h, `{"jsonrpc":"2.0","id":1,"method":"env"}`); w.Code != http.StatusOK {
					t.Fatalf("a's session: %d %s, want it served", w.Code, w.Body)
				}
				if _, ok := auditRecord(t, e.logs.String(), "process_evicted"); ok {
					t.Fatalf("an eviction was audited:\n%s", e.logs)
				}
				return
			}
			if rec := awaitAuditRecord(t, e.logs.String, "process_evicted"); rec["reason"] != tc.reason || rec["resource"] != "a" {
				t.Errorf("eviction audited with reason %v and resource %v, want %s and a, the evicted process's", rec["reason"], rec["resource"], tc.reason)
			}
			if w := e.rpcWith(resourceA, h, `{"jsonrpc":"2.0","id":1,"method":"env"}`); w.Code != http.StatusNotFound {
				t.Fatalf("the evicted session at a: %d, want 404", w.Code)
			}
		})
	}
}

// Stopping the proxy reaches every stdio resource's processes (ADR-0035 §7), by its graceful stop
// and by its kill alike: with a session at a and one at b, none of the two processes is left.
func TestStoppingTheProxyEndsEveryStdioResourcesProcesses(t *testing.T) {
	for _, stop := range []string{"shutdown", "kill"} {
		t.Run(stop, func(t *testing.T) {
			e := severalServerWith(t, severalOptions{stdio: true})
			if e.srv.Internal == nil {
				t.Fatal("no internal listener to read the processes gauge from")
			}
			gauge := func() string { // as TestStdioUpstreamWithoutAuthenticationRunsAsTheAnonymousUserAndStopsWithRun reads it
				for _, line := range strings.Split(internalMetrics(t, e.srv.Internal.Handler), "\n") {
					if strings.HasPrefix(line, "byward_stdio_processes ") {
						return line
					}
				}
				return "no byward_stdio_processes"
			}
			e.openStdio(resourceA)
			e.openStdio(resourceB)
			if got := gauge(); got != "byward_stdio_processes 2" {
				t.Fatalf("gauge %q with a session at each resource, want 2", got)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if stop == "shutdown" {
				if err := e.srv.closeUpstream(ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				e.srv.killUpstream()
			}
			for got := gauge(); got != "byward_stdio_processes 0"; got = gauge() {
				if ctx.Err() != nil {
					t.Fatalf("gauge %q after the %s, want 0: a resource's processes were left", got, stop)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// One user's stdio process decides the era for that user alone (#1323), through the whole
// server: the first user's process answers server/discover as a 2026-07-28 server, which this
// 2025-11-25 one is not, and the second user is still served as 2025-11-25, at a direct resource (the
// 400 a dual-era client falls back on) and at a gateway resource (which opens the session itself: the
// server refuses its tools before initialize).
func TestAUsersStdioProcessDecidesNoEraForAnotherUser(t *testing.T) {
	bin, err := fakeStdio()
	if err != nil {
		t.Fatal(err)
	}
	oid := fakeidp.NewGUID() // the first user's, in the subject their processes get
	command := []string{bin, "-tools", "-otherera=" + oid, "-mcp"}
	for _, gateway := range []bool{false, true} {
		t.Run(fmt.Sprintf("gateway %v", gateway), func(t *testing.T) {
			e := severalServerWith(t, severalOptions{stdio: true, gateway: gateway, keys: map[string]map[string]any{"a": {"upstream-command": command}}})
			res := resourceA
			if gateway {
				res = gatewayResource
			}
			first := e.fake.User()
			first.OID = oid
			e.fake.Set(fakeidp.WithUser(first))
			firstAccess, _ := e.tokenFor(res)
			second := e.anotherUsersToken(res)
			list := func(access string) *httptest.ResponseRecorder {
				return e.modernAt(res, access, "tools/list", map[string]any{}, map[string]any{})
			}
			if w := list(firstAccess); w.Code != http.StatusOK {
				t.Fatalf("the first user's list: %d %s, want 200 from the process that claims 2026-07-28", w.Code, w.Body)
			}
			for _, rec := range logsink.Records[struct{ Msg, Upstream, Reason string }](t, e.logs.String()) { // a gateway lists its tools either way
				if rec.Upstream == "a" && rec.Reason == "not_modern" {
					t.Fatal("the first user's process was not taken for a 2026-07-28 one: nothing for the second user to inherit")
				}
			}
			w := list(second)
			if !gateway {
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "start a session with initialize") {
					t.Errorf("the second user's request: %d %s, want the 400 a client falls back to initialize on", w.Code, w.Body)
				}
				return
			}
			if got := readAnswer(t, w).toolNames(); !slices.Contains(got, "a_env") {
				t.Errorf("the second user's list %v, want a's tools", got)
			}
			if got := e.gatewayEnviron(second, "a")["SECRET_A"]; got != stdioSecret("a") {
				t.Errorf("the second user's call of a_env gave SECRET_A %q", got)
			}
		})
	}
}
