package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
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
// token. Each resource's process has its own environment file's values only, and its token socket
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
	if _, err := isolation.ABI(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("Landlock is unavailable on this CI runner (%v); invariant 24 needs it", err)
		}
		t.Skipf("Landlock is unavailable here: %v", err)
	}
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
