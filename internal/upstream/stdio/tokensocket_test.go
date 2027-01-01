//go:build linux || darwin

package stdio

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/faketokensocket"
	"github.com/byward-dev/byward/internal/tokensocket"
)

// tokens is a Config.DownstreamToken that hands out tok-1, tok-2, ... and records whom each was for.
type tokens struct {
	mu    sync.Mutex
	asks  []Identity
	err   string // when set, every answer is this error
	empty bool   // when set, every answer has neither a token nor an error
}

func (k *tokens) answer(_ context.Context, id Identity) tokensocket.DownstreamToken {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asks = append(k.asks, id)
	if k.err != "" {
		return tokensocket.DownstreamToken{Error: k.err}
	}
	if k.empty {
		return tokensocket.DownstreamToken{}
	}
	return tokensocket.DownstreamToken{AccessToken: "tok-" + itoa(len(k.asks)), ExpiresAt: time.Date(2026, 11, 8, 13, 0, 0, 0, time.UTC)}
}

func (k *tokens) grants() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var g []string
	for _, id := range k.asks {
		g = append(g, id.Grant)
	}
	return g
}

// tokenHarness is a Manager whose processes get token sockets answered by k, in a temporary
// directory short enough for a socket path.
func tokenHarness(t *testing.T, k *tokens) *harness {
	t.Helper()
	return newHarness(t, func(c *Config) {
		c.DownstreamToken = k.answer
		c.TempDir = faketokensocket.Dir(t)
	})
}

// answerOf decodes a token socket answer line.
func answerOf(t *testing.T, line string) (token, expires, code string) {
	t.Helper()
	var a struct {
		AccessToken string `json:"access_token"`
		ExpiresAt   string `json:"expires_at"`
		Error       string
	}
	if err := json.Unmarshal([]byte(line), &a); err != nil {
		t.Fatalf("not a token socket answer: %q", line)
	}
	return a.AccessToken, a.ExpiresAt, a.Error
}

// The isolation plan accepts a second mount of what lies deeper in the temporary directory, because all
// byward makes there is session directories at its top, each with its token socket (#1381).
func TestTheTemporaryDirectoryHoldsSessionDirectoriesAtItsTopOnly(t *testing.T) {
	var tmp string
	h := newHarness(t, func(c *Config) {
		c.DownstreamToken = (&tokens{}).answer
		tmp = faketokensocket.Dir(t)
		c.TempDir = tmp
	})
	h.get(t, "a1", alice)
	top, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 || !strings.HasPrefix(top[0].Name(), "byward-session-") {
		t.Fatalf("the temporary directory holds %v, want one session directory", top)
	}
	if _, err := os.Lstat(filepath.Join(tmp, top[0].Name(), tokensocket.FileName)); err != nil {
		t.Errorf("the token socket is not in the session directory: %v", err)
	}
}

func TestAProcessAsksItsSocketForAFreshTokenEachTimeWithoutARestart(t *testing.T) {
	k := &tokens{}
	h := tokenHarness(t, k)
	p := h.get(t, "a1", alice)
	for _, want := range []string{"tok-1", "tok-2"} {
		// The exact line: a client may test for the error key alone (the documented Python one does).
		if line, wantLine := call(t, p, "token"), `{"access_token":"`+want+`","expires_at":"2026-11-08T13:00:00Z"}`; line != wantLine {
			t.Fatalf("answer %s, want %s", line, wantLine)
		}
	}
	if isDone(p) {
		t.Fatal("the process was restarted or stopped")
	}
}

func TestTheTokenIsForTheGrantOfTheRequestThatLeasedTheProcessLast(t *testing.T) {
	k := &tokens{}
	h := tokenHarness(t, k)
	first, second := alice, alice
	first.Grant, second.Grant = "grant-1", "grant-2"
	p := h.get(t, "a1", first)
	answerOf(t, call(t, p, "token"))
	h.get(t, "a1", second) // the same user's process, now serving a request of another grant
	answerOf(t, call(t, p, "token"))
	if got := k.grants(); len(got) != 2 || got[0] != "grant-1" || got[1] != "grant-2" {
		t.Fatalf("tokens were asked for grants %q, want grant-1 then grant-2", got)
	}
}

func TestAChildOfTheProcessGetsTheTokenAsAServerStartedByALauncherWould(t *testing.T) {
	h := tokenHarness(t, &tokens{})
	if tok, _, code := answerOf(t, call(t, h.get(t, "a1", alice), "tokenchild")); tok != "tok-1" || code != "" {
		t.Fatalf("the child got token %q, error %q; want tok-1", tok, code)
	}
}

func TestAnErrorFromTheTokenSourceIsTheAnswerAndNoTokenIsSent(t *testing.T) {
	k := &tokens{err: "consent_required"}
	h := tokenHarness(t, k)
	line := call(t, h.get(t, "a1", alice), "token")
	if line != `{"error":"consent_required"}` {
		t.Fatalf("answer %q, want only the error consent_required", line)
	}
}

func TestAnAnswerWithoutATokenIsAFailureNotAnEmptyToken(t *testing.T) {
	line := call(t, tokenHarness(t, &tokens{empty: true}).get(t, "a1", alice), "token")
	if tok, _, code := answerOf(t, line); tok != "" || code != "failed" || strings.Contains(line, "access_token") {
		t.Fatalf("answer %q, want only the error failed", line)
	}
}

func TestOnlyAProcessWithATokenSourceGetsASocket(t *testing.T) {
	h := newHarness(t, nil)
	if env := call(t, h.get(t, "a1", alice), "env"); strings.Contains(env, tokensocket.EnvDownstreamTokenSocket) {
		t.Fatalf("a process without On-Behalf-Of has %s in its environment: %s", tokensocket.EnvDownstreamTokenSocket, env)
	}
}

func TestTheSocketIsOursAloneAndGoneWithTheProcess(t *testing.T) {
	h := tokenHarness(t, &tokens{})
	p := h.get(t, "a1", alice)
	path := envOf(t, p)[tokensocket.EnvDownstreamTokenSocket]
	if path == "" {
		t.Fatalf("no %s in the process's environment", tokensocket.EnvDownstreamTokenSocket)
	}
	for name, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Fatalf("%s has mode %o, want %o", name, got, want)
		}
	}
	h.m.Stop("a1")
	waitDone(t, p)
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("the session directory is still there after exit: %v", err)
	}
}

func TestTheSocketClosesAsSoonAsTheProcessIsReapedEvenWhileADescendantHoldsItsPipes(t *testing.T) {
	h := tokenHarness(t, &tokens{})
	p := h.get(t, "a1", alice)
	path := envOf(t, p)[tokensocket.EnvDownstreamTokenSocket]
	// A child in its own session keeps stdout open after the process exits. It is outside the
	// process group byward kills, so the test kills it (#292).
	detached(t, p)
	h.m.Stop("a1")
	eventually(t, "the token socket to close", func() bool {
		c, err := net.Dial("unix", path)
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})
	if isDone(p) {
		t.Fatal("the process finished before the socket closed, so this test proves nothing")
	}
	// The pipes are force-closed a grace after the reap, by a timer the reaper arms after the socket
	// has closed: wait until it is armed before advancing (#299), or the advance can come first and
	// the timer then lands past it.
	eventually(t, "the reaper to arm the force-close timer", func() bool {
		p.mu.Lock()
		exited := p.exited // set where the stop timers are stopped, before the force-close is armed
		p.mu.Unlock()
		return exited && h.clk.due(DefaultKillGrace)
	})
	h.clk.Advance(DefaultKillGrace)
	waitDone(t, p)
	if forced := h.log.with("upstream pipes force-closed"); len(forced) != 1 {
		t.Fatalf("force-close records = %v, want one: the force-close is what ends the process", forced)
	}
}

// The socket asks the very process that was started, not a copy found by its PID (#1269). Here that
// process has been reaped and another one, this test's child, has its PID as far as byward can tell.
// cmd.Wait stays until its stdin's copy ends, which keeps the moment between the reap and the close open.
func TestTheSocketRefusesAProcessThatGotTheReapedProcessesPID(t *testing.T) {
	k := &tokens{}
	h := tokenHarness(t, k)
	h.m.start = func(c *exec.Cmd) error {
		other := &exec.Cmd{Path: c.Path, Args: c.Args, Env: c.Env, Stdin: c.Stdin, Stdout: c.Stdout, Stderr: c.Stderr, SysProcAttr: c.SysProcAttr}
		held, release := io.Pipe()
		t.Cleanup(func() { _ = release.Close() })
		c.Stdin, c.Stdout, c.Stderr = held, nil, nil
		if err := c.Start(); err != nil {
			return err
		}
		_ = c.Process.Kill()
		_, _ = c.Process.Wait()
		if err := other.Start(); err != nil {
			return err
		}
		t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
		c.Process.Pid = other.Process.Pid
		return nil
	}
	if tok, _, code := answerOf(t, call(t, h.get(t, "a1", alice), "token")); tok != "" || code != tokensocket.TokenRefused {
		t.Fatalf("token %q, error %q; want refused", tok, code)
	}
}
