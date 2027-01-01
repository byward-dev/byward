//go:build linux || darwin

package stdio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/isolation"
	"github.com/byward-dev/byward/internal/testutil/commanddir"
)

// fakeBin is the fake stdio upstream (internal/testutil/fakestdio), built once for the package.
var fakeBin string

func TestMain(m *testing.M) {
	// Under auto, byward re-runs /proc/self/exe as the stdio launcher, and in tests that is this binary:
	// without this line, the launcher would run the tests again instead of the upstream command.
	isolation.LaunchIfAsked(os.Args)
	dir, err := os.MkdirTemp("", "fakestdio-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if fakeBin, err = commanddir.Build(dir, "fakestdio"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// guard bounds every wait on a real process, so a hang fails the test instead of the run.
const guard = 10 * time.Second

var (
	alice = Identity{Subject: "tid-1:oid-alice", Issuer: "https://idp.example/tid-1/v2.0"}
	bob   = Identity{Subject: "tid-1:oid-bob", Issuer: "https://idp.example/tid-1/v2.0"}
	carol = Identity{Subject: "tid-1:oid-carol", Issuer: "https://idp.example/tid-1/v2.0"}
)

// proxyEnv is the proxy's own environment as the tests see it: allowlisted variables, among them
// the locale variables the upstream-env help names (LANG, LC_ALL, LC_CTYPE, LC_MESSAGES), and
// variables that must never reach an upstream process: a secret, a cloud credential, and a locale
// variable not on the list.
var proxyEnv = map[string]string{
	"PATH":                  "/usr/bin:/bin",
	"LANG":                  "C.UTF-8",
	"LC_ALL":                "C.UTF-8",
	"LC_CTYPE":              "C.UTF-8",
	"LC_MESSAGES":           "C",
	"LC_NUMERIC":            "de_DE.UTF-8",
	"BYWARD_SIGNING_KEY":    "proxy-secret",
	"AWS_SECRET_ACCESS_KEY": "cloud-secret",
}

func lookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := env[k]; return v, ok }
}

type harness struct {
	m   *Manager
	log *recorder
	clk *fakeClock

	bridged bool // a Bridge relays what the processes write
}

// newHarness returns a Manager for the fake upstream; edit adjusts the config first. Processes
// left at the end of the test are killed.
func newHarness(t *testing.T, edit func(*Config)) *harness {
	t.Helper()
	h := &harness{log: &recorder{mu: &sync.Mutex{}, recs: &[]record{}}, clk: newFakeClock()}
	cfg := Config{
		Name: "fake", Command: []string{fakeBin}, Log: slog.New(h.log), Clock: h.clk,
		LookupEnv: lookup(proxyEnv), TempDir: t.TempDir(),
	}
	if edit != nil {
		edit(&cfg)
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.m = m
	t.Cleanup(func() { h.killAll(t) })
	return h
}

// saidOnStderr waits until the upstream process has written line to its stderr; on a timeout it
// fails with every line it did write, which says why (a bad flag, a short read).
func (h *harness) saidOnStderr(t *testing.T, line string) {
	t.Helper()
	var lines []any
	for end := time.Now().Add(guard); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		lines = lines[:0]
		for _, rec := range h.log.with("upstream stderr") {
			if rec.attrs["line"] == line {
				return
			}
			lines = append(lines, rec.attrs["line"])
		}
	}
	t.Fatalf("the upstream process never wrote %q to stderr; it wrote %q", line, lines)
}

func (h *harness) killAll(t *testing.T) {
	h.m.mu.Lock()
	var ps []*Process
	for _, e := range h.m.entriesLocked() { // not the keys: an evicted process leaves them before it has exited
		if e.p != nil {
			ps = append(ps, e.p)
		}
	}
	h.m.mu.Unlock()
	for _, p := range ps {
		_ = syscall.Kill(-p.pid, syscall.SIGKILL)
		waitDone(t, p)
	}
	if !h.bridged { // nothing reads what the processes wrote
		return
	}
	// Whatever the test did, every message was written, dropped or answered: none is counted for ever (#1324).
	eventually(t, "byward to hold none of the processes' messages", func() bool {
		b := h.m.pool.backlog
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.loads) == 0 && b.bytes == 0 && b.messages == 0
	})
}

// get returns the process for key with its lease already released, so it is idle.
func (h *harness) get(t *testing.T, key string, id Identity) *Process {
	t.Helper()
	p, release := h.lease(t, key, id)
	release()
	return p
}

// lease returns the process for key and its lease.
func (h *harness) lease(t *testing.T, key string, id Identity) (*Process, func()) {
	t.Helper()
	p, release, err := h.m.Get(context.Background(), key, id)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	return p, release
}

// detached has p start a grandchild in its own session, outside the process group byward kills,
// and returns its PID; the test kills it at cleanup.
func detached(t *testing.T, p *Process) int {
	t.Helper()
	answer := call(t, p, "detach")
	pid, err := strconv.Atoi(answer)
	if err != nil || pid <= 1 { // the cleanup signals it
		t.Fatalf("detach answered %q, want a grandchild's PID", answer)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if pgid, err := syscall.Getpgid(pid); err != nil || pgid != pid { // its own session leads its own group
		t.Fatalf("grandchild %d: process group %d (%v), want its own: not detached", pid, pgid, err)
	}
	return pid
}

// call sends msg and returns the next stdout message.
func call(t *testing.T, p *Process, msg string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	if err := p.Send(ctx, []byte(msg)); err != nil {
		t.Fatalf("Send(%q): %v", msg, err)
	}
	return receive(t, p, fmt.Sprintf("after %q", msg))
}

// receive returns the next stdout message; when says which one, for the failure.
func receive(t *testing.T, p *Process, when string) string {
	t.Helper()
	select {
	case got, ok := <-p.messages:
		if !ok {
			t.Fatalf("stdout closed %s", when)
		}
		got.free()
		return string(got.msg)
	case <-time.After(guard):
		t.Fatalf("no message %s", when)
		return ""
	}
}

// reaped reports whether pid is no process at all: not even a zombie, which kill(pid, 0) still finds.
func reaped(pid int) bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }

func waitDone(t *testing.T, p *Process) {
	t.Helper()
	select {
	case <-p.Done():
	case <-time.After(guard):
		t.Fatalf("process %d did not exit", p.pid)
	}
}

func isDone(p *Process) bool {
	select {
	case <-p.Done():
		return true
	default:
		return false
	}
}

// record is one captured log record, attributes flattened (including those added by With).
type record struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

// recorder is a slog.Handler that keeps records for assertions; it stands in for the proxy's
// logging package.
type recorder struct {
	mu    *sync.Mutex
	recs  *[]record
	attrs []slog.Attr
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	m := map[string]any{}
	for _, a := range r.attrs {
		m[a.Key] = a.Value.Any()
	}
	rec.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value.Any(); return true })
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.recs = append(*r.recs, record{level: rec.Level, msg: rec.Message, attrs: m})
	return nil
}

func (r *recorder) WithAttrs(as []slog.Attr) slog.Handler {
	c := *r
	c.attrs = append(append([]slog.Attr{}, r.attrs...), as...)
	return &c
}

func (r *recorder) WithGroup(string) slog.Handler { return r }

// setAside forgets every record so far, so a test sees only what comes after.
func (r *recorder) setAside() {
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.recs = (*r.recs)[:0]
}

// warnings returns the records at WARN or above.
func (r *recorder) warnings() []record {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []record
	for _, rec := range *r.recs {
		if rec.level >= slog.LevelWarn {
			out = append(out, rec)
		}
	}
	return out
}

// wantLoggedAsCrash fails unless the process's end was logged as an unexpected exit, at warn
// level, and not as a stop byward made.
func (r *recorder) wantLoggedAsCrash(t *testing.T) {
	t.Helper()
	if stops := r.with("stopping upstream process"); len(stops) != 0 {
		t.Fatalf("stop records = %v, want none: the process crashed", stops)
	}
	if exits := r.with("upstream process exited unexpectedly"); len(exits) != 1 || exits[0].level != slog.LevelWarn {
		t.Fatalf("unexpected-exit records = %v, want one at warn level", exits)
	}
}

// with returns the records with message msg.
func (r *recorder) with(msg string) []record {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []record
	for _, rec := range *r.recs {
		if rec.msg == msg {
			out = append(out, rec)
		}
	}
	return out
}

// fakeClock fires timers only when Advance moves past them. Callbacks run on the caller of
// Advance, without the clock's lock held, so they may create timers.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c      *fakeClock
	at     time.Time
	f      func()
	active bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f, active: true}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := t.active
	t.at, t.active = t.c.now.Add(d), true
	return was
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

// due reports whether an active timer fires within d of now.
func (c *fakeClock) due(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.timers {
		if t.active && !t.at.After(c.now.Add(d)) {
			return true
		}
	}
	return false
}

// armedAt reports whether an active timer fires exactly d from now: a test waits for its timer to be
// armed before moving time past it.
func (c *fakeClock) armedAt(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.timers {
		if t.active && t.at.Equal(c.now.Add(d)) {
			return true
		}
	}
	return false
}

// Advance moves time forward by d, firing due timers in order, including ones they create.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	target := c.now.Add(d)
	for {
		var next *fakeTimer
		for _, t := range c.timers {
			if t.active && !t.at.After(target) && (next == nil || t.at.Before(next.at)) {
				next = t
			}
		}
		if next == nil {
			break
		}
		c.now, next.active = next.at, false
		c.mu.Unlock()
		next.f()
		c.mu.Lock()
	}
	c.now = target
	c.mu.Unlock()
}

// envOf is p's environment, from the fake's env command.
func envOf(t *testing.T, p *Process) map[string]string {
	t.Helper()
	line := call(t, p, "env")
	var env []string
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatalf("env: %q is not a JSON array", line)
	}
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

// wantNothingLeft fails t unless a failed start left no process and no session directory in tmp,
// the harness's TempDir.
func (h *harness) wantNothingLeft(t *testing.T, tmp string) {
	t.Helper()
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 || h.m.Len() != 0 {
		t.Fatalf("left behind: dirs %v, Len %d", left, h.m.Len())
	}
}
