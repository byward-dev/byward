package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/gosource"
	"github.com/byward-dev/byward/internal/testutil/logsink"
)

// panics is how many "panic" lines log has.
func panics(log interface{ String() string }) int {
	return strings.Count(log.String(), `"msg":"panic"`)
}

// panicsAt is a Revoked that panics at its nth call, and otherwise revokes nothing.
func panicsAt(n int64) func(resource.Identity) bool {
	var calls atomic.Int64
	return func(resource.Identity) bool {
		if calls.Add(1) == n {
			panic("bug in Revoked")
		}
		return false
	}
}

// contain ends a panic as an error and logs its value; an answer broken off on purpose is not logged.
func TestContainEndsAPanicAsAnError(t *testing.T) {
	for _, c := range []struct {
		name   string
		f      func()
		want   error
		logged string
	}{
		{"no panic", func() {}, nil, ""},
		{"a panic", func() { panic("canary") }, errPanicked, `"upstream":"u","panic":"canary"`},
		{"http.ErrAbortHandler", func() { panic(http.ErrAbortHandler) }, errBrokeOff, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			err := contain(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil)), "u", c.f)
			if !errors.Is(err, c.want) || !strings.Contains(logs.String(), c.logged) || c.logged == "" && logs.Len() > 0 {
				t.Errorf("error %v, log %q; want %v and %q", err, logs.String(), c.want, c.logged)
			}
		})
	}
}

// A 2025-11-25 client's initialize is answered when opening a session with one upstream panics.
func TestAPanicOpeningAnUpstreamSessionLeavesInitializeAnswered(t *testing.T) {
	l := &fakelegacy.Upstream{}
	logs := &logsink.Buffer{}
	g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, func(c *Config) {
		c.Log, c.Upstreams[1].URL = slog.New(slog.NewJSONHandler(logs, nil)), "https://a.example/mcp" // a URL: a stdio upstream gets no session
	})
	g.c.Upstreams[1].st = nil
	w := legacyPost(g, "a", "", initializeBody)
	if w.Code != http.StatusOK || panics(logs) == 0 {
		t.Fatalf("initialize answered %d with %d panics logged, want 200 and the panic", w.Code, panics(logs))
	}
	if up := sealedState(t, g, w.Header().Get("Mcp-Session-Id")).Up; up["l"].ID == "" {
		t.Errorf("sealed sessions %v, want the other upstream's", up)
	}
}

// A call whose stream's reader panics is answered as its upstream unavailable, and does not hang.
func TestAPanicReadingACallsStreamEndsTheCall(t *testing.T) {
	logs := &logsink.Buffer{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{Ask: "roots/list"}, func(c *Config) {
		c.Log = slog.New(slog.NewJSONHandler(logs, nil))
		c.AskRefused = func(*http.Request, string, string, string) { panic("bug in AskRefused") }
	})
	res := callResult(g, "s", "l_x", time.Time{})
	if res["isError"] != true || panics(logs) != 1 {
		t.Errorf("result %v with %d panics logged, want an error result and one", res, panics(logs))
	}
}

// A keep-alive that panics frees the stream for the call's answer.
func TestAPanicInAKeepAliveLeavesTheAnswerWritten(t *testing.T) {
	logs := &logsink.Buffer{}
	w := &keepAlivePanics{lockedRecorder: lockedRecorder{header: http.Header{}}}
	cs := &clientStream{w: w, ctx: t.Context(), id: json.RawMessage(`1`), every: time.Millisecond, log: slog.New(slog.NewJSONHandler(logs, nil))}
	if err := cs.relay("l", []byte(`{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{}}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return panics(logs) == 1 })
	answered := make(chan error, 1)
	go func() {
		_, err := cs.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil || !strings.Contains(w.String(), `"result":{}`) {
			t.Errorf("answer: %v, stream %q; want the answer on it", err, w.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the answer waits for a lock the keep-alive held")
	}
}

// keepAlivePanics is a client's stream that panics at each keep-alive.
type keepAlivePanics struct{ lockedRecorder }

func (w *keepAlivePanics) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte(":")) {
		panic("bug in a keep-alive")
	}
	return w.lockedRecorder.Write(p)
}

// Work sent to the background that panics ends alone, and close still waits it out; so does work sent
// once close began, which runs at once.
func TestAPanicInABackgroundCloseEndsAlone(t *testing.T) {
	logs := &logsink.Buffer{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{}, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(logs, nil)) })
	g.states["l"].later(func() { panic("bug in a close") })
	if err := g.Close(t.Context()); err != nil || panics(logs) != 1 {
		t.Errorf("Close: %v with %d panics logged, want none and one", err, panics(logs))
	}
	g.states["l"].later(func() { panic("bug in a late close") })
	if panics(logs) != 2 {
		t.Errorf("%d panics logged after work sent past Close, want 2", panics(logs))
	}
}

// A retry loop that panics leaves room for the next: a caller who finds the upstream out starts one.
func TestAPanicInARetryLoopLetsAnotherStart(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway}
	b.failNext(2)
	g, _, end := retryGateway(t, b)
	defer end()
	logs := &logsink.Buffer{}
	var detached atomic.Int64
	g.c.Log, g.c.RetryFirst = slog.New(slog.NewJSONHandler(logs, nil)), time.Millisecond
	g.c.Detach = func(ctx context.Context) context.Context {
		if detached.Add(1) == 1 {
			panic("bug in Detach")
		}
		return ctx
	}
	pending := func() int { g.retries.mu.Lock(); defer g.retries.mu.Unlock(); return len(g.retries.pending) }
	post(g, "tools/list", "", time.Time{})
	waitFor(t, func() bool { return panics(logs) == 1 && pending() == 0 })
	post(g, "tools/list", "", time.Time{})
	waitFor(t, func() bool { return detached.Load() == 2 && pending() == 0 }) // it answered the second loop
}

// A recovery notice that panics ends alone: the list that saw the upstream answer is served.
func TestAPanicInARecoveryNoticeEndsAlone(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway}
	b.failNext(1)
	g, _, end := retryGateway(t, b)
	defer end()
	logs := &logsink.Buffer{}
	g.c.Log, g.c.RetryFirst = slog.New(slog.NewJSONHandler(logs, nil)), time.Hour
	g.c.noticeStarts = func(string) { panic("bug in a notice") }
	post(g, "tools/list", "", time.Time{})
	_, out := post(g, "tools/list", "", time.Time{})
	if got := listed(t, Tools, out); !slices.Equal(got, []string{"a_x", "b_y"}) {
		t.Errorf("tools %v, want both upstreams'", got)
	}
	waitFor(t, func() bool { return panics(logs) == 1 })
}

// A session's GET listener that panics is started again by the session's next request.
func TestAPanicInAGETListenerIsStartedAgainByTheNextRequest(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string)}
	logs := &logsink.Buffer{}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Log, c.Revoked = slog.New(slog.NewJSONHandler(logs, nil)), panicsAt(1) })
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	post(g, "tools/list", "", time.Time{})
	waitFor(t, func() bool { return panics(logs) == 1 && !listening(g, "l") })
	post(g, "tools/list", "", time.Time{})
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
}

// An upstream listen goes on after a panic: in its loop, and in what checks its token while it is
// open, whose panic ends the listen, since nothing would end it at the token's revocation.
func TestAPanicInAnUpstreamListenOpensAnother(t *testing.T) {
	for _, c := range []struct {
		name string
		at   int64 // which question to the deny list panics: the loop's before a listen, then the check's during it
		want int   // listens the upstream got
	}{{"in its loop", 1, 1}, {"in the check of its token", 2, 2}} {
		t.Run(c.name, func(t *testing.T) {
			f := &listenedUpstream{}
			logs := &logsink.Buffer{}
			g, _ := listenedGateway(t, f, time.Minute, func(cfg *Config) {
				cfg.Log, cfg.Revoked, cfg.keepAlive = slog.New(slog.NewJSONHandler(logs, nil)), panicsAt(c.at), 5*time.Millisecond
			})
			holdAs(t, g, "alice", time.Hour)
			waitFor(t, func() bool { s, open := f.state(); return len(s) == c.want && open == 1 && panics(logs) == 1 })
		})
	}
}

// panicsTaking is a relay whose first TakeAnswers for each replica panics. asked are the contexts each
// replica asked for Wakeups in, in turn: its pick-ups', then those of the calls it relayed (awaitOutcome).
type panicsTaking struct {
	store.Relay
	taken sync.Map
	mu    sync.Mutex
	asked map[string][]context.Context
}

func (r *panicsTaking) Wakeups(ctx context.Context, owner string) <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.asked == nil {
		r.asked = map[string][]context.Context{}
	}
	r.asked[owner] = append(r.asked[owner], ctx)
	return r.Relay.Wakeups(ctx, owner)
}

func (r *panicsTaking) TakeAnswers(ctx context.Context, owner string, now time.Time, limit int) ([]store.RelayAnswer, error) {
	if _, again := r.taken.LoadOrStore(owner, true); !again {
		panic("bug in TakeAnswers")
	}
	return r.Relay.TakeAnswers(ctx, owner, now, limit)
}

// The pick-up of relayed answers goes on after a panic: an answer given at another replica still
// resumes its call, and the pick-up that panicked no longer waits for wakeups.
func TestAPanicInTheRelaysPickUpDoesNotEndIt(t *testing.T) {
	clock := fakeclock.New(time.Now())
	logs := &logsink.Buffer{}
	relay := &panicsTaking{Relay: memory.New()}
	owner, other := replicas(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create"}, relay, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(logs, nil)) })
	state := park(t, owner, "tid:oid")
	waitFor(t, func() bool { return panics(logs) == 2 }) // each replica's
	out := served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Errorf("the relayed answer got %v, want the call's result", out)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if asked := relay.asked[owner.replica]; len(asked) < 2 || asked[0].Err() == nil || asked[1].Err() != nil {
		t.Errorf("the owner's pick-up asked for wakeups %d times; want the first ended and the second not", len(asked))
	}
}

// A relayed resume that panics ends its call once, which frees its session and its in-flight slot, and
// tells the waiting replica at once: before the call ended, and after.
func TestAPanicResumingARelayedCallEndsItAndAnswersTheWaitingReplica(t *testing.T) {
	for _, c := range []struct {
		name string
		l    *fakelegacy.Upstream
	}{
		{"the upstream refuses the answer, the call still open", &fakelegacy.Upstream{Ask: "elicitation/create", FailAck: http.StatusInternalServerError}},
		{"the call's result is over the bound, the call closed", &fakelegacy.Upstream{Ask: "elicitation/create", CallPad: 8192}},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			logs := logsink.NewWatch(func(p []byte) bool { return bytes.Contains(p, []byte("gateway upstream unavailable")) }, func() { panic("bug in a log line") }) // what the resume logs in both
			owner, other := replicas(t, clock, c.l, memory.New(), func(cfg *Config) { cfg.Log, cfg.MaxCallBytes = slog.New(slog.NewJSONHandler(logs, nil)), 4096 })
			state := park(t, owner, "tid:oid")
			out := served(other, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
			if res, _ := out["result"].(map[string]any); res["isError"] != true || panics(logs) != 1 {
				t.Errorf("the waiting replica got %v with %d panics logged, want its upstream unavailable and one", out, panics(logs))
			}
			endedAtUpstream(t, c.l)
			st := owner.states["l"]
			st.mu.Lock()
			defer st.mu.Unlock()
			for _, s := range st.sessions {
				if s.inUse != 0 {
					t.Errorf("a session is in use %d times after its call ended, want 0", s.inUse)
				}
			}
		})
	}
}

// donePanics is a request's context whose Done panics at its nth call: a bug while a request uses its
// session with the upstream.
type donePanics struct {
	context.Context
	left *int
}

func (c donePanics) Done() <-chan struct{} {
	if *c.left--; *c.left == 0 {
		panic("bug in Done")
	}
	return c.Context.Done()
}

// A panic while a request uses its session leaves it in use by none, so it is still expired and
// evicted, and open to the caller's next request.
func TestAPanicInASessionLeavesItInUseByNone(t *testing.T) {
	for _, c := range []struct {
		name string
		at   int // which Done panics: session's own, then call's
	}{{"as it waits for the session", 1}, {"as it sends the call", 2}} {
		t.Run(c.name, func(t *testing.T) {
			g := legacyUpGateway(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{}, func(*Config) {})
			post(g, "tools/list", "", time.Time{}) // opens the session
			st := g.states["l"]
			if len(st.sessions) != 1 {
				t.Fatalf("%d sessions, want 1", len(st.sessions))
			}
			for key, s := range st.sessions {
				r := httptest.NewRequest(http.MethodPost, "/", nil)
				r = r.WithContext(donePanics{r.Context(), &c.at})
				err := contain(t.Context(), slog.New(slog.DiscardHandler), "l", func() { _, _ = st.send(st.c, request{r: r, caller: key}, "tools/list", nil, 1<<20) })
				if !errors.Is(err, errPanicked) || s.inUse != 0 || len(s.opening) != 0 {
					t.Errorf("%v, the session in use %d times, being opened by %d; want a panic, none and none", err, s.inUse, len(s.opening))
				}
			}
		})
	}
}

// A panic as a left-out upstream is recorded (audit, metrics) does not end the process: the list is
// served without it.
func TestAPanicRecordingALeftOutUpstreamLeavesTheListServed(t *testing.T) {
	b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway}
	b.failNext(1)
	g, _, end := retryGateway(t, b)
	defer end()
	g.c.Omitted = func(*http.Request, *Kind, string, string) { panic("bug in Omitted") }
	_, out := post(g, "tools/list", "", time.Time{})
	if got := listed(t, Tools, out); !slices.Equal(got, []string{"a_x"}) {
		t.Errorf("tools %v, want a_x alone", got)
	}
}

// An upstream left out by a panic is as one that failed its list: its last tools leave the list, a call
// to one is answered as its upstream unavailable, not as an unknown tool.
func TestAPanicInAListKeepsTheUpstreamsLastToolsKnown(t *testing.T) {
	g, _, end := retryGateway(t, &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway})
	defer end()
	now := time.Now()
	g.c.Now = func() time.Time { return now }
	post(g, "tools/list", "", time.Time{})
	g.c.Listed = func(_ *Kind, u string, _ []string) {
		if u == "b" {
			panic("bug in Listed")
		}
	}
	now = now.Add(2 * g.c.CacheFor)
	_, out := post(g, "tools/list", "", time.Time{})
	if got := listed(t, Tools, out); !slices.Equal(got, []string{"a_x"}) {
		t.Errorf("tools %v, want a_x alone", got)
	}
	g.lists.expire("", "b", Tools)
	_, out = post(g, "tools/call", `"name":"b_y"`, time.Time{})
	if res, _ := out["result"].(map[string]any); res["isError"] != true {
		t.Errorf("a call of b_y got %v, want its upstream unavailable", out)
	}
}

// A list that panics is retried in the background, as one the upstream failed.
func TestAListThatPanicsIsRetried(t *testing.T) {
	g, _, end := retryGateway(t, &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway})
	defer end()
	g.c.RetryFirst = time.Hour
	g.c.Upstreams[1].st = nil
	post(g, "tools/list", "", time.Time{})
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	if n := len(g.retries.pending); n != 1 {
		t.Errorf("%d retry loops, want 1", n)
	}
}

// alwaysPanicsTaking is a relay whose every TakeAnswers panics.
type alwaysPanicsTaking struct{ store.Relay }

func (alwaysPanicsTaking) TakeAnswers(context.Context, string, time.Time, int) ([]store.RelayAnswer, error) {
	panic("bug in TakeAnswers")
}

// A loop that panics each time waits before it goes on, so a lasting bug neither spins nor floods the
// log.
func TestALoopThatKeepsPanickingWaitsBetweenPanics(t *testing.T) {
	logs := &logsink.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	for _, c := range []struct {
		name  string
		start func(t *testing.T)
		want  int
	}{
		{"an upstream listen", func(t *testing.T) {
			g, _ := listenedGateway(t, &listenedUpstream{}, time.Minute, func(c *Config) {
				c.Log, c.RetryMax, c.Revoked = log, time.Hour, func(resource.Identity) bool { panic("bug in Revoked") }
			})
			holdAs(t, g, "alice", time.Hour)
		}, 1},
		{"the relay's pick-up, of two replicas", func(t *testing.T) {
			replicas(t, fakeclock.New(time.Now()), &fakelegacy.Upstream{}, alwaysPanicsTaking{memory.New()}, func(c *Config) { c.Log, c.RelayPoll = log, time.Hour })
		}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := panics(logs)
			c.start(t)
			waitFor(t, func() bool { return panics(logs)-before == c.want })
			time.Sleep(50 * time.Millisecond) // a loop that did not wait would panic thousands of times
			if n := panics(logs) - before; n != c.want {
				t.Errorf("%d panics, want %d", n, c.want)
			}
		})
	}
}

// uncontained are the functions that start a goroutine without contain, how many, and why.
var uncontained = map[string]struct {
	n   int
	why string
}{
	"streamed":      {1, "conn.serve, all it runs, contains"},
	"openUpstreams": {1, "it drains a channel into later, which contains; the goroutine that opens a session contains"},
	"Close":         {4, "shutdown: past each session's own, a panic ends a process that is ending"},
}

// Every goroutine the gateway starts, by go, a WaitGroup's Go or time.AfterFunc, runs its work in
// contain, or its function is in uncontained with the reason (#1221).
func TestEveryGoroutineContainsAPanic(t *testing.T) {
	got := map[string]int{}
	fset := token.NewFileSet()
	for _, path := range gosource.Package(t, ".") {
		f, err := parser.ParseFile(fset, filepath.Clean(path), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		gosource.EachDecl(f, func(owner string, n ast.Node) {
			for _, at := range uncontainedIn(n) {
				got[owner]++
				if _, ok := uncontained[owner]; !ok {
					t.Errorf("%s: %s starts a goroutine without contain, where a panic ends the process: contain it, or list %s in uncontained with the reason", fset.Position(at), owner, owner)
				}
			}
		})
	}
	for name, u := range uncontained {
		if got[name] != u.n {
			t.Errorf("%s starts %d goroutines without contain, uncontained says %d (%s)", name, got[name], u.n, u.why)
		}
	}
}

// uncontainedIn is where n starts a goroutine whose work does not call contain.
func uncontainedIn(n ast.Node) []token.Pos {
	var out []token.Pos
	ast.Inspect(n, func(n ast.Node) bool {
		var work ast.Node
		switch n := n.(type) {
		case *ast.GoStmt:
			work = n.Call
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || len(n.Args) == 0 {
				return true
			}
			x, _ := sel.X.(*ast.Ident)
			if sel.Sel.Name != "Go" && (sel.Sel.Name != "AfterFunc" || x == nil || x.Name != "time") {
				return true
			}
			work = n.Args[len(n.Args)-1]
		default:
			return true
		}
		contains := false
		ast.Inspect(work, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "contain" {
					contains = true
				}
			}
			return true
		})
		if !contains {
			out = append(out, work.Pos())
		}
		return true
	})
	return out
}

// The scan finds each form of an uncontained goroutine, and no contained one.
func TestTheGoroutineScanFindsOnlyAnUncontainedOne(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"go", `go f()`, 1},
		{"a WaitGroup's Go of a function", `g.wg.Go(f)`, 1},
		{"a WaitGroup's Go of a literal", `wg.Go(func() { f() })`, 1},
		{"time.AfterFunc", `time.AfterFunc(d, func() { f() })`, 1},
		{"context.AfterFunc", `context.AfterFunc(ctx, cancel)`, 0},
		{"a contained go", `go func() { _ = contain(ctx, l, "", f) }()`, 0},
		{"a contained Go", `wg.Go(func() { for contain(ctx, l, "", f) != nil {} })`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc g() { "+c.body+" }", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(uncontainedIn(f)); got != c.want {
				t.Errorf("found %d, want %d", got, c.want)
			}
		})
	}
}
