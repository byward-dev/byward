package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// recovering is an upstream that refuses its first fails lists by method (tools/list when unset)
// with status, then serves as up does, and records when each of those lists came, since start.
// during, when set, runs once inside the first of those lists it serves, before it answers; late, once
// its answer is made and before it is sent, so a change made in it is not in the answer. up is the
// fake, not an http.Handler, as recorder's (fuzz_test.go): gosec would take the request for tainted.
type recovering struct {
	up     *fakeUpstream
	status int
	method string
	during func()
	late   func()
	mu     sync.Mutex
	fails  int
	lists  []time.Duration // since start
	start  time.Time
}

func (r *recovering) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	var m struct{ Method string }
	_ = json.Unmarshal(body, &m)
	if req.Context().Err() != nil { // as a relay fails a request whose context has ended
		http.Error(w, "cancelled", http.StatusBadGateway)
		return
	}
	r.mu.Lock()
	refuse := false
	var during, late func()
	if m.Method == cmp.Or(r.method, "tools/list") {
		r.lists = append(r.lists, time.Since(r.start))
		if r.fails > 0 {
			r.fails--
			refuse = true
		} else {
			during, r.during = r.during, nil
			late, r.late = r.late, nil
		}
	}
	r.mu.Unlock()
	if during != nil {
		during()
	}
	if refuse {
		if r.status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1") // as admission answers a busy upstream (§15)
		}
		http.Error(w, "not now", r.status)
		return
	}
	req.Body = io.NopCloser(strings.NewReader(string(body)))
	r.up.ServeHTTP(w, req)
	if late != nil { // the gateway reads the answer once the handler returns (conn.captured)
		late()
	}
}

// failNext makes r refuse its next n lists by its method.
func (r *recovering) failNext(n int) {
	r.mu.Lock()
	r.fails = n
	r.mu.Unlock()
}

func (r *recovering) listedAt() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.lists)
}

// retryGateway is a gateway over a, which always answers, and b, retried after 1s, 2s, then every
// 4s, and kept for CacheFor, a minute. end ends its lifetime.
func retryGateway(t *testing.T, b *recovering) (g *Gateway, ev *events, end context.CancelFunc) {
	t.Helper()
	a := &fakeUpstream{name: "a", tools: []string{"x"}}
	g, ev = newGateway(t, time.Now, a) // one upstream: b, with its own handler, is set next
	lifetime, end := context.WithCancel(context.Background())
	setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: b})
	g.c.RetryFirst, g.c.RetryMax, g.c.Lifetime = time.Second, 4*time.Second, lifetime
	b.start = time.Now()
	return g, ev, end
}

// pendingRetries is how many lists g has a retry loop for.
func pendingRetries(g *Gateway) int {
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	return len(g.retries.pending)
}

// callResult is the result of a call to name, nil for a JSON-RPC error.
func callResult(g *Gateway, subject, name string, exp time.Time) map[string]any {
	_, out := postAs(g, "user", subject, "tools/call", `"name":"`+name+`"`, exp)
	res, _ := out["result"].(map[string]any)
	return res
}

// A left-out upstream is listed again in the background, 1s after, then twice as long each time up
// to RetryMax, and once it answers, its tools are called again with no new tools/list: the caller's
// list is cached as answered. Its failures are no omissions: none was served (§5).
func TestALeftOutUpstreamIsRetriedWithBackoffUntilItAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 5}
		g, ev, end := retryGateway(t, b)
		defer end()
		// As a server does, the request's context ends once it is answered; the retries outlive it.
		ctx, done := context.WithCancel(context.Background())
		_, out := post(g, "tools/list", "", time.Time{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		done()
		if !slices.Equal(listed(t, Tools, out), []string{"a_x"}) {
			t.Fatalf("tools %v, want b left out", listed(t, Tools, out))
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 11 * time.Second, 15 * time.Second}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b was listed at %v, want %v: the fan-out, then retries after 1s, 2s, 4s, 4s, 4s, the last answered", got, want)
		}
		if res := callResult(g, "tid:oid", "b_y", time.Time{}); res == nil || callText(res) != "b:y:" {
			t.Errorf("a call to b_y once b answered a retry: %v, want b's answer", res)
		}
		if n := len(b.listedAt()); n != len(want) {
			t.Errorf("b was listed %d times, want %d: the call used the list the retry cached", n, len(want))
		}
		if !slices.Equal(ev.omitted, []string{"b: unavailable"}) {
			t.Errorf("omitted %v, want only the list a client was served", ev.omitted)
		}
		checkNoFetches(t, g)
	})
}

// An upstream busy at a fan-out (admission full, its Retry-After 1) is listed again a second later,
// so its calls reach it from then on, not after the next tools/list (#1000's residual).
func TestABusyUpstreamsCallsReachItAfterOneRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusServiceUnavailable, fails: 1}
		g, _, end := retryGateway(t, b)
		defer end()
		post(g, "tools/list", "", time.Time{})
		// With no good list of b, the name is unknown (§5 as amended).
		if _, out := post(g, "tools/call", `"name":"b_y"`, time.Time{}); rpcErrorCode(out) != -32602 {
			t.Fatalf("a call to busy b with no good list: %v, want -32602", out)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if res := callResult(g, "tid:oid", "b_y", time.Time{}); res == nil || callText(res) != "b:y:" {
			t.Errorf("a call to b_y a second later: %v, want b's answer", res)
		}
	})
}

// Once an upstream answers a retry for one caller, another caller's list that left it out is
// fetched anew at that caller's next call, instead of answering unavailable for CacheFor.
func TestAnotherCallersListIsFetchedAnewOnceTheUpstreamAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 2}
		g, _, end := retryGateway(t, b)
		defer end()
		postAs(g, "user", "first", "tools/list", "", time.Time{})
		postAs(g, "user", "second", "tools/list", "", time.Time{})
		time.Sleep(time.Second) // the retry, for the newest caller, answers
		synctest.Wait()
		if res := callResult(g, "first", "b_y", time.Time{}); res == nil || callText(res) != "b:y:" {
			t.Errorf("the other caller's call to b_y: %v, want b's answer", res)
		}
		if n := len(b.listedAt()); n != 4 {
			t.Errorf("b was listed %d times, want 4: two fan-outs, the retry, and the other caller's list anew", n)
		}
	})
}

// An upstream that answers any caller's list, after its retries stopped, makes another caller's list
// of that kind that left it out be fetched anew at that caller's next call, as a retry's answer does.
func TestAnyAnswerMakesAnotherCallersFailedListBeFetchedAnew(t *testing.T) {
	for _, c := range []struct{ list, call, name string }{
		{"tools/list", "tools/call", "b_y"},
		{"prompts/list", "prompts/get", "b_p"},
	} {
		t.Run(c.list, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}, prompts: []string{"p"}}, status: http.StatusBadGateway, method: c.list, fails: 1 << 30}
				g, _, end := retryGateway(t, b)
				defer end()
				postAs(g, "user", "first", c.list, "", time.Time{})
				time.Sleep(500 * time.Millisecond)
				postAs(g, "user", "second", c.list, "", time.Now().Add(2*time.Second)) // the newest: the retries end with its token
				time.Sleep(3 * time.Second)
				synctest.Wait()
				b.failNext(0)
				postAs(g, "user", "third", c.list, "", time.Time{}) // answered, with no retry loop
				if _, out := postAs(g, "user", "first", c.call, `"name":"`+c.name+`"`, time.Time{}); out["result"] == nil {
					t.Errorf("the first caller's %s of %s once b answered another: %v, want b's answer", c.call, c.name, out)
				}
			})
		})
	}
}

// A prompts retry that answers is kept as that caller's prompts list, not its tools list, makes
// another caller's failed prompts list be fetched anew, and ends only the prompts retry: prompts that
// fail again are retried again.
func TestAnAnsweredPromptsRetryIsKeptAsPrompts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}, prompts: []string{"p"}}, status: http.StatusBadGateway, method: "prompts/list", fails: 2}
		g, _, end := retryGateway(t, b)
		defer end()
		postAs(g, "user", "first", "prompts/list", "", time.Time{})
		postAs(g, "user", "second", "prompts/list", "", time.Time{})
		time.Sleep(time.Second) // the retry, for the newest caller, answers
		synctest.Wait()
		if res := callResult(g, "second", "b_y", time.Time{}); res == nil || callText(res) != "b:y:" {
			t.Errorf("the retried caller's call to b_y: %v, want b's answer: its tools list holds tools", res)
		}
		if _, out := postAs(g, "user", "first", "prompts/get", `"name":"b_p"`, time.Time{}); out["result"] == nil {
			t.Errorf("the other caller's prompts/get of b_p: %v, want b's answer from its prompts list fetched anew", out)
		}
		b.failNext(1)
		postAs(g, "user", "third", "prompts/list", "", time.Time{})
		time.Sleep(time.Second)
		synctest.Wait()
		want := []time.Duration{0, 0, time.Second, time.Second, time.Second, 2 * time.Second}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b's prompts were listed at %v, want %v: two fan-outs, the retry, the other caller's list anew, a third fan-out and its own retry", got, want)
		}
	})
}

// A list of one kind is retried apart from another's: an upstream left out of a prompts list is
// retried with prompts/list, and its answer to a tools list neither ends that retry nor makes the
// caller's failed prompts list stale, so a prompts/get still resolves from it.
func TestAListIsRetriedForItsOwnKind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}, prompts: []string{"p"}}, status: http.StatusBadGateway, method: "prompts/list", fails: 1 << 30}
		g, _, end := retryGateway(t, b)
		defer end()
		post(g, "prompts/list", "", time.Time{}) // b left out of the prompts list
		time.Sleep(500 * time.Millisecond)
		if _, out := post(g, "tools/list", "", time.Time{}); !slices.Equal(listed(t, Tools, out), []string{"a_x", "b_y"}) {
			t.Fatalf("tools %v, want b's too: only its prompts fail", listed(t, Tools, out))
		}
		time.Sleep(9500 * time.Millisecond)
		synctest.Wait()
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b's prompts were listed at %v, want %v: the retries go on though b answered its tools", got, want)
		}
		b.failNext(0) // b could answer prompts now, but its failed prompts list is not stale: only tools answered
		if _, out := post(g, "prompts/get", `"name":"b_p"`, time.Time{}); rpcErrorCode(out) != -32602 {
			t.Errorf("a prompts/get of b_p before its own retry answers: %v, want -32602 from the failed prompts list", out)
		}
	})
}

// Every listKey the gateway writes names its kind: written positionally, a key without one does not
// compile, so no list is cached under a key its kind's catalogue never reads (#965 on S2's kinds).
func TestEveryListKeyNamesItsKind(t *testing.T) {
	fset := token.NewFileSet()
	for _, path := range gosource.Package(t, ".") {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || len(lit.Elts) == 0 {
				return true
			}
			if id, isIdent := lit.Type.(*ast.Ident); !isIdent || id.Name != "listKey" {
				return true
			}
			for _, e := range lit.Elts {
				if _, keyed := e.(*ast.KeyValueExpr); keyed {
					t.Errorf("%s: a keyed listKey literal, which can leave its kind out; write it positionally", fset.Position(lit.Pos()))
					return true
				}
			}
			return true
		})
	}
}

// After an upstream answers, a caller that finds it out again starts a new retry loop, and the old
// loop, still waiting, ends: the upstream is still listed once per backoff step.
func TestAnUpstreamThatFlapsHasOneRetryLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 1}
		g, _, end := retryGateway(t, b)
		defer end()
		postAs(g, "user", "first", "tools/list", "", time.Time{}) // left out: a loop, retrying at 1s
		time.Sleep(500 * time.Millisecond)
		postAs(g, "user", "second", "tools/list", "", time.Time{}) // answered
		b.failNext(1 << 30)
		time.Sleep(100 * time.Millisecond)
		postAs(g, "user", "third", "tools/list", "", time.Time{}) // left out again: a new loop
		time.Sleep(9400 * time.Millisecond)
		synctest.Wait()
		want := []time.Duration{0, 500 * time.Millisecond, 600 * time.Millisecond, 1600 * time.Millisecond, 3600 * time.Millisecond, 7600 * time.Millisecond}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b was listed at %v, want %v: the new loop's retries only", got, want)
		}
	})
}

// An upstream left out again after its retries stopped is retried again.
func TestAnUpstreamLeftOutAgainAfterItsRetriesStoppedIsRetriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b"}, status: http.StatusBadGateway, fails: 1 << 30}
		g, _, end := retryGateway(t, b)
		defer end()
		postAs(g, "user", "first", "tools/list", "", time.Time{})
		time.Sleep(2 * time.Minute) // the retries stopped a minute after
		synctest.Wait()
		before := len(b.listedAt())
		postAs(g, "user", "second", "tools/list", "", time.Time{})
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		got := b.listedAt()[before:]
		if want := []time.Duration{2 * time.Minute, 2*time.Minute + time.Second}; !slices.Equal(got, want) {
			t.Errorf("b was listed at %v once left out again, want %v", got, want)
		}
	})
}

// Without RetryFirst and RetryMax, retries come 1s after (admission's Retry-After, §15), then twice
// as long each time up to 30s.
func TestRetriesDefaultToOneSecondDoublingUpToThirty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b"}, status: http.StatusBadGateway, fails: 1 << 30}
		g, _, end := retryGateway(t, b)
		defer end()
		c := g.c
		c.RetryFirst, c.RetryMax, c.CacheFor = 0, 0, 2*time.Minute
		g = New(c)
		post(g, "tools/list", "", time.Time{})
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second, 31 * time.Second, 61 * time.Second, 91 * time.Second}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b was listed at %v, want %v", got, want)
		}
	})
}

// The retries stop when no caller has found the upstream out for CacheFor, when the caller they list
// for has a token now refused, for its age or as revoked, and when the gateway's lifetime ends.
func TestRetriesStop(t *testing.T) {
	for _, c := range []struct {
		name   string
		exp    time.Duration // the caller's token, from the start; 0 for none
		leeway time.Duration // how long that token is accepted past exp
		revoke time.Duration // the caller's revocation, from the start; 0 for none
		end    time.Duration // the lifetime's end, from the start; 0 for none
		want   []time.Duration
	}{
		{"no caller found it out for CacheFor", 0, 0, 0, 0, []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 11 * time.Second, 15 * time.Second,
			19 * time.Second, 23 * time.Second, 27 * time.Second, 31 * time.Second, 35 * time.Second, 39 * time.Second, 43 * time.Second, 47 * time.Second,
			51 * time.Second, 55 * time.Second, 59 * time.Second}},
		{"its caller's token expired", 2 * time.Second, 0, 0, 0, []time.Duration{0, 1 * time.Second}},
		{"its caller's token expired and is refused later", 2 * time.Second, 4 * time.Second, 0, 0, []time.Duration{0, 1 * time.Second, 3 * time.Second}},
		{"its caller was revoked", 0, 0, 2 * time.Second, 0, []time.Duration{0, 1 * time.Second}},
		{"the gateway's lifetime ended", 0, 0, 0, 2 * time.Second, []time.Duration{0, 1 * time.Second}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &recovering{up: &fakeUpstream{name: "b"}, status: http.StatusBadGateway, fails: 1 << 30}
				g, _, end := retryGateway(t, b)
				defer end()
				if c.revoke > 0 { // as a deny list cuts the caller's subject off
					cut := time.Now().Add(c.revoke)
					g.c.Revoked = func(id resource.Identity) bool { return id.Subject == "tid:oid" && !time.Now().Before(cut) }
				}
				id := resource.Identity{Subject: "tid:oid", PrincipalType: "user"}
				if c.exp > 0 {
					id.ExpiresAt = time.Now().Add(c.exp)
					id.RefusedFrom = id.ExpiresAt.Add(c.leeway)
				}
				postID(g, id, "tools/list", "")
				if c.end > 0 {
					time.Sleep(c.end)
					end()
				}
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if got := b.listedAt(); !slices.Equal(got, c.want) {
					t.Errorf("b was listed at %v, want %v", got, c.want)
				}
			})
		})
	}
}

// The retries follow the newest caller that found the upstream out: its time restarts the CacheFor
// they run for, and its token, not an older caller's, decides whether they may still act.
func TestRetriesFollowTheNewestCallerThatFoundTheUpstreamOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b"}, status: http.StatusBadGateway, fails: 1 << 30}
		g, _, end := retryGateway(t, b)
		defer end()
		postAs(g, "user", "first", "tools/list", "", time.Now().Add(20*time.Second))
		time.Sleep(10 * time.Second)
		postAs(g, "user", "second", "tools/list", "", time.Time{}) // while the first's retries run
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		// The loop goes on past the first token's end, at 20s, and until a minute after the second
		// caller found b out, at 10s: its retry at 71s is not made.
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second, 10 * time.Second}
		for at := 11 * time.Second; at < 70*time.Second; at += 4 * time.Second {
			want = append(want, at)
		}
		if got := b.listedAt(); !slices.Equal(got, want) {
			t.Errorf("b was listed at %v, want %v", got, want)
		}
	})
}

// A call is not bounded by the list timeout (§5: lists have their own short timeout): a tool slower
// than ListTimeout is answered.
func TestACallOutlastsTheListTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &fakeUpstream{name: "b", tools: []string{"y"}}
		slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Mcp-Method") == "tools/call" {
				select {
				case <-time.After(3 * time.Second):
				case <-r.Context().Done(): // as a relay fails a request whose context has ended
					http.Error(w, "cancelled", http.StatusBadGateway)
					return
				}
			}
			b.ServeHTTP(w, r)
		})
		g, _ := newGateway(t, time.Now)
		setUpstreams(g, Upstream{Name: "b", Handler: slow})
		g.c.ListTimeout = time.Second
		if res := callResult(g, "tid:oid", "b_y", time.Time{}); res == nil || callText(res) != "b:y:" {
			t.Errorf("a call slower than the list timeout: %v, want b's answer", res)
		}
	})
}

// rpcErrorCode is a JSON-RPC answer's error code, 0 for none.
func rpcErrorCode(out map[string]any) float64 {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

// callText is the text of a call result's first content item.
func callText(res map[string]any) string {
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		return ""
	}
	item, _ := content[0].(map[string]any)
	s, _ := item["text"].(string)
	return s
}

// Listed is told each list an upstream answered, by a client's list or a background retry, with its
// names as the upstream gives them, and never of a list that failed (§24 point 6 as amended).
func TestListedIsToldEachListAnUpstreamAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y", "z"}}, status: http.StatusBadGateway, fails: 1}
		g, _, end := retryGateway(t, b)
		defer end()
		var mu sync.Mutex
		var heard []string
		g.c.Listed = func(k *Kind, upstream string, names []string) {
			mu.Lock()
			defer mu.Unlock()
			heard = append(heard, k.Noun+" "+upstream+": "+strings.Join(names, ","))
		}
		seen := func() []string {
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			return slices.Sorted(slices.Values(heard))
		}
		postAs(g, "user", "alice", "tools/list", "", time.Time{}) // a answers; b fails, and is retried 1 s on
		if got := seen(); !slices.Equal(got, []string{"tool a: x"}) {
			t.Fatalf("after the client's list: %q, want a's tools only", got)
		}
		time.Sleep(time.Second)
		if got := seen(); !slices.Equal(got, []string{"tool a: x", "tool b: y,z"}) {
			t.Fatalf("after the retry: %q, want b's tools too", got)
		}
	})
}
