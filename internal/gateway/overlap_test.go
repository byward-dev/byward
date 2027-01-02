package gateway

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// slowGateway is a gateway over a and b, which reads its list only once before has passed since byward asked,
// and answers once after has passed since. plan gives both for its nth list, from 0, and whether that list
// fails. serve has b list tools from now on, described as the upstream as.
func slowGateway(t *testing.T, plan func(n int) (before, after time.Duration, fails bool)) (g *Gateway, serve func(as string, tools ...string), lists *atomic.Int32) {
	t.Helper()
	b := &fakeUpstream{name: "b"} // all but its lists
	type list struct {
		as    string
		tools []string
	}
	var now atomic.Pointer[list]
	now.Store(&list{"b", []string{"v0"}})
	lists = &atomic.Int32{}
	g, _ = newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}}) // one upstream: b, with its own handler, is set next
	setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !bytes.Contains(body, []byte(`"tools/list"`)) {
			b.ServeHTTP(w, r)
			return
		}
		before, after, fails := plan(int(lists.Add(1)) - 1)
		time.Sleep(before)
		if fails {
			w.WriteHeader(http.StatusBadGateway)
		} else {
			l := now.Load()
			(&fakeUpstream{name: l.as, tools: l.tools}).ServeHTTP(w, r)
		}
		time.Sleep(after) // the gateway reads the answer once the handler returns (conn.captured)
	})})
	g.c.Resource, g.c.Changes = "g", NewHub()
	return g, func(as string, tools ...string) { now.Store(&list{as, tools}) }, lists
}

// A caller's fetches of one list overlap in random ways, while the list changes, heard of or not (#1413). What
// the cache then holds is used without asking again only if no answer byward got could be newer; its items are
// those of the answer asked for last; and a client whose last list left the upstream out is told once it is back.
func TestOverlappingFetchesInRandomOrders(t *testing.T) {
	type fetch struct {
		began, read, came int // when, in milliseconds
		fails             bool
		version           int // of the list, when read
	}
	type change struct {
		at    int
		heard bool
	}
	for seed := range uint64(1000) {
		rng := rand.New(rand.NewPCG(1413, seed)) //nolint:gosec // a schedule, not a secret
		fetches, changes := make([]fetch, 2+rng.IntN(4)), make([]change, rng.IntN(4))
		at := rng.Perm(3*len(fetches) + len(changes)) // no two at one time
		for i := range fetches {
			s := at[3*i : 3*i+3]
			slices.Sort(s)
			fetches[i] = fetch{began: s[0], read: s[1], came: s[2], fails: len(changes) > 0 && rng.IntN(4) == 0}
		}
		for i := range changes {
			changes[i] = change{at[3*len(fetches)+i], rng.IntN(2) == 0}
		}
		slices.SortFunc(fetches, func(a, b fetch) int { return cmp.Compare(a.began, b.began) })
		slices.SortFunc(changes, func(a, b change) int { return cmp.Compare(a.at, b.at) })

		newest, heard, items := 0, 0, "none" // the newest version answered, that of the last change heard, and the last good list's
		last := fetches[0]                   // to come
		for i, f := range fetches {
			for _, c := range changes {
				if c.at < f.read {
					fetches[i].version++
				}
			}
			if !f.fails {
				newest, items = max(newest, fetches[i].version), "v"+strconv.Itoa(fetches[i].version)
			}
			if f.came > last.came {
				last = f
			}
		}
		for i, c := range changes {
			if c.heard {
				heard = i + 1
			}
		}

		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, serve, _ := slowGateway(t, func(n int) (before, after time.Duration, fails bool) {
					if n >= len(fetches) {
						return 0, 0, false
					}
					f := fetches[n]
					return time.Duration(f.read-f.began) * time.Millisecond, time.Duration(f.came-f.read) * time.Millisecond, f.fails
				})
				told := subscribeEach(t, g, "alice")["alice"]
				for _, f := range fetches {
					time.AfterFunc(time.Duration(f.began)*time.Millisecond, func() { postAs(g, "user", "alice", "tools/list", "", time.Time{}) })
				}
				for i, c := range changes {
					time.AfterFunc(time.Duration(c.at)*time.Millisecond, func() {
						serve("b", "v"+strconv.Itoa(i+1))
						if c.heard {
							g.lists.expire("user\x00alice", "b", Tools)
						}
					})
				}
				time.Sleep(time.Duration(len(at)) * time.Millisecond)
				synctest.Wait()

				failf := func(format string, args ...any) {
					t.Errorf("%s\nfetches %+v\nchanges %+v", fmt.Sprintf(format, args...), fetches, changes)
				}
				l := g.lists.get(listKey{"user\x00alice", "b", Tools})
				if l == nil {
					t.Fatal("no list is cached")
				}
				holds := "none"
				if len(l.items) == 1 {
					holds = l.items[0].name
				}
				if holds != items {
					failf("the last good list is %s, want %s, asked for last", holds, items)
				}
				if fresh := l.ok && !l.at.IsZero(); fresh && holds != "v"+strconv.Itoa(max(newest, heard)) {
					failf("%s is used without asking again, though version %d was answered and %d heard of", holds, newest, heard)
				} else if !fresh && len(changes) == 0 {
					failf("the list never changed and is fetched anew")
				}
				if got := received(told); len(got) != 0 {
					failf("told %v before the upstream was back", got)
				}
				postAs(g, "user", "bob", "tools/list", "", time.Time{}) // sees b answer
				synctest.Wait()
				want := 0
				if last.fails {
					want = 1
				}
				if got := received(told); len(got) != want {
					failf("once the upstream was back, its client was told %d times, want %d", len(got), want)
				}
			})
		})
	}
}

// An upstream so slow that a caller's fetches always overlap, and whose list differs each time, is listed at
// most once for each call, as with an expired list; once it is quick, its list is cached again (#1413).
func TestFetchesThatAlwaysOverlapCostOneListForEachCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const calls = 20
		g, serve, lists := slowGateway(t, func(n int) (before, after time.Duration, fails bool) {
			if n >= calls-1 { // the first answer serves one call
				return 0, 0, false
			}
			return 15 * time.Millisecond, 20 * time.Millisecond, false
		})
		for i := range calls {
			go callResult(g, "alice", "a_x", time.Time{})
			time.Sleep(10 * time.Millisecond)
			serve("b", "v"+strconv.Itoa(i+1))
		}
		time.Sleep(time.Second)
		n := lists.Load()
		if n > calls || n < calls/2 {
			t.Errorf("%d calls had b listed %d times, want at most once each, and seldom less", calls, n)
		}
		for range 3 {
			callResult(g, "alice", "a_x", time.Time{})
		}
		if more := lists.Load() - n; more != 1 {
			t.Errorf("3 more calls, one after another, had b listed %d times, want once", more)
		}
	})
}

// A client that calls in parallel only has an upstream listed for its first batch, also when the upstream lists
// the same tools in another order, or defines them otherwise, each time: a call needs only their names (#1413).
func TestParallelCallsShareAListWithTheSameNames(t *testing.T) {
	for _, c := range []struct {
		name  string
		serve func(serve func(as string, tools ...string), n int)
	}{
		{"the same each time", func(serve func(string, ...string), _ int) { serve("b", "p", "q") }},
		{"another order each time", func(serve func(string, ...string), n int) { serve("b", []string{"p", "q", "p"}[n%2:n%2+2]...) }},
		{"other definitions each time", func(serve func(string, ...string), n int) { serve("b"+strconv.Itoa(n), "p", "q") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const calls = 10
				g, serve, lists := slowGateway(t, func(n int) (before, after time.Duration, fails bool) {
					return time.Duration(2*(n%calls)+1) * time.Millisecond, time.Second / 2, false
				})
				for batch, want := range []int32{calls, 0, 0} {
					before := lists.Load()
					for range calls {
						go callResult(g, "alice", "a_x", time.Time{})
					}
					for n := range calls { // the nth list is read a millisecond later
						c.serve(serve, n)
						time.Sleep(2 * time.Millisecond)
					}
					time.Sleep(time.Second)
					if got := lists.Load() - before; got != want {
						t.Errorf("batch %d of %d calls had b listed %d times, want %d", batch+1, calls, got, want)
					}
				}
			})
		})
	}
}

// A client whose last list left the upstream out is told once it is back, whoever sees it first: another caller,
// the retry, or a call of its own, and however these overlap. No list is used without asking again once a newer
// one was answered (#1413).
func TestARecoveryReachesAClientWhoeverSeesItFirst(t *testing.T) {
	for seed := range uint64(400) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(1414, seed)) //nolint:gosec // a schedule, not a secret
				var mu sync.Mutex
				pick := func(n int) int {
					mu.Lock()
					defer mu.Unlock()
					return rng.IntN(n)
				}
				within := func(d time.Duration) time.Duration { return time.Duration(pick(int(d))) } // so no two things happen at one time
				var down atomic.Bool
				var failed atomic.Int32
				version, heard := 0, 0
				g, serve, _ := slowGateway(t, func(int) (before, after time.Duration, fails bool) {
					if down.Load() {
						failed.Add(1)
						return within(20 * time.Millisecond), within(20 * time.Millisecond), true
					}
					return within(20 * time.Millisecond), within(20 * time.Millisecond), false
				})
				g.c.RetryFirst, g.c.RetryMax = 30*time.Millisecond+within(time.Millisecond), 60*time.Millisecond
				told := subscribeEach(t, g, "alice")["alice"]
				short := false // alice's last list left b out
				for range 12 {
					do := pick(7)
					time.AfterFunc(within(200*time.Millisecond), func() {
						switch do {
						case 0, 1:
							_, out := postAs(g, "user", "alice", "tools/list", "", time.Time{})
							mu.Lock()
							short = len(listed(t, Tools, out)) == 1
							mu.Unlock()
							received(told)
						case 2:
							callResult(g, "alice", "a_x", time.Time{})
						case 3:
							postAs(g, "user", "bob", "tools/list", "", time.Time{})
						case 4:
							mu.Lock()
							version++
							serve("b", "v"+strconv.Itoa(version))
							if version%2 == 0 {
								heard = version
								g.lists.expire("user\x00alice", "b", Tools)
							}
							mu.Unlock()
						default:
							down.Store(!down.Load())
						}
					})
				}
				time.Sleep(200 * time.Millisecond)
				down.Store(false)
				time.Sleep(within(50 * time.Millisecond))
				if pick(2) == 0 {
					callResult(g, "alice", "a_x", time.Time{})
				}
				time.Sleep(10 * time.Second) // the retry has answered
				mu.Lock()
				defer mu.Unlock()
				n := len(received(told))
				if short && n == 0 {
					t.Error("alice's last list left b out, and her client was not told that b is back")
				}
				if failed.Load() == 0 && n != 0 {
					t.Errorf("b never failed, and alice's client was told %d times that it is back", n)
				}
				if l := g.lists.get(listKey{"user\x00alice", "b", Tools}); l != nil && l.ok && !l.at.IsZero() {
					if v, _ := strconv.Atoi(l.items[0].name[1:]); v < heard {
						t.Errorf("version %d is used without asking again, though version %d was heard of", v, heard)
					}
				}
			})
		})
	}
}

// A call that is the first to see an upstream answer again tells its own caller, whose client still has the list
// without it, once; another caller's call, whose list was complete, tells no one else (#1413).
func TestACallThatSeesARecoveryFirstTellsItsCallerOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &recovering{up: &fakeUpstream{name: "b", tools: []string{"y"}}, status: http.StatusBadGateway, fails: 1}
		g := lateGateway(t, b)
		g.c.Resource, g.c.Changes = "g", NewHub()
		subs := subscribeEach(t, g, "alice", "bob")
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		time.Sleep(g.c.CacheFor) // no retry came in between
		for range 2 {
			callResult(g, "alice", "b_y", time.Time{})
			synctest.Wait()
		}
		heardRecovery(t, "after her calls", "alice", subs["alice"], 1)

		postAs(g, "user", "bob", "tools/list", "", time.Time{}) // complete
		b.failNext(1)
		postAs(g, "user", "alice", "tools/list", "", time.Time{})
		time.Sleep(g.c.CacheFor) // bob's call has b listed again
		callResult(g, "bob", "b_y", time.Time{})
		synctest.Wait()
		heardRecovery(t, "after bob's first call", "alice", subs["alice"], 1)
		heardRecovery(t, "after bob's first call", "bob", subs["bob"], 0)
	})
}
