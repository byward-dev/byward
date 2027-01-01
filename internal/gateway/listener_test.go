package gateway

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/testutil/memstore"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// listening reports whether a GET listener runs in any of upstream's sessions at g.
func listening(g *Gateway, upstream string) bool {
	st := g.states[upstream]
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, s := range st.sessions {
		if s.listener != nil {
			return true
		}
	}
	return false
}

// getState is what l saw of GETs: the streams opened, all GETs, and the streams open now.
func getState(l *fakelegacy.Upstream) (gets []string, tries, open int) {
	l.Lock()
	defer l.Unlock()
	return slices.Clone(l.Gets), l.Tries, l.Open
}

// heardWithin is the next change of ch, failing the test after 5 s without one.
func heardWithin(t *testing.T, ch <-chan ListChange) ListChange {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no change heard")
		return ListChange{}
	}
}

// ADR-0036 §3, §10: the core holds a GET listener in each caller's session with a legacy upstream, as
// byward's own request with the caller's identity. A list_changed the upstream sends on it reaches
// that caller's streams on this replica and the store, never another caller's; any other notification
// on it is passed over, and a request answered (TestARequestTheUpstreamSendsOnTheGetStreamIsAnswered). A session of a client that elicits, which parked calls key apart (#976), is
// listened in as well.
func TestAListChangeALegacyUpstreamSendsReachesItsCallersStreamsOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit []func(*http.Request)
	}{
		{"a client that cannot elicit", nil},
		{"a client that elicits", []func(*http.Request){elicits(`{}`)}},
		{"a client that elicits in form and url", []func(*http.Request){elicits(`{"form":{},"url":{}}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) { aListChangeReachesItsCallersStreamsOnly(t, tc.edit) })
	}
}

func aListChangeReachesItsCallersStreamsOnly(t *testing.T, edit []func(*http.Request)) {
	l := &fakelegacy.Upstream{Notices: make(chan string), Own: Own}
	events := memstore.New()
	clock := fakeclock.New(time.Now())
	parks := withParks(t, clock)
	g := legacyUpGateway(t, clock, l, func(c *Config) {
		parks(c)
		c.Resource, c.Changes, c.Events, c.Replica = "g", NewHub(), events, "r1"
	})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	alice, cancel := g.c.Changes.Subscribe("g", "user\x00u1")
	defer cancel()
	bob, cancel2 := g.c.Changes.Subscribe("g", "user\x00u2")
	defer cancel2()
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{}, edit...)
	waitFor(t, func() bool { gets, _, _ := getState(l); return len(gets) == 1 })
	if gets, _, _ := getState(l); gets[0] != "s1/u1 own=true" {
		t.Errorf("GET %s, want byward's own in u1's session s1", gets[0])
	}
	for _, msg := range []string{
		`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}`,
		`{"jsonrpc":"2.0","id":"up-1","method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/widgets/list_changed"}`,
		notice("prompts"),
		notice("tools"),
	} {
		l.Notices <- msg
	}
	for _, kind := range []string{"prompts", "tools"} {
		if got, want := heardWithin(t, alice), (ListChange{Resource: "g", Caller: "user\x00u1", Upstream: "l", Kind: kind}); got != want {
			t.Errorf("u1 heard %+v, want %+v", got, want)
		}
	}
	if got := received(bob); len(got) != 0 {
		t.Errorf("u2 heard %v, want nothing", got)
	}
	var es []store.Event
	var err error
	waitFor(t, func() bool {
		es, _, err = events.EventsSince(context.Background(), 0, 10)
		return err != nil || len(es) >= 2
	}) // published after the hub
	if err != nil || len(es) != 2 || es[0].Caller != "user\x00u1" || es[1].Caller != "user\x00u1" || es[0].Kind != "prompts" || es[1].Kind != "tools" {
		t.Errorf("events %+v (%v), want u1's prompts and tools", es, err)
	}
}

// A request the upstream sends on a session's GET stream is answered in the session, so it never
// waits for its own timeout (#1089): a ping with its empty result, an elicitation/create with -32602
// even in a session that declared elicitation, as no call waits on that stream to route it to, and any
// other request with -32601. Each refusal is told to AskRefused with the caller's identity and a
// method of the spec's, and logged at WARN with that method; the request's params reach no log line. Each answer travels on the GET's
// stream slot (WithinCall), so none needs an in-flight slot parked calls may hold.
func TestARequestTheUpstreamSendsOnTheGetStreamIsAnswered(t *testing.T) {
	const secret = "the-elicitation-message-and-schema"
	for _, c := range []struct {
		name, method string
		edit         []func(*http.Request)
		want         string
		recorded     []string
		warned       []string // the method of each WARN that it was refused on the GET stream
	}{
		{"ping", "ping", nil, `"result":{}`, nil, nil},
		{"elicitation, the session elicits", "elicitation/create", []func(*http.Request){elicits(`{}`)},
			`"code":-32602,"message":"Invalid params: an elicitation is answered only within the call it belongs to"`, []string{"u1 l elicitation/create no_call"}, []string{"elicitation/create"}},
		{"elicitation, the session does not", "elicitation/create", nil,
			`"code":-32602,"message":"Invalid params: an elicitation is answered only within the call it belongs to"`, []string{"u1 l elicitation/create no_call"}, []string{"elicitation/create"}},
		{"sampling", "sampling/createMessage", nil, `"code":-32601`, []string{"u1 l sampling/createMessage unsupported"}, []string{"sampling/createMessage"}},
		{"unknown", "x/" + secret, nil, `"code":-32601`, []string{"u1 l  unsupported"}, []string{""}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{Notices: make(chan string), WithinCall: WithinCall}
			var logs logsink.Buffer
			var mu sync.Mutex
			var recorded []string
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(cfg *Config) {
				cfg.Changes, cfg.Log = NewHub(), slog.New(slog.NewJSONHandler(&logs, nil))
				cfg.AskRefused = func(r *http.Request, u, method, reason string) {
					id, _ := resource.IdentityFrom(r.Context())
					mu.Lock()
					recorded = append(recorded, id.Subject+" "+u+" "+method+" "+reason)
					mu.Unlock()
				}
			})
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{}, c.edit...)
			waitFor(t, func() bool { gets, _, _ := getState(l); return len(gets) == 1 })
			l.Notices <- `{"jsonrpc":"2.0","id":"get-1","method":"` + c.method + `","params":{"message":"` + secret + `","requestedSchema":{"title":"` + secret + `"}}}`
			var got string
			waitFor(t, func() bool {
				l.Lock()
				defer l.Unlock()
				for _, a := range l.Answers {
					if strings.Contains(a, `"id":"get-1"`) {
						got = a
					}
				}
				return got != ""
			})
			if !strings.Contains(got, c.want) {
				t.Errorf("the upstream got %s for its request, want %s", got, c.want)
			}
			outside := l.SentOutside()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(recorded, c.recorded) {
				t.Errorf("refusals told %q, want %q", recorded, c.recorded)
			}
			if outside != 0 {
				t.Errorf("%d answers outside a slot held, want none", outside)
			}
			if strings.Contains(logs.String(), secret) {
				t.Errorf("the request's params reached the log: %s", logs.String())
			}
			var warned []string
			for _, r := range logsink.Records[struct{ Msg, Method string }](t, logs.String()) {
				if r.Msg == "gateway upstream's request on its GET stream refused: no call waits on that stream" {
					warned = append(warned, r.Method)
				}
			}
			if !slices.Equal(warned, c.warned) {
				t.Errorf("warned of refusals on the GET stream for methods %q, want %q", warned, c.warned)
			}
		})
	}
}

// ADR-0036 §14 as amended 2026-12-18: a stdio upstream's session gets no GET listener, since its GET
// would lease the process as a stream, which the process caps could not evict while the session
// lasts; an HTTP legacy upstream's session gets one. The decision is made in the request, so the
// stdio row needs no wait.
func TestOnlyAnHTTPLegacyUpstreamsSessionGetsAListener(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		listens   bool
	}{
		{"HTTP", "https://l.example/mcp", true},
		{"stdio", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Changes, c.Upstreams[0].URL = NewHub(), tc.url })
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
			if tc.listens {
				waitFor(t, func() bool { _, tries, _ := getState(l); return tries >= 1 })
				return
			}
			if _, tries, _ := getState(l); tries != 0 || listening(g, "l") {
				t.Errorf("%d GETs, listening %v: want none for a stdio upstream", tries, listening(g, "l"))
			}
		})
	}
}

// An upstream that answers a session's GET with 405 (2025-11-25: it offers no GET stream) or 404 (it
// has no GET route) is not asked again in that session, however many requests the session serves.
func TestAnUpstreamWithoutAGetStreamIsAskedOnce(t *testing.T) {
	for _, c := range []struct {
		name  string
		noGet int // the fake's GET status; 0 for its 405
	}{
		{"405", 0},
		{"404", http.StatusNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{NoGet: c.noGet}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Changes, c.RetryFirst = NewHub(), time.Millisecond })
			postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
			waitFor(t, func() bool { _, tries, _ := getState(l); return tries >= 1 })
			waitFor(t, func() bool { return !listening(g, "l") }) // so a later request would start it again
			for range 2 {
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
			}
			time.Sleep(50 * time.Millisecond)
			if _, tries, _ := getState(l); tries != 1 {
				t.Errorf("%d GETs, want 1", tries)
			}
		})
	}
}

// refusedByByward is l whose first n GETs' answers are marked as byward's own, as the relay marks the
// 405 it makes of an upstream's 401 or 403, or of a refused token exchange (relay.Answer).
func refusedByByward(l *fakelegacy.Upstream, n int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, tries, _ := getState(l); r.Method == http.MethodGet && tries < n {
			answer.MarkProxyAnswer(r.Context(), answer.FailedRefused)
		}
		l.ServeHTTP(w, r)
	})
}

// A 405 byward itself writes to a session's GET says nothing of whether the upstream offers a GET
// stream: the listener asks again, and a later list change is heard (#1238).
func TestAListenerWhoseGetBywardRefusedOnceHearsALaterChange(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string), Script: []int{http.StatusMethodNotAllowed, http.StatusOK}}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), refusedByByward(l, 1), func(c *Config) {
		c.Resource, c.Changes, c.RetryFirst = "g", NewHub(), time.Millisecond
	})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	changes, cancel := g.c.Changes.Subscribe("g", "user\x00u1")
	defer cancel()
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
	l.Notices <- notice("tools")
	if got, want := heardWithin(t, changes), (ListChange{Resource: "g", Caller: "user\x00u1", Upstream: "l", Kind: "tools"}); got != want {
		t.Errorf("heard %+v, want %+v", got, want)
	}
}

// A listener whose GET fails asks again after a backoff from RetryFirst, doubling up to RetryMax; one
// whose GET another replica holds (409) asks again each RetryMax. One byward refuses is a failed one: each
// may cost a token exchange.
func TestAListenerBacksOffBetweenFailedGets(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		byward int // how many of the GETs byward answers itself
		want   int // GETs within 12.5 s, RetryFirst 1 s and RetryMax 4 s
	}{
		{"failed: at 0, 1, 3, 7 and 11 s", http.StatusInternalServerError, 0, 5},
		{"refused by byward: at 0, 1, 3, 7 and 11 s", http.StatusMethodNotAllowed, 100, 5},
		{"refused by byward twice, then by the upstream: at 0, 1 and 3 s", http.StatusMethodNotAllowed, 2, 3},
		{"held elsewhere: at 0, 4, 8 and 12 s", http.StatusConflict, 0, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{NoGet: c.status}
				g := legacyUpGateway(t, fakeclock.New(time.Now()), refusedByByward(l, c.byward), func(cf *Config) {
					cf.Now, cf.SessionIdle, cf.Changes, cf.RetryFirst, cf.RetryMax = time.Now, time.Hour, NewHub(), time.Second, 4*time.Second
				})
				defer func() { _ = g.Close(context.Background()) }()
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
				time.Sleep(12500 * time.Millisecond)
				synctest.Wait()
				if _, tries, _ := getState(l); tries != c.want {
					t.Errorf("%d GETs, want %d", tries, c.want)
				}
			})
		})
	}
}

// A GET that held for RetryMax was no failure in a row: after it ends, the listener asks again after
// RetryFirst, however long the backoff had grown before it.
func TestAListenerAsksSoonAgainAfterAGetThatHeldLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string), Script: []int{500, 500, http.StatusOK}, NoGet: 500}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Now, c.SessionIdle, c.Changes, c.RetryFirst, c.RetryMax = time.Now, time.Hour, NewHub(), time.Second, 4*time.Second
		})
		defer func() { _ = g.Close(context.Background()) }()
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{}) // GETs at 0 and 1 s fail; the one at 3 s holds
		time.Sleep(10 * time.Second)
		synctest.Wait()
		l.Notices <- "" // ends it at 10 s, after 7 s
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		if _, tries, _ := getState(l); tries != 4 {
			t.Errorf("%d GETs by 11.5 s, want the 4th 1 s after the held one ended", tries)
		}
	})
}

// A listener whose own GET ended at a check asks again at once; an upstream that has not freed that
// GET yet refuses the new one with 409 (as the go-sdk does until it sees the request end), which is
// asked again after RetryFirst and not counted as another replica's. A second 409 in a row is another
// replica's GET, and is counted.
func TestAListenersOwnGetNotFreedYetIsNotTakenForAnotherReplicas(t *testing.T) {
	for _, c := range []struct {
		name               string
		release            time.Duration
		script             []int
		noGet              int
		streams, open, hit int
	}{
		{"freed late", 10 * time.Millisecond, nil, 0, 2, 1, 0},
		{"held elsewhere", 0, []int{http.StatusOK}, http.StatusConflict, 1, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{Notices: make(chan string), Release: c.release, Script: c.script, NoGet: c.noGet}
				contended := 0
				g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(cf *Config) {
					cf.Now, cf.SessionIdle, cf.Changes, cf.RetryFirst, cf.RetryMax = time.Now, time.Minute, NewHub(), time.Second, 30*time.Second
					cf.Contended = func(string) { contended++ }
				})
				defer func() { _ = g.Close(context.Background()) }()
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
				time.Sleep(50 * time.Second)
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{}) // in use: the check at 60 s goes on
				time.Sleep(12 * time.Second)                                       // the check at 60 s, then RetryFirst
				synctest.Wait()
				if gets, tries, open := getState(l); len(gets) != c.streams || open != c.open || tries != 3 || contended != c.hit {
					t.Errorf("%d GETs (%d streams, %d open), %d counted as contended; want 3 GETs (%d streams, %d open), %d counted", tries, len(gets), open, contended, c.streams, c.open, c.hit)
				}
			})
		})
	}
}

// A listener ends with its session: at Close, and once the session is idle, which ends it with a
// DELETE. It also ends once its caller's token has expired, which leaves the session for its next
// request, whose newer token starts it again.
func TestAListenerEndsWithItsSessionOrItsCallersToken(t *testing.T) {
	for _, c := range []struct {
		name    string
		exp     time.Duration // of u1's first token, 0 for none
		after   time.Duration
		deleted bool
	}{
		{"idle", 0, 61 * time.Second, true},
		{"expired", 30 * time.Second, 31 * time.Second, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{Notices: make(chan string)}
				g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(cf *Config) {
					cf.Now, cf.SessionIdle, cf.Changes = time.Now, time.Minute, NewHub()
				})
				defer func() { _ = g.Close(context.Background()) }()
				var exp time.Time
				if c.exp > 0 {
					exp = time.Now().Add(c.exp)
				}
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, exp)
				synctest.Wait()
				if _, _, open := getState(l); open != 1 {
					t.Fatalf("%d GET streams open, want 1", open)
				}
				time.Sleep(c.after)
				synctest.Wait()
				_, deletes, _ := l.Record()
				if _, _, open := getState(l); open != 0 || len(deletes) > 0 != c.deleted {
					t.Errorf("%d GET streams open, DELETEs %v; want none open, deleted %v", open, deletes, c.deleted)
				}
				if c.deleted {
					return
				}
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Now().Add(time.Hour))
				synctest.Wait()
				if gets, _, open := getState(l); open != 1 || len(gets) != 2 {
					t.Errorf("after a request with a new token: %d open of %v, want the listener again", open, gets)
				}
			})
		})
	}
}

// A listener outlives its caller's token's expiry until new requests with the token are refused, and ends
// then.
func TestAListenerEndsWhenItsCallersTokenIsRefusedNotAtItsExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(cf *Config) {
			cf.Now, cf.SessionIdle, cf.Changes = time.Now, time.Minute, NewHub()
		})
		defer func() { _ = g.Close(context.Background()) }()
		start := time.Now()
		postID(g, resource.Identity{Subject: "u1", PrincipalType: "user", ExpiresAt: start.Add(20 * time.Second), RefusedFrom: start.Add(50 * time.Second)}, "tools/call", `"name":"l_x"`)
		for _, c := range []struct {
			at   time.Duration
			open int
		}{{21 * time.Second, 1}, {49 * time.Second, 1}, {51 * time.Second, 0}} {
			time.Sleep(time.Until(start.Add(c.at)))
			synctest.Wait()
			if _, _, open := getState(l); open != c.open {
				t.Errorf("after %v: %d GET streams open, want %d", c.at, open, c.open)
			}
		}
	})
}

// A listener asks before each GET whether its caller is revoked, as a retry does: once the caller
// is, a GET that ends is not opened again, and the session is left for its next request.
func TestAListenerOpensNoGetForARevokedCaller(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string)}
	var revoked atomic.Bool
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
		c.Changes, c.RetryFirst = NewHub(), time.Millisecond
		c.Revoked = func(resource.Identity) bool { return revoked.Load() }
	})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Time{})
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
	l.Notices <- "" // the upstream ends the GET: the listener opens another
	waitFor(t, func() bool { gets, _, open := getState(l); return len(gets) == 2 && open == 1 })
	revoked.Store(true)
	l.Notices <- ""
	waitFor(t, func() bool { _, _, open := getState(l); return open == 0 })
	time.Sleep(50 * time.Millisecond)
	if gets, _, open := getState(l); len(gets) != 2 || open != 0 {
		t.Errorf("GETs %v, %d open; want none after the revocation", gets, open)
	}
	if _, deletes, _ := l.Record(); len(deletes) != 0 {
		t.Errorf("DELETEs %v, want the session left for its next request", deletes)
	}
}

// A session's listener that ended with one of the caller's sign-ins, revoked here, starts again with the
// next request the upstream answers another of them, not only with the one after (#1310).
func TestAListenerThatEndedWithOneSignInStartsAgainForAnother(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string)}
	var revoked atomic.Bool
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
		c.Changes, c.RetryFirst = NewHub(), time.Millisecond
		c.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.GrantID == "one" }
	})
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	call := func(grant string) {
		postID(g, resource.Identity{PrincipalType: "user", Subject: "u1", GrantID: grant}, "tools/call", `"name":"l_x"`)
	}
	call("one")
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
	revoked.Store(true)
	l.Notices <- "" // the upstream ends the GET, and no other opens: the sign-in is revoked
	waitFor(t, func() bool { _, _, open := getState(l); return open == 0 })
	time.Sleep(20 * time.Millisecond) // the listener is gone by now
	call("two")
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
}

// A sealed session's GET, at a replica that adopted it, stays with the sign-in the upstream answered: a
// request of another of the caller's sign-ins, which the upstream refuses, doesn't take it over (#1310).
func TestARefusedSignInDoesNotTakeOverTheGETOfAnAdoptedSession(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string)}
	var mu sync.Mutex
	var gets []string // the sign-in of each GET
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := resource.IdentityFrom(r.Context())
		if r.Method == http.MethodGet {
			mu.Lock()
			gets = append(gets, id.GrantID)
			mu.Unlock()
		}
		if id.GrantID == "refused" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.ServeHTTP(w, r)
	})
	ring, clock := legacyRing(t), fakeclock.New(time.Now())
	replica := func(c *Config) { c.Changes, c.RetryFirst = NewHub(), time.Millisecond }
	as := func(g http.Handler, grant, sid, body string) *httptest.ResponseRecorder {
		return legacyPostID(g, resource.Identity{PrincipalType: "user", Subject: "u1", GrantID: grant}, sid, body)
	}
	const call = `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x"}}`
	g1 := sealingGateway(t, ring, clock, up, replica)
	sid := as(g1, "one", "", initializeBody).Header().Get(mcpsession.Header)
	if err := g1.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gets = nil
	mu.Unlock()
	g2 := sealingGateway(t, ring, clock, up, replica) // adopts it
	t.Cleanup(func() { _ = g2.Close(context.Background()) })
	as(g2, "one", sid, call)
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 })
	as(g2, "refused", sid, call)
	l.Notices <- "" // the upstream ends the GET: the listener opens another
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(gets) == 2 })
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(gets, []string{"one", "one"}) {
		t.Errorf("GETs as %v, want both as one", gets)
	}
}

// Close ends a session while calls in it are still answered, each of which keeps its sign-in as the
// session's (#1310). Run with -race: the two never touch it at once.
func TestCloseEndsASessionWhoseCallsAreStillAnswered(t *testing.T) {
	for range 100 {
		l := &fakelegacy.Upstream{}
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l)
		call := func() {
			postID(g, resource.Identity{PrincipalType: "user", Subject: "u1", GrantID: "one"}, "tools/call", `"name":"l_x"`)
		}
		call()
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(call)
		}
		if err := g.Close(context.Background()); err != nil {
			t.Error(err)
		}
		wg.Wait()
		if _, deletes, _ := l.Record(); len(deletes) == 0 {
			t.Fatal("no DELETE, want the session ended")
		}
	}
}

// ADR-0036 §3 as amended (P5-2, 2026-12-17), §10: a 2025-11-25 client's session with a 2025-11-25
// upstream, sealed at its initialize, is listened in by the replica that opened it from then on. Each
// replica that adopts it tries too, as the caller; the upstream lets one GET stream be open per
// session and refuses the others with 409, which are counted and asked again each RetryMax, so another
// replica takes over once the holder's GET ends. What the upstream sends on the GET is the caller's
// change; no replica sends the session a DELETE.
func TestEachReplicaHoldingASealedSessionListensInItInTurn(t *testing.T) {
	ring := legacyRing(t)
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Notices: make(chan string), Own: Own}
	events := memstore.New()
	hubs := []*Hub{NewHub(), NewHub()}
	var mu sync.Mutex
	contended := map[string]int{}
	replica := func(i int) func(*Config) {
		return func(c *Config) {
			c.Changes, c.Events, c.Replica = hubs[i], events, []string{"r1", "r2"}[i]
			c.RetryFirst, c.RetryMax = time.Millisecond, 20*time.Millisecond
			c.Contended = func(upstream string) { mu.Lock(); contended[c.Replica+"/"+upstream]++; mu.Unlock() }
		}
	}
	g1, g2 := sealingGateway(t, ring, clock, l, replica(0)), sealingGateway(t, ring, clock, l, replica(1))
	sid := initialized(t, g1, "tid:oid")
	waitFor(t, func() bool { _, _, open := getState(l); return open == 1 }) // g1's, from its initialize
	if got := legacyCall(t, g2, "tid:oid", sid, "l_x"); got != "s1:x" {
		t.Fatalf("a call at g2: %q, want s1:x", got)
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return contended["r2/l"] >= 2 }) // g2 asks again
	mu.Lock()
	if contended["r2/l"] < 2 || contended["r1/l"] != 0 {
		t.Errorf("refused GETs counted %v, want r2's of l only", contended)
	}
	mu.Unlock()
	if gets, _, open := getState(l); open != 1 || !slices.Equal(gets, []string{"s1/tid:oid own=true"}) {
		t.Errorf("GET streams %v, %d open; want g1's alone, byward's own as the caller", gets, open)
	}
	l.Notices <- notice("tools")
	waitFor(t, func() bool { es, _, _ := events.EventsSince(context.Background(), 0, 10); return len(es) == 1 })
	if err := g1.Close(context.Background()); err != nil { // ends g1's GET: g2 takes over
		t.Fatal(err)
	}
	waitFor(t, func() bool { gets, _, open := getState(l); return open == 1 && len(gets) == 2 })
	l.Notices <- notice("prompts")
	var es []store.Event
	waitFor(t, func() bool { es, _, _ = events.EventsSince(context.Background(), 0, 10); return len(es) == 2 })
	for i, e := range es {
		if want := []string{"r1", "r2"}[i]; e.Resource != "g" || e.Caller != "user\x00tid:oid" || e.Upstream != "l" || e.Replica != want {
			t.Errorf("event %+v, want the caller's change of l, from %s", e, want)
		}
	}
	if err := g2.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, deletes, _ := l.Record(); len(deletes) != 0 {
		t.Errorf("DELETEs %v, want none of the sealed session", deletes)
	}
	if _, _, open := getState(l); open != 0 {
		t.Errorf("%d GETs open after Close, want none", open)
	}
}

// Close ends every listener, and returns once they have.
func TestCloseEndsTheListeners(t *testing.T) {
	l := &fakelegacy.Upstream{Notices: make(chan string)}
	g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Changes = NewHub() })
	for _, who := range []string{"u1", "u2"} {
		postAs(g, "user", who, "tools/call", `"name":"l_x"`, time.Time{})
	}
	waitFor(t, func() bool { _, _, open := getState(l); return open == 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, open := getState(l); open != 0 {
		t.Errorf("%d GET streams open after Close, want none", open)
	}
}

var _ http.Handler = (*fakelegacy.Upstream)(nil)

// A session's open GET stream ends at the next keep-alive after its caller's token is revoked, not only at the
// session's idle time, and none is opened after it (#1321). An unrevoked one stays open past many of them.
func TestAnOpenGETEndsOnceItsCallerIsRevoked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		var revoked atomic.Bool
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Now, c.SessionIdle, c.Changes, c.RetryFirst, c.RetryMax = time.Now, 0, NewHub(), time.Second, 30*time.Second // SessionIdle 0: the default, 10 minutes
			c.Revoked = func(resource.Identity) bool { return revoked.Load() }
		})
		defer func() { _ = g.Close(context.Background()) }()
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Now().Add(time.Hour))
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if _, tries, open := getState(l); open != 1 || tries != 1 {
			t.Fatalf("after 5 minutes: %d GET streams open of %d asked for, want the first still open", open, tries)
		}
		revoked.Store(true)
		time.Sleep(16 * time.Second) // one keep-alive is 15 s
		synctest.Wait()
		if _, _, open := getState(l); open != 0 {
			t.Fatal("the GET stream is still open 16 s after the revocation")
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if _, tries, _ := getState(l); tries != 1 {
			t.Errorf("%d GETs asked for, want none after the revocation", tries)
		}
	})
}

// A deny list that can't be read for a moment ends a session's GET stream, as a revocation does, but byward opens
// another once the list says the token still stands, with no request of the caller's (#1321).
func TestAGETEndedByADenyListUnreadableForAMomentIsOpenedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		var stale atomic.Bool
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Now, c.SessionIdle, c.Changes, c.RetryFirst, c.RetryMax = time.Now, 0, NewHub(), time.Second, 30*time.Second
			c.Revoked = func(resource.Identity) bool { return stale.Load() }
		})
		defer func() { _ = g.Close(context.Background()) }()
		call := func() { postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Now().Add(time.Hour)) }
		call()
		time.Sleep(time.Minute)
		stale.Store(true)
		time.Sleep(16 * time.Second) // one keep-alive is 15 s
		synctest.Wait()
		if _, _, open := getState(l); open != 0 {
			t.Fatal("the GET stream is still open 16 s after the deny list could not be read")
		}
		stale.Store(false)
		time.Sleep(31 * time.Second) // it asks again each RetryMax
		synctest.Wait()
		if _, tries, open := getState(l); tries != 2 || open != 1 {
			t.Fatalf("31 s after the deny list could be read again: %d GETs asked for, %d open; want a second one, open", tries, open)
		}
		call()
		time.Sleep(time.Second)
		synctest.Wait()
		if _, tries, open := getState(l); tries != 2 || open != 1 {
			t.Errorf("after the next request: %d GETs asked for, %d open; want the second still open", tries, open)
		}
		time.Sleep(11 * time.Minute)
		synctest.Wait()
		if _, deletes, _ := l.Record(); len(deletes) != 1 {
			t.Errorf("DELETEs %v once the session is idle, want one", deletes)
		}
	})
}

// An open GET stream ends with the token it was opened with, and is opened again with a newer one of its caller's:
// revoking one client of a user leaves the other's changes heard (#1321).
func TestAnOpenGETWhoseTokenIsRevokedIsOpenedAgainWithANewerOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		first, newer := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
		var revoked atomic.Bool
		g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Now, c.SessionIdle, c.Changes = time.Now, 0, NewHub()
			c.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.ExpiresAt.Equal(first) }
		})
		defer func() { _ = g.Close(context.Background()) }()
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, first)
		synctest.Wait()
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, newer)
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, tries, open := getState(l); tries != 1 || open != 1 {
			t.Fatalf("before the revocation: %d GETs asked for, %d open; want the first still open", tries, open)
		}
		revoked.Store(true)
		time.Sleep(16 * time.Second)
		synctest.Wait()
		if _, tries, open := getState(l); tries != 2 || open != 1 {
			t.Errorf("after it: %d GETs asked for, %d open; want one more", tries, open)
		}
	})
}

// A session whose caller's token ended, by revocation or expiry, still gets its DELETE once it is idle, though no
// request follows; one that a newer token uses meanwhile is listened in again at once, and kept (#1321).
func TestASessionWhoseCallersTokenEndedIsStillEndedOnceIdle(t *testing.T) {
	for _, c := range []struct {
		name  string
		exp   time.Duration // of the first token
		again bool          // a request with a newer token follows
	}{{"revoked", time.Hour, false}, {"expired", time.Minute, false}, {"revoked, then a newer token", time.Hour, true}, {"expired, then a newer token", time.Minute, true}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &fakelegacy.Upstream{Notices: make(chan string)}
				first := time.Now().Add(c.exp)
				var revoked atomic.Bool
				g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(cf *Config) {
					cf.Now, cf.SessionIdle, cf.Changes = time.Now, 0, NewHub() // 0: the default, 10 minutes
					cf.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.ExpiresAt.Equal(first) }
				})
				defer func() { _ = g.Close(context.Background()) }()
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, first)
				synctest.Wait() // its GET is open
				revoked.Store(c.exp == time.Hour)
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if _, _, open := getState(l); open != 0 {
					t.Fatalf("%d GET streams open after the token ended, want none", open)
				}
				if c.again {
					postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Now().Add(24*time.Hour))
					synctest.Wait()
					if _, _, open := getState(l); open != 1 {
						t.Fatalf("%d GET streams open after a request with a newer token, want one", open)
					}
				}
				time.Sleep(8*time.Minute + time.Second) // 10 minutes after the first request
				synctest.Wait()
				if _, tries, _ := getState(l); c.again && tries != 2 {
					t.Errorf("%d GETs asked for, want the first token's and the newer one's, and none of the listener that waited", tries)
				}
				if _, deletes, _ := l.Record(); len(deletes) == 0 != c.again {
					t.Errorf("DELETEs %v once the first request is 10 minutes old; want one: %v", deletes, !c.again)
				}
				time.Sleep(3 * time.Minute)
				synctest.Wait()
				if _, deletes, _ := l.Record(); len(deletes) != 1 {
					t.Errorf("DELETEs %v once every request is over 10 minutes old, want one", deletes)
				}
			})
		})
	}
}

// A request with a newer token that arrives as the listener finds its token revoked is not missed: the listener goes
// on with it, and the session is ended once idle (#1321).
func TestARequestThatArrivesAsItsCallersOlderTokenEndsIsListenedFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		first := time.Now().Add(time.Hour)
		var g *Gateway
		var revoked atomic.Bool
		var asked atomic.Int64
		g = legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) {
			c.Now, c.SessionIdle, c.Changes = time.Now, 0, NewHub()
			c.Revoked = func(id resource.Identity) bool {
				if !revoked.Load() || !id.ExpiresAt.Equal(first) {
					return false
				}
				if asked.Add(1) == 2 { // the open GET's check asked first, now the listener's own
					postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, time.Now().Add(24*time.Hour))
				}
				return true
			}
		})
		defer func() { _ = g.Close(context.Background()) }()
		postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, first)
		synctest.Wait() // its GET is open
		revoked.Store(true)
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, tries, open := getState(l); asked.Load() < 2 || tries != 2 || open != 1 {
			t.Fatalf("the older token was asked about %d times; %d GETs asked for, %d open; want at least 2, then a second GET, open", asked.Load(), tries, open)
		}
		time.Sleep(11 * time.Minute)
		synctest.Wait()
		if _, deletes, _ := l.Record(); len(deletes) != 1 {
			t.Errorf("DELETEs %v once the session is idle, want one", deletes)
		}
	})
}

// A session whose sign-in ended, so its listener only waits, is listened in again with the next of the caller's
// sign-ins the upstream answers, in one GET; one it refuses opens none (#1310, #1321).
func TestAWaitingListenerGoesOnOnlyWithASignInTheUpstreamAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Notices: make(chan string)}
		var mu sync.Mutex
		var gets []string // the sign-in of each GET
		g := legacyUpGateway(t, fakeclock.New(time.Now()), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := resource.IdentityFrom(r.Context())
			if r.Method == http.MethodGet {
				mu.Lock()
				gets = append(gets, id.GrantID)
				mu.Unlock()
			}
			if id.GrantID == "refused" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			l.ServeHTTP(w, r)
		}), func(c *Config) { c.Now, c.SessionIdle, c.Changes = time.Now, 0, NewHub() })
		defer func() { _ = g.Close(context.Background()) }()
		first := time.Now().Add(time.Minute)
		for _, step := range []struct {
			grant string
			exp   time.Time
			wait  time.Duration
			gets  []string
			open  int
		}{
			{"one", first, 0, []string{"one"}, 1},
			{"", first, 2 * time.Minute, []string{"one"}, 0}, // no request: one's token expires, and the listener waits
			{"refused", first.Add(time.Hour), time.Minute, []string{"one"}, 0},
			{"two", first.Add(time.Hour), time.Minute, []string{"one", "two"}, 1},
		} {
			if step.grant != "" {
				postID(g, resource.Identity{PrincipalType: "user", Subject: "u1", GrantID: step.grant, ExpiresAt: step.exp}, "tools/call", `"name":"l_x"`)
			}
			time.Sleep(step.wait)
			synctest.Wait()
			mu.Lock()
			got := slices.Clone(gets)
			mu.Unlock()
			if _, _, open := getState(l); !slices.Equal(got, step.gets) || open != step.open {
				t.Fatalf("after %q: GETs as %q, %d open; want %q, %d open", step.grant, got, open, step.gets, step.open)
			}
		}
	})
}

// A listener that waited for its session to be idle, and goes on since a request came whose client had given up, is a
// listener like any other: the next request leaves its GET stream open (#1321).
func TestAListenerThatGoesOnIsNotReplacedByTheNextRequest(t *testing.T) {
	met := false // the request that was given up on took the session without starting a listener: select's choice, one time in two
	for range 30 {
		synctest.Test(t, func(t *testing.T) {
			l := &fakelegacy.Upstream{Notices: make(chan string)}
			g := legacyUpGateway(t, fakeclock.New(time.Now()), l, func(c *Config) { c.Now, c.SessionIdle, c.Changes = time.Now, 0, NewHub() })
			defer func() { _ = g.Close(context.Background()) }()
			newer := time.Now().Add(24 * time.Hour)
			call := func(exp time.Time, edit ...func(*http.Request)) {
				postAs(g, "user", "u1", "tools/call", `"name":"l_x"`, exp, edit...)
			}
			gets := func() (tries, open int) {
				synctest.Wait()
				_, tries, open = getState(l)
				return tries, open
			}
			call(time.Now().Add(time.Minute))
			time.Sleep(5 * time.Minute) // its token has expired: the listener waits until the 10th
			givenUp, cancel := context.WithCancel(context.Background())
			cancel()
			call(newer, func(r *http.Request) {
				*r = *r.WithContext(resource.WithIdentity(givenUp, resource.Identity{Subject: "u1", PrincipalType: "user", ExpiresAt: newer}))
			})
			tries, _ := gets()
			met = met || tries == 1
			time.Sleep(6 * time.Minute)
			if tries, open := gets(); tries != 2 || open != 1 {
				t.Fatalf("%d GETs asked for, %d open; want a second one, open", tries, open)
			}
			call(newer)
			time.Sleep(time.Second)
			if tries, open := gets(); tries != 2 || open != 1 {
				t.Errorf("after the next request: %d GETs asked for, %d open; want the second still open", tries, open)
			}
		})
	}
	if !met {
		t.Error("no request that was given up on left the listener waiting: this test showed nothing")
	}
}
