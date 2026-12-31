package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// overHTTP and overStdio are Config edits: legacyUpGateway's upstream l is an HTTP one, as it is
// without them, or what the gateway takes for a stdio one, which has no URL (§14). No process runs: the
// gateway's own code is what the stdio rows show, and the bridge's is in its own matrix.
func overHTTP(*Config)    {}
func overStdio(c *Config) { c.Upstreams[0].URL = "" }

// A call to a 2025-11-25 upstream ends with the request bound to it, the one that made it or, once
// resumed, the one that answered it, as its client goes away or the proxy shuts down: it is cancelled at
// the upstream, whose handler returns, and its session is free. A call whose client answers
// elicitations runs on a context of its own, tied to its request, as it may park.
func TestACallAtALegacyUpstreamEndsWithItsRequest(t *testing.T) {
	for _, over := range []struct {
		name string
		edit func(*Config)
	}{{"HTTP", overHTTP}, {"stdio", overStdio}} {
		for _, state := range []struct {
			name    string
			ask     string
			mayPark bool
			resumed bool
		}{
			{name: "running", ask: "ping"},
			{name: "running, able to park", ask: "ping", mayPark: true},
			{name: "resumed", ask: "elicitation/create", mayPark: true, resumed: true},
		} {
			for _, ending := range lifecycle.ContextEndings {
				t.Run(over.name+"/"+state.name+"/"+ending.Ending.String(), func(t *testing.T) {
					clock := fakeclock.New(time.Now())
					l := &fakelegacy.Upstream{Ask: state.ask, Stall: true}
					g := legacyUpGateway(t, clock, l, withParks(t, clock), over.edit)
					var edit []func(*http.Request)
					if state.mayPark {
						edit = append(edit, elicits(`{}`))
					}
					params := `"name":"l_x"`
					if state.resumed {
						params = resumeParams(park(t, g, "tid:oid"), "1")
					} else {
						post(g, "tools/list", "", time.Time{}, edit...) // the session opens, and the call is request 3, as a parked one is
					}
					ctx, end := ending.Start(context.Background())
					defer end()
					done := make(chan map[string]any, 1)
					go func() {
						_, out := post(g, "tools/call", params, time.Time{}, append(edit, func(r *http.Request) { *r = *r.WithContext(ctx) })...)
						done <- out
					}()
					waitFor(t, func() bool { return len(l.Answered()) == 1 }) // the call is at its upstream, which works on
					if cancels, _ := l.Cancelled(); len(cancels) != 0 {
						t.Fatalf("cancelled %v before its request ended", cancels)
					}
					end()
					within(t, func() map[string]any { return <-done })
					endedAtUpstream(t, l)
					freed(t, g, clock, l, "s1")
				})
			}
		}
	}
}

// A call that passed its upstream's elicitation on to its 2025-11-25 client, and waits for the answer,
// ends with its request too: it is cancelled at the upstream, and counts in its caller's cap no more.
func TestACallWaitingOnAnElicitationItPassedOnEndsWithItsRequest(t *testing.T) {
	for _, ending := range lifecycle.ContextEndings {
		t.Run(ending.Ending.String(), func(t *testing.T) {
			l := &fakelegacy.Upstream{Ask: "elicitation/create"}
			g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l)
			sid := legacyPost(g, "tid:oid", "", initializeDeclaring(`{"elicitation":{}}`)).Header().Get(mcpsession.Header)
			ctx, end := ending.Start(context.Background())
			defer end()
			call := askedCall(g, "tid:oid", sid, func(r *http.Request) { *r = *r.WithContext(ctx) })
			st := g.c.Upstreams[0].st
			waiting := func(n int) func() bool {
				return func() bool { st.mu.Lock(); defer st.mu.Unlock(); return len(st.parked) == n }
			}
			waitFor(t, waiting(1))
			end()
			select {
			case <-call:
			case <-time.After(10 * time.Second):
				t.Fatal("the call hangs")
			}
			waitFor(t, func() bool { cancels, done := l.Cancelled(); return len(cancels) == 1 && done })
			waitFor(t, waiting(0))
			noneInUse(t, g)
		})
	}
}

// tokenEndings are the ways a caller's token ends while its call goes on.
var tokenEndings = []string{"expired", "revoked"}

// endingToken is an identity whose token ends as how says, a Config edit under which byward knows it,
// and end, which returns at least two seconds after the token ended. Call it in a synctest bubble: the gateway's
// clock is the bubble's, so a timer or a deadline set for the token fires in end, and so does a check at
// each keep-alive. end takes less than the 5 s fakelegacy waits for an answer.
func endingToken(how string) (id resource.Identity, edit func(*Config), end func()) {
	id = resource.Identity{Subject: "tid:oid", PrincipalType: "user", ExpiresAt: time.Now().Add(time.Hour)}
	if how == "expired" {
		id.ExpiresAt = time.Now().Add(2 * time.Second)
	}
	var revoked atomic.Bool
	edit = func(c *Config) {
		c.Now, c.keepAlive = time.Now, 100*time.Millisecond
		c.Revoked = func(of resource.Identity) bool { return revoked.Load() && of.ExpiresAt.Equal(id.ExpiresAt) }
	}
	return id, edit, func() {
		revoked.Store(how == "revoked")
		time.Sleep(4 * time.Second)
	}
}

// A call already at its upstream goes on when its caller's token expires or is revoked, whatever the
// upstream: the token was checked when the call came in (docs/security-posture.md, Known gaps).
func TestACallAtItsUpstreamOutlivesItsCallersToken(t *testing.T) {
	legacy := func() http.Handler { return &fakelegacy.Upstream{} }
	for _, up := range []struct {
		name string
		h    func() http.Handler
		edit func(*Config)
		want string
	}{
		{"2025-11-25", legacy, overHTTP, "s1:x"},
		{"2026-07-28", func() http.Handler { return &fakeUpstream{name: "l", tools: []string{"x"}} }, overHTTP, "l:x"},
		{"stdio", legacy, overStdio, "s1:x"},
	} {
		for _, how := range tokenEndings {
			t.Run(up.name+"/"+how, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					id, token, end := endingToken(how)
					g := legacyUpGateway(t, fakeclock.New(time.Now()), bywardAnswers(up.h(), func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
						if bytes.Contains(body, []byte(`"tools/call"`)) { // at its upstream
							end()
							if err := r.Context().Err(); err != nil {
								t.Errorf("the call ended with its caller's token: %v", err)
							}
						}
						return false
					}), up.edit, token)
					defer func() { _ = g.Close(context.Background()) }()
					if text := answerText(decoded(t, postID(g, id, "tools/call", `"name":"l_x"`))); !strings.HasPrefix(text, up.want) {
						t.Errorf("answered %s, want the upstream's result, %s", text, up.want)
					}
				})
			})
		}
	}
}

// A parked call stays when the token of the request that parked it expires or is revoked: it is not
// cancelled at the upstream, and its caller's next token resumes it. Once resumed, it outlives that
// token too, at the replica holding it and through another.
func TestAParkedCallOutlivesTheTokensOfItsRequests(t *testing.T) {
	for _, where := range []struct {
		name  string
		edit  func(*Config)
		other bool
	}{{"HTTP", overHTTP, false}, {"stdio", overStdio, false}, {"HTTP, through another replica", overHTTP, true}} {
		for _, how := range tokenEndings {
			for _, resumed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/resumed %t", where.name, how, resumed), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						id, token, end := endingToken(how)
						lasting := id
						lasting.ExpiresAt = id.ExpiresAt.Add(time.Hour)
						parkedBy, answeredBy := id, lasting
						l := &fakelegacy.Upstream{Ask: "elicitation/create"}
						if resumed {
							parkedBy, answeredBy = lasting, id
							l.Working = end // the upstream has the answer, and works on
						}
						clock := fakeclock.New(time.Now())
						g, at := replicas(t, clock, l, memory.New(), where.edit, token)
						defer closeSoon(g, at)
						if !where.other {
							at = g
						}
						state := inputRequired(t, decoded(t, postID(g, parkedBy, "tools/call", `"name":"l_x"`, elicits(`{}`))))
						if !resumed {
							end()
						}
						if cancels, _ := l.Cancelled(); len(cancels) != 0 {
							t.Errorf("cancelled %v while parked, want the call left alone", cancels)
						}
						if text := answerText(decoded(t, within(t, func() *httptest.ResponseRecorder {
							return postID(at, answeredBy, "tools/call", resumeParams(state, "1"), elicits(`{}`))
						}))); !strings.Contains(text, `"content":{"n":1}`) {
							t.Errorf("answered %s, want the call's result holding the answer", text)
						}
					})
				})
			}
		}
	}
}

// A call waiting on an elicitation it passed on stays when its caller's token expires or is revoked, and
// ends with the answer its client posts under its next token.
func TestACallWaitingOnAnElicitationItPassedOnOutlivesItsCallersToken(t *testing.T) {
	for _, how := range tokenEndings {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				id, token, end := endingToken(how)
				l := &fakelegacy.Upstream{Ask: "elicitation/create", AskID: "7"} // passed on as l.Nw
				g := sealingGateway(t, legacyRing(t), fakeclock.New(time.Now()), l, token)
				defer func() { _ = g.Close(context.Background()) }()
				sid := legacyPostID(g, id, "", initializeDeclaring(`{"elicitation":{}}`)).Header().Get(mcpsession.Header)
				call := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					call <- legacyPostID(g, id, sid, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l_x","arguments":{}}}`)
				}()
				synctest.Wait() // it waits for its client
				end()
				if cancels, _ := l.Cancelled(); len(cancels) != 0 {
					t.Errorf("cancelled %v, want the call left alone", cancels)
				}
				id.ExpiresAt = id.ExpiresAt.Add(time.Hour)
				if w := legacyPostID(g, id, sid, `{"jsonrpc":"2.0","id":"l.Nw","result":{"action":"accept","content":{"n":1}}}`); w.Code != http.StatusAccepted {
					t.Errorf("the client's answer: %d %s, want 202", w.Code, w.Body)
				}
				events := sseEvents(t, within(t, func() *httptest.ResponseRecorder { return <-call }))
				if text := answerText(events[len(events)-1]); !strings.Contains(text, `"content":{"n":1}`) {
					t.Errorf("answered %s, want the call's result holding the answer", text)
				}
			})
		})
	}
}

// closeSoon closes gs, each within 5 s, so a call that hangs fails its test instead of hanging Close.
func closeSoon(gs ...*Gateway) {
	for _, g := range gs {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = g.Close(ctx)
		cancel()
	}
}

// forAnHour is a request edit: the request ends after an hour, past every bound a relayed call has, and
// ended reports whether it did.
func forAnHour(t *testing.T) (edit func(*http.Request), ended func() bool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	t.Cleanup(cancel)
	return func(r *http.Request) { *r = *r.WithContext(ctx) }, func() bool { return ctx.Err() != nil }
}

// A call resumed through another replica whose upstream then stays silent ends at the replica holding it
// once its relay rows expire, a park time past its round, as the client's replica answers: no request of
// a client's is left to end it.
func TestACallAnsweredAtAnotherReplicaWhoseUpstreamIsSilentEndsWhereItIsHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
		g, at := replicas(t, fakeclock.New(time.Now()), l, memory.New(), realTime)
		defer closeSoon(g, at)
		state := park(t, g, "tid:oid")
		bounded, ended := forAnHour(t)
		if reason := refusedState(served(at, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`), bounded)); reason != StateExpired || ended() {
			t.Errorf("the client's replica answered with reason %q, after an hour %t, want %q before", reason, ended(), StateExpired)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if cancels, done := l.Cancelled(); len(cancels) != 1 || !done {
			t.Errorf("a minute after the client's replica answered: cancelled %v, ended %t, want the call cancelled once and ended", cancels, done)
		}
	})
}

// A call resumed through another replica ends when the replica holding it shuts down, and its client is
// told at once. Close ends the upstream's sessions meanwhile, so the call's cancellation may come after its
// session's end, where the upstream does not take it (#1370).
func TestACallAnsweredAtAnotherReplicaEndsAsTheReplicaHoldingItShutsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
		g, at := replicas(t, fakeclock.New(time.Now()), l, memory.New(), realTime)
		defer closeSoon(at)
		state := park(t, g, "tid:oid")
		bounded, ended := forAnHour(t)
		call := make(chan map[string]any, 1)
		go func() {
			call <- served(at, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`), bounded)
		}()
		time.Sleep(3 * time.Second)
		if len(l.Answered()) != 1 {
			t.Error("the call is not at its upstream yet")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := g.Close(ctx); err != nil {
			t.Errorf("Close: %v", err)
		}
		if cancels, done := l.Cancelled(); len(cancels) > 1 || !done {
			t.Errorf("cancelled %v, ended %t, want the call ended, and cancelled once at most", cancels, done)
		}
		if text := answerText(<-call); !strings.Contains(text, "temporarily unavailable") || ended() {
			t.Errorf("the client's replica answered %s, after an hour %t, want the upstream unavailable before", text, ended())
		}
	})
}

// realTime is a Config edit for a synctest bubble: the gateway's clock is the bubble's, so its deadlines
// and its timers agree, and its replicas poll the relay once a second.
func realTime(c *Config) { c.Now, c.RelayPoll = time.Now, time.Second }

// A 2025-11-25 upstream that answers a call with HTTP 400 or 502, or with 404 outside a session, gives no
// answer, or breaks its answer off has failed: the client is told it is unavailable, not the upstream's
// error. The call is sent once and no other session opens, so a tool that ran does not run again.
func TestACallALegacyUpstreamFailsIsUnavailableAndSentOnce(t *testing.T) {
	for _, c := range []struct {
		name      string
		status    int // 0: it answers nothing; 200: its answer starts, then breaks off
		sessionID bool
	}{
		{"400", http.StatusBadRequest, true},
		{"400 without a session ID", http.StatusBadRequest, false},
		{"404 without a session ID", http.StatusNotFound, false},
		{"502", http.StatusBadGateway, true},
		{"no answer", 0, true},
		{"answer broken off", http.StatusOK, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &fakelegacy.Upstream{}
			var calls, sessions atomic.Int32
			g, ev := legacyUpGatewayEvents(t, fakeclock.New(time.Now()), bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				var m struct {
					ID     json.RawMessage
					Method string
				}
				_ = json.Unmarshal(body, &m)
				reply := func(status int, msg string) bool {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,%s}`, m.ID, msg)
					return true
				}
				if m.Method == "initialize" {
					sessions.Add(1)
				}
				switch {
				case m.Method == "tools/call":
					calls.Add(1)
					switch c.status {
					case http.StatusOK:
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = fmt.Fprint(w, ": working\n\n")
						w.(http.Flusher).Flush()
						panic(http.ErrAbortHandler)
					case 0:
						panic(http.ErrAbortHandler)
					case http.StatusBadGateway: // a proxy's in front of it, not JSON-RPC
						http.Error(w, "upstream unavailable", c.status)
						return true
					}
					return reply(c.status, `"error":{"code":-32602,"message":"the upstream's own"}`)
				case c.sessionID: // l's own session
				case m.Method == "initialize":
					return reply(http.StatusOK, `"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"l","version":"1"}}`)
				case m.Method == "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
					return true
				case m.Method == "tools/list":
					return reply(http.StatusOK, `"result":{"tools":[{"name":"x","inputSchema":{"type":"object"}}]}`)
				}
				return false
			}))
			unavailableIn(t, parkKinds[0], within(t, func() map[string]any { return served(g, "tid:oid", "tools/call", `"name":"l_x"`) }), ev)
			if n := calls.Load(); n != 1 {
				t.Errorf("the upstream got the call %d times, want once", n)
			}
			if n := sessions.Load(); n != 1 {
				t.Errorf("%d sessions opened, want the call's only", n)
			}
		})
	}
}

// A background retry whose upstream never answers ends at ListTimeout, and the next one follows; at the
// end of the gateway's lifetime it ends at once, so Close does not wait for it. One that byward's own cap
// refuses is tried again too.
func TestARetryAtItsUpstreamIsBounded(t *testing.T) {
	const listTimeout = 30 * time.Second
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		want []time.Duration // when the upstream was listed: by the client, then by each retry
	}{
		{"silent", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			[]time.Duration{0, listTimeout + time.Second, 2*listTimeout + 3*time.Second}},
		{"over byward's cap", func(w http.ResponseWriter, r *http.Request) { answer.Busy(w, r, "1") },
			[]time.Duration{0, time.Second, 3 * time.Second}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var mu sync.Mutex
				var listed []time.Duration
				g, _, end := retryGateway(t, &recovering{})
				defer end()
				g.c.ListTimeout = listTimeout
				setUpstreams(g, g.c.Upstreams[0], Upstream{Name: "b", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					listed = append(listed, time.Since(start))
					mu.Unlock()
					c.h(w, r)
				})})
				post(g, "tools/list", "", time.Time{})
				time.Sleep(c.want[len(c.want)-1] - time.Since(start) + time.Millisecond) // the last retry is at its upstream, or was refused
				synctest.Wait()
				mu.Lock()
				got := slices.Clone(listed)
				mu.Unlock()
				if !slices.Equal(got, c.want) {
					t.Errorf("b was listed at %v, want %v", got, c.want)
				}
				end()
				ended := time.Now()
				if err := g.Close(context.Background()); err != nil {
					t.Error(err)
				}
				if waited := time.Since(ended); waited != 0 {
					t.Errorf("Close waited %v for the retry, want it ended with the lifetime", waited)
				}
			})
		})
	}
}

// A 2025-11-25 client's GET stream ends as its client goes away or the proxy shuts down: its
// subscription ends, its client gets nothing more, and only the client's own going is recorded as a
// stream cut off (#533).
func TestAStreamEndsWithItsClientOrAtShutdown(t *testing.T) {
	for _, c := range []struct {
		ending lifecycle.Ending
		cut    logging.CutOff
	}{{lifecycle.ClientGone, logging.ClientClosed}, {lifecycle.Shutdown, ""}} {
		t.Run(c.ending.String(), func(t *testing.T) {
			g, _ := legacyGateway(t, legacyRing(t), time.Now)
			g.c.Changes = NewHub()
			sid := initialized(t, g, "alice")
			ctx, shutDown := lifecycle.Ended{Ending: lifecycle.Shutdown}.Start(context.Background())
			defer shutDown()
			cut := make(chan logging.CutOff, 1)
			srv := httptest.NewUnstartedServer(observed(guarded(g, time.Hour), cut))
			srv.Config.BaseContext = func(net.Listener) context.Context { return ctx }
			srv.Start()
			t.Cleanup(srv.Close)
			var revoked atomic.Bool
			g.c.Revoked = func(resource.Identity) bool { return revoked.Load() }
			t.Cleanup(func() { // a stream that did not end would hold srv.Close
				revoked.Store(true)
				g.changed("user\x00alice", "a", Tools)
			})
			resp := get(t, srv, "alice", sid)
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 1 })
			if c.ending == lifecycle.ClientGone {
				_ = resp.Body.Close()
			} else {
				shutDown()
				if d := next(t, ssedata.Read(resp.Body)); d != "" {
					t.Errorf("event %s at shutdown, want the stream to end", d)
				}
			}
			waitFor(t, func() bool { return g.c.Changes.subscribers() == 0 })
			select {
			case got := <-cut:
				if got != c.cut {
					t.Errorf("recorded as cut off %q, want %q", got, c.cut)
				}
			case <-time.After(5 * time.Second):
				t.Error("the stream's request never ended")
			}
		})
	}
}
