package gateway

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/testutil/ssedata"
)

// overHTTP and overStdio are Config edits: legacyUpGateway's upstream l is an HTTP one, as it is
// without them, or a stdio one, which has no URL (§14).
func overHTTP(*Config)    {}
func overStdio(c *Config) { c.Upstreams[0].URL = "" }

// A call to a 2025-11-25 upstream ends with the request bound to it, the one that made it or, once
// resumed, the one that answered it, as its client goes away or the proxy shuts down: it is cancelled at
// the upstream, whose handler returns, and its session is free.
func TestACallAtALegacyUpstreamEndsWithItsRequest(t *testing.T) {
	for _, over := range []struct {
		name string
		edit func(*Config)
	}{{"HTTP", overHTTP}, {"stdio", overStdio}} {
		for _, resumed := range []bool{false, true} {
			for _, ending := range lifecycle.ContextEndings {
				state := map[bool]string{false: "running", true: "resumed"}[resumed]
				t.Run(over.name+"/"+state+"/"+ending.Ending.String(), func(t *testing.T) {
					clock := fakeclock.New(time.Now())
					l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
					g := legacyUpGateway(t, clock, l, withParks(t, clock), over.edit)
					params, atUpstream := `"name":"l_x"`, func() bool { l.Lock(); defer l.Unlock(); return l.Running == 1 }
					var edit []func(*http.Request) // no elicitation: the ask is refused, and the call goes on
					if resumed {
						params, atUpstream = resumeParams(park(t, g, "tid:oid"), "1"), func() bool { return len(l.Answered()) == 1 }
						edit = append(edit, elicits(`{}`))
					} else {
						post(g, "tools/list", "", time.Time{}) // the session opens, and the call is request 3, as a parked one is
					}
					ctx, end := ending.Start(context.Background())
					defer end()
					done := make(chan map[string]any, 1)
					go func() {
						_, out := post(g, "tools/call", params, time.Time{}, append(edit, func(r *http.Request) { *r = *r.WithContext(ctx) })...)
						done <- out
					}()
					waitFor(t, atUpstream)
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

// tokenEndings are the ways a caller's token ends while its call goes on: end ends the one that expires
// at exp.
var tokenEndings = []struct {
	name string
	end  func(clock *fakeclock.Clock, revoked *atomic.Bool, exp time.Time)
}{
	{"expired", func(clock *fakeclock.Clock, _ *atomic.Bool, exp time.Time) {
		clock.Advance(exp.Sub(clock.Now()) + time.Second)
	}},
	{"revoked", func(_ *fakeclock.Clock, revoked *atomic.Bool, _ time.Time) { revoked.Store(true) }},
}

// revokes is a Config edit: once revoked, the deny list holds the token that expires at exp.
func revokes(revoked *atomic.Bool, exp time.Time) func(*Config) {
	return func(c *Config) {
		c.Revoked = func(id resource.Identity) bool { return revoked.Load() && id.ExpiresAt.Equal(exp) }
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
		for _, tok := range tokenEndings {
			t.Run(up.name+"/"+tok.name, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				exp := clock.Now().Add(time.Minute)
				var revoked atomic.Bool
				g := legacyUpGateway(t, clock, bywardAnswers(up.h(), func(_ http.ResponseWriter, r *http.Request, body []byte) bool {
					if bytes.Contains(body, []byte(`"tools/call"`)) { // at its upstream
						tok.end(clock, &revoked, exp)
						if err := r.Context().Err(); err != nil {
							t.Errorf("the call ended with its caller's token: %v", err)
						}
					}
					return false
				}), up.edit, revokes(&revoked, exp))
				_, out := post(g, "tools/call", `"name":"l_x"`, exp)
				if text := answerText(out); !strings.HasPrefix(text, up.want) {
					t.Errorf("answered %s, want the upstream's result, %s", text, up.want)
				}
			})
		}
	}
}

// A parked call stays when the token of the request that parked it expires or is revoked: it is not
// cancelled at the upstream, and its caller's next token resumes it.
func TestAParkedCallOutlivesTheTokenThatParkedIt(t *testing.T) {
	for _, over := range []struct {
		name string
		edit func(*Config)
	}{{"HTTP", overHTTP}, {"stdio", overStdio}} {
		for _, tok := range tokenEndings {
			t.Run(over.name+"/"+tok.name, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				exp := clock.Now().Add(time.Minute)
				var revoked atomic.Bool
				l := &fakelegacy.Upstream{Ask: "elicitation/create"}
				g := legacyUpGateway(t, clock, l, withParks(t, clock), over.edit, revokes(&revoked, exp))
				_, out := post(g, "tools/call", `"name":"l_x"`, exp, elicits(`{}`))
				state := inputRequired(t, out)
				tok.end(clock, &revoked, exp)
				_, out = post(g, "tools/call", resumeParams(state, "1"), exp.Add(time.Hour), elicits(`{}`))
				if text := answerText(out); !strings.Contains(text, `"content":{"n":1}`) {
					t.Errorf("answered %s, want the call's result holding the answer", text)
				}
				if cancels, _ := l.Cancelled(); len(cancels) != 0 {
					t.Errorf("cancelled %v, want the call left alone", cancels)
				}
			})
		}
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
