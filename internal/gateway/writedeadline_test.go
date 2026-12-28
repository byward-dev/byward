package gateway

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/mcpsession"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// deadlines records the write deadlines the gateway sets on the answer it is probing, and whether
// that answer's deadline was already lifted each time the upstream got a POST during it.
type deadlines struct {
	rec        *writedeadlines.Recorder
	wrapped    bool
	atUpstream []bool
}

// endsAtKeepAlive is a stream's writer that ends the stream once a keep-alive is written.
type endsAtKeepAlive struct {
	http.ResponseWriter
	end func()
}

func (w endsAtKeepAlive) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w endsAtKeepAlive) Write(b []byte) (int, error) {
	if string(b) == ":\r\n" {
		w.end()
	}
	return w.ResponseWriter.Write(b)
}

// through is g, its answers recorded.
func (d *deadlines) through(g http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.rec = &writedeadlines.Recorder{ResponseWriter: w}
		g.ServeHTTP(d.rec, r)
	})
}

// upstream is l, noting for each POST after the recorded answer began whether its deadline was
// lifted. A GET is the session's listener, on its own goroutine, and no part of the answer.
func (d *deadlines) upstream(l http.Handler) http.Handler {
	d.wrapped = true
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && d.rec != nil {
			d.atUpstream = append(d.atUpstream, d.rec.Lifted())
		}
		l.ServeHTTP(w, r)
	})
}

// #1171: the gateway lifts its answer's write deadline only where it relays the request to an
// upstream (a call, a 2025-11-25 client's call, the resume of a parked call, here or at the replica
// holding it), so its own answers (a ping, a list, an unknown name, an upstream left out, a resume
// it refuses, a session's GET it refuses) stay bounded. A resume lifts it before the upstream gets
// the answer; a call's order, and its streams, a listen and a session's GET stream, are pinned
// through the server
// (TestAGatewayResourcesCallsAndStreamsRunPastTheWriteDeadline). Lifted, it is set again before any of
// the answer is written: the call has given its in-flight slot back by then (#1200).
func TestTheGatewayLiftsTheWriteDeadlineOnlyWhereItRelaysToAnUpstream(t *testing.T) {
	modern := func(t *testing.T) http.Handler {
		// one upstream: the lift is the request's, whichever upstream it reaches.
		g, _ := newGateway(t, time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
		return g
	}
	legacy := func(t *testing.T) (http.Handler, string) {
		g, _ := legacyGateway(t, legacyRing(t), time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
		return g, initialized(t, g, "s")
	}
	// streaming is a 2025-11-25 gateway with a hub, so a session's GET may open its stream, a
	// session of caller s, and the session refusals it reports. refusedGET sends it a GET with
	// session sid and the given MCP-Protocol-Version, and checks the gateway's own refusal: code,
	// with the session refusal reported (none for ""), checked as
	// TestAGetWithoutAValidSessionOpensNoStream checks it. A stream it opens instead ends within a
	// second, so the row fails rather than hangs.
	streaming := func(t *testing.T) (*Gateway, string, *[]string) {
		g, rejected := legacyGateway(t, legacyRing(t), time.Now, &fakeUpstream{name: "a", tools: []string{"x"}})
		g.c.Changes = NewHub()
		return g, initialized(t, g, "s"), rejected
	}
	refusedGET := func(t *testing.T, g http.Handler, rejected *[]string, sid, version string, code int, reason string) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		w := legacyPost(g, "s", sid, "", func(r *http.Request) {
			*r = *r.WithContext(ctx)
			r.Method, r.Body = http.MethodGet, http.NoBody
			r.Header.Set("MCP-Protocol-Version", version)
		})
		if w.Code != code {
			t.Fatalf("the GET answered %d %q, want the gateway's own %d", w.Code, w.Body, code)
		}
		if want := []string{reason}; reason != "" && !slices.Equal(*rejected, want) || reason == "" && len(*rejected) > 0 {
			t.Fatalf("session refusals %q, want %q (empty: none)", *rejected, reason)
		}
	}
	elicitsOnce := func() http.Handler {
		return &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 1, WithinCall: WithinCall}
	}
	// parked is a call parked at l: d.upstream(elicitsOnce()) where the resume relays, so the order
	// is checked; a bare one where it is refused, whose withdrawal tells l on its own goroutine.
	parked := func(t *testing.T, l http.Handler, edit ...func(*Config)) (http.Handler, string) {
		clock := fakeclock.New(time.Now())
		g := legacyUpGateway(t, clock, l, append([]func(*Config){withParks(t, clock)}, edit...)...)
		return g, park(t, g, "tid:oid")
	}
	for _, tc := range []struct {
		name   string
		send   func(t *testing.T, d *deadlines)
		lifted bool
	}{
		{"a ping", func(t *testing.T, d *deadlines) {
			postAs(d.through(modern(t)), "user", "s", "ping", "", time.Time{})
		}, false},
		{"a list", func(t *testing.T, d *deadlines) {
			postAs(d.through(modern(t)), "user", "s", "tools/list", "", time.Time{})
		}, false},
		{"a call of an unknown name", func(t *testing.T, d *deadlines) {
			postAs(d.through(modern(t)), "user", "s", "tools/call", `"name":"a_nothing","arguments":{}`, time.Time{})
		}, false},
		{"a call to an upstream left out", func(t *testing.T, d *deadlines) {
			now := time.Now()
			b := &fakeUpstream{name: "b", tools: []string{"y"}}
			g, _ := newGateway(t, func() time.Time { return now }, &fakeUpstream{name: "a", tools: []string{"x"}}, b)
			post(g, "tools/list", "", now.Add(time.Hour)) // b's last good list resolves b_y
			b.setDown(true)
			post(g, "tools/list", "", now.Add(time.Hour))
			_, out := post(d.through(g), "tools/call", `"name":"b_y","arguments":{}`, time.Time{}) // the caller whose catalogue left b out
			if !strings.Contains(fmt.Sprint(out), "The upstream b is temporarily unavailable") {
				t.Fatalf("the call answered %v, want b unavailable", out)
			}
		}, false},
		{"a call", func(t *testing.T, d *deadlines) {
			postAs(d.through(modern(t)), "user", "s", "tools/call", `"name":"a_x","arguments":{}`, time.Time{})
		}, true},
		{"a 2025-11-25 client's list", func(t *testing.T, d *deadlines) {
			g, sid := legacy(t)
			legacyPost(d.through(g), "s", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		}, false},
		{"a 2025-11-25 client's call", func(t *testing.T, d *deadlines) {
			g, sid := legacy(t)
			legacyPost(d.through(g), "s", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_x","arguments":{}}}`)
		}, true},
		{"a session's GET whose session cannot be opened", func(t *testing.T, d *deadlines) {
			g, _, rejected := streaming(t)
			refusedGET(t, d.through(g), rejected, mcpsession.Prefix+"forged", LegacyVersion, http.StatusMethodNotAllowed, RejectedInvalid)
		}, false},
		{"a session's GET in another protocol version", func(t *testing.T, d *deadlines) {
			g, sid, rejected := streaming(t)
			refusedGET(t, d.through(g), rejected, sid, Version, http.StatusBadRequest, "")
		}, false},
		{"a session's GET stream", func(t *testing.T, d *deadlines) {
			g, sid, _ := streaming(t)
			g.c.keepAlive = time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { d.through(g).ServeHTTP(endsAtKeepAlive{w, cancel}, r) })
			w := legacyPost(h, "s", sid, "", func(r *http.Request) {
				*r = *r.WithContext(ctx)
				r.Method, r.Body = http.MethodGet, http.NoBody
				r.Header.Set("MCP-Protocol-Version", LegacyVersion)
			})
			if !strings.Contains(w.Body.String(), ":\r\n") {
				t.Fatalf("the stream answered %d %q, want keep-alives", w.Code, w.Body)
			}
		}, true},
		{"a state that resumes nothing", func(t *testing.T, d *deadlines) {
			g, _ := parked(t, elicitsOnce())
			served(d.through(g), "tid:oid", "tools/call", resumeParams("byw_rs_nothing", "1"), elicits(`{}`))
		}, false},
		{"a resume without its answer", func(t *testing.T, d *deadlines) {
			g, state := parked(t, elicitsOnce())
			served(d.through(g), "tid:oid", "tools/call", `"name":"l_x","requestState":"`+state+`"`, elicits(`{}`))
		}, false},
		{"a resume the caller is no longer permitted", func(t *testing.T, d *deadlines) {
			var refused atomic.Bool
			g, state := parked(t, elicitsOnce(), func(c *Config) {
				c.Permit = func(*http.Request, *Kind, string, string) (string, bool) { return "rule-1", !refused.Load() }
			})
			refused.Store(true)
			served(d.through(g), "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
		}, false},
		{"the resume of a parked call", func(t *testing.T, d *deadlines) {
			g, state := parked(t, d.upstream(elicitsOnce()))
			served(d.through(g), "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
		}, true},
		{"the resume of a call parked at another replica", func(t *testing.T, d *deadlines) {
			clock := fakeclock.New(time.Now())
			owner, other := replicas(t, clock, d.upstream(elicitsOnce()), memory.New())
			state := park(t, owner, "tid:oid")
			served(d.through(other), "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &deadlines{}
			tc.send(t, d)
			if d.rec == nil {
				t.Fatal("the request never reached the gateway")
			}
			if d.rec.Lifted() != tc.lifted {
				t.Errorf("deadlines set %v; want it lifted: %t", d.rec.Set, tc.lifted)
			}
			if d.rec.Unbounded {
				t.Errorf("deadlines set %v; want one in force whenever the answer is written, not the lift", d.rec.Set)
			}
			if tc.lifted && d.wrapped && len(d.atUpstream) == 0 {
				t.Error("the upstream got no request of the answer")
			}
			for i, lifted := range d.atUpstream {
				if tc.lifted && !lifted {
					t.Errorf("the upstream got request %d of the answer before its deadline was lifted", i+1)
				}
			}
		})
	}
}
