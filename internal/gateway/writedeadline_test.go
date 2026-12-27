package gateway

import (
	"net/http"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// deadlines records the write deadlines the gateway sets on the answer it is probing, and whether
// that answer's deadline was already lifted each time the upstream got a request during it.
type deadlines struct {
	rec        *writedeadlines.Recorder
	atUpstream []bool
}

// through is g, its answers recorded.
func (d *deadlines) through(g http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.rec = &writedeadlines.Recorder{ResponseWriter: w}
		g.ServeHTTP(d.rec, r)
	})
}

// upstream is l, noting for each request during a recorded answer whether its deadline was lifted.
func (d *deadlines) upstream(l http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.rec != nil {
			d.atUpstream = append(d.atUpstream, d.rec.Lifted())
		}
		l.ServeHTTP(w, r)
	})
}

// #1171: the gateway lifts its answer's write deadline only where it relays the request to an
// upstream (a call, a 2025-11-25 client's call, the resume of a parked call, here or at the replica
// holding it), and before the upstream gets it, so its own answers (a ping, a list, an unknown name,
// a state that resumes nothing) stay bounded. Its streams, a listen and a session's GET stream, are
// pinned through the server (TestAGatewayResourcesCallsAndStreamsRunPastTheWriteDeadline).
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
	elicitsOnce := func(d *deadlines) http.Handler {
		return d.upstream(&fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 1, WithinCall: WithinCall})
	}
	parked := func(t *testing.T, d *deadlines) (http.Handler, string) {
		clock := fakeclock.New(time.Now())
		g := legacyUpGateway(t, clock, elicitsOnce(d), withParks(t, clock))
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
		{"a state that resumes nothing", func(t *testing.T, d *deadlines) {
			g, _ := parked(t, d)
			served(d.through(g), "tid:oid", "tools/call", resumeParams("byw_rs_nothing", "1"), elicits(`{}`))
		}, false},
		{"the resume of a parked call", func(t *testing.T, d *deadlines) {
			g, state := parked(t, d)
			served(d.through(g), "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
		}, true},
		{"the resume of a call parked at another replica", func(t *testing.T, d *deadlines) {
			clock := fakeclock.New(time.Now())
			owner, other := replicas(t, clock, elicitsOnce(d), memory.New())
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
			for i, lifted := range d.atUpstream {
				if tc.lifted && !lifted {
					t.Errorf("the upstream got request %d of the answer before its deadline was lifted", i+1)
				}
			}
		})
	}
}
