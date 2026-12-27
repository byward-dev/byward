package gateway

import (
	"net/http"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/writedeadlines"
)

// #1171: the gateway lifts its answer's write deadline only where it relays the request to an
// upstream (a call, a 2025-11-25 client's call, the resume of a parked call), so its own answers (a
// ping, a list, an unknown name, a state that resumes nothing) stay bounded. Its streams, a listen
// and a session's GET stream, are pinned through the server
// (TestAGatewayResourcesCallsAndStreamsRunPastTheWriteDeadline).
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
	parked := func(t *testing.T) (http.Handler, string) {
		clock := fakeclock.New(time.Now())
		g := legacyUpGateway(t, clock, &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 1, WithinCall: WithinCall}, withParks(t, clock))
		return g, park(t, g, "tid:oid")
	}
	for _, tc := range []struct {
		name   string
		send   func(t *testing.T, through func(http.Handler) http.Handler)
		lifted bool
	}{
		{"a ping", func(t *testing.T, through func(http.Handler) http.Handler) {
			postAs(through(modern(t)), "user", "s", "ping", "", time.Time{})
		}, false},
		{"a list", func(t *testing.T, through func(http.Handler) http.Handler) {
			postAs(through(modern(t)), "user", "s", "tools/list", "", time.Time{})
		}, false},
		{"a call of an unknown name", func(t *testing.T, through func(http.Handler) http.Handler) {
			postAs(through(modern(t)), "user", "s", "tools/call", `"name":"a_nothing","arguments":{}`, time.Time{})
		}, false},
		{"a call", func(t *testing.T, through func(http.Handler) http.Handler) {
			postAs(through(modern(t)), "user", "s", "tools/call", `"name":"a_x","arguments":{}`, time.Time{})
		}, true},
		{"a 2025-11-25 client's list", func(t *testing.T, through func(http.Handler) http.Handler) {
			g, sid := legacy(t)
			legacyPost(through(g), "s", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		}, false},
		{"a 2025-11-25 client's call", func(t *testing.T, through func(http.Handler) http.Handler) {
			g, sid := legacy(t)
			legacyPost(through(g), "s", sid, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a_x","arguments":{}}}`)
		}, true},
		{"a state that resumes nothing", func(t *testing.T, through func(http.Handler) http.Handler) {
			g, _ := parked(t)
			served(through(g), "tid:oid", "tools/call", resumeParams("byw_rs_nothing", "1"), elicits(`{}`))
		}, false},
		{"the resume of a parked call", func(t *testing.T, through func(http.Handler) http.Handler) {
			g, state := parked(t)
			served(through(g), "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec *writedeadlines.Recorder
			tc.send(t, func(g http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rec = &writedeadlines.Recorder{ResponseWriter: w}
					g.ServeHTTP(rec, r)
				})
			})
			if rec == nil {
				t.Fatal("the request never reached the gateway")
			}
			if rec.Lifted() != tc.lifted {
				t.Errorf("deadlines set %v; want it lifted: %t", rec.Set, tc.lifted)
			}
		})
	}
}
