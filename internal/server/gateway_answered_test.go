package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/audit"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/store"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeidp"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/testutil/lifecycle"
	"github.com/byward-dev/byward/internal/testutil/logsink"
	"github.com/byward-dev/byward/internal/token"
)

// A gateway call byward answers in its upstream's place, over HTTP 200, is audited as a failure with
// why (#1261), and keeps where it was routed: the upstream refused it, did not answer in time, or its
// stdio process exited. So is one whose body is over the relay's 64 KiB copy, whose client is told
// the upstream is unavailable instead. The next call, which its upstream answers, is a success.
func TestAGatewayCallBywardAnswersForItsUpstreamIsAuditedAsAFailureWithWhy(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	large := map[string]any{"pad": strings.Repeat("x", 64<<10)}
	for _, tc := range []struct {
		name     string
		upstream http.HandlerFunc // nil: a stdio upstream
		args     map[string]any
		reason   string
		told     string // in the client's answer
	}{
		{"401", status(http.StatusUnauthorized), nil, "upstream_refused", "rejected the proxy's credentials"},
		{"403", status(http.StatusForbidden), nil, "upstream_refused", "denied this request"},
		{"403 to a large call", status(http.StatusForbidden), large, "upstream_refused", "The upstream b is temporarily unavailable"},
		{"a timeout", answersLate, nil, "upstream_timeout", "did not answer in time"},
		{"a timeout of a large call", answersLate, large, "upstream_timeout", "The upstream b is temporarily unavailable"},
		{"a stdio process that exits", nil, map[string]any{"crash": true}, "upstream_exited", "upstream process exited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := severalOptions{gateway: true, stdio: tc.upstream == nil}
			tool := "env"
			if !o.stdio {
				tool = "y"
			}
			if tc.reason == "upstream_timeout" {
				o.keys = map[string]map[string]any{"b": {"upstream-header-timeout": "1s"}}
			}
			e := severalServerWith(t, o)
			var failing atomic.Bool // the one handler is set before any request, so none reads it as it changes
			if !o.stdio {
				serving := e.ups[resourceB].Handler
				e.ups[resourceB].Handler = func(w http.ResponseWriter, r *http.Request) {
					if failing.Load() {
						tc.upstream(w, r)
						return
					}
					serving(w, r)
				}
			}
			access, _ := e.tokenFor(gatewayResource)
			readAnswer(t, e.modern(access, "tools/list", ""))
			call := func(args map[string]any) (body string, rec map[string]any) {
				w := e.modern(access, "tools/call", "b_"+tool, func(p map[string]any) {
					if args != nil {
						p["arguments"] = args
					}
				})
				recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
				return w.Body.String(), recs[len(recs)-1]
			}
			failing.Store(true)
			body, r := call(tc.args)
			if !strings.Contains(body, tc.told) {
				t.Errorf("the client got %s, want %q in it", body, tc.told)
			}
			if tc.reason != "upstream_exited" && !strings.Contains(body, `"resultType":"complete"`) { // that one is a JSON-RPC error, no result (#1359)
				t.Errorf("the client got %s, want a complete result", body)
			}
			if r["outcome"] != audit.Failure || r["reason"] != tc.reason || r["status"] != float64(http.StatusOK) || r["upstream"] != "b" || r["mcp_tool"] != tool {
				t.Errorf("record %v; want a failure, %s, status 200, upstream b, mcp_tool %s", r, tc.reason, tool)
			}
			failing.Store(false)
			if body, r := call(nil); r["outcome"] != audit.Success || r["reason"] != nil {
				t.Errorf("the next call got %s, record %v; want a success with no reason", body, r)
			}
		})
	}
}

// A list one upstream refuses is answered with the other's items, so it is a success with no reason,
// though byward answered that upstream's part itself: the omission has its own event (#1261).
func TestAGatewayListOneUpstreamRefusesIsNoFailure(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	access, _ := e.tokenFor(gatewayResource)
	e.ups[resourceB].Handler = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	readAnswer(t, e.modern(access, "tools/list", ""))
	recs, omitted := auditRecords(t, e.logs.String(), audit.MCPRequestHandled), auditRecords(t, e.logs.String(), audit.UpstreamOmitted)
	if len(omitted) != 1 || omitted[0]["upstream"] != "b" {
		t.Fatalf("upstream_omitted records %v, want one, of b", omitted)
	}
	if len(recs) != 1 || recs[0]["outcome"] != audit.Success || recs[0]["reason"] != nil {
		t.Errorf("records %v, want one success with no reason", recs)
	}
}

// failingSpend is a store relay that fails to spend a round, once it has run before (steered in
// internal/gateway is the first).
type failingSpend struct {
	store.Relay
	before func()
}

func (f failingSpend) SpendRound(context.Context, store.RelayRound, time.Time, time.Time) error {
	f.before()
	return errors.New("the store is down")
}

// A resume whose round the store fails to spend is a failure, but its record is not one once its
// client went away or byward is shutting down (#1261).
func TestAResumeEndedAsTheStoreFailsIsNoFailure(t *testing.T) {
	type ending struct {
		name            string
		start           func(context.Context) (context.Context, func())
		outcome, reason any
	}
	cases := []ending{{"still waiting", func(ctx context.Context) (context.Context, func()) { return ctx, func() {} }, audit.Failure, "upstream_unavailable"}}
	for _, e := range lifecycle.ContextEndings {
		cases = append(cases, ending{e.Ending.String(), e.Start, audit.Success, nil})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs logsink.Buffer
			o := Observability{Audit: audit.New(logging.New(&logs, "json"), nil, time.Now)}
			seals, err := noAuthSeals(o)
			if err != nil {
				t.Fatal(err)
			}
			ring, err := token.NewEphemeralKeyRing()
			if err != nil {
				t.Fatal(err)
			}
			if seals.parks.Relay, err = token.NewBox(ring, token.PurposeRelay, nil); err != nil {
				t.Fatal(err)
			}
			ctx, end := tc.start(t.Context())
			defer end()
			seals.relay = failingSpend{memory.New(), end}
			r := &config.Resource{Name: "g", Gateway: []config.Upstream{{Name: "b"}}}
			g := gatewayHandler(t.Context(), r, []http.Handler{&fakelegacy.Upstream{Tool: "y", Ask: "elicitation/create"}}, nil, seals, listChanges{}, logging.New(&logs, "json"), o)
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			h := auditRequests(o.Audit, "", func(string) bool { return true }, true, g)
			state := parkedState(t, answerMap(t, parkingCall(t.Context(), h, "")))
			parkingCall(ctx, h, `,"requestState":"`+state+`","inputResponses":{"elicitation":{"action":"accept","content":{}}}`)
			recs := auditRecords(t, logs.String(), audit.MCPRequestHandled)
			if last := recs[len(recs)-1]; len(recs) != 2 || last["outcome"] != tc.outcome || last["reason"] != tc.reason || last["upstream"] != "b" {
				t.Errorf("records %v; want the resume's second, outcome %v, reason %v, upstream b", recs, tc.outcome, tc.reason)
			}
		})
	}
}

// A request of a 2025-11-25 client's session that is no call gets no reason from an upstream's refusal
// (#1261): its initialize opens the session without that upstream, and is a success; its answer to an
// upstream's request, which the upstream refuses, is a failure by its status alone.
func TestALegacyClientsRequestThatIsNoCallGetsNoReasonFromAnUpstreamsRefusal(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true})
	legacy := legacyUpstream()
	var refusing atomic.Bool
	e.ups[resourceB].Handler = func(w http.ResponseWriter, r *http.Request) {
		if refusing.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		legacy.ServeHTTP(w, r)
	}
	access, _ := e.tokenFor(gatewayResource)
	sid := legacySession(t, e.public, gatewayResource, access)
	refusing.Store(true)
	seen := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
	w := legacyRPC(t, e.public, gatewayResource, access, sid, `{"jsonrpc":"2.0","id":"b.OQ","result":{"action":"accept"}}`)
	recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[seen:]
	if w.Code != http.StatusBadGateway || len(recs) != 1 || recs[0]["outcome"] != audit.Failure || recs[0]["reason"] != nil {
		t.Errorf("the answer to b got %d, records %v; want 502 and one failure with no reason", w.Code, recs)
	}
	seen += len(recs)
	legacySession(t, e.public, gatewayResource, access)
	recs = auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[seen:]
	if len(recs) == 0 {
		t.Fatal("no record of the initialize")
	}
	for _, r := range recs {
		if r["outcome"] != audit.Success || r["reason"] != nil {
			t.Errorf("record %v; want a success with no reason", r)
		}
	}
}

// A call parked on a real stdio process that then exits is audited as that when its client answers
// (#1261): the bridge marks the call's own request, though the client is told the upstream is
// unavailable. So it is when the process wrote a log message after it asked, which waits, unread, while
// the call is parked.
func TestACallWhoseProcessExitsWhileItIsParkedIsAuditedAsExited(t *testing.T) {
	for _, logs := range []bool{false, true} {
		t.Run(fmt.Sprintf("logs after it asked %t", logs), func(t *testing.T) { exitsWhileParked(t, logs) })
	}
}

func exitsWhileParked(t *testing.T, logs bool) {
	t.Helper()
	e := severalServerWith(t, severalOptions{gateway: true, stdio: true})
	access, _ := e.tokenFor(gatewayResource)
	readAnswer(t, e.modern(access, "tools/list", ""))
	call := func(params map[string]any) map[string]any { // with the same capabilities each time, so at one process
		return answerMap(t, e.modernWith(access, "tools/call", map[string]any{"elicitation": map[string]any{}}, params))
	}
	elicit := func(more map[string]any) map[string]any {
		params := map[string]any{"name": "b_elicit", "arguments": map[string]any{"log": logs, "message": "m", "requestedSchema": map[string]any{"type": "object"}}}
		maps.Copy(params, more)
		return call(params)
	}
	state := parkedState(t, elicit(nil))
	call(map[string]any{"name": "b_env", "arguments": map[string]any{"crash": true}})
	out := elicit(map[string]any{"requestState": state, "inputResponses": map[string]any{"elicitation": map[string]any{"action": "accept", "content": map[string]any{}}}})
	recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)
	if r := recs[len(recs)-1]; r["mcp_tool"] != "elicit" || r["upstream"] != "b" || r["outcome"] != audit.Failure || r["reason"] != "upstream_exited" {
		t.Errorf("answered %v, record %v; want b's elicit, a failure, upstream_exited", out, r)
	}
}

// A gateway call byward gets no downstream token for is a failure with that reason, of the upstream
// it was routed to (#1261).
func TestAGatewayCallWithNoDownstreamTokenIsAuditedAsRefusedOne(t *testing.T) {
	e := severalServerWith(t, severalOptions{gateway: true, keys: map[string]map[string]any{"b": {"obo-scopes": []string{graphUserRead}}}})
	access, _ := e.tokenFor(gatewayResource)
	e.fake.Set(fakeidp.WithTokenLifetime(20 * time.Second)) // too short to be cached, so the call exchanges again
	readAnswer(t, e.modern(access, "tools/list", ""))
	e.fake.Set(fakeidp.FailToken(fakeidp.GrantJWTBearer, &fakeidp.ConsentRequired))
	for _, c := range []struct{ pad, told string }{
		{"", "admin"},
		{strings.Repeat("x", 64<<10), "The upstream b is temporarily unavailable; try again later."}, // over the relay's copy of a body; it was not sent (#1373)
	} {
		seen := len(auditRecords(t, e.logs.String(), audit.MCPRequestHandled))
		w := e.modern(access, "tools/call", "b_y", func(p map[string]any) { p["arguments"] = map[string]any{"pad": c.pad} })
		if !strings.Contains(w.Body.String(), `"resultType":"complete"`) {
			t.Errorf("the client got %s, want a complete result (#1359)", w.Body)
		}
		recs := auditRecords(t, e.logs.String(), audit.MCPRequestHandled)[seen:]
		if len(recs) != 1 {
			t.Fatalf("a call with %d bytes of arguments: records %v, want one", len(c.pad), recs)
		}
		if r := recs[0]; w.Code != http.StatusOK || r["outcome"] != audit.Failure || r["reason"] != "downstream_token_refused" || r["upstream"] != "b" || r["mcp_tool"] != "y" {
			t.Errorf("answered %d, record %v; want 200 and a failure, downstream_token_refused, upstream b, mcp_tool y", w.Code, r)
		}
		if !strings.Contains(w.Body.String(), c.told) {
			t.Errorf("the client got %s, want %q in it", w.Body, c.told)
		}
	}
}
