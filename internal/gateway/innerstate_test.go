package gateway

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/token"
)

// inFront is a gateway resource whose one upstream, o, is inner, a gateway of another byward or a fake.
func inFront(t *testing.T, clock *fakeclock.Clock, inner http.Handler, edit ...func(*Config)) (*Gateway, *events) {
	t.Helper()
	outer := func(c *Config) { c.Resource, c.Upstreams[0].Name = "outer", "o" }
	return legacyUpGatewayEvents(t, clock, inner, append([]func(*Config){onlyL, outer, withParks(t, clock)}, edit...)...)
}

// A call that a gateway behind this one parked is resumed through this one (#1207), a tool's, a
// prompt's or a resource's, round after round, at either replica of either gateway: the client gets
// this gateway's requestState, and the inner one gets its own back.
func TestACallParkedAtAnInnerGatewayResumesThroughTheOuterOne(t *testing.T) {
	for _, pk := range parkKinds {
		t.Run(pk.k.Noun, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2}
			innerOne, innerTwo := replicas(t, clock, l, memory.New())
			ring := legacyRing(t)
			outerRelay := memory.New()
			one, _ := inFront(t, clock, innerOne, withRelay(t, clock, ring, outerRelay))
			two, _ := inFront(t, clock, innerTwo, withRelay(t, clock, ring, outerRelay))
			call := strings.NewReplacer(`"l_x"`, `"o_l_x"`, `"l+file`, `"o+l+file`).Replace(pk.call)
			first := inputRequired(t, served(one, "tid:oid", pk.k.call, call, elicits(`{}`)))
			second := inputRequired(t, served(two, "tid:oid", pk.k.call, resumeOf(call, first, "1"), elicits(`{}`)))
			text := pk.text(served(one, "tid:oid", pk.k.call, resumeOf(call, second, "2"), elicits(`{}`)))
			if !strings.Contains(text, `"n":2`) {
				t.Errorf("the second round answered %s, want the call's result with the client's answer", text)
			}
		})
	}
}

// carriedState is the requestState of out, a call answered with an upstream's state in byward's form: this
// gateway's own, or t fails.
func carriedState(t *testing.T, out map[string]any, theirs string) string {
	t.Helper()
	state := inputRequired(t, out)
	if state == theirs {
		t.Fatalf("the call answered %v, want this gateway's own requestState", out)
	}
	return state
}

// asking is an upstream o whose tool x and prompt x answer input_required with state, and whose tool y
// answers as a tool does.
func asking(state string) *fakeUpstream {
	raw, _ := json.Marshal(map[string]any{"resultType": "input_required", "requestState": state,
		"inputRequests": map[string]any{"elicitation": map[string]any{"method": "elicitation/create", "params": map[string]any{}}}})
	return &fakeUpstream{name: "o", tools: []string{"x", "y"}, prompts: []string{"x"}, results: map[string]string{"x": string(raw)}}
}

// callStates are the requestStates of the calls up was sent, a tool's or a prompt's, "" for one without.
func callStates(up *fakeUpstream) []string {
	_, bodies := up.requests()
	var states []string
	for _, b := range bodies {
		var m struct {
			Method string `json:"method"`
			Params struct {
				RequestState string `json:"requestState"`
			} `json:"params"`
		}
		if json.Unmarshal([]byte(b), &m) == nil && (m.Method == Tools.call || m.Method == Prompts.call) {
			states = append(states, m.Params.RequestState)
		}
	}
	return states
}

// An upstream's requestState in the form of byward's goes back to that upstream as it wrote it, for
// it to refuse, whether or not a byward issued it (#1207). The retry is a call like any other: it is
// routed, and told of, as one.
func TestAnUpstreamsStateInBywardsFormGoesBackToThatUpstream(t *testing.T) {
	for _, theirs := range []string{"byw_rs_theirs", "byw_rs_", "byw_rs_\u00e9\"<&>"} {
		t.Run(theirs, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			up := asking(theirs)
			g, ev := inFront(t, clock, up)
			state := carriedState(t, served(g, "tid:oid", "tools/call", `"name":"o_x"`), theirs)
			clock.Advance(ParkTime - time.Second) // the client has a parked call's whole time to answer
			carriedState(t, served(g, "tid:oid", "tools/call", `"name":"o_x","requestState":"`+state+`","inputResponses":{"q":{"action":"decline"}}`), theirs)
			if got := callStates(up); !slices.Equal(got, []string{"", theirs}) {
				t.Errorf("the upstream got requestStates %q, want none, then its own", got)
			}
			if got := ev.recorded(&ev.routed); !slices.Equal(got, []string{"o/x", "o/x"}) {
				t.Errorf("Routed was told %q, want the call and its retry", got)
			}
			if got := ev.takeStateRefused(); len(got) != 0 {
				t.Errorf("StateRefused was told %q, want nothing", got)
			}
		})
	}
}

// The requestState this gateway carries an upstream's in is bound as one of its own parked calls' is
// (invariant 27): another caller's, another tool's, a prompt's of the same name, another gateway
// resource's or an expired one is refused with its reason, and reaches no upstream.
func TestACarriedStateGoesOnlyWithItsOwnCallersCall(t *testing.T) {
	const theirs = "byw_rs_theirs"
	clock := fakeclock.New(time.Now())
	up := asking(theirs)
	ring := legacyRing(t)
	g, ev := inFront(t, clock, up, withRelay(t, clock, ring, memory.New()))
	h, hev := inFront(t, clock, up, withRelay(t, clock, ring, memory.New()), func(c *Config) { c.Resource = "another" })
	state := carriedState(t, served(g, "tid:oid", "tools/call", `"name":"o_x"`), theirs)
	c := claimsOf(t, g, state)
	// as sealed while the name was another upstream's or item's; the 2nd copy of a state's reseal
	// (TestAStateResumesOnlyAtTheGatewayResourceThatParkedIt)
	elsewhere := func(edit func(*stateClaims)) string {
		c := c
		edit(&c)
		sealed, err := g.c.Parks.Box.SealJSON(c, c.expires())
		if err != nil {
			t.Fatal(err)
		}
		return statePrefix + sealed
	}
	for _, tc := range []struct {
		name    string
		g       *Gateway
		ev      *events
		k       *Kind // the call it is presented in; Tools when nil
		subject string
		tool    string
		state   string
		after   time.Duration
		reason  string
		hint    string // the answer may have reached the upstream before, but for a state that was never the caller's or the call's
	}{
		{name: "another caller", g: g, ev: ev, subject: "tid:other", tool: "o_x", state: state, reason: StateOtherCaller, hint: wantCallAgain},
		{name: "another tool", g: g, ev: ev, subject: "tid:oid", tool: "o_y", state: state, reason: StateOtherCall, hint: wantCallAgain},
		{name: "a prompt of the same name", g: g, ev: ev, k: Prompts, subject: "tid:oid", tool: "o_x", state: state, reason: StateOtherCall, hint: wantCallAgain},
		{name: "another gateway resource", g: h, ev: hev, subject: "tid:oid", tool: "o_x", state: state, reason: StateUnreadable, hint: wantIfAnswered},
		{name: "a name that was another upstream's", g: g, ev: ev, subject: "tid:oid", tool: "o_x", state: elsewhere(func(c *stateClaims) { c.Upstream = "p" }), reason: StateOtherCall, hint: wantIfAnswered},
		{name: "a name that was another item's", g: g, ev: ev, subject: "tid:oid", tool: "o_x", state: elsewhere(func(c *stateClaims) { c.Original = "z" }), reason: StateOtherCall, hint: wantIfAnswered},
		{name: "an expired one", g: g, ev: ev, subject: "tid:oid", tool: "o_x", state: state, after: ParkTime, reason: StateExpired, hint: wantIfAnswered}, // last: the clock moves on
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock.Advance(tc.after)
			k := cmp.Or(tc.k, Tools)
			before := len(callStates(up))
			out := served(tc.g, tc.subject, k.call, `"name":"`+tc.tool+`","requestState":"`+tc.state+`","inputResponses":{"q":{}}`)
			if reason := refusedState(out); reason != tc.reason {
				t.Errorf("answered %v, want -32602 with reason %s", out, tc.reason)
			}
			if stateHint(out) != tc.hint {
				t.Errorf("answered %v, want the hint %q", out, tc.hint)
			}
			if got := tc.ev.takeStateRefused(); !slices.Equal(got, []string{k.Noun + " " + tc.reason}) {
				t.Errorf("StateRefused was told %q, want [%s %s]", got, k.Noun, tc.reason)
			}
			if n := len(callStates(up)) - before; n != 0 {
				t.Errorf("the upstream was sent %d calls, want none", n)
			}
		})
	}
}

// The tool permissions decide the retry from the caller's token as it is now (invariant 26): a caller who
// may not use the tool any more is answered as for a hidden name, and the upstream gets nothing.
func TestACarriedStatesRetryIsDecidedAgainByTheToolPermissions(t *testing.T) {
	const theirs = "byw_rs_theirs"
	clock := fakeclock.New(time.Now())
	up := asking(theirs)
	var withdrawn atomic.Bool
	g, _ := inFront(t, clock, up, func(c *Config) {
		c.Permit = func(*http.Request, *Kind, string, string) (string, bool) { return "rule", !withdrawn.Load() }
	})
	state := carriedState(t, served(g, "tid:oid", "tools/call", `"name":"o_x"`), theirs)
	withdrawn.Store(true)
	out := served(g, "tid:oid", "tools/call", `"name":"o_x","requestState":"`+state+`","inputResponses":{"q":{}}`)
	if e, _ := out["error"].(map[string]any); e["message"] != "Unknown tool: o_x" {
		t.Errorf("answered %v, want the tool unknown", out)
	}
	if got := callStates(up); len(got) != 1 {
		t.Errorf("the upstream got %d calls, want the first only", len(got))
	}
}

// A result whose requestState is not in byward's form reaches the client unchanged, but for the whitespace
// between its values.
func TestAnUpstreamsStateWithoutBywardsPrefixReachesTheClientAsWritten(t *testing.T) {
	for _, raw := range []string{
		`{"resultType":"input_required",  "requestState":"theirs byw_rs_"}`,
		`{"resultType":"input_required",  "requestState":""}`,
		`{"resultType":"input_required",  "requestState":7}`,
		`{"resultType":"input_required",  "inputRequests":{"q":{"requestState":"byw_rs_x"}}}`,
	} {
		up := asking("")
		up.results["x"] = raw
		g, _ := inFront(t, fakeclock.New(time.Now()), up)
		w := postID(g, resource.Identity{Subject: "tid:oid", PrincipalType: "user"}, "tools/call", `"name":"o_x"`)
		var out struct{ Result json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var want bytes.Buffer
		_ = json.Compact(&want, []byte(raw)) // as answer.Encode writes a raw message
		if string(out.Result) != want.String() {
			t.Errorf("%s reached the client as %s", raw, out.Result)
		}
	}
}

// A call whose upstream's state can't be sealed is answered unavailable: the client is not asked for an
// answer that nothing could take. Its upstream got the call, so the client is not told to try again (#1373). Its box is the 2nd copy of TestACallThatCannotBeParkedIsUnavailable's.
func TestAStateThatCannotBeSealedIsAnsweredUnavailable(t *testing.T) {
	clock := fakeclock.New(time.Now())
	g, ev := inFront(t, clock, asking("byw_rs_theirs"), func(c *Config) {
		box, err := token.NewBox(legacyRing(t), token.PurposeRequestState, func() time.Time { return clock.Now().Add(2 * ParkTime) })
		if err != nil {
			t.Fatal(err)
		}
		c.Parks.Box = box
	})
	out := served(g, "tid:oid", "tools/call", `"name":"o_x"`)
	if res, _ := out["result"].(map[string]any); res["isError"] != true || !strings.Contains(callText(res), "temporarily unavailable; "+toldRan(Tools)) {
		t.Errorf("answered %v, want the upstream unavailable and the call one that may have run", out)
	}
	if got := ev.recorded(&ev.failed); !slices.Equal(got, []string{"tool " + FailedUnavailable}) {
		t.Errorf("Failed was told %q, want [tool %s]", got, FailedUnavailable)
	}
}
