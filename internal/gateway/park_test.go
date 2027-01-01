package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byward-dev/byward/internal/store/memory"
	"github.com/byward-dev/byward/internal/testutil/fakeclock"
	"github.com/byward-dev/byward/internal/testutil/fakelegacy"
	"github.com/byward-dev/byward/internal/token"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// rewritten is a request edit: the first old in its body is new.
func rewritten(old, new string) func(*http.Request) {
	return func(r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		body = bytes.Replace(body, []byte(old), []byte(new), 1)
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	}
}

// elicits is a request edit: its client declares that it answers elicitation, with caps the value of
// clientCapabilities.elicitation.
func elicits(caps string) func(*http.Request) {
	return rewritten(`/clientCapabilities":{}`, `/clientCapabilities":{"elicitation":`+caps+`}`)
}

// withParks is a Config edit: calls park, their requestState sealed by a key of its own, up to 16 per
// caller, as MaxParkedPerCaller has it in internal/server.
func withParks(t *testing.T, clock *fakeclock.Clock) func(*Config) {
	t.Helper()
	box, err := token.NewBox(legacyRing(t), token.PurposeRequestState, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) { c.Parks = Parks{Box: box, PerCaller: 16} }
}

// inputRequired is the requestState of an input_required answer asking for one elicitation, or
// fails t.
func inputRequired(t *testing.T, out map[string]any) string {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	reqs, _ := res["inputRequests"].(map[string]any)
	ask, _ := reqs["elicitation"].(map[string]any)
	state, _ := res["requestState"].(string)
	if res["resultType"] != "input_required" || ask["method"] != "elicitation/create" || len(reqs) != 1 || !strings.HasPrefix(state, "byw_rs_") {
		t.Fatalf("answered %v, want input_required asking for one elicitation, with a byw_rs_ requestState", out)
	}
	return state
}

// claimsOf are the claims of state, a requestState g sealed.
func claimsOf(t *testing.T, g *Gateway, state string) stateClaims {
	t.Helper()
	var c stateClaims
	if err := g.c.Parks.Box.OpenJSON(strings.TrimPrefix(state, statePrefix), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// served is postAs as net/http serves a request: its context ends once its answer is written, so a
// parked call must outlive the request that parked it.
func served(g http.Handler, subject, method, params string, edit ...func(*http.Request)) map[string]any {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, out := postAs(g, "user", subject, method, params, time.Time{}, append([]func(*http.Request){func(r *http.Request) { *r = *r.WithContext(ctx) }}, edit...)...)
	return out
}

// park calls l_x as caller subject, whose client answers elicitation, and is its requestState.
func park(t *testing.T, g http.Handler, subject string) string {
	t.Helper()
	return inputRequired(t, served(g, subject, "tools/call", `"name":"l_x"`, elicits(`{}`)))
}

// resumeParams are the params of a call l_x that answers state with an accepted elicitation.
func resumeParams(state, n string) string {
	return resumeOf(`"name":"l_x"`, state, n)
}

// resumeOf are call, the params naming a call, answering state with an accepted elicitation.
func resumeOf(call, state, n string) string {
	return call + `,"requestState":"` + state + `","inputResponses":{"elicitation":{"action":"accept","content":{"n":` + n + `}}}`
}

// parkKind is a kind whose calls park: the params naming the legacy upstream's item x as the caller
// calls it, the upstream's own name for it, and the text of a complete answer to its call.
type parkKind struct {
	k    *Kind
	call string
	own  string
	text func(out map[string]any) string
}

// parkKinds are the three kinds that park (parkable), each calling the fakelegacy.Upstream's x. Their
// texts read a result as TestPromptsAndResourcesAreMergedUnderPrefixedNamesAndEachReachesOnlyItsOwnUpstream's
// answerPath does (a second copy).
var parkKinds = []parkKind{
	{Tools, `"name":"l_x"`, "x", answerText},
	{Prompts, `"name":"l_x"`, "x", func(out map[string]any) string {
		res, _ := out["result"].(map[string]any)
		msgs, _ := res["messages"].([]any)
		if len(msgs) == 0 {
			return fmt.Sprint(out)
		}
		content, _ := msgs[0].(map[string]any)["content"].(map[string]any)
		text, _ := content["text"].(string)
		return text
	}},
	{Resources, `"uri":"l+file:///x"`, "file:///x", func(out map[string]any) string {
		res, _ := out["result"].(map[string]any)
		contents, _ := res["contents"].([]any)
		if len(contents) == 0 {
			return fmt.Sprint(out)
		}
		text, _ := contents[0].(map[string]any)["text"].(string)
		return text
	}},
}

// A call whose upstream asks for an elicitation is parked, a tool's, a prompt's or a resource's: its
// client, which declared elicitation, gets input_required with byward's requestState, and its answer
// goes to the upstream as the answer to the upstream's own request, on the call's own in-flight slot
// (WithinCall), round after round, until the call's result (§3 as amended, design D). The call
// outlives each request that carries it. Each state resumes only a call of its own kind, and is spent
// once: a replay, of a round already answered while the next is parked or of a call that ended,
// resumes nothing and reaches no upstream.
func TestACallParksOnTheUpstreamsElicitationAndTheClientsAnswersResumeIt(t *testing.T) {
	for i, pk := range parkKinds {
		other := parkKinds[(i+1)%len(parkKinds)]
		t.Run(pk.k.Noun, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2, WithinCall: WithinCall}
			g := legacyUpGateway(t, clock, l, withParks(t, clock), func(c *Config) { c.Parks.PerCaller = 1 }) // each round's answer frees its place
			method := pk.k.call
			out := served(g, "tid:oid", method, pk.call, elicits(`{}`))
			first := inputRequired(t, out)
			ask := out["result"].(map[string]any)["inputRequests"].(map[string]any)["elicitation"].(map[string]any)
			if msg, _ := ask["params"].(map[string]any)["message"].(string); msg != "round 1" {
				t.Errorf("the input request asks %v, want the upstream's own params", ask)
			}
			sent := len(l.SentFrom(0))
			if reason := refusedState(served(g, "tid:oid", other.k.call, resumeOf(other.call, first, "1"), elicits(`{}`))); reason != StateOtherCall || len(l.SentFrom(sent)) != 0 {
				t.Errorf("the state resumed as a %s: reason %q and %d upstream requests, want %s and none", other.k.Noun, reason, len(l.SentFrom(sent)), StateOtherCall)
			}
			second := inputRequired(t, served(g, "tid:oid", method, resumeOf(pk.call, first, "1"), elicits(`{}`)))
			if second == first {
				t.Error("the second round's requestState is the first's")
			}
			sent = len(l.SentFrom(0))
			if reason := refusedState(served(g, "tid:oid", method, resumeOf(pk.call, first, "9"), elicits(`{}`))); reason != StateExpired || len(l.SentFrom(sent)) != 0 {
				t.Errorf("round 1's state, replayed while round 2 is parked: reason %q and %d upstream requests, want %s and none", reason, len(l.SentFrom(sent)), StateExpired)
			}
			done := served(g, "tid:oid", method, resumeOf(pk.call, second, "2"), elicits(`{}`))
			if done["id"] != float64(7) {
				t.Errorf("the call's result answered request %v, want the resume's, 7", done["id"])
			}
			text := pk.text(done)
			if pk.k == Resources {
				if uri := uris(t, done, []any{"contents", 0, "uri"})[0]; uri != "l+file:///x" {
					t.Errorf("the resumed read's uri %q, want it as the caller reads it, l+file:///x (#1011)", uri)
				}
			}
			for _, w := range []string{"s1:" + pk.own + ":", `{"id":"up-1","jsonrpc":"2.0","result":{"action":"accept","content":{"n":1}}}`, `{"id":"up-2","jsonrpc":"2.0","result":{"action":"accept","content":{"n":2}}}`} {
				if !strings.Contains(text, w) {
					t.Errorf("the call answered %s, want it to hold %s", text, w)
				}
			}
			l.Lock()
			caps := slices.Clone(l.Caps)
			l.Unlock()
			outside := l.SentOutside()
			if len(caps) != 1 || caps[0] != `{"elicitation":{}}` || outside != 0 {
				t.Errorf("sessions declared %v, %d answers outside their call's slot; want one declaring elicitation, none outside", caps, outside)
			}
			sent = len(l.SentFrom(0))
			for _, state := range []string{first, second} {
				if reason := refusedState(served(g, "tid:oid", method, resumeOf(pk.call, state, "3"), elicits(`{}`))); reason != StateExpired {
					t.Errorf("a state replayed after its call ended: reason %q, want %s", reason, StateExpired)
				}
			}
			if len(l.SentFrom(sent)) != 0 {
				t.Errorf("replays sent the upstream %d requests, want none", len(l.SentFrom(sent)))
			}
		})
	}
}

// Only tools/call, prompts/get and resources/read may answer input_required (2026-07-28), so only
// their calls park.
func TestOnlyACallThatMayAnswerInputRequiredParks(t *testing.T) {
	for method, want := range map[string]bool{Tools.call: true, Prompts.call: true, Resources.call: true,
		Tools.list: false, Prompts.list: false, Resources.list: false, "resources/templates/list": false, "completion/complete": false} {
		if got := parkable(method); got != want {
			t.Errorf("%s parks: %v, want %v", method, got, want)
		}
	}
}

// An elicitation the upstream sends during a list, which its client cannot answer with input_required,
// is refused with -32602 and the list goes on, though the client can answer elicitation.
func TestAnElicitationDuringAListIsRefusedNotParked(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", ListAsk: true}
	g := legacyUpGateway(t, clock, l, withParks(t, clock))
	_, out := post(g, "tools/list", "", time.Time{}, elicits(`{}`))
	if got := listed(t, Tools, out); !slices.Contains(got, "l_x") {
		t.Errorf("tools %v, want l_x listed", got)
	}
	l.Lock()
	defer l.Unlock()
	if len(l.Answers) != 1 || !strings.Contains(l.Answers[0], `"code":-32602`) {
		t.Errorf("byward answered the upstream %v, want its elicitation refused with -32602", l.Answers)
	}
}

// refusedState is the data.reason of a -32602 "Invalid or expired requestState", or "" for any other
// answer.
func refusedState(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	data, _ := e["data"].(map[string]any)
	if e["code"] != float64(-32602) || e["message"] != "Invalid or expired requestState" || data["hint"] == nil {
		return ""
	}
	reason, _ := data["reason"].(string)
	return reason
}

// The hints of a requestState's error: of one whose answer reached no upstream,
// of one whose call may have run, and of one byward can't tell of. Literals, so a changed text fails.
const (
	wantCallAgain  = "call the tool again without requestState"
	wantMayHaveRun = "the call may have run, or may still be running: check before calling the tool again"
	wantIfAnswered = "if you already answered it, the call may have run: check first; otherwise call the tool again without requestState"
)

// stateHint is the hint of the requestState's error out, "" for another answer.
func stateHint(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	data, _ := e["data"].(map[string]any)
	hint, _ := data["hint"].(string)
	return hint
}

// wantHint checks that out is a requestState's expired error with the hint want.
func wantHint(t *testing.T, what string, out map[string]any, want string) {
	t.Helper()
	if reason, hint := refusedState(out), stateHint(out); reason != StateExpired || hint != want {
		t.Errorf("%s: reason %q, hint %q in %v; want %s and %q", what, reason, hint, out, StateExpired, want)
	}
}

// A requestState of byward's resumes only the call it names, for the caller it was given to: another
// caller's, another tool's or another method's, a tampered one, or one a gateway without parks gets,
// is -32602 with its reason over HTTP 200, and no upstream is asked anything. StateRefused is told
// the call's kind and that reason, once, for the audit (#1184); a malformed answer or the call's own
// is no state refusal. The parked call still waits for its own client.
func TestAStateResumesOnlyItsOwnCallersCall(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	g, ev := legacyUpGatewayEvents(t, clock, l, withParks(t, clock))
	state := park(t, g, "tid:oid")
	tampered := state[:len(state)-2] + map[bool]string{true: "AA", false: "AB"}[strings.HasSuffix(state, "AB")]
	noParks, noParksEv := legacyUpGatewayEvents(t, clock, l)
	for _, c := range []struct {
		name    string
		g       http.Handler
		ev      *events
		subject string
		method  string
		params  string
		reason  string
		told    string
	}{
		{"another caller", g, ev, "tid:other", "tools/call", resumeParams(state, "1"), StateOtherCaller, "tool other_caller"},
		{"another tool", g, ev, "tid:oid", "tools/call", strings.Replace(resumeParams(state, "1"), "l_x", "a_x", 1), StateOtherCall, "tool other_tool"},
		{"another method", g, ev, "tid:oid", "prompts/get", resumeParams(state, "1"), StateOtherCall, "prompt other_tool"},
		{"a tampered state", g, ev, "tid:oid", "tools/call", resumeParams(tampered, "1"), StateUnreadable, "tool unreadable"},
		{"a state that is not one", g, ev, "tid:oid", "tools/call", resumeParams("byw_rs_x", "1"), StateUnreadable, "tool unreadable"},
		{"a gateway without parks", noParks, noParksEv, "tid:oid", "tools/call", resumeParams(state, "1"), StateUnreadable, "tool unreadable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sent := len(l.SentFrom(0))
			code, out := postAs(c.g, "user", c.subject, c.method, c.params, time.Time{}, elicits(`{}`))
			if reason := refusedState(out); code != http.StatusOK || reason != c.reason {
				t.Errorf("answered %d %v, want 200 and -32602 with reason %s", code, out, c.reason)
			}
			if hint := stateHint(out); c.reason == StateUnreadable && hint != wantIfAnswered {
				t.Errorf("hint %q, want %q", hint, wantIfAnswered)
			}
			if got := c.ev.takeStateRefused(); !slices.Equal(got, []string{c.told}) {
				t.Errorf("StateRefused was told %q, want [%s]", got, c.told)
			}
			if len(l.SentFrom(sent)) != 0 {
				t.Errorf("the upstream was sent %d requests, want none", len(l.SentFrom(sent)))
			}
		})
	}
	for _, responses := range []string{`{"other":{}}`, `{"elicitation":null}`, `{"elicitation":"yes"}`} { // none spends the state
		sent := len(l.SentFrom(0))
		out := served(g, "tid:oid", "tools/call", `"name":"l_x","requestState":"`+state+`","inputResponses":`+responses, elicits(`{}`))
		if e, _ := out["error"].(map[string]any); e["code"] != float64(-32602) || refusedState(out) != "" || len(l.SentFrom(sent)) != 0 {
			t.Errorf("inputResponses %s answered %v, want -32602 invalid params, with no upstream request", responses, out)
		}
	}
	if text := answerText(served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))); !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"n":1`) {
		t.Errorf("the caller's own answer, after the refusals, answered %s; want the call's result", text)
	}
	if got := ev.takeStateRefused(); len(got) != 0 {
		t.Errorf("StateRefused was told %q of malformed answers and the call's own, want nothing", got)
	}
}

// A requestState resumes only at the gateway resource that parked its call (invariant 27), though
// every resource seals with the same box and has the same caller and tool name: at another, it is
// unreadable before that resource's tool permissions decide anything, with or without a store relay
// and whatever those permissions say. It reaches no upstream and ends nothing, so the call stays
// parked for its own resource, whose answer still resumes it. A state that names no resource, as
// one sealed before states named theirs, is unreadable at a named one.
func TestAStateResumesOnlyAtTheGatewayResourceThatParkedIt(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	ring, relay := legacyRing(t), memory.New()
	var mu sync.Mutex
	var decided []string
	at := func(name string, relayed bool, permit func(*http.Request, *Kind, string, string) (string, bool)) func(*Config) {
		return func(c *Config) {
			withRelay(t, clock, ring, relay)(c)
			if !relayed {
				c.Relay = nil
			}
			c.Resource, c.Permit = name, permit
			c.Refused = func(*http.Request, *Kind, string, string) {
				mu.Lock()
				decided = append(decided, name+" refused")
				mu.Unlock()
			}
		}
	}
	decide := func(name string, allowed bool) func(*http.Request, *Kind, string, string) (string, bool) {
		return func(*http.Request, *Kind, string, string) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			decided = append(decided, name)
			return "rule-" + name, allowed
		}
	}
	g := legacyUpGateway(t, clock, l, at("g", true, decide("g", true)))
	state := park(t, g, "tid:oid")
	for _, c := range []struct {
		name string
		h    *Gateway
	}{
		{"one governing no tool, through the relay", legacyUpGateway(t, clock, l, at("h", true, nil))},
		{"one whose permissions allow it, through the relay", legacyUpGateway(t, clock, l, at("h", true, decide("h", true)))},
		{"one whose permissions refuse it, through the relay", legacyUpGateway(t, clock, l, at("h", true, decide("h", false)))},
		{"one without a relay", legacyUpGateway(t, clock, l, at("h", false, nil))},
	} {
		t.Run(c.name, func(t *testing.T) {
			mu.Lock()
			decided = nil
			mu.Unlock()
			sent := len(l.SentFrom(0))
			out := served(c.h, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))
			if reason := refusedState(out); reason != StateUnreadable {
				t.Errorf("g's state at h answered %v, want -32602 with reason %s", out, StateUnreadable)
			}
			if n := len(l.SentFrom(sent)); n != 0 {
				t.Errorf("the upstream was sent %d requests, want none", n)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(decided) != 0 {
				t.Errorf("the tool permissions decided %v, want nothing decided", decided)
			}
		})
	}
	c := claimsOf(t, g, state)
	c.Resource = ""
	unnamed, err := g.c.Parks.Box.SealJSON(c, c.expires())
	if err != nil {
		t.Fatal(err)
	}
	if reason := refusedState(served(g, "tid:oid", "tools/call", resumeParams(statePrefix+unnamed, "1"), elicits(`{}`))); reason != StateUnreadable {
		t.Errorf("a state naming no resource, at g, refused with reason %q; want %s", reason, StateUnreadable)
	}
	if text := answerText(served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))); !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"n":1`) {
		t.Errorf("g's own resume, after the refusals at h, answered %s; want the call's result", text)
	}
}

// A requestState without byward's prefix is the upstream's own: it passes through untouched, and the
// call is routed as any other.
func TestAStateWithoutBywardsPrefixPassesThrough(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, clock, l, withParks(t, clock))
	_, out := post(g, "tools/call", `"name":"l_x","requestState":"theirs","inputResponses":{"q":{}}`, time.Time{}, elicits(`{}`))
	if text := answerText(out); text != "s1:x" {
		t.Errorf("answered %s, want the upstream's s1:x", text)
	}
	l.Lock()
	body := l.Bodies[len(l.Bodies)-1]
	l.Unlock()
	if !strings.Contains(body, `"requestState":"theirs"`) {
		t.Errorf("the upstream was sent %s, want the state untouched", body)
	}
}

// A client that cannot answer an elicitation never gets input_required (Q1 of #976): its session
// declares no elicitation, and an elicitation/create the upstream sends anyway gets -32602, as
// 2025-11-25 tells a client to answer. So does every client while parks are off, and an elicitation
// in URL mode, which the session did not declare (it declares form). Each refusal is told to AskRefused.
func TestAClientThatCannotAnswerIsNeverAskedAndItsSessionDeclaresNoElicitation(t *testing.T) {
	for _, c := range []struct {
		name     string
		parks    bool
		caps     string // the client's elicitation capability; none when ""
		mode     string // the upstream's ask's mode
		declared string // what the session declared
	}{
		{"a client without the capability", true, "", "", `{}`},
		{"a client that answers only URL elicitations", true, `{"url":{}}`, "", `{}`},
		{"parks off", false, `{}`, "", `{}`},
		{"an upstream asking in URL mode", true, `{"form":{},"url":{}}`, "url", `{"elicitation":{}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Mode: c.mode}
			var edit []func(*Config)
			if c.parks {
				edit = append(edit, withParks(t, clock))
			}
			g, ev := legacyUpGatewayEvents(t, clock, l, edit...)
			var req []func(*http.Request)
			if c.caps != "" {
				req = append(req, elicits(c.caps))
			}
			text := answerText(served(g, "tid:oid", "tools/call", `"name":"l_x"`, req...))
			if !strings.HasPrefix(text, "s1:x:") || !strings.Contains(text, `"code":-32602`) {
				t.Errorf("the call answered %s; want the upstream's result, its elicitation refused with -32602", text)
			}
			if len(l.Caps) != 1 || l.Caps[0] != c.declared {
				t.Errorf("sessions declared %v, want one declaring %s", l.Caps, c.declared)
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l elicitation/create not_declared"}) {
				t.Errorf("refusals told %v, want the one elicitation, not declared", got)
			}
		})
	}
}

// One caller's parked calls on an upstream are capped (Parks.PerCaller): the ask past the cap gets
// -32602, its call goes on to the upstream's result, and the refusal is told to AskRefused (audited,
// counted and logged). Another caller still calls and parks on that upstream, and the first caller's
// parked call still resumes, which frees its place.
func TestACallersParkedCallsAreCappedAndAnotherCallerStillParks(t *testing.T) {
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprint("cap ", n), func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", WithinCall: WithinCall}
			g, ev := legacyUpGatewayEvents(t, clock, l, withParks(t, clock), func(c *Config) { c.Parks.PerCaller = n })
			t.Cleanup(func() { _ = g.Close(context.Background()) }) // its parked calls end with it: readers() counts no leftover
			var states []string
			for range n {
				states = append(states, park(t, g, "tid:a"))
			}
			text := answerText(served(g, "tid:a", "tools/call", `"name":"l_x"`, elicits(`{}`)))
			if !strings.Contains(text, `"code":-32602`) || !strings.Contains(text, "too many calls waiting") {
				t.Errorf("a's call past its cap answered %s; want the upstream's result, its elicitation refused with -32602", text)
			}
			if got := ev.recorded(&ev.refused); !slices.Equal(got, []string{"l elicitation/create park_cap"}) {
				t.Errorf("refusals told %v, want one park_cap", got)
			}
			if outside := l.SentOutside(); outside != 0 {
				t.Errorf("%d answers outside their call's slot, want none", outside)
			}
			park(t, g, "tid:b")
			if text := answerText(served(g, "tid:a", "tools/call", resumeParams(states[0], "1"), elicits(`{}`))); !strings.Contains(text, `"n":1`) {
				t.Errorf("a's parked call, resumed, answered %s; want its result", text)
			}
			park(t, g, "tid:a") // its parked call resumed: a parks again
		})
	}
}

// An upstream's elicitation in form mode parks, its mode given or not (2025-11-25: none is form, and an
// SDK may send form); one in a mode the session did not declare is refused with -32602.
func TestAFormElicitationParksWhateverItsModeField(t *testing.T) {
	for _, c := range []struct {
		mode  string
		parks bool
	}{{"", true}, {"form", true}, {"url", false}, {"other", false}} {
		t.Run(c.mode, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Mode: c.mode}
			g := legacyUpGateway(t, clock, l, withParks(t, clock))
			t.Cleanup(func() { _ = g.Close(context.Background()) })
			out := served(g, "tid:oid", "tools/call", `"name":"l_x"`, elicits(`{}`))
			res, _ := out["result"].(map[string]any)
			if parked := res["resultType"] == "input_required"; parked != c.parks {
				t.Errorf("the call answered %s; want parked %v", answerText(out), c.parks)
			}
		})
	}
}

// One caller's clients that can and cannot answer get a session each, and only the session of the one
// that can declares elicitation: at most two per caller. A client answers a form elicitation when its
// clientCapabilities hold elicitation empty (form, as 2025-11-25 reads it) or with form, URL mode
// beside it or not.
func TestACallerHasASessionThatDeclaresElicitationAndOneThatDoesNot(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{}
	g := legacyUpGateway(t, clock, l, withParks(t, clock))
	var texts []string
	for _, req := range [][]func(*http.Request){{elicits(`{}`)}, nil, {elicits(`{"form":{}}`)}, {elicits(`{"form":{},"url":{}}`)},
		{elicits(`{"url":{}}`)}, {elicits(`null`)}, {elicits(`true`)}} {
		_, out := post(g, "tools/call", `"name":"l_x"`, time.Time{}, req...)
		texts = append(texts, answerText(out))
	}
	if want := []string{"s1:x", "s2:x", "s1:x", "s1:x", "s2:x", "s2:x", "s2:x"}; strings.Join(texts, " ") != strings.Join(want, " ") {
		t.Errorf("calls answered %v, want %v", texts, want)
	}
	if want := []string{`{"elicitation":{}}`, `{}`}; strings.Join(l.Caps, " ") != strings.Join(want, " ") {
		t.Errorf("sessions declared %v, want %v", l.Caps, want)
	}
}

// readers is how many goroutines read a call's stream from an upstream now (exchange.read).
//
// Like tracing's ending_test.go, it reads every goroutine's stack.
func readers() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "gateway.(*exchange).read(")
}

// endedAtUpstream waits until l has been told call 3 is cancelled (1 is initialize, 2 the kind's list) and
// every call's handler returned, which frees its in-flight slot, or fails t.
func endedAtUpstream(t *testing.T, l *fakelegacy.Upstream) {
	t.Helper()
	waitFor(t, func() bool { // the upstream told the call is cancelled
		cancels, done := l.Cancelled()
		return slices.Equal(cancels, []string{"3"}) && done
	})
}

// freed checks that the session of caller tid:oid, s, is free: once idle, another caller's request
// ends it.
func freed(t *testing.T, g *Gateway, clock *fakeclock.Clock, l *fakelegacy.Upstream, s string) {
	t.Helper()
	clock.Advance(g.c.SessionIdle)
	postAs(g, "user", "u9", "tools/list", "", time.Time{})
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); !slices.Contains(deletes, s+"/tid:oid") {
		t.Errorf("DELETEs %v, want the idle %s ended: no request holds it", deletes, s)
	}
}

// A parked call ends past its park time, or when the gateway closes: it is cancelled at the upstream,
// whose handler returns (so the in-flight slot it held is free), its session is free for the next
// call, its stream's reader is gone, even with a second ask of the upstream's still unread, and its
// state then resumes nothing.
func TestAParkedCallEndsPastItsParkTimeOrAtClose(t *testing.T) {
	for _, c := range []struct {
		name    string
		parkFor time.Duration
		closes  bool
		edit    func(*Config)
	}{
		{"its park time", 1100 * time.Millisecond, false, overHTTP}, // a state is sealed to the second; its seal expires too
		{"Close", time.Hour, true, overHTTP},                        // its seal still opens: the call is gone
		{"its park time, over stdio", 1100 * time.Millisecond, false, overStdio},
		{"Close, over stdio", time.Hour, true, overStdio},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", Burst: true}
			g := legacyUpGateway(t, clock, l, withParks(t, clock), func(cfg *Config) { cfg.ParkFor, cfg.Parks.PerCaller = c.parkFor, 1 }, c.edit)
			closeIt := func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := g.Close(ctx); err != nil {
					t.Errorf("Close: %v", err)
				}
			}
			before := readers()
			defer func() { // the next row counts readers too: none of this one's is left
				closeIt()
				waitFor(t, func() bool { return readers() == before })
			}()
			state := park(t, g, "tid:oid")
			if readers() <= before { // else a renamed reader would pass the check below unseen
				t.Fatalf("%d stream readers while parked, want more than %d", readers(), before)
			}
			if c.closes {
				closeIt()
			}
			endedAtUpstream(t, l)
			waitFor(t, func() bool { return readers() == before }) // the call's stream reader gone
			if !c.closes {
				clock.Advance(c.parkFor + time.Second)
			}
			sent := len(l.SentFrom(0))
			if reason := refusedState(served(g, "tid:oid", "tools/call", resumeParams(state, "1"), elicits(`{}`))); reason != StateExpired || len(l.SentFrom(sent)) != 0 {
				t.Errorf("the state: reason %q and %d upstream requests, want %s and none", reason, len(l.SentFrom(sent)), StateExpired)
			}
			if !c.closes { // Close ends every session itself
				freed(t, g, clock, l, "s1")
				l.Lock()
				l.Burst = false
				l.Unlock()
				park(t, g, "tid:oid") // its place under the cap of 1 is free
			}
		})
	}
}

// A client that gives up on its resumed call cancels it at the upstream, as any call its client gives
// up on, and its session is free.
func TestAResumedCallItsClientGivesUpOnIsCancelled(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create", Stall: true}
	g := legacyUpGateway(t, clock, l, withParks(t, clock))
	state := park(t, g, "tid:oid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		post(g, "tools/call", resumeParams(state, "1"), time.Time{}, elicits(`{}`), func(r *http.Request) { *r = *r.WithContext(ctx) })
	}()
	waitFor(t, func() bool { return len(l.Answered()) == 1 }) // the upstream holds the answer
	cancel()                                                  // the client gives up
	within(t, func() map[string]any { <-done; return nil })
	endedAtUpstream(t, l)
	freed(t, g, clock, l, "s1")
}

// unavailableIn fails t unless out is the upstream l's unavailable answer to request 7 (postAs's ID)
// in pk's kind's shape: a tool's result with isError, a prompt's or resource's JSON-RPC error -32603
// and no result; and ev was told Failed of it once, as FailedUnavailable (#1252).
func unavailableIn(t *testing.T, pk parkKind, out map[string]any, ev *events) {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	e, _ := out["error"].(map[string]any)
	msg, _ := e["message"].(string)
	if out["id"] != float64(7) || pk.k == Tools && (res["isError"] != true || !strings.Contains(callText(res), "The upstream l is temporarily unavailable")) ||
		pk.k != Tools && (res != nil || e["code"] != float64(-32603) || !strings.Contains(msg, "The upstream l is temporarily unavailable")) {
		t.Errorf("the %s answered %v, want the upstream l unavailable in a %s's shape", pk.k.Noun, out, pk.k.Noun)
	}
	if failed := ev.recorded(&ev.failed); !slices.Equal(failed, []string{pk.k.Noun + " " + FailedUnavailable}) {
		t.Errorf("Failed was told %q, want the %s once, %s (#1252)", failed, pk.k.Noun, FailedUnavailable)
	}
}

// A parked call whose answer the upstream does not acknowledge ends, where it is held or answered at another
// replica: its client gets unavailable in its kind's shape, and the call is cancelled at the upstream. An
// answer byward gives in the place of an upstream that stays silent acknowledges nothing either (#1321).
func TestAParkedCallWhoseAnswerTheUpstreamRefusesEnds(t *testing.T) {
	for _, c := range []struct {
		name   string
		silent bool
	}{{"it answers HTTP 500", false}, {"it is silent", true}} {
		for _, pk := range parkKinds {
			for _, relayed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/another replica %t", c.name, pk.k.Noun, relayed), func(t *testing.T) {
					clock := fakeclock.New(time.Now())
					l := &fakelegacy.Upstream{Ask: "elicitation/create"}
					if !c.silent {
						l.FailAck = http.StatusInternalServerError
					}
					up := bywardAnswers(l, func(w http.ResponseWriter, r *http.Request, body []byte) bool {
						answers := c.silent && bytes.Contains(body, []byte(`"result"`))
						if answers { // as the relay does once its time is up
							answer.MarkProxyAnswer(r.Context(), answer.FailedTimeout)
							w.WriteHeader(http.StatusAccepted)
						}
						return answers
					})
					owner, other, ev := replicasEvents(t, clock, up, memory.New())
					if !relayed {
						owner = other // ev is other's
					}
					state := inputRequired(t, served(owner, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
					unavailableIn(t, pk, served(other, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`)), ev)
					endedAtUpstream(t, l)
				})
			}
		}
	}
}

// A resumed call whose upstream acknowledges the answer and then fails its call, here with a result
// over MaxCallBytes, ends: its client, still waiting, gets unavailable in its kind's shape.
func TestAResumedCallWhoseUpstreamThenFailsIsUnavailable(t *testing.T) {
	for _, pk := range parkKinds {
		t.Run(pk.k.Noun, func(t *testing.T) {
			clock := fakeclock.New(time.Now())
			l := &fakelegacy.Upstream{Ask: "elicitation/create", CallPad: 2000}
			g, ev := legacyUpGatewayEvents(t, clock, l, withParks(t, clock), func(c *Config) { c.MaxCallBytes = 1000 })
			state := inputRequired(t, served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`)))
			unavailableIn(t, pk, served(g, "tid:oid", pk.k.call, resumeOf(pk.call, state, "1"), elicits(`{}`)), ev)
			if answers := len(l.Answered()); answers != 1 {
				t.Errorf("the upstream got %d answers, want the one it acknowledged", answers)
			}
		})
	}
}

// A call that cannot be parked, its requestState not sealed (here by a box whose clock is a park time
// ahead, so every state would be expired), is not answered input_required: its client gets
// unavailable in its kind's shape, and the call is cancelled at the upstream. So is one that cannot
// be parked at a later round, the box's clock moving ahead only once its client has answered the
// first (#1252). Its upstream got the call either way, so a tool may have run (#1373).
func TestACallThatCannotBeParkedIsUnavailable(t *testing.T) {
	for _, pk := range parkKinds {
		for _, later := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/later round %t", pk.k.Noun, later), func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				l := &fakelegacy.Upstream{Ask: "elicitation/create", Rounds: 2}
				g, ev := legacyUpGatewayEvents(t, clock, l, withParks(t, clock), func(c *Config) {
					ahead := func() time.Time {
						if later && len(l.Answered()) == 0 {
							return clock.Now()
						}
						return clock.Now().Add(c.ParkFor)
					}
					box, err := token.NewBox(legacyRing(t), token.PurposeRequestState, ahead)
					if err != nil {
						t.Fatal(err)
					}
					c.Parks.Box = box
				})
				out := served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`))
				if later {
					out = served(g, "tid:oid", pk.k.call, resumeOf(pk.call, inputRequired(t, out), "1"), elicits(`{}`))
				}
				unavailableIn(t, pk, out, ev)
				if text := answerText(out); !strings.Contains(text, toldRan(pk.k)) {
					t.Errorf("answered %s, want %q in it", text, toldRan(pk.k))
				}
				endedAtUpstream(t, l)
			})
		}
	}
}

// A resume is a request, so the tool permissions decide it again from the caller's current token
// (§11, invariant 26), carried here by each request's own header, for a tool, a prompt or a resource
// alike, under its own kind: still allowed, it is routed under the rule that allows it now; withdrawn
// while the call was parked, the resume is answered as a hidden name is, told to Refused with its
// kind and the resume's own request, and the call is cancelled at the upstream, which never gets the
// answer. With no tool permissions, each resume is routed under no rule.
func TestAResumeIsDecidedAgainByTheToolPermissions(t *testing.T) {
	for _, pk := range parkKinds {
		for _, tc := range []struct {
			name    string
			noRules bool     // Config.Permit is nil: no upstream has tool permissions
			atPark  string   // the rule that allows the call when it parks
			atRetry string   // the rule that allows it at the resume; withdrawn when ""
			routed  []string // "<rule> <the request's token>", after "<noun> l/<own name> "
			refused []string // "<the request's token>", after "<noun> l/<own name> "
		}{
			{"still allowed", false, "rule-1", "rule-2", []string{"rule-1 rule-1", "rule-2 rule-2"}, nil},
			{"withdrawn", false, "rule-1", "", []string{"rule-1 rule-1"}, []string{""}},
			{"no tool permissions", true, "", "any", []string{" ", " any"}, nil},
		} {
			t.Run(pk.k.Noun+"/"+tc.name, func(t *testing.T) {
				clock := fakeclock.New(time.Now())
				l := &fakelegacy.Upstream{Ask: "elicitation/create"}
				// token is a request whose caller's token grants rule; none when "".
				token := func(rule string) func(*http.Request) {
					return func(r *http.Request) {
						if rule != "" {
							r.Header.Set("X-Test-Rule", rule)
						}
					}
				}
				var routed, refused []string // as TestARefusedNameIsMissingFromListsAndAnsweredAsOneNoUpstreamServes records it
				g := legacyUpGateway(t, clock, l, withParks(t, clock), func(c *Config) {
					if !tc.noRules {
						c.Permit = func(r *http.Request, k *Kind, u, name string) (string, bool) { // the upstream's own name, as route asks it
							rule := r.Header.Get("X-Test-Rule")
							return rule, rule != "" && k == pk.k && u == "l" && name == pk.own
						}
					}
					c.Refused = func(r *http.Request, k *Kind, u, name string) { // with the token of the request refused
						refused = append(refused, k.Noun+" "+u+"/"+name+" "+r.Header.Get("X-Test-Rule"))
					}
					c.Routed = func(r *http.Request, k *Kind, u, name, rule string) {
						routed = append(routed, k.Noun+" "+u+"/"+name+" "+rule+" "+r.Header.Get("X-Test-Rule"))
					}
				})
				prefixed := func(s []string) []string {
					var out []string
					for _, e := range s {
						out = append(out, pk.k.Noun+" l/"+pk.own+" "+e)
					}
					return out
				}
				first := inputRequired(t, served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`), token(tc.atPark)))
				out := served(g, "tid:oid", pk.k.call, resumeOf(pk.call, first, "1"), elicits(`{}`), token(tc.atRetry))
				if want, wantRefused := prefixed(tc.routed), prefixed(tc.refused); !slices.Equal(routed, want) || !slices.Equal(refused, wantRefused) {
					t.Errorf("routed %q and refused %q, want %q and %q", routed, refused, want, wantRefused)
				}
				if tc.atRetry != "" {
					if res, _ := out["result"].(map[string]any); res["resultType"] != "complete" || !strings.HasPrefix(pk.text(out), "s1:"+pk.own+":") {
						t.Errorf("the resume got %v, want the call's result", out)
					}
					return
				}
				if hidden := served(g, "tid:oid", pk.k.call, pk.call, elicits(`{}`)); !reflect.DeepEqual(out, hidden) {
					t.Errorf("the withdrawn resume got %v, want what a hidden name gets, %v", out, hidden)
				}
				endedAtUpstream(t, l)
				l.Lock()
				defer l.Unlock()
				if len(l.Answers) != 0 {
					t.Errorf("the upstream got the withdrawn resume's answer: %v, want none", l.Answers)
				}
			})
		}
	}
}

// A parked call's session is in use until the call ends: neither the least recently used past
// MaxSessions nor idle past SessionIdle, it is never ended under the call, and the answer reaches it
// (as TestASessionInUseIsNeverEnded has it for a call that has not parked).
func TestAParkedCallsSessionIsNeverEndedUnderIt(t *testing.T) {
	clock := fakeclock.New(time.Now())
	l := &fakelegacy.Upstream{Ask: "elicitation/create"}
	g := legacyUpGateway(t, clock, l, withParks(t, clock), func(c *Config) { c.SessionIdle, c.MaxSessions = time.Minute, 1 })
	state := inputRequired(t, served(g, "u1", "tools/call", `"name":"l_x"`, elicits(`{}`)))
	clock.Advance(2 * time.Minute)
	served(g, "u2", "tools/call", `"name":"l_x"`) // past MaxSessions, and u1's is idle
	g.states["l"].closing.Wait()
	if _, deletes, _ := l.Record(); slices.Contains(deletes, "s1/u1") {
		t.Errorf("DELETEs %v: u1's session was ended while its call was parked", deletes)
	}
	if res, _ := served(g, "u1", "tools/call", resumeParams(state, "1"), elicits(`{}`))["result"].(map[string]any); res["resultType"] != "complete" {
		t.Errorf("u1's resume got %v, want the call's result", res)
	}
}
